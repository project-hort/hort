//! HTTP-backed [`UpstreamProxy`] adapter.
//!
//! Streams blob/manifest content from a configured upstream registry
//! into the local CAS. Lives in its own crate (NOT inside
//! `hort-http-oci`) so `reqwest` stays off the inbound-HTTP crate's
//! dependency edge — the adapter-free guarantee is load-bearing
//! (the adapter-free dep-graph guarantee is load-bearing).
//!
//! # Streaming
//!
//! [`HttpUpstreamProxy::fetch_blob`] pipes
//! `reqwest::Response::bytes_stream` through an adapter that maps
//! errors to `std::io::Error` so callers can plumb it directly into
//! `tokio_util::io::StreamReader`. No buffering — multi-GB OCI
//! blobs flow through the local CAS path without ever materializing
//! a full copy in memory.
//!
//! # Auth strategies
//!
//! - `UpstreamAuth::Anonymous` — no `Authorization` header sent.
//! - `UpstreamAuth::BearerChallenge` — generic challenge-driven
//!   bearer flow per RFC 7235 §4.1 + the Docker token spec.
//!   On a 401 from the upstream the
//!   adapter parses the `WWW-Authenticate` header, GETs the
//!   advertised realm with the parsed `service` / `scope` query
//!   params, caches the returned token keyed by
//!   `(realm, service, scope, cred_identity)`, and retries the
//!   original request with `Authorization: Bearer <token>`. Cached
//!   tokens skip the 401 round-trip on subsequent requests; a
//!   second 401 inside the same outer fetch invalidates and
//!   re-exchanges exactly once. Works against Docker Hub, GHCR,
//!   Quay, GitLab CR, Harbor, Nexus, ECR Public — every registry
//!   that follows the Docker token spec. When the mapping carries a
//!   `secret_ref`, the realm named by the upstream must be the
//!   mapping's own origin or a host the operator listed in
//!   `allowed_realm_hosts` — the realm is upstream-controlled data and
//!   the exchange is the request that carries the credential. An
//!   anonymous exchange keeps the scheme + routability gates alone,
//!   because it has no credential to leak.
//! - `UpstreamAuth::Basic { username }` — HTTP Basic with
//!   credentials drawn from a [`SecretPort`] (see
//!   `docs/architecture/how-to/wire-secrets.md`). The adapter resolves
//!   the bytes via the supplied port at fetch time and drops the
//!   resulting `SecretValue` after the header is built.
//!
//! Every strategy above is **bound to the mapping's own origin**. A
//! request whose target differs from `mapping.upstream_url` in scheme,
//! host or port (RFC 6454 §4) goes out anonymously and never triggers
//! the bearer-challenge dance, whatever the mapping declares — the
//! artifact path's request URL can be an absolute URL lifted out of
//! upstream metadata, so the destination is upstream-controlled data
//! and only the configured origin is a protection space the operator
//! consented to. The cross-origin fetch itself still happens (npm and
//! PyPI serve bytes from a different host than their metadata by
//! design); only the credential stays behind. See
//! `CredentialScope` / `credential_scope`.
//!
//! # Errors
//!
//! Outcomes (success and failure alike) are mapped to
//! [`UpstreamErrorKind`] variants for the `result` label of
//! `hort_upstream_fetch_total`. The catalog-mandated taxonomy is the
//! only allowed label set — adapter-specific labels are forbidden.
//!
//! See `docs/architecture/how-to/oci-pull-through.md`.

mod challenge;
// Connect-time guarded DNS resolver — closes the SSRF / DNS-rebind TOCTOU
// between `check_ssrf_safe` (URL-validation-time resolve) and reqwest's
// independent dial-time resolve (security audit finding INJ-1). Bound to
// the clients that dial a destination upstream data nominated, and not to
// the clients that dial the operator's own configured upstream — see
// `EgressPosture`. Mirrors the webhook crate's connect-time
// `GuardedDnsResolver`; reuses `hort_net_egress::is_routable`.
mod dns_guard;
mod extra_ca;
// Caching upstream resolver. General — not OCI-specific — though it
// first landed in `hort-http-oci` by accident of first use. Relocated
// here so both `hort-server` and `hort-worker` can build + prime +
// refresh one instance: the server threads it onto
// `AppContext.upstream_resolver`, the worker threads it into the
// provenance proxy referrer-fetch arm (ADR 0027).
pub mod resolver;
mod tls_config;

pub use challenge::{parse_www_authenticate, Challenge, ChallengeParseError};
pub use resolver::CachingResolver;

// The routability classifier (`is_routable`) lives in `hort-net-egress`
// (SSRF defence — see `docs/architecture/explanation/security.md`).
// Production callers reach it via the `hort_net_egress::is_routable`
// import below; callers who imported from this crate's old `ssrf` module
// path must switch to `hort_net_egress` directly.
//
// SSRF defence is layered: `check_ssrf_safe` validates the initial
// absolute URL at parse time, `build_redirect_policy` re-checks every
// redirect hop, and the connect-time `dns_guard::GuardedDnsResolver`
// (security audit finding INJ-1) re-runs `is_routable` on every dial-time
// resolution so a DNS-rebind between check and dial cannot smuggle an
// internal address past the URL-validation check. All three reuse this one
// `is_routable` predicate; the guard does NOT reimplement it. All three
// are also scoped to a destination upstream data nominated — the first by
// `resolve_artifact_url`'s absolute branch, the other two by
// `EgressPosture` — because an operator-configured upstream that resolves
// to RFC 1918 is the deployment rather than a pivot.
// `build_egress_redirect_policy` (the old `hort-net-egress` redirect-policy
// export) stays retired — this crate builds its own redirect policy.
use hort_net_egress::is_routable;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::TryStreamExt;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;

use hort_app::metrics::{
    emit_upstream_insecure, emit_upstream_tls_handshake, values as metric_values,
    UpstreamErrorKind, UpstreamInsecureReason, UpstreamTlsHandshakeResult,
};
use hort_config::ExtraTrustAnchors;
use hort_domain::error::{DomainError, DomainResult, FetchClass};
use hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE;
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMapping, TransportAdmission, TransportConsent, UpstreamAuth,
    PLAINTEXT_CONSENT_REMEDY,
};
use hort_domain::ports::secret_port::{SecretPort, SecretRef, SecretSource, SecretValue};
use hort_domain::ports::upstream_proxy::{
    ArtifactFetch, BlobFetch, BlobStream, ManifestFetchOutcome, MetadataFetchOutcome,
    ReferrerDescriptor, UpstreamExistence, UpstreamProxy,
};
use hort_domain::ports::BoxFuture;

use chrono::{DateTime, Utc};

use uuid::Uuid;

use tls_config::{
    build_rustls_client_config, resolve_tls_material, ResolvedTlsMaterial, PIN_MISMATCH_SENTINEL,
};

// ---------------------------------------------------------------------------
// What this adapter does with `upstream_name_prefix`
// ---------------------------------------------------------------------------

/// The protocol whose request URLs this adapter composes itself — and so
/// the one protocol whose upstream fetches
/// [`RepositoryUpstreamMapping::upstream_name_prefix`] reaches.
///
/// The prefix is spliced in exactly one place,
/// [`HttpUpstreamProxy::build_url`], between `/v2/` and `<name>` of the
/// registry-API grammar `<base>/v2/<name>/<kind>/<reference>`. Only the
/// fetches that name content by repository name compose through it —
/// [`UpstreamProxy::fetch_blob`], [`UpstreamProxy::fetch_manifest`] and
/// [`UpstreamProxy::fetch_referrers`], including the cosign tag-scheme
/// fallback. [`UpstreamProxy::fetch_artifact`],
/// [`UpstreamProxy::fetch_metadata`] and [`UpstreamProxy::probe_artifact`]
/// take a path their caller composed, and the adapter splices nothing into
/// it. That grammar is the OCI Distribution Specification's, so the field
/// is effective for exactly the repositories whose clients speak it.
///
/// This names the protocol, not the formats: which declared repository
/// formats speak it is the format registry's answer — a handler's own key
/// and every alias it lists — and the composition root asks the registry,
/// so a format that comes to resolve this protocol's handler is admitted
/// with no edit here. Gitops apply refuses the field on every other format
/// (ADR 0015), because no fetch of theirs would ever read it.
pub const NAME_PREFIXED_PROTOCOL: hort_domain::entities::repository::RepositoryFormat =
    hort_domain::entities::repository::RepositoryFormat::Oci;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Per-instance configuration.
///
/// [`HttpUpstreamProxyConfig::new`] carries production-sane defaults for
/// every knob except `format_label`: a [`DEFAULT_UPSTREAM_TIMEOUT_SECS`]
/// timeout, redirect cap of 5, no extra CA. Realm endpoints for the
/// bearer-challenge flow are learned at runtime from upstream
/// `WWW-Authenticate` responses — there is no configuration knob for them.
///
/// There is deliberately no `Default` impl: `format_label` names the
/// emitting format/subsystem and has no defensible default, so it is a
/// constructor argument. A default here silently mis-attributed every
/// non-OCI upstream fetch — including the `hort_upstream_insecure_total`
/// security signal — to whichever value the default happened to carry.
#[derive(Clone)]
pub struct HttpUpstreamProxyConfig {
    /// Total request timeout applied to every upstream fetch (blob /
    /// manifest / metadata / referrers), on the base client and on every
    /// per-mapping TLS client alike. Default
    /// [`DEFAULT_UPSTREAM_TIMEOUT_SECS`]; composition sets this from
    /// `HORT_UPSTREAM_TIMEOUT_SECS` via [`timeout_from_env`].
    ///
    /// This is reqwest's `.timeout()`, which is a **total** deadline
    /// covering the response body — not an idle deadline. A transfer
    /// making uninterrupted progress is still cut at the limit, so the
    /// value bounds transfer *size at the achieved bandwidth*, not
    /// transfer health. An upstream blob that cannot finish inside it can
    /// never be ingested, and each retry restarts at byte 0.
    pub timeout: Duration,
    /// `format` label fired on every metric emission. The server read
    /// path builds one instance per served format, each passing its own
    /// value; the worker passes a subsystem name (`prefetch_tick`,
    /// `provenance`). Bounded label set (~40 across
    /// the workspace) per the cardinality rules in
    /// `docs/metrics-catalog.md`.
    pub format_label: String,
    /// Maximum number of redirect hops the upstream client will
    /// follow. The default is 5, reduced from reqwest's default of 10.
    /// The cap is enforced via
    /// `reqwest::redirect::Policy::limited(max_redirect_hops)`.
    /// `check_ssrf_safe` validates every absolute URL parsed out of
    /// upstream metadata before fetch; per-hop SSRF re-validation also
    /// runs on each redirect hop.
    pub max_redirect_hops: usize,
    /// Storage backstop on the cached upstream body for `fetch_metadata`
    /// (ADR 0026). The adapter atomic-writes the streamed body to a temp
    /// file and trips
    /// `DomainError::UpstreamBodyTooLarge { fetch_class: Metadata, .. }`
    /// past this size, deleting the partial write. Configurable via
    /// `HORT_UPSTREAM_METADATA_CACHE_MAX_SIZE`; default 64 MiB.
    /// Honest classification — emits
    /// `hort_upstream_fetch_total{result="metadata_too_large"}` and
    /// 502 with `{"error":"upstream metadata too large", …}`, never
    /// folded into the generic "upstream unavailable" sanitisation.
    pub metadata_cache_max_bytes: u64,
    /// Storage backstop on the cached upstream body for `fetch_manifest`
    /// (ADR 0026). OCI-symmetric companion to
    /// [`Self::metadata_cache_max_bytes`]; same wire-error +
    /// classification model. Configurable via
    /// `HORT_UPSTREAM_MANIFEST_CACHE_MAX_SIZE`; default 16 MiB.
    pub manifest_cache_max_bytes: u64,
    /// Process-wide extra CA trust bundle (ADR 0010).
    ///
    /// When `Some`, the DER-encoded certificates are applied to:
    ///  - the base `reqwest::Client` shared by all mappings without TLS
    ///    material (`HttpUpstreamProxy::new` path), and
    ///  - every per-mapping `reqwest::Client` built via
    ///    `client_for_mapping` (the rustls path).
    ///
    /// Populated from `HORT_EXTRA_CA_BUNDLE` by `hort-server::composition`.
    /// `Default::default()` returns `None` (trust public CAs only).
    pub extra_trust_anchors: Option<ExtraTrustAnchors>,
    /// Outbound `User-Agent` for every upstream fetch (blob / manifest /
    /// metadata / referrers), applied to both the base client and every
    /// per-mapping TLS client. `Default` is [`DEFAULT_UPSTREAM_USER_AGENT`];
    /// composition sets this from `HORT_UPSTREAM_USER_AGENT` via
    /// [`user_agent_from_env`]. Sending a non-empty UA is load-bearing —
    /// crates.io rejects requests without one.
    pub user_agent: String,
}

impl std::fmt::Debug for HttpUpstreamProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpUpstreamProxyConfig")
            .field("timeout", &self.timeout)
            .field("format_label", &self.format_label)
            .field("max_redirect_hops", &self.max_redirect_hops)
            // Emit count only — never the raw DER bytes (which are multi-kilobyte).
            .field(
                "extra_trust_anchors_count",
                &self
                    .extra_trust_anchors
                    .as_ref()
                    .map_or(0, ExtraTrustAnchors::cert_count),
            )
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

impl HttpUpstreamProxyConfig {
    /// Production-sane defaults for every knob except `format_label`,
    /// which is mandatory — see the type docs for why there is no
    /// `Default`. Callers override the rest with struct-update syntax:
    /// `HttpUpstreamProxyConfig { timeout: …, ..HttpUpstreamProxyConfig::new("npm") }`.
    pub fn new(format_label: impl Into<String>) -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_UPSTREAM_TIMEOUT_SECS),
            format_label: format_label.into(),
            max_redirect_hops: 5,
            // Settled default (ADR 0026).
            metadata_cache_max_bytes: 64 * 1024 * 1024,
            // Settled default (ADR 0026).
            manifest_cache_max_bytes: 16 * 1024 * 1024,
            extra_trust_anchors: None,
            user_agent: DEFAULT_UPSTREAM_USER_AGENT.to_string(),
        }
    }
}

/// Default outbound `User-Agent` for upstream pull-through fetches.
///
/// This is hort's canonical process-wide identity
/// [`hort_config::DEFAULT_USER_AGENT`] — `hort/<version> (+<project-url>)` —
/// shared with every other outbound path (OSV advisory, Sigstore
/// trusted-root, OIDC/JWKS, webhooks) so they all present one versioned
/// token rather than per-adapter hardcoded strings. Sent on every upstream
/// request (blob / manifest / metadata / referrers). A non-empty UA is
/// **required** by some registries — crates.io returns `403` to requests
/// without one — and others rate-limit anonymous clients more aggressively;
/// the `(+url)` gives upstream operators a contact pointer. Operators
/// override the whole string for the pull-through path specifically via
/// `HORT_UPSTREAM_USER_AGENT` ([`user_agent_from_env`]).
pub const DEFAULT_UPSTREAM_USER_AGENT: &str = hort_config::DEFAULT_USER_AGENT;

/// Env var that overrides the upstream `User-Agent`.
pub const HORT_UPSTREAM_USER_AGENT_ENV: &str = "HORT_UPSTREAM_USER_AGENT";

/// Is `s` usable as an HTTP `User-Agent` header value? reqwest's
/// `.user_agent()` defers to [`reqwest::header::HeaderValue::from_str`], so
/// an override that fails this check would make
/// `Client::builder().build()` error and crash boot. Validating with the
/// **same predicate the sink applies** guarantees "resolver accepts" ⟺
/// "client build succeeds" — no charset drift between the lint and reqwest.
///
/// The admitted set is HTAB (`0x09`) plus visible ASCII (`0x20..=0x7e`) —
/// RFC 9110 `field-value` without its deprecated `obs-text` range. So the
/// C0 controls other than HTAB, DEL, **and every non-ASCII character** are
/// refused: a `char` above `U+007F` is refused as a character, not because
/// its UTF-8 encoding falls in `0x80..=0xff` (`HeaderValue::from_bytes`
/// still accepts those same bytes — it is `from_str` that is ASCII-only).
/// That set is pinned as a set, rather than as examples, by the
/// `user_agent_header_predicate_admits_exactly_htab_and_visible_ascii`
/// test below — the one an upstream re-tightening should fail first.
fn is_valid_user_agent_header(s: &str) -> bool {
    reqwest::header::HeaderValue::from_str(s).is_ok()
}

/// Resolve the upstream `User-Agent` from an optional raw override AND
/// report whether a non-empty override was **rejected**. A trimmed,
/// non-empty, header-valid value wins; an empty/whitespace value means
/// "use the default" (not a rejection); a non-empty but header-invalid
/// value (control chars, non-ASCII — e.g. an accented contact name) falls
/// back to [`DEFAULT_UPSTREAM_USER_AGENT`] with `rejected = true` so the
/// caller can `warn!` instead of crashing. Pure (no env read, no logging).
fn resolve_user_agent_reporting(raw: Option<&str>) -> (String, bool) {
    // Empty/whitespace (or unset) ⇒ "use the default", which is NOT a
    // rejection — folded into `None` here so the only match guard left is a
    // real predicate. A non-empty header-valid value wins; a non-empty but
    // header-invalid value falls back with `rejected = true`.
    match raw.map(str::trim).filter(|t| !t.is_empty()) {
        None => (DEFAULT_UPSTREAM_USER_AGENT.to_string(), false),
        Some(t) if is_valid_user_agent_header(t) => (t.to_string(), false),
        Some(_) => (DEFAULT_UPSTREAM_USER_AGENT.to_string(), true),
    }
}

/// Resolve the upstream `User-Agent` from an optional raw override: a
/// trimmed, non-empty, **header-valid** value wins, else
/// [`DEFAULT_UPSTREAM_USER_AGENT`]. Pure (no env read) so the
/// trim/empty/header-safety/default logic is unit-testable.
pub fn resolve_user_agent(raw: Option<String>) -> String {
    // `match` (rather than `raw.as_deref()`) consumes the owned `Option`,
    // delegating to the single-source reporting resolver without holding a
    // by-value arg it never moves.
    match raw {
        Some(v) => resolve_user_agent_reporting(Some(v.as_str())).0,
        None => DEFAULT_UPSTREAM_USER_AGENT.to_string(),
    }
}

/// The upstream `User-Agent` for this process: `HORT_UPSTREAM_USER_AGENT`
/// when set non-empty **and a valid HTTP header value**, else
/// [`DEFAULT_UPSTREAM_USER_AGENT`]. Lives in the adapter (not
/// per-composition) so `hort-server` and `hort-worker` resolve it
/// identically — every upstream fetch from either binary carries the same
/// UA.
///
/// A non-empty override that is not a valid header value is **not fatal**:
/// we fall back to the default and `warn!`. A `User-Agent` is not worth a
/// boot crash, and the strict-schema chart `upstream.userAgent` pattern
/// rejects such a value earlier for Helm-configured deployments — this is
/// the runtime safety net for the directly-set-env path.
pub fn user_agent_from_env() -> String {
    let raw = std::env::var(HORT_UPSTREAM_USER_AGENT_ENV).ok();
    let (ua, rejected) = resolve_user_agent_reporting(raw.as_deref());
    if rejected {
        tracing::warn!(
            env = HORT_UPSTREAM_USER_AGENT_ENV,
            "configured upstream User-Agent is not a valid HTTP header value \
             (HTAB and visible ASCII 0x20-0x7e only); using the built-in default"
        );
    }
    ua
}

/// Offline-validate a raw `HORT_UPSTREAM_USER_AGENT` override for the
/// `validate-config` subcommand. `Ok(())` for an empty/whitespace
/// value (means "use the default") **or** a value that is a valid HTTP
/// header value; `Err(message)` for a non-empty value that is NOT a valid
/// header value — at boot the server silently falls back to the default
/// for such a value ([`user_agent_from_env`]), so a CI pre-merge gate
/// should surface it (the operator's custom UA would be inert).
///
/// Uses the **same** [`is_valid_user_agent_header`] predicate
/// `user_agent_from_env` applies, so `validate-config` and runtime agree
/// by construction — there is no second charset rule to drift.
pub fn validate_user_agent_override(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_valid_user_agent_header(trimmed) {
        Ok(())
    } else {
        Err(format!(
            "{HORT_UPSTREAM_USER_AGENT_ENV} is not a valid HTTP header value \
             (HTAB and visible ASCII 0x20-0x7e only); the server would ignore \
             it and fall back to the built-in default User-Agent"
        ))
    }
}

/// Default total request timeout for every upstream pull-through fetch,
/// in seconds.
///
/// Carried by [`HttpUpstreamProxyConfig::new`] and returned by
/// [`resolve_timeout`] when `HORT_UPSTREAM_TIMEOUT_SECS` is unset or
/// empty, so the constructor default and the resolver default are one
/// number rather than two that agree today.
pub const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 30;

/// Env var that overrides the upstream fetch timeout, in whole seconds.
pub const HORT_UPSTREAM_TIMEOUT_SECS_ENV: &str = "HORT_UPSTREAM_TIMEOUT_SECS";

/// Resolve the upstream fetch timeout from an optional raw override:
/// unset, empty or whitespace means [`DEFAULT_UPSTREAM_TIMEOUT_SECS`]
/// (matching how an empty `HORT_UPSTREAM_USER_AGENT` means "use the
/// default"); a whole number of seconds `>= 1` wins. Pure (no env read,
/// no logging) so the trim/empty/default/refusal logic is unit-testable.
///
/// **Refuses rather than falling back**, which is the one deliberate
/// difference from [`resolve_user_agent`]. An operator raises this knob
/// precisely because fetches are failing at the current limit; a value
/// silently discarded back to the default leaves them watching the
/// identical failures while believing they raised it. A `User-Agent`
/// that falls back still produces working fetches, so it warns instead.
///
/// `0` is refused rather than read as "no timeout": reqwest spells "no
/// timeout" as the absence of `.timeout()`, so a zero `Duration` is a
/// zero deadline and would fail every upstream fetch immediately.
pub fn resolve_timeout(raw: Option<&str>) -> DomainResult<Duration> {
    // Unset / empty / whitespace ⇒ "use the default", folded into `None`
    // here so the only cases left below are a real value.
    let Some(t) = raw.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(Duration::from_secs(DEFAULT_UPSTREAM_TIMEOUT_SECS));
    };
    let secs: u64 = t.parse().map_err(|e| {
        DomainError::Invariant(format!(
            "{HORT_UPSTREAM_TIMEOUT_SECS_ENV}={t:?} is not a whole number of \
             seconds ({e}); refusing to start rather than applying the \
             {DEFAULT_UPSTREAM_TIMEOUT_SECS}s default behind the back of an \
             operator who set this variable to change it"
        ))
    })?;
    if secs == 0 {
        return Err(DomainError::Invariant(format!(
            "{HORT_UPSTREAM_TIMEOUT_SECS_ENV}={t:?} is not a usable timeout: \
             the value is a total per-request deadline, so zero would fail \
             every upstream fetch immediately. Unset the variable to use the \
             {DEFAULT_UPSTREAM_TIMEOUT_SECS}s default"
        )));
    }
    Ok(Duration::from_secs(secs))
}

/// The upstream fetch timeout for this process: `HORT_UPSTREAM_TIMEOUT_SECS`
/// when set to a whole number of seconds `>= 1`, else
/// [`DEFAULT_UPSTREAM_TIMEOUT_SECS`]. Lives in the adapter (not
/// per-composition) so `hort-server` and `hort-worker` resolve it
/// identically — every upstream fetch from either binary carries the same
/// deadline.
///
/// A non-empty value that is not a whole number of seconds `>= 1` is
/// **fatal**: both composition roots propagate the error and boot aborts
/// naming the variable and the value. See [`resolve_timeout`] for why
/// this refuses where the `User-Agent` warns.
pub fn timeout_from_env() -> DomainResult<Duration> {
    let raw = std::env::var(HORT_UPSTREAM_TIMEOUT_SECS_ENV).ok();
    resolve_timeout(raw.as_deref())
}

const METRIC_FETCH: &str = "hort_upstream_fetch_total";
const METRIC_DURATION: &str = "hort_upstream_fetch_duration_seconds";

/// Bearer-token lifecycle counter. Exactly one increment per state
/// transition in the bearer-challenge flow; label `result` enumerates
/// the transition (`exchange`, `cache_hit`, `invalidate`,
/// `fetch_failed`, `parse_failed`).
const METRIC_BEARER_TOKEN: &str = "hort_upstream_bearer_token_total";

const KIND_BLOB: &str = "blob";
const KIND_MANIFEST: &str = "manifest";
const KIND_METADATA: &str = "metadata";
const KIND_ARTIFACT: &str = "artifact";
// OCI Referrers API fetch (ADR 0027).
const KIND_REFERRERS: &str = "referrers";
/// The HEAD existence probe (`UpstreamProxy::probe_artifact`). Its own
/// `kind` value rather than `artifact`'s: a headers-only probe and a
/// multi-megabyte body fetch share no latency distribution, and folding
/// them into one histogram makes both unreadable.
const KIND_EXISTS: &str = "exists";

// The `METADATA_BODY_CAP_BYTES` and `MANIFEST_BODY_CAP_BYTES` constants
// are retired. The cap was only load-bearing because the adapter was
// buffering the full body in memory before parsing; now the body streams
// to a tempfile via `write_streaming`, the storage backstop is the
// configurable per-instance
// `HttpUpstreamProxyConfig::{metadata,manifest}_cache_max_bytes`
// (defaults 64 / 16 MiB), and the trip emits the honest
// `DomainError::UpstreamBodyTooLarge { fetch_class, .. }` variant
// instead of folding into the generic "upstream unavailable"
// sanitisation. See ADR 0026.

/// `result` label values for [`METRIC_BEARER_TOKEN`].
const RESULT_EXCHANGE: &str = "exchange";
const RESULT_CACHE_HIT: &str = "cache_hit";
const RESULT_INVALIDATE: &str = "invalidate";
const RESULT_FETCH_FAILED: &str = "fetch_failed";
const RESULT_PARSE_FAILED: &str = "parse_failed";

/// Sentinel for an unset `path_prefix` mapping (single-upstream
/// formats). Keeps the `upstream` label bounded — empty string is
/// not a valid Prometheus label value in some scrapers.
const UPSTREAM_LABEL_DEFAULT: &str = "_default";

fn upstream_label(mapping: &RepositoryUpstreamMapping) -> String {
    if mapping.path_prefix.is_empty() {
        UPSTREAM_LABEL_DEFAULT.to_string()
    } else {
        // Strip trailing slash for label brevity. `dockerhub/` →
        // `dockerhub`.
        mapping.path_prefix.trim_end_matches('/').to_string()
    }
}

// ---------------------------------------------------------------------------
// Transport consent: a plaintext request needs the mapping's opt-in
// ---------------------------------------------------------------------------
//
// The rule is the domain's — `TransportConsent::admit`, read off
// `RepositoryUpstreamMapping::transport_consent` — and this adapter is
// where it is enforced, because it is the only layer that holds the
// mapping, the resolved request URL and the credential at once. A
// consumer-side check sees only the URL it handed in: not the URL an
// index override re-points a fetch at, and not anything the upstream
// names after the request has left.
//
// The signal is per **logical fetch** — one `UpstreamProxy` call — and
// means that the consent gate admitted at least one of its requests or
// hops in plaintext and every gate the admitting frame owns let it
// through. It is not per request (a bearer-challenge retry or a fallback
// leg would count one fetch twice) and it is not "the mapping carries the
// flag" (a consenting mapping's https request sends nothing in the
// clear). Nor is it "a plaintext byte reached the wire": a request a
// guard below the admitting frame then refuses — the connector's SSRF
// guard, a scheme the client cannot send — may still count, because the
// consent was exercised and the request left hort's own gates. The two
// mark sites, in `send_request` and in the redirect policy, say why each
// marks where it does.

/// Whether hort let any request or redirect hop of one logical fetch
/// through in plaintext — admitted by the consent gate and passed by every
/// gate of the frame that admitted it.
#[derive(Debug, Default)]
struct PlaintextSeen(AtomicBool);

impl PlaintextSeen {
    fn mark(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn seen(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// One logical fetch — one `UpstreamProxy` call — as every request and
/// redirect hop in it sees it: the consent of the mapping it was made
/// through, and the observation a plaintext request or hop is recorded on.
#[derive(Debug, Clone)]
struct LogicalFetch {
    consent: TransportConsent,
    seen: Arc<PlaintextSeen>,
}

tokio::task_local! {
    /// The logical fetch the running request belongs to, scoped around
    /// each `UpstreamProxy` entry point by [`observe_logical_fetch`].
    ///
    /// A task-local rather than a parameter for two reasons. The request
    /// is sent five calls below the entry point, through paths the
    /// existence probe, the referrers fallback and the content legs all
    /// share. And the redirect policy is built once per client while a
    /// client serves every mapping, so the consent cannot be captured
    /// when the policy is built; reqwest runs the policy synchronously
    /// inside the `send()` future's own poll, so the value in scope
    /// around that future is the one in force for every hop it follows —
    /// the realm exchange's hops included, since that exchange is part of
    /// the fetch whose `401` asked for it. A hop with no fetch in scope is
    /// judged by [`TransportConsent::default`], which consents to nothing.
    static LOGICAL_FETCH: LogicalFetch;
}

/// A request the transport-consent gate admitted: the only thing
/// [`HttpUpstreamProxy::send_request`] sends. It takes this rather than a
/// URL so that a new send site has to obtain one, and [`admit_request`]
/// is the only place one is built — a convention within this module,
/// which the type makes visible at every send rather than enforces.
struct AdmittedRequest<'a> {
    url: &'a str,
    plaintext: bool,
}

/// The transport-consent gate for one request: a request that is not
/// `https` passes only under the mapping's `insecure_upstream_url`.
///
/// Called before the request's client is chosen and before its
/// credential is read, so a refused request resolves no secret and opens
/// no connection. The refusal is classified as the sibling refusals of
/// untrusted destinations are — `parse_error`, the realm consent gate's
/// and the SSRF guard's classification — and names the remedy.
fn admit_request<'a>(
    mapping: &RepositoryUpstreamMapping,
    url: &'a str,
) -> DomainResult<AdmittedRequest<'a>> {
    let plaintext = match mapping.transport_consent().admit(url) {
        TransportAdmission::Encrypted => false,
        TransportAdmission::ConsentedPlaintext => true,
        TransportAdmission::Refused => {
            tracing::warn!(
                mapping_id = %mapping.id,
                upstream = %upstream_label(mapping),
                request_origin = %request_origin_for_log(url),
                "refusing a plaintext upstream request: the mapping does not carry \
                 insecure_upstream_url=true; {PLAINTEXT_CONSENT_REMEDY}"
            );
            return Err(plaintext_refusal("request"));
        }
    };
    Ok(AdmittedRequest { url, plaintext })
}

/// The classified error every transport-consent refusal returns. `what`
/// says which leg was refused; the remedy is the same for all of them.
fn plaintext_refusal(what: &str) -> DomainError {
    classified_error(
        UpstreamErrorKind::ParseError,
        &format!(
            "plaintext upstream {what} refused: the upstream mapping does not carry \
             insecure_upstream_url=true; {PLAINTEXT_CONSENT_REMEDY}"
        ),
    )
}

/// Run one logical fetch through `mapping` and, if hort let any of its
/// requests or redirect hops through in plaintext, emit `WARN` +
/// `hort_upstream_insecure_total` once.
///
/// The signal is emitted by [`PlaintextFetchSignal`]'s `Drop`, not after
/// the `.await`, so a fetch that never completes still reports what it
/// sent. A caller may drop this future mid-flight — a deadline wrapped
/// around upstream work, a client that disconnects from a handler whose
/// pull runs inline — and by then a request may already have left in
/// plaintext. Completion and cancellation both end the guard's life, so
/// both go through the one emission, once.
async fn observe_logical_fetch<F: Future>(
    format: &str,
    mapping: &RepositoryUpstreamMapping,
    fetch: F,
) -> F::Output {
    let signal = PlaintextFetchSignal {
        format,
        mapping,
        seen: Arc::new(PlaintextSeen::default()),
    };
    let scope = LogicalFetch {
        consent: mapping.transport_consent(),
        seen: Arc::clone(&signal.seen),
    };
    LOGICAL_FETCH.scope(scope, fetch).await
}

/// The end of one logical fetch, however it ends: dropped when
/// [`observe_logical_fetch`]'s future completes or is dropped, it emits the
/// plaintext signal if the fetch marked anything.
struct PlaintextFetchSignal<'a> {
    format: &'a str,
    mapping: &'a RepositoryUpstreamMapping,
    seen: Arc<PlaintextSeen>,
}

impl Drop for PlaintextFetchSignal<'_> {
    fn drop(&mut self) {
        if self.seen.seen() {
            emit_plaintext_fetch(self.format, self.mapping);
        }
    }
}

/// The plaintext signal: one `WARN` line and one
/// `hort_upstream_insecure_total{format, reason="scheme_http"}`
/// increment. Emitted only for a fetch in which the consent gate admitted
/// a plaintext request or hop and every gate of the frame that admitted it
/// let it through — so only under the mapping's consent, since a request
/// without it is refused before anything is sent. The consent gate's
/// refusals never emit it; a request a later guard or the transport then
/// refuses may, because the consent was exercised.
///
/// The line carries the upstream label, format and mapping id so an
/// operator triaging the metric can grep for the same fields; the request
/// URL is not logged, because its path and query may be upstream-chosen
/// and the label keeps the line at a bounded width.
fn emit_plaintext_fetch(format: &str, mapping: &RepositoryUpstreamMapping) {
    tracing::warn!(
        format = format,
        upstream = %upstream_label(mapping),
        mapping_id = %mapping.id,
        "upstream fetch let a plaintext (non-https) request through under the \
         mapping's insecure_upstream_url=true opt-in; verify operator intent and \
         consider switching the upstream to https://"
    );
    emit_upstream_insecure(format, UpstreamInsecureReason::SchemeHttp);
}

fn emit_metrics(
    format: &str,
    upstream: &str,
    kind: &'static str,
    elapsed: Duration,
    result_label: &str,
) {
    metrics::histogram!(
        METRIC_DURATION,
        "format" => format.to_string(),
        "upstream" => upstream.to_string(),
        "kind" => kind,
    )
    .record(elapsed.as_secs_f64());
    metrics::counter!(
        METRIC_FETCH,
        "format" => format.to_string(),
        "upstream" => upstream.to_string(),
        "result" => result_label.to_string(),
    )
    .increment(1);
}

// ---------------------------------------------------------------------------
// Token cache for BearerChallenge
// ---------------------------------------------------------------------------

/// One cached bearer token. `expires_at` already includes the 30s
/// clock-skew slack — `BearerCache::get` simply compares against
/// `Instant::now()`.
#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

/// Cache lookup key. Includes `cred_identity` so cross-credential
/// reuse is impossible — a private-PAT mapping and an anonymous
/// mapping on the same realm/service/scope triple get separate
/// entries.
#[derive(Clone, Hash, Eq, PartialEq)]
struct CacheKey {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
    /// `Some(secret_ref)` when the realm exchange used
    /// `Authorization: Basic` from that secret; `None` for an
    /// anonymous realm call. Pinned to the mapping's `secret_ref`
    /// (the *intent*) — two mappings sharing one underlying `SecretRef`
    /// collapse to a single cache entry; distinct `(source, location)`
    /// pairs key distinctly.
    cred_identity: Option<SecretRef>,
}

/// In-process bearer-token cache shared across requests in one
/// `HttpUpstreamProxy` instance.
struct BearerCache {
    entries: Mutex<HashMap<CacheKey, CachedToken>>,
}

impl BearerCache {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a clone of the cached token if present AND
    /// unexpired; `None` otherwise. Expired entries are NOT
    /// proactively evicted here — they are overwritten on the next
    /// successful exchange or removed by `invalidate`.
    fn get(&self, key: &CacheKey) -> Option<CachedToken> {
        let guard = self.entries.lock().ok()?;
        let entry = guard.get(key)?;
        if entry.expires_at > Instant::now() {
            Some(entry.clone())
        } else {
            None
        }
    }

    fn insert(&self, key: CacheKey, token: CachedToken) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(key, token);
        }
    }

    fn invalidate(&self, key: &CacheKey) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.remove(key);
        }
    }
}

/// Realm token-response shape per the Docker token spec. Accepts
/// both `token` (GHCR / Quay / GitLab convention) and `access_token`
/// (Docker Hub's documented field) — when both are present, the
/// `access_token` is preferred.
#[derive(Deserialize)]
struct RealmTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
    /// Lifetime in seconds; defaults to 300 if upstream omits it.
    expires_in: Option<u64>,
}

/// OCI image-index body returned by the Referrers API
/// (`GET /v2/<name>/referrers/<digest>`). Only the
/// `manifests[]` descriptor list is consumed; the envelope's
/// `schemaVersion` / `mediaType` are ignored. Unknown descriptor
/// fields (`size`, `annotations`, `platform`, …) are dropped — serde's
/// default ignores them.
#[derive(Deserialize)]
struct ReferrersIndexBody {
    #[serde(default)]
    manifests: Vec<ReferrerDescriptorBody>,
}

/// One descriptor in [`ReferrersIndexBody::manifests`]. The wire field
/// names are camelCase per the OCI spec; `artifactType` is optional
/// (some registries omit it, in which case the caller inspects the
/// fetched manifest).
#[derive(Deserialize)]
struct ReferrerDescriptorBody {
    digest: String,
    #[serde(rename = "mediaType")]
    media_type: String,
    #[serde(rename = "artifactType")]
    artifact_type: Option<String>,
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

/// HTTP-backed [`UpstreamProxy`].
pub struct HttpUpstreamProxy {
    /// The [`EgressPosture::UpstreamNominated`] client: the connect-time
    /// DNS guard bound and the redirect policy's routability leg in
    /// force.
    ///
    /// Used as a client at exactly two sites, both of which have
    /// classified the destination as one upstream data nominated —
    /// `send_with_challenge`'s [`CredentialScope::ForeignOrigin`] arm
    /// and `fetch_bearer_token`'s anonymous
    /// [`ExchangeClient::Shared`] arm. The credentialed `Shared` arm
    /// takes [`Self::exchange_client_origin_bound`], which is this
    /// posture plus the hop binding. An own-origin dial takes
    /// [`Self::client_for_mapping`] instead.
    client: Client,
    config: HttpUpstreamProxyConfig,
    secret_port: Arc<dyn SecretPort>,
    /// In-process bearer-token cache shared across all requests for
    /// the lifetime of this proxy. Keyed by
    /// `(realm, service, scope, cred_identity)`.
    bearer_cache: Arc<BearerCache>,
    /// Per-`upstream_url` last-seen `Challenge`. Lets
    /// `authorization_header` reconstruct the bearer-cache lookup
    /// key without re-running the 401 dance — a cached token avoids
    /// the 401 round-trip on every subsequent request to the same
    /// realm ("Optimistic-first" invariant).
    /// Populated when a 401 → exchange completes.
    challenge_memo: Arc<tokio::sync::RwLock<HashMap<String, Challenge>>>,
    /// Per-mapping `reqwest::Client` cache (ADR 0010). Mappings without
    /// TLS material share `self.client_operator_configured`; mappings
    /// with `ca_bundle_ref` / `mtls_*_ref` / `pinned_cert_sha256`
    /// produce a tailored client built once on first use and reused for
    /// the process lifetime. Both are
    /// [`EgressPosture::OperatorConfigured`] — see
    /// [`HttpUpstreamProxy::client_for_mapping`].
    ///
    /// **Cache lifetime trade-off:** the cache is never invalidated
    /// inside a process. Operators who rotate cert / key / CA must
    /// trigger a redeploy / rolling restart so the new bytes flow
    /// through `SecretPort::resolve` and produce a fresh cached
    /// `Client`. The simpler alternative — validate-on-every-fetch —
    /// would re-read the SecretPort and rebuild rustls config on
    /// every request, paying handshake-grade work per artifact pull.
    /// The explicit assumption is that rotation is a rare,
    /// operator-scheduled event.
    tls_client_cache: Arc<tokio::sync::RwLock<HashMap<Uuid, Client>>>,
    /// Addresses the crate's SSRF guards treat as routable in addition
    /// to the real `is_routable` check. Three consumers read this one
    /// field: the per-hop redirect SSRF policy
    /// ([`build_redirect_policy`]), the connect-time DNS guard
    /// ([`dns_guard::GuardedDnsResolver`], security audit finding
    /// INJ-1), and the two realm gates in
    /// [`HttpUpstreamProxy::fetch_bearer_token`] (scheme and
    /// routability) via [`HttpUpstreamProxy::realm_is_test_allowlisted`]
    /// and [`check_ssrf_safe_allowing`]. The first two read it only on
    /// the clients that carry [`EgressPosture::UpstreamNominated`]; on
    /// the other arm there is no routability question for it to answer.
    /// **Always empty in production** (built via [`HttpUpstreamProxy::new`],
    /// [`HttpUpstreamProxy::with_client`]); only the `#[cfg(test)]`
    /// constructor populates it with the wiremock loopback `SocketAddr`s so
    /// the allow / hop-cap / host-name-on-loopback / realm-exchange test
    /// paths can run on loopback. Scoped private to this crate, never
    /// re-exported — an operator-reachable way to seed it would re-open
    /// every hole the three consumers close.
    redirect_test_allowlist: Arc<Vec<SocketAddr>>,
    /// The shared transport posture with every redirect hop bound to
    /// the origin of the URL the request was asked for
    /// ([`HopBinding::RequestedOrigin`]), built on first use and reused
    /// for the process lifetime.
    ///
    /// Exactly one request runs on it: a **credentialed** bearer-token
    /// exchange whose realm is a foreign origin — the one exchange that
    /// exists only because the operator named its host in
    /// `allowed_realm_hosts`. The allowance is for one host, so the hop
    /// that leaves it is not covered by it (see
    /// [`HttpUpstreamProxy::origin_bound_exchange_client`]).
    ///
    /// Lazy rather than built in the constructors because most
    /// deployments never reach it: every `BearerChallenge` mapping
    /// without a `secret_ref` — which is all of them in a public-mirror
    /// deployment — keeps running on `client`. The cost when it is
    /// reached is one extra connection pool for the process lifetime,
    /// amortised across every exchange (and bearer tokens are cached,
    /// so exchanges are per-token-lifetime, not per-request).
    exchange_client_origin_bound: Arc<tokio::sync::OnceCell<Client>>,
    /// The [`EgressPosture::OperatorConfigured`] client: `client`'s
    /// posture with neither routability refusal, for a dial to the
    /// destination the operator wrote into the mapping.
    ///
    /// **Read in exactly one function**,
    /// [`HttpUpstreamProxy::client_for_mapping`], whose two fallback
    /// arms are the mappings that declare no TLS material — and that is
    /// the whole of how "the unguarded client is unreachable from a
    /// foreign-origin dial" is held. The builder is an inner item of
    /// that function, so no other function in the crate can name it,
    /// and `client_for_mapping` itself is reached only from the two
    /// own-origin sites (the census in its own doc). A new caller that
    /// wants this client has to go through the function that proves the
    /// destination is the mapping's own.
    ///
    /// Lazy for the same reason [`Self::exchange_client_origin_bound`]
    /// is: a deployment whose upstreams are all public never dials an
    /// internal address, and the cost when it is reached is one extra
    /// connection pool for the process lifetime. Built from
    /// `self.config`, so [`Self::with_client`] needs no new signature
    /// and an injected client stays `self.client` — the guarded one.
    client_operator_configured: Arc<tokio::sync::OnceCell<Client>>,
}

/// Build a `reqwest::ClientBuilder` carrying this crate's transport
/// posture.
///
/// **Single source of truth for every upstream-http client**, and the
/// one place in the crate where [`EgressPosture`] turns into wiring.
/// Both build paths go through it — the free one
/// ([`build_client_inner`], reached by [`HttpUpstreamProxy::new`] and
/// [`HttpUpstreamProxy::build_client`]) and the `&self` one
/// ([`HttpUpstreamProxy::base_client_builder`], reached by the
/// per-mapping TLS clients and the origin-bound exchange client) — so
/// no client can disagree with another about what a posture means. The
/// posture decides whether the connect-time DNS guard is bound and
/// whether the redirect policy carries its routability leg, and a
/// second copy of those two lines is exactly how one path would end up
/// guarded and the other not.
///
/// SSRF defence, three layers, all reusing `is_routable`:
///  - `check_ssrf_safe` validates a metadata-supplied absolute URL at
///    parse time;
///  - the redirect policy re-runs `is_routable` on every hop's resolved
///    host and stops the chain when a hop resolves non-routable, while
///    still enforcing the `max_redirect_hops` cap;
///  - the connect-time `dns_guard::GuardedDnsResolver` re-runs
///    `is_routable` at dial time so a DNS-rebind between the
///    `check_ssrf_safe` resolve and reqwest's independent dial-time
///    resolve cannot pivot to IMDS / RFC1918 / loopback (security audit
///    finding INJ-1). Cross-origin Authorization-strip remains.
///
/// The second and third layers are the two the posture scopes: they
/// answer a question about a destination *upstream data chose*, so they
/// are bound on [`EgressPosture::UpstreamNominated`] and absent on
/// [`EgressPosture::OperatorConfigured`]. The first layer is not a
/// client property at all — `resolve_artifact_url` runs it on the
/// absolute branch only, which is the same scoping one layer up.
///
/// The guard shares the same `redirect_test_allowlist` seam (empty in
/// production) the redirect policy uses, so wiremock host-name tests can
/// drive it on loopback while production refuses every loopback /
/// RFC1918 / link-local resolution.
fn upstream_client_builder(
    config: &HttpUpstreamProxyConfig,
    redirect_test_allowlist: &Arc<Vec<SocketAddr>>,
    hops: HopBinding,
    egress: EgressPosture,
) -> DomainResult<reqwest::ClientBuilder> {
    let mut builder = Client::builder()
        .timeout(config.timeout)
        .user_agent(config.user_agent.as_str());

    // Bound only for an upstream-nominated destination. reqwest keeps
    // its default resolver otherwise — there is no "permissive guard"
    // variant, because a guard that permits everything is a line a
    // later reader has to decide the meaning of.
    if egress == EgressPosture::UpstreamNominated {
        builder = builder.dns_resolver(Arc::new(dns_guard::GuardedDnsResolver::new(
            redirect_test_allowlist.clone(),
        )));
    }

    let builder = builder.redirect(build_redirect_policy(
        config.max_redirect_hops,
        redirect_test_allowlist.clone(),
        hops,
        egress,
    ));

    // Apply the process-wide extra CA bundle (ADR 0010). Failure here is
    // fatal at the composition-root call site: composition aborts rather
    // than running with a partially-trusted TLS posture. The helper
    // returns the builder unchanged when `extra_trust_anchors` is `None`.
    extra_ca::apply_to_reqwest_builder(builder, config.extra_trust_anchors.as_ref())
}

/// Build the shared outbound `reqwest::Client` for the supplied config —
/// the one that carries every dial to a destination upstream data
/// nominated, and therefore the guarded posture.
///
/// Shared by [`HttpUpstreamProxy::new`] (one client per instance) and
/// [`HttpUpstreamProxy::build_client`] (one client shared across a
/// per-format family), so the two paths cannot drift apart.
fn build_client_inner(
    config: &HttpUpstreamProxyConfig,
    redirect_test_allowlist: &Arc<Vec<SocketAddr>>,
) -> DomainResult<Client> {
    upstream_client_builder(
        config,
        redirect_test_allowlist,
        // The shared client presents no identity and carries no
        // pin, so a cross-origin hop here leaks nothing: the CDN
        // redirect every public upstream relies on must keep
        // working (`redirect_hop_to_routable_cdn_is_allowed`).
        HopBinding::AnyOrigin,
        // The shared client is reachable only from the two
        // foreign-origin sites (see
        // `HttpUpstreamProxy::client_for_mapping`'s census), which is
        // what makes this unconditional rather than a decision.
        EgressPosture::UpstreamNominated,
    )?
    .build()
    .map_err(|e| DomainError::Invariant(format!("building reqwest client failed: {e}")))
}

impl HttpUpstreamProxy {
    /// Build a proxy with the supplied [`SecretPort`] adapter and
    /// [`HttpUpstreamProxyConfig`]. The shared `reqwest::Client`
    /// pools connections per upstream host (reqwest's default is
    /// per-host pooling, which is what we want).
    pub fn new(
        config: HttpUpstreamProxyConfig,
        secret_port: Arc<dyn SecretPort>,
    ) -> DomainResult<Self> {
        // Production: empty redirect-policy allowlist — every loopback /
        // RFC1918 / link-local redirect hop is rejected.
        Self::new_inner(config, secret_port, Arc::new(Vec::new()))
    }

    /// Build the transport client a family of proxies can share.
    ///
    /// Pair with [`Self::with_client`] when several instances differ only
    /// in `format_label`: `reqwest::Client` clones share one connection
    /// pool, so building the client once and cloning it into N instances
    /// keeps the outbound pool single while each instance keeps its own
    /// metric label. Building N clients instead would fragment the pool
    /// N ways for no gain.
    ///
    /// Only the transport knobs are read — `timeout`, `user_agent`,
    /// `max_redirect_hops`, `extra_trust_anchors`. `format_label` and the
    /// body caps are per-instance concerns consumed by
    /// [`Self::with_client`], so the config passed here may carry any of
    /// the family's labels.
    pub fn build_client(config: &HttpUpstreamProxyConfig) -> DomainResult<Client> {
        // Production: empty redirect-policy allowlist, as in `new`.
        build_client_inner(config, &Arc::new(Vec::new()))
    }

    /// Construct a proxy on a pre-built, shared [`Client`] (see
    /// [`Self::build_client`]).
    ///
    /// The per-instance auth caches (`bearer_cache`, `challenge_memo`,
    /// `tls_client_cache`) are intentionally NOT shared across the
    /// family: their keys are per-upstream-mapping, and a mapping belongs
    /// to exactly one repository of exactly one format, so entries can
    /// never overlap between instances. Only the connection pool is worth
    /// sharing.
    pub fn with_client(
        client: Client,
        config: HttpUpstreamProxyConfig,
        secret_port: Arc<dyn SecretPort>,
    ) -> Self {
        Self {
            client,
            config,
            secret_port,
            bearer_cache: Arc::new(BearerCache::new()),
            challenge_memo: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            tls_client_cache: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            redirect_test_allowlist: Arc::new(Vec::new()),
            exchange_client_origin_bound: Arc::new(tokio::sync::OnceCell::new()),
            client_operator_configured: Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    /// Test-only constructor that seeds the allowlist seam with
    /// addresses the crate's SSRF re-checks should treat as routable in
    /// addition to the real `is_routable` check. Used exclusively by the
    /// wiremock-based tests — redirect hops, connect-time host-name
    /// resolutions, and the `WWW-Authenticate` realm exchange — which
    /// all bind on loopback and would otherwise be (correctly) refused.
    /// The allowlist is NOT exposed on the public production config and
    /// is never re-globalized.
    #[cfg(test)]
    fn new_with_redirect_test_allowlist(
        config: HttpUpstreamProxyConfig,
        secret_port: Arc<dyn SecretPort>,
        allowlist: Vec<SocketAddr>,
    ) -> DomainResult<Self> {
        Self::new_inner(config, secret_port, Arc::new(allowlist))
    }

    fn new_inner(
        config: HttpUpstreamProxyConfig,
        secret_port: Arc<dyn SecretPort>,
        redirect_test_allowlist: Arc<Vec<SocketAddr>>,
    ) -> DomainResult<Self> {
        let client = build_client_inner(&config, &redirect_test_allowlist)?;
        Ok(Self {
            client,
            config,
            secret_port,
            bearer_cache: Arc::new(BearerCache::new()),
            challenge_memo: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            tls_client_cache: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            redirect_test_allowlist,
            exchange_client_origin_bound: Arc::new(tokio::sync::OnceCell::new()),
            client_operator_configured: Arc::new(tokio::sync::OnceCell::new()),
        })
    }

    /// Build a fresh `reqwest::ClientBuilder` carrying the proxy's
    /// shared base config — timeout, redirect cap, and the process-wide
    /// extra CA bundle (ADR 0010).
    ///
    /// The `&self` half of [`upstream_client_builder`], which every
    /// client in this crate is built through: the per-mapping TLS path
    /// and the origin-bound exchange client reach it here, the shared
    /// client reaches it through [`build_client_inner`]. So a client
    /// built here differs from `self.client` on exactly the dimensions
    /// its caller names — the rustls TLS config, `hops` and `egress` —
    /// and on nothing else.
    ///
    /// Returns `DomainResult` because applying the extra CA bundle can
    /// fail if reqwest rejects a cert (e.g. it is syntactically DER but
    /// not a valid trust anchor). The failure is fatal at the per-mapping
    /// build site — the error propagates up and the cache entry is NOT
    /// written, allowing a retry on the next request.
    ///
    /// `hops` and `egress` are the two dimensions on which a client
    /// built here may legitimately differ from `self.client` besides
    /// its TLS config, and both are parameters rather than field reads
    /// because the answer belongs to the caller: a client that presents
    /// the mapping's identity binds every redirect hop to the requested
    /// origin (see [`HopBinding`]), and a client that only ever dials
    /// the operator's own upstream carries neither routability refusal
    /// (see [`EgressPosture`]). This builder never sees a mapping and
    /// never sees a URL, so it cannot derive either.
    fn base_client_builder(
        &self,
        hops: HopBinding,
        egress: EgressPosture,
    ) -> DomainResult<reqwest::ClientBuilder> {
        // Same free builder, same allowlist instance (empty in
        // production) and therefore the same answer to "what does this
        // posture bind?" as the shared client gets.
        upstream_client_builder(&self.config, &self.redirect_test_allowlist, hops, egress)
    }

    /// Resolve the `reqwest::Client` to use for `mapping`. Mappings
    /// without operator-supplied TLS material get the proxy's
    /// own-origin client (which trusts the system CA bundle plus
    /// `HORT_EXTRA_CA_BUNDLE` and performs no client-auth). Mappings
    /// with any of `ca_bundle_ref`, `mtls_cert_ref` + `mtls_key_ref`,
    /// or `pinned_cert_sha256` get a per-mapping client built from a
    /// `rustls::ClientConfig` via `use_preconfigured_tls`.
    ///
    /// # Every client this returns is `EgressPosture::OperatorConfigured`
    ///
    /// …because every caller of this function has already established
    /// that the destination is the mapping's own origin, and that is a
    /// census, not a convention:
    ///
    /// - `send_with_challenge` resolves this only on the
    ///   [`CredentialScope::MappingOrigin`] arm; the
    ///   [`CredentialScope::ForeignOrigin`] arm takes `self.client`.
    /// - `fetch_bearer_token` resolves this only on the
    ///   [`ExchangeClient::PerMapping`] arm, which the caller selects
    ///   from [`credential_scope`] applied to the realm — a realm on
    ///   the mapping's own origin.
    ///
    /// Those are the two production call sites. The posture is
    /// therefore unconditional here rather than a parameter: a caller
    /// that could pass the other arm would be a caller that has not
    /// established the destination, and the thing to add then is the
    /// origin check, not an argument.
    ///
    /// The unguarded client itself is built by an inner item of this
    /// function and `self.client_operator_configured` is read nowhere
    /// else, so there is no accessor a foreign-origin dial could reach
    /// for. The per-mapping TLS clients are the same posture: a
    /// mapping that pins a leaf or presents an mTLS identity describes
    /// one operator-configured origin and is fetched only there (the
    /// [`HopBinding::RequestedOrigin`] interlock).
    ///
    /// First call for a given `mapping.id` resolves all secrets via
    /// [`SecretPort`], builds the rustls config + client, and stores
    /// it in [`Self::tls_client_cache`]. Subsequent calls return the
    /// cached clone. Failures during the first build (PEM parse,
    /// secret resolve, rustls config) propagate as classified
    /// [`DomainError`] and are NOT cached — the next fetch retries
    /// with a fresh resolution attempt so a transient SecretPort
    /// outage doesn't poison the cache.
    async fn client_for_mapping(
        &self,
        mapping: &RepositoryUpstreamMapping,
    ) -> DomainResult<Client> {
        /// Build-or-return the one [`EgressPosture::OperatorConfigured`]
        /// client, for the mappings that declare no TLS material.
        ///
        /// An inner item on purpose: the enclosing function's doc
        /// explains why every client it returns carries this posture,
        /// and an inner item cannot be named from anywhere that reasoning
        /// does not cover. It takes the `OnceCell` rather than `&self`
        /// because that is all it needs, which is also what keeps the
        /// field's one reader visible — `client_operator_configured`
        /// appears in this function and nowhere else in the crate.
        async fn operator_configured(
            cell: &tokio::sync::OnceCell<Client>,
            config: &HttpUpstreamProxyConfig,
            allowlist: &Arc<Vec<SocketAddr>>,
        ) -> DomainResult<Client> {
            cell.get_or_try_init(|| async {
                // `AnyOrigin`: this client presents no identity and
                // carries no pin, so the hop binding is the shared
                // client's — a private registry answering a blob `GET`
                // with a `302` to object storage on another host is the
                // normal deployment (see `hop_binding_for`).
                upstream_client_builder(
                    config,
                    allowlist,
                    HopBinding::AnyOrigin,
                    EgressPosture::OperatorConfigured,
                )?
                .build()
                .map_err(|e| {
                    classified_error(
                        UpstreamErrorKind::NetworkError,
                        &format!("own-origin upstream client build failed: {e}"),
                    )
                })
            })
            .await
            .cloned()
        }

        // Fast path: no TLS fields → the own-origin client.
        let any_tls_field = mapping.mtls_cert_ref.is_some()
            || mapping.mtls_key_ref.is_some()
            || mapping.ca_bundle_ref.is_some()
            || mapping.pinned_cert_sha256.is_some();
        if !any_tls_field {
            return operator_configured(
                &self.client_operator_configured,
                &self.config,
                &self.redirect_test_allowlist,
            )
            .await;
        }

        // Cache hit?
        {
            let guard = self.tls_client_cache.read().await;
            if let Some(client) = guard.get(&mapping.id) {
                return Ok(client.clone());
            }
        }

        // Cache miss — resolve secrets, build rustls config, build client.
        let material: ResolvedTlsMaterial =
            resolve_tls_material(mapping, self.secret_port.as_ref()).await?;
        if !material.any_present() {
            // Defensive: the value-object pairing invariant should make
            // this unreachable when we got past the early any_tls_field
            // check, but if it ever happens, fall back to the same
            // own-origin client the fast path returns. Falling back to
            // the guarded shared client instead would refuse an internal
            // mirror on a mapping the fast path would have served.
            return operator_configured(
                &self.client_operator_configured,
                &self.config,
                &self.redirect_test_allowlist,
            )
            .await;
        }
        // Pass the process-wide extra trust anchors (ADR 0010) into the
        // per-mapping rustls config so that mappings relying solely on
        // HORT_EXTRA_CA_BUNDLE (no ca_bundle_ref) can still reach TLS
        // hosts signed by the process-wide CA.
        let extra_ca_count = self
            .config
            .extra_trust_anchors
            .as_ref()
            .map_or(0, ExtraTrustAnchors::cert_count);
        let rustls_config =
            build_rustls_client_config(&material, self.config.extra_trust_anchors.as_ref())?;

        // `use_preconfigured_tls` swaps the entire TLS backend; pair it
        // with the shared base builder so timeouts and the redirect cap
        // stay aligned with `self.client`. Two deliberate divergences:
        // the hop binding — a client that presents this mapping's
        // certificate, or applies its leaf pin, may not follow a hop off
        // the origin the request was asked for — and the egress posture,
        // which is the own-origin one because this client is only ever
        // handed a URL on the mapping's own origin (the function's
        // caller census).
        let hops = hop_binding_for(mapping);
        let client = self
            .base_client_builder(hops, EgressPosture::OperatorConfigured)?
            .use_preconfigured_tls(rustls_config)
            .build()
            .map_err(|e| {
                classified_error(
                    UpstreamErrorKind::NetworkError,
                    &format!("per-mapping reqwest client build failed: {e}"),
                )
            })?;

        // Insert into cache. Last-writer-wins on a concurrent miss is
        // benign — both writers built equivalent clients.
        tracing::info!(
            mapping_id = %mapping.id,
            format = %self.config.format_label,
            upstream = %upstream_label(mapping),
            has_ca_bundle = mapping.ca_bundle_ref.is_some(),
            has_mtls = mapping.mtls_cert_ref.is_some(),
            has_pin = mapping.pinned_cert_sha256.is_some(),
            extra_ca_count,
            hop_binding = ?hops,
            "built per-mapping TLS client; cached for process lifetime"
        );
        let mut guard = self.tls_client_cache.write().await;
        guard.insert(mapping.id, client.clone());
        Ok(client)
    }

    /// The shared transport posture with every redirect hop bound to
    /// the requested origin — the client a **credentialed** realm
    /// exchange at a foreign realm runs on.
    ///
    /// # Why this client exists at all
    ///
    /// Two independent decisions meet on this one request and neither
    /// alone produces it:
    ///
    /// - [`ExchangeClient::Shared`] says the mapping's *TLS material*
    ///   does not travel to a foreign realm (unit 6's reasoning: a leaf
    ///   pin names a different leaf there and an mTLS identity is not
    ///   ours to present). That hands the exchange `self.client`, whose
    ///   redirect policy is [`HopBinding::AnyOrigin`] — correct for the
    ///   shared client's normal traffic, because it presents nothing.
    /// - `allowed_realm_hosts` says the *credential* may travel to this
    ///   one foreign host because the operator named it. An allowance
    ///   for one host is not an allowance for wherever that host
    ///   redirects to.
    ///
    /// So the exchange needs the shared client's trust posture with the
    /// per-mapping clients' hop binding, which is neither existing
    /// client. [`Self::base_client_builder`] already takes the binding
    /// as a parameter, so this is unit 7's pattern applied to a third
    /// client rather than a second mechanism:
    /// [`build_redirect_policy`]'s `RequestedOrigin` arm compares each
    /// hop against `attempt.previous().first()` — the URL `send()` was
    /// called with, which here *is* the allowed realm.
    ///
    /// # What it does not cover, deliberately
    ///
    /// A credentialed exchange whose realm is the mapping's **own**
    /// origin takes the [`ExchangeClient::PerMapping`] arm and keeps
    /// whatever hop binding [`hop_binding_for`] gives that mapping — so
    /// a mapping with no TLS material, or with `ca_bundle_ref` alone,
    /// can still follow a hop off its own origin on a credentialed
    /// exchange. That case consults no allowance (the own origin is
    /// implicit), reqwest strips `Authorization` across origins, and
    /// which hops a `ca_bundle_ref`-only client may take is a decision
    /// `hop_binding_for` documents and owns. Narrowing it is a change
    /// to that decision, not a gap in this one.
    async fn origin_bound_exchange_client(&self) -> DomainResult<Client> {
        self.exchange_client_origin_bound
            .get_or_try_init(|| async {
                // Guarded, like `self.client` whose trust posture this
                // shares: the realm is a host upstream named in a
                // `WWW-Authenticate` header, and the operator's consent
                // to it (`allowed_realm_hosts`) is consent to send a
                // credential there, not a statement that the host is
                // their own infrastructure.
                self.base_client_builder(
                    HopBinding::RequestedOrigin,
                    EgressPosture::UpstreamNominated,
                )?
                .build()
                .map_err(|e| {
                    classified_error(
                        UpstreamErrorKind::NetworkError,
                        &format!("origin-bound realm-exchange client build failed: {e}"),
                    )
                })
            })
            .await
            .cloned()
    }

    /// Compose the upstream URL.
    ///
    /// - `name_prefix = None` → `<base>/v2/<name>/<kind>/<value>`.
    /// - `name_prefix = Some(p)` → `<base>/v2/<p>/<name>/<kind>/<value>`,
    ///   covering registry-of-registries layouts (Zot multi-storage,
    ///   Artifactory's `/artifactory/<repo>/v2/...` rewrite, GitLab CR
    ///   per-project, Harbor proxy caches).
    ///
    /// `name_prefix` is mandatory at the function-signature level so a
    /// future caller cannot silently forget to thread it — passing
    /// `None` literally is the compile-time-allowed way to omit the prefix.
    ///
    /// Trailing slashes on `base` are tolerated. The constructor-side
    /// validation of `upstream_name_prefix` guarantees the prefix has
    /// no leading/trailing `/` and no traversal segments, so the
    /// `format!` produces exactly one `/` between each component.
    fn build_url(
        base: &str,
        name_prefix: Option<&str>,
        name: &str,
        kind: &str,
        value: &str,
    ) -> String {
        let trimmed = base.trim_end_matches('/');
        match name_prefix {
            Some(prefix) => format!("{trimmed}/v2/{prefix}/{name}/{kind}/{value}"),
            None => format!("{trimmed}/v2/{name}/{kind}/{value}"),
        }
    }
}

/// Sanitised, path-fragment-free rejection message for
/// [`reject_traversal_segments`]. Never echoes the attacker-controlled
/// path — a `tracing::warn!` at the call site carries structured
/// context instead.
const TRAVERSAL_SEGMENT_MESSAGE: &str =
    "upstream path contains a '.' or '..' segment (raw or percent-encoded)";

/// Decode a single percent-encoded (`%XX`) escape sequence, case-insensitive
/// hex, one pass — no recursive/double decoding. Bytes that are not part of
/// a well-formed `%XX` triplet pass through unchanged (including a lone
/// `%` not followed by two hex digits).
///
/// Operates on bytes, not `char`, because the decoded output is not
/// necessarily valid UTF-8 in general; callers only compare the result
/// against ASCII `.`/`..`/`/`, so byte-level decoding is sufficient and
/// avoids a fallible UTF-8 re-validation step.
fn percent_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Reject a relative upstream `path` whose `/`-delimited segments contain
/// a traversal-shaped segment — `.` or `..`, raw or percent-encoded
/// (including a percent-encoded `/` that splices two segments together,
/// e.g. `..%2fx`). Decoding the WHOLE path once before splitting (rather
/// than splitting first and decoding each piece) is what catches the
/// spliced case: a percent-encoded `/` inside what looks like one raw
/// segment reveals a real segment boundary only after decoding.
///
/// This is the shared, format-independent last hop before a credentialed
/// upstream request — every format's serve-path validator is the first
/// line of defence, but a future format crate that forgets its own gate
/// must still be caught here before `compose_url` builds the request URL.
fn reject_traversal_segments(path: &str) -> DomainResult<()> {
    let decoded = percent_decode(path);
    let has_traversal_segment = decoded
        .split(|&b| b == b'/')
        .any(|segment| segment == b".." || segment == b".");
    if has_traversal_segment {
        tracing::warn!(
            path_len = path.len(),
            "upstream path rejected: traversal-shaped segment before URL composition"
        );
        return Err(DomainError::Validation(
            TRAVERSAL_SEGMENT_MESSAGE.to_string(),
        ));
    }
    Ok(())
}

/// Compose a request URL for `fetch_metadata`: trim a trailing slash
/// from the upstream base, ensure exactly one slash between base and
/// path. Caller-supplied `path` is a mapping-relative path (npm
/// packument `/{pkg}`, Cargo sparse-index `/{prefix}/{name}`, PyPI
/// `/pypi/{name}/{version}/json`).
///
/// Rejects a `path` containing a traversal-shaped segment (see
/// [`reject_traversal_segments`]) before composing — the caller-supplied
/// path is attacker-controlled on every pull-through format, and raw
/// string concatenation would otherwise let a `..` segment escape the
/// mapping's base-path prefix on a credentialed upstream request.
fn compose_url(base: &str, path: &str) -> DomainResult<String> {
    reject_traversal_segments(path)?;
    let trimmed_base = base.trim_end_matches('/');
    let normalised_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Ok(format!("{trimmed_base}{normalised_path}"))
}

/// True iff `path` begins with `https://` or `http://` (case-sensitive
/// — the format handlers compose URLs with lowercase scheme).
fn is_absolute_url(path: &str) -> bool {
    path.starts_with("https://") || path.starts_with("http://")
}

/// Parse the `Last-Modified` response header (RFC 7231 §7.1.1.2) into
/// `DateTime<Utc>`. Best-effort by contract: an absent header
/// (→ `None` input) yields `None`, an unparseable header value yields
/// `None`. The header value is HTTP-date in any of the three
/// RFC-7231-permitted forms (IMF-fixdate, RFC 850, asctime);
/// `httpdate::parse_http_date` handles all three.
///
/// **No log noise on absent.** Every direct-upload response and
/// many proxy responses won't carry the header — that's the common
/// path, not an error. A `debug!` is emitted only when the header
/// is present but unparseable, so an operator chasing a regression
/// on a specific upstream still gets a breadcrumb without flooding
/// the logs during normal operation.
fn parse_last_modified(value: Option<&str>) -> Option<DateTime<Utc>> {
    let raw = value?;
    match httpdate::parse_http_date(raw) {
        Ok(system_time) => Some(DateTime::<Utc>::from(system_time)),
        Err(e) => {
            tracing::debug!(
                last_modified = %raw,
                error = %e,
                "ignoring unparseable Last-Modified response header"
            );
            None
        }
    }
}

/// SSRF defence (ADR 0006): refuse to fetch from a host that resolves to
/// a non-routable address. The check is mandatory on any caller-supplied
/// absolute URL — operators rely on the registry not being a footgun for
/// cross-host pivoting from a poisoned index.
///
/// This is the URL-validation-time check. It necessarily resolves the host
/// itself, and reqwest re-resolves independently at dial time — a
/// DNS-rebind/TOCTOU window between the two. That window is closed by the
/// connect-time [`dns_guard::GuardedDnsResolver`] (security audit finding
/// INJ-1), which re-runs the identical
/// [`hort_net_egress::is_routable`] predicate on every dial-time
/// resolution and fails the dial closed before any bytes leave the
/// process. The guard is bound to the clients that dial an
/// upstream-nominated destination ([`EgressPosture`]), which is the same
/// set of requests this check runs on: `resolve_artifact_url` calls it on
/// the absolute branch and composes the relative branch onto
/// `mapping.upstream_url` unchecked, because the operator declared that
/// destination. This check stays as the cheap first gate (it rejects an
/// obviously-internal literal/host before a connection is even attempted)
/// and as the parse-time URL validator.
///
/// Refusal returns [`DomainError::Validation`] (mapped to
/// `UpstreamErrorKind::ParseError` by the outer fetch metric — refusal
/// is a content-validation outcome, not a network failure).
///
/// This is the strict form: it delegates to
/// [`check_ssrf_safe_allowing`] with an empty allowlist, so the
/// artifact / metadata callers keep exactly the behaviour they have
/// always had. The routability decision itself lives in one place —
/// `check_ssrf_safe_allowing` — so there is a single URL-validation
/// routability predicate in this crate to read and to change.
async fn check_ssrf_safe(url_str: &str) -> DomainResult<()> {
    check_ssrf_safe_allowing(url_str, &[]).await
}

/// [`check_ssrf_safe`] with this crate's test-allowlist seam applied,
/// mirroring [`dns_guard::GuardedDnsResolver::permit`]: a resolved
/// address passes iff [`hort_net_egress::is_routable`] accepts it
/// **or** it is listed in `allowlist`.
///
/// `allowlist` is empty on every production path. [`check_ssrf_safe`]
/// passes `&[]` literally, and the only non-empty value that can exist
/// in the process comes from
/// `HttpUpstreamProxy::new_with_redirect_test_allowlist`, which is
/// `#[cfg(test)]` and never re-exported. The seam lives here rather
/// than in a second copy of the loop on purpose: one routability
/// predicate, one place a reviewer has to read to know what the
/// registry will dial.
async fn check_ssrf_safe_allowing(url_str: &str, allowlist: &[SocketAddr]) -> DomainResult<()> {
    let parsed = url::Url::parse(url_str)
        .map_err(|e| DomainError::Validation(format!("invalid upstream URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| DomainError::Validation("upstream URL has no host".into()))?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let target = format!("{host}:{port}");
    let addrs = tokio::net::lookup_host(&target).await.map_err(|e| {
        DomainError::Validation(format!("upstream host {host} did not resolve: {e}"))
    })?;
    for addr in addrs {
        if !is_routable(addr.ip()) && !allowlist.contains(&addr) {
            return Err(DomainError::Validation(format!(
                "upstream artifact URL resolves to a non-routable address: \
                 host={host} ip={ip}",
                ip = addr.ip()
            )));
        }
    }
    Ok(())
}

/// Stable marker embedded in the `reqwest::redirect::Policy` refusal
/// message so [`map_reqwest_send_error`] can recognise a per-hop SSRF
/// rejection and classify it identically to a `check_ssrf_safe`
/// refusal (`UpstreamErrorKind::ParseError`) — a content-validation
/// outcome, not a network failure. The existing `ParseError` mapping is
/// deliberately reused rather than introducing a new error or metric
/// variant.
const REDIRECT_SSRF_SENTINEL: &str = "hort-upstream-redirect-ssrf-blocked";

/// Stable marker embedded in the refusal message for a redirect hop
/// that left the origin the request was asked for while running on a
/// client that presents the mapping's TLS identity
/// ([`HopBinding::RequestedOrigin`]).
///
/// A distinct string from [`REDIRECT_SSRF_SENTINEL`] because it is a
/// distinct refusal: the hop may be perfectly routable and public, and
/// what is wrong with it is that it would present the operator's client
/// certificate — or apply their leaf pin — to an origin they never
/// configured. Both classify as [`UpstreamErrorKind::ParseError`] (the
/// upstream's `Location` header is untrusted input, so a refusal is a
/// content-validation outcome), so no new error variant or metric label
/// is introduced; the separate marker is what lets an operator and a
/// test tell the two refusals apart in logs.
const REDIRECT_OFF_ORIGIN_SENTINEL: &str = "hort-upstream-redirect-off-origin-refused";

/// Stable marker embedded in the refusal of a redirect hop to a target
/// that is not https, on a request whose mapping does not carry
/// `insecure_upstream_url`. [`map_reqwest_send_error`] turns it into the
/// same classified error an unconsented first request gets
/// ([`plaintext_refusal`]), so a downgrade is refused with the same
/// remedy however many hops in it happens.
const REDIRECT_PLAINTEXT_SENTINEL: &str = "hort-upstream-redirect-plaintext-refused";

/// Who chose the destination a client is built to dial — and therefore
/// whether this crate's two *routability* refusals apply to it.
///
/// # The distinction this names
///
/// The same vocabulary [`credential_scope`] already reads: a
/// destination is either one the **operator configured**
/// (`mapping.upstream_url` and its own origin) or one **upstream data
/// nominated** (an absolute URL lifted out of a packument / index /
/// sdist listing, a realm named by a `WWW-Authenticate` header). Only
/// the second is attacker-influenceable, and the routability refusals
/// exist for exactly that: a host that resolves to IMDS / RFC1918 /
/// loopback is a pivot when upstream named it and is the deployment
/// when the operator named it.
///
/// An operator who writes `https://artifactory.corp.internal` into a
/// mapping has *declared* that destination; an internal Artifactory,
/// an in-cluster verdaccio and an on-prem npm proxy all resolve to RFC
/// 1918 / ULA / loopback, and refusing them refuses the supported
/// topology rather than an attack. `resolve_artifact_url` has always
/// read it that way — it runs [`check_ssrf_safe`] on the absolute
/// branch and composes the relative branch onto `upstream_url` with no
/// check at all.
///
/// That parse-time branch is chosen by the *shape* of the path, not by
/// origin, and this posture does not change it: an absolute artifact
/// URL is still routability-checked at parse time even when its host
/// is the mapping's own. So a format whose download URL is absolute
/// (npm `dist.tarball`, PyPI `urls[].url`, the Cargo `dl`-composed
/// URL) still cannot reach an internal mirror's artifact leg, while
/// its metadata leg and every path composed onto `upstream_url` can.
/// Making that branch origin-aware is a separate decision about the
/// parse-time gate, not about which client carries a dial.
///
/// # What each arm selects
///
/// Two things, together, because they are two legs of one question
/// ("may this client dial an internal address?"):
///
/// - whether [`dns_guard::GuardedDnsResolver`] is bound as the
///   client's resolver, which re-runs
///   [`hort_net_egress::is_routable`] on every dial-time resolution;
/// - whether [`build_redirect_policy`]'s per-hop routability refusal
///   runs.
///
/// Nothing else differs. The hop **cap** and the [`HopBinding`]
/// refusal are independent of this and apply on both arms: the cap
/// bounds how many hops whoever named the target, and the origin leg
/// is about whose certificate the hop would receive, which the
/// operator's own consent to a destination says nothing about.
///
/// # Why the posture is a property of the client
///
/// A resolver and a redirect policy are bound at `Client::builder()`
/// time and cannot be varied per request. So the split has to be
/// carried by *which client* a request runs on, and this crate already
/// decides that from the same origin comparison: `send_with_challenge`
/// routes a `CredentialScope::MappingOrigin` request to
/// [`HttpUpstreamProxy::client_for_mapping`] and a
/// `CredentialScope::ForeignOrigin` request to the shared client. The
/// posture rides along that existing seam rather than adding a second
/// decision — see [`HttpUpstreamProxy::client_for_mapping`] for the
/// census that makes it sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EgressPosture {
    /// The destination is upstream-nominated data. Bind the
    /// connect-time DNS guard and enforce the per-hop routability
    /// refusal: this is the client that dials an absolute URL out of a
    /// metadata document, and a host name there can resolve to one
    /// address when [`check_ssrf_safe`] asks and another when reqwest
    /// dials.
    UpstreamNominated,
    /// The destination is the operator's own configured upstream.
    /// Neither routability refusal applies — the operator vetted the
    /// target, which is the same trust model `hort-adapters-oidc` and
    /// `hort-adapters-storage` apply to theirs.
    ///
    /// What still covers this client: reqwest's cross-origin
    /// `Authorization` strip plus [`credential_scope`]'s withholding on
    /// the initial request, the mandatory upstream checksum
    /// verification on the content itself (ADR 0006), TLS certificate
    /// validation against the system store plus
    /// `HORT_EXTRA_CA_BUNDLE` (ADR 0010 — no `*_INSECURE_TLS` knob),
    /// the hop cap, and the [`HopBinding`] refusal.
    OperatorConfigured,
}

/// Whether a redirect hop may leave the origin the request was asked
/// for, for the client the hop is being followed on.
///
/// # Why this is a property of the client and not of the request
///
/// A client certificate cannot be withheld and cannot be stripped. The
/// `Authorization` header is a per-request decision — reqwest drops it
/// on a cross-origin hop (pinned by
/// `cross_host_redirect_strips_authorization_header`), and
/// [`credential_scope`] withholds it on a foreign initial request — but
/// a certificate is presented during the handshake, to whatever host the
/// hop names, before any application-level decision exists. A hop is
/// therefore the only place the refusal can live, and the refusal has to
/// be decided by what the *connection* carries.
///
/// # Refuse, never downgrade
///
/// The arms select a redirect *policy*, not a client: a cross-origin hop
/// on an identity-bearing client is refused rather than silently
/// re-issued on the shared client. Switching clients mid-chain would
/// change the trust set underneath a connection the caller already
/// reasoned about — the response would come back verified against a
/// different root store than the one the operator configured for this
/// mapping, with nothing in the outcome saying so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HopBinding {
    /// Hops may cross origins, subject to the hop cap and — where the
    /// client's [`EgressPosture`] carries it — the per-hop routability
    /// re-check. This is the shared client and the own-origin client,
    /// neither of which presents anything, plus the per-mapping clients
    /// whose TLS material says only *whom to trust* (see
    /// [`hop_binding_for`]).
    AnyOrigin,
    /// Every hop must stay on the origin of the URL this request was
    /// asked for. Bound per request rather than per client: the target
    /// is `attempt.previous().first()`, the URL the caller handed to
    /// `send()`, so one cached per-mapping client stays correct for
    /// every URL that mapping is fetched with.
    ///
    /// The requested URL *is* the mapping's own origin whenever this arm
    /// is in force, and that is an interlock rather than a coincidence:
    /// `fetch_with_challenge` selects the per-mapping client only for a
    /// `CredentialScope::MappingOrigin` request, so a client carrying an
    /// identity is never handed a foreign URL to begin with.
    RequestedOrigin,
}

/// The hop binding a mapping's TLS material earns.
///
/// `mtls_cert_ref` / `mtls_key_ref` are an **identity**: a client
/// certificate the connection presents, which authenticates us to
/// whoever asks for it. `pinned_cert_sha256` is a statement about one
/// origin's **leaf**, so off that origin it is at best meaningless and
/// in practice a handshake failure. Either one binds every hop to the
/// requested origin.
///
/// # A `ca_bundle_ref`-only mapping keeps `AnyOrigin`, deliberately
///
/// A CA bundle is what we are willing to *accept*, not something we
/// *send*: no identity is presented and nothing of the operator's
/// leaves the process, so a cross-origin hop there is a trust-set
/// question rather than a leak. Two reasons settle it toward following:
///
/// - The shape it would break is real and common. A private registry
///   (Harbor, Artifactory, Nexus) that answers a blob `GET` with a
///   `302` to object storage on another host is the normal deployment,
///   and the augmented root store — the operator's private CA *plus*
///   the system roots — is exactly what makes that hop validate today.
///   Refusing it would turn a working pull-through into a
///   `parse_error` for no secret saved.
/// - The hop keeps the controls that answer *this* question: the hop
///   cap, reqwest's cross-origin `Authorization` strip, and the
///   mandatory upstream checksum verification on the content itself
///   (ADR 0006). The two routability controls — the per-hop re-check
///   ([`dns_guard::addr_is_dialable`]) and the connect-time DNS guard —
///   are absent, because a per-mapping client dials only the
///   operator's own configured upstream and carries
///   [`EgressPosture::OperatorConfigured`]; what is at stake in a hop
///   off that origin is the trust set, which is what this binding is
///   about.
///
/// The residual this accepts: the private CA's signing power travels to
/// an upstream-nominated origin, so a certificate that CA issued for
/// that origin would be trusted there. Exploiting it needs the private
/// CA to have signed for a host the attacker also controls the redirect
/// to — a strictly smaller surface than handing over a client
/// certificate, which needs nothing but a `Location` header.
fn hop_binding_for(mapping: &RepositoryUpstreamMapping) -> HopBinding {
    if mapping.mtls_cert_ref.is_some()
        || mapping.mtls_key_ref.is_some()
        || mapping.pinned_cert_sha256.is_some()
    {
        HopBinding::RequestedOrigin
    } else {
        HopBinding::AnyOrigin
    }
}

/// Build the [`reqwest::redirect::Policy`] for the upstream artifact /
/// metadata / manifest fetch clients.
///
/// # Why this exists
///
/// `check_ssrf_safe` validates only the *initial* absolute URL. A
/// poisoned upstream index can `302 Location:` the client onto
/// `http://169.254.169.254/…` (cloud IMDS) or an RFC1918 host, and a
/// bare hop-cap policy would happily follow it and stream the internal
/// response back as artifact/metadata content.
///
/// This policy re-runs [`hort_net_egress::is_routable`] on **every**
/// redirect hop's resolved host and stops the chain with an error when
/// any resolved address is non-routable, while still enforcing the hop
/// **cap** (`max_redirect_hops`) the way `Policy::limited` did.
///
/// That routability leg runs on the
/// [`EgressPosture::UpstreamNominated`] arm only. A client built to
/// dial the operator's own configured upstream takes
/// [`EgressPosture::OperatorConfigured`] and keeps the cap and the
/// origin leg without it: an internal mirror that answers a blob `GET`
/// with a `302` to an RFC 1918 host on its own network is the
/// deployment, not a pivot, and the one thing the routability leg
/// could say about it is "refuse". See [`EgressPosture`] for why the
/// posture rides on which client a request runs on.
///
/// # The second refusal: a hop that leaves the requested origin
///
/// `binding` adds an independent leg that asks a different question. The
/// routability leg asks "is this target internal?"; the origin leg asks
/// "may *this client* talk to this target at all?". A public,
/// attacker-nominated CDN passes the first and must fail the second when
/// the client presents the mapping's client certificate or carries its
/// leaf pin — reqwest strips `Authorization` across origins, but a
/// certificate is presented at handshake time to whatever host the hop
/// names and cannot be withheld after the fact. See [`HopBinding`] for
/// which clients get which arm and [`hop_binding_for`] for why a
/// `ca_bundle_ref`-only mapping keeps `AnyOrigin`.
///
/// No leg substitutes for another, and the hop cap substitutes for
/// none: the cap bounds *how many* hops, the routability leg *where to*,
/// the origin leg *on whose behalf*, the transport-consent leg *in the
/// clear or not*.
///
/// # Implementation shape
///
/// Adapted from the removed `hort_net_egress::build_egress_redirect_policy`
/// (commit `ca47d481^`). Reused: the synchronous resolve-then-classify
/// shape (the closure runs in reqwest's sync redirect callback — literal
/// IPs skip the resolver; DNS names go through a blocking
/// `ToSocketAddrs`; a resolution failure is treated as non-routable,
/// fail-closed), the hop-cap-first ordering, and the `allowlist`
/// parameter that lets the wiremock test harness drive the allow /
/// hop-cap paths on loopback. The `hort_upstream_redirect_blocked_total`
/// metric and the `RedirectBlockReason` taxonomy were not reintroduced.
///
/// The scheme-downgrade refusal was retired here too, on the reasoning
/// that reqwest's cross-origin `Authorization` strip covers the
/// credential-leak path. It returns as the transport-consent leg (see
/// *The third refusal* below), narrower and consented, because the strip
/// was never the whole of what a downgrade costs.
///
/// # The third refusal: a plaintext hop the mapping did not consent to
///
/// A hop whose target is not https is followed only if the mapping the
/// request belongs to carries `insecure_upstream_url` — the same
/// predicate, [`TransportConsent::admit`], that admitted the request's
/// first URL, read here through [`LOGICAL_FETCH`]. A consented plaintext
/// hop is recorded so the fetch signals; a refused one fails the request
/// with the same classified error an unconsented first request gets.
///
/// Without this leg the first-URL check bounds nothing: an https request
/// — artifact or index — answered with a `302` to `http://` was followed
/// with no consent and no signal, and npm's and PyPI's strict checks on
/// the download URL held only until the first redirect.
///
/// # Scoping (HARD constraint)
///
/// This is bound **only** to the `hort-adapters-upstream-http` artifact /
/// metadata / manifest `reqwest::Client`(s), all of which are built
/// through [`upstream_client_builder`]. It is NOT re-exported, is NOT
/// placed in `hort-net-egress`, and is never threaded to the S3
/// (`hort-adapters-storage`) or OIDC (`hort-adapters-oidc`) clients —
/// those use operator-vetted base targets, which is also why the
/// `OperatorConfigured` arm here holds no routability leg: it is the
/// same trust model applied to the same kind of target.
///
/// # Relationship to the connect-time DNS guard
///
/// This per-hop policy guards the *redirect* leg. The DNS-rebind/TOCTOU on
/// the **initial dial** — the gap between [`check_ssrf_safe`]'s
/// URL-validation-time resolution and reqwest's independent dial-time
/// resolution — is closed by the connect-time
/// [`dns_guard::GuardedDnsResolver`] bound to the clients that share this
/// policy's `UpstreamNominated` posture (security audit finding INJ-1):
/// it re-runs [`hort_net_egress::is_routable`] on every dial-time
/// resolution and fails the dial closed before any bytes leave the
/// process. The redirect path is itself re-guarded per hop here; reqwest
/// re-resolves each followed hop through the bound DNS guard too, so a
/// rebind on a redirect target is caught at connect time as well. The two
/// legs are deliberately bound together by [`EgressPosture`] — a client
/// that may dial an internal address at all must be able to be redirected
/// to one, or the same mirror breaks one hop later. The compensating
/// layers (Authorization-strip, upstream checksum verification per ADR
/// 0006, TLS-cert validation) remain on both arms.
fn build_redirect_policy(
    max_hops: usize,
    allowlist: Arc<Vec<SocketAddr>>,
    binding: HopBinding,
    egress: EgressPosture,
) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt: reqwest::redirect::Attempt<'_>| {
        // Hop cap first, so an over-long chain is rejected independent
        // of whether the next hop would also fail the SSRF check —
        // mirrors `Policy::limited(max_hops)` semantics (reqwest stops
        // once `previous().len()` would exceed the limit).
        if attempt.previous().len() >= max_hops {
            return attempt.error(format!("upstream redirect exceeded hop cap of {max_hops}"));
        }

        // Origin binding before the routability resolve: a hop this
        // client may not take at all does not need its host looked up,
        // and the refusal below is the stronger one (an identity leak,
        // not an internal-target pivot).
        if binding == HopBinding::RequestedOrigin {
            // `previous()[0]` is the URL `send()` was called with; the
            // entries after it are hops already followed. The same
            // origin triple `credential_scope` compares, applied to the
            // hop against that requested URL — one origin comparison in
            // this crate, now reading three decisions. A chain with no
            // origin to bind to fails closed.
            let requested = attempt.previous().first().map(url::Url::as_str);
            let stays_home = matches!(
                requested.map(|from| credential_scope(attempt.url().as_str(), from)),
                Some(CredentialScope::MappingOrigin)
            );
            if !stays_home {
                // reqwest's `Display` for a redirect error prints only
                // "error following redirect for url (...)" and drops the
                // cause, so without this line an operator cannot tell
                // this refusal from a hop-cap breach or an SSRF block.
                // Origins only — the path and query of an upstream
                // `Location` are upstream-controlled, exactly as
                // `request_origin_for_log` reasons for the withheld
                // credential.
                tracing::warn!(
                    requested_origin = %requested.map_or_else(
                        || "<no-origin>".to_string(),
                        request_origin_for_log,
                    ),
                    hop_origin = %request_origin_for_log(attempt.url().as_str()),
                    "upstream redirect hop refused: this client presents the \
                     mapping's TLS identity, which does not travel off the \
                     mapping's own origin"
                );
                return attempt.error(format!(
                    "{REDIRECT_OFF_ORIGIN_SENTINEL}: redirect target left the \
                     requested origin on a client carrying the mapping's TLS \
                     identity"
                ));
            }
        }

        // The transport-consent leg. This restores, in a narrower and
        // consented form, the scheme-downgrade refusal this policy used
        // to drop on the reasoning that reqwest's cross-origin
        // `Authorization` strip covered it. The strip protects one header.
        // It leaves the response arriving in plaintext — for an index,
        // the very document the checksum is read from, so an attacker on
        // the path supplies the checksum and the bytes it vouches for —
        // and the request path disclosed, and it asks nobody: an https
        // fetch could become a plaintext one with no operator consent and
        // no signal. Here the hop is judged by the consent of the fetch it
        // belongs to, the same predicate its first URL passed. A hop with
        // no fetch in scope is judged as consenting to nothing.
        let fetch = LOGICAL_FETCH.try_with(LogicalFetch::clone).ok();
        let consent = fetch
            .as_ref()
            .map(|fetch| fetch.consent)
            .unwrap_or_default();
        let plaintext_hop = match consent.admit(attempt.url().as_str()) {
            TransportAdmission::Encrypted => false,
            TransportAdmission::ConsentedPlaintext => true,
            TransportAdmission::Refused => {
                // reqwest's `Display` for a redirect error drops the
                // cause, so this line is what tells an operator which
                // refusal this was. Origins only, as for the origin leg.
                let requested = attempt.previous().first().map(url::Url::as_str);
                tracing::warn!(
                    requested_origin = %requested.map(request_origin_for_log).unwrap_or_default(),
                    hop_origin = %request_origin_for_log(attempt.url().as_str()),
                    "upstream redirect hop refused: the target is not https and the \
                     mapping does not carry insecure_upstream_url=true; \
                     {PLAINTEXT_CONSENT_REMEDY}"
                );
                return attempt.error(format!(
                    "{REDIRECT_PLAINTEXT_SENTINEL}: redirect target is not https and \
                     the upstream mapping does not carry insecure_upstream_url=true"
                ));
            }
        };

        // The routability leg, and the whole of what the posture
        // selects here. A client built for the operator's own upstream
        // skips it: the hop is one that destination chose for a request
        // the operator asked for, and the address it names being
        // internal is what an internal mirror is. The hop cap above and
        // the origin leg above it still ran.
        if egress == EgressPosture::UpstreamNominated {
            let next_url = attempt.url().clone();
            let Some(host) = next_url.host_str() else {
                return attempt.error(format!(
                    "{REDIRECT_SSRF_SENTINEL}: redirect target has no host"
                ));
            };
            let port = next_url.port_or_known_default().unwrap_or(443);

            // Resolve the next hop's host synchronously — the redirect
            // closure is sync, so we cannot use the tokio resolver here.
            // Literal IP → one addr; DNS name → OS resolver. A resolution
            // failure is fail-closed (we cannot prove the target is safe).
            let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs_owned() {
                Ok(a) => a,
                Err(_) => {
                    tracing::warn!(
                        blocked_host = %host,
                        "upstream redirect hop blocked: host did not resolve \
                         (fail-closed)"
                    );
                    return attempt.error(format!(
                        "{REDIRECT_SSRF_SENTINEL}: redirect target host \
                         {host} did not resolve"
                    ));
                }
            };

            // Reject if ANY resolved address is non-routable and not in
            // the test allowlist — the attacker needs only one entry to
            // pivot. One predicate, shared with the connect-time DNS
            // guard.
            for addr in &addrs {
                if !dns_guard::addr_is_dialable(*addr, allowlist.as_slice()) {
                    tracing::warn!(
                        blocked_host = %host,
                        "upstream redirect hop blocked: resolves to a \
                         non-routable address (fail-closed)"
                    );
                    return attempt.error(format!(
                        "{REDIRECT_SSRF_SENTINEL}: redirect target {host} \
                         resolves to a non-routable address"
                    ));
                }
            }
        }

        // Marked only once every leg of this policy has admitted the hop.
        // The hop cap, the origin binding and routability are all judged
        // in this frame, so a hop any of them refuses was not let through
        // and must not tick; marking in the consent leg's arm above would
        // count it. `send_request` marks earlier in its own frame, before
        // `send()`, and that is not the same choice made differently: the
        // guard it cannot wait for (the connector's DNS check) is not in
        // its frame to evaluate. Each site marks after every gate its own
        // frame owns.
        if let (true, Some(fetch)) = (plaintext_hop, &fetch) {
            fetch.seen.mark();
        }
        attempt.follow()
    })
}

/// Tiny extension so the (sync) redirect closure can resolve a host
/// without dragging a tokio runtime into a sync context. Mirrors the
/// helper that lived in the pre-`ca47d481`
/// `hort_net_egress::redirect` module.
trait ToSocketAddrsOwned {
    fn to_socket_addrs_owned(&self) -> std::io::Result<Vec<SocketAddr>>;
}

impl ToSocketAddrsOwned for (&str, u16) {
    fn to_socket_addrs_owned(&self) -> std::io::Result<Vec<SocketAddr>> {
        use std::net::ToSocketAddrs;
        Ok((*self).to_socket_addrs()?.collect())
    }
}

/// Whether the mapping's credential may travel on one outbound request.
///
/// # Three decisions, one comparison
///
/// The origin triple below is the whole of what distinguishes "the
/// operator configured this destination" from "upstream data nominated
/// it", so every decision that turns on that distinction reads this one
/// function rather than spelling its own comparison:
///
/// 1. the `Authorization` header and the realm dance on the initial
///    request (`fetch_with_challenge`, the original finding);
/// 2. which `reqwest::Client` carries a content request — the mapping's
///    TLS posture or the shared client (`fetch_with_challenge` again,
///    since a client certificate is a stronger secret than the header
///    it would have accompanied);
/// 3. which realm exchange may run on the mapping's own client
///    ([`ExchangeClient`]).
///
/// [`build_redirect_policy`]'s origin binding reads it a fourth time,
/// comparing a redirect hop against the URL the request was asked for
/// rather than against `mapping.upstream_url` — the same question about
/// a different pair, which is why the arms are named after what the
/// comparison *means* rather than after the header.
///
/// A mapping's credential belongs to the origin the operator configured
/// (`mapping.upstream_url`) and to nothing else. The artifact path does
/// not guarantee that: `resolve_artifact_url` accepts an absolute URL
/// lifted straight out of upstream metadata (npm `dist.tarball`, PyPI
/// `urls[].url`, the Cargo `dl`-composed URL), so the request target is
/// upstream-controlled data. `check_ssrf_safe` runs on that URL, but it
/// answers "is this destination internal?", which is a different
/// question from "may this destination have our credential?" — a public,
/// attacker-nominated host passes the first and must fail the second.
///
/// RFC 7235 §2.2 scopes an `Authorization` header to one protection
/// space, and RFC 6454 §4 defines that space's identity as the
/// (scheme, host, port) triple. This is the same rule reqwest already
/// applies to redirect hops (see
/// `cross_host_redirect_strips_authorization_header`), carried from
/// redirects to the *initial* request of a metadata-supplied URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CredentialScope {
    /// The request target is the mapping's own origin: the operator
    /// configured this destination, so its credential may be attached
    /// and the bearer-challenge dance may run against it.
    MappingOrigin,
    /// The request target is a different origin than the mapping's
    /// `upstream_url`. The fetch still happens — npm and PyPI
    /// legitimately serve artifact bytes from a different host than
    /// their metadata host (`files.pythonhosted.org` against
    /// `pypi.org`) — but it happens anonymously.
    ForeignOrigin,
}

/// Classify `request_url` against the mapping's own `upstream_url` by
/// origin: scheme, host (ASCII-case-insensitive) and port with
/// default-port normalisation (RFC 6454 §4).
///
/// **Fail closed on a parse failure of either side.** `upstream_url` is
/// operator configuration whose parseability is a value-object
/// invariant (`RepositoryUpstreamMapping::new` rejects an unparseable
/// URL and any scheme outside http/https), and the request URL is
/// already parsed upstream of here on every path that can carry a
/// foreign origin. A failure is therefore an invariant violation, not
/// an expected input, and the safe reading of "I cannot tell which
/// origin this is" is "not ours".
///
/// The triple is compared field-by-field rather than through
/// `Url::origin()` on purpose: `origin()` folds `blob:` URLs onto their
/// inner origin and hands every other non-special scheme a freshly
/// serialised opaque origin, neither of which is a behaviour worth
/// inheriting into a credential decision. The explicit comparison also
/// keeps the ASCII-case-insensitive host rule visible at the decision
/// site instead of resting on the `url` crate's parse-time
/// normalisation.
fn credential_scope(request_url: &str, mapping_upstream_url: &str) -> CredentialScope {
    let (Ok(request), Ok(configured)) = (
        url::Url::parse(request_url),
        url::Url::parse(mapping_upstream_url),
    ) else {
        return CredentialScope::ForeignOrigin;
    };
    let same_host = match (request.host_str(), configured.host_str()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        // A host-less URL has no protection space to match.
        _ => false,
    };
    let same_origin = request.scheme().eq_ignore_ascii_case(configured.scheme())
        && same_host
        && request.port_or_known_default() == configured.port_or_known_default();
    if same_origin {
        CredentialScope::MappingOrigin
    } else {
        CredentialScope::ForeignOrigin
    }
}

/// Which `reqwest::Client` carries the bearer-token exchange — the one
/// request that sends the operator's credential as
/// `Authorization: Basic base64("oauth2:<secret>")`.
///
/// The caller decides once, from [`credential_scope`] applied to the
/// realm the upstream advertised, and hands the decision down; a
/// carrier rather than a bare `bool` so neither arm can be selected
/// without the data it needs, and so every call site reads as the
/// trust decision it is.
///
/// A mapping's TLS material is the operator's statement about **who
/// its own upstream origin is**: `ca_bundle_ref` adds that origin's
/// private CA to the augmented root store, `mtls_cert_ref` /
/// `mtls_key_ref` present a client identity to it, and
/// `pinned_cert_sha256` replaces the certificate verifier with one
/// that compares that origin's *leaf* thumbprint
/// (`tls_config::PinningVerifier`). Which client the exchange runs on
/// is therefore decided by the realm's origin, not by the content
/// request's: the realm is where the credential actually travels.
#[derive(Clone, Copy, Debug)]
enum ExchangeClient<'m> {
    /// The realm sits on the mapping's own origin — the common shape
    /// for every self-hosted registry (Harbor's
    /// `/service/token`, Zot, a GHCR-style `/token` on the registry
    /// host itself), and the only shape a private, pinned or
    /// mTLS-protected upstream can have. Run the exchange on
    /// `client_for_mapping`, so the strictest control the operator
    /// configured covers the request that carries the secret.
    PerMapping(&'m RepositoryUpstreamMapping),
    /// The realm is a different origin than `mapping.upstream_url`.
    /// Run the exchange on the shared client.
    ///
    /// **This arm is load-bearing, not an optimisation.** Two
    /// independent reasons, either one sufficient:
    ///
    /// - A `pinned_cert_sha256` is the thumbprint of the *upstream's*
    ///   leaf. A foreign realm presents a different leaf, so the
    ///   per-mapping client would refuse a legitimate exchange —
    ///   `auth.docker.io` for `registry-1.docker.io` is the canonical
    ///   case, and `<host>/jwt/auth` against a GitLab container
    ///   registry on its own subdomain is the second.
    /// - The mapping's mTLS identity must not be presented to a host
    ///   the operator did not configure. A client certificate is an
    ///   authenticated assertion of who we are; sending it to an
    ///   upstream-nominated host is the same class of leak as sending
    ///   the bearer credential there (`CredentialScope`), and the
    ///   realm string arrives verbatim in a `WWW-Authenticate` header.
    Shared,
}

/// The credential a bearer-token exchange is authorised to send — the
/// mapping it belongs to plus where its bytes live, and **not** the
/// bytes themselves.
///
/// A carrier rather than a bare `Option<&SecretRef>` for the same
/// reason [`ExchangeClient`] is one rather than a `bool`: the arm that
/// needs the mapping cannot be selected without it. Both fields are
/// read only by the resolution in
/// [`HttpUpstreamProxy::fetch_bearer_token`] — `secret_ref` to resolve,
/// `mapping` for the `format` / `upstream` labels its two log lines
/// carry.
///
/// **`Some` means a credential exists**, which is what lets
/// `fetch_bearer_token` read `credential.is_some()` as "this exchange
/// will carry the operator's secret" when it picks the client. A
/// `&RepositoryUpstreamMapping` alone cannot say that — a mapping with
/// no `secret_ref` is an anonymous exchange — so the only constructor
/// is [`Self::for_mapping`], which answers that question once.
#[derive(Clone, Copy, Debug)]
struct RealmCredential<'m> {
    mapping: &'m RepositoryUpstreamMapping,
    secret_ref: &'m SecretRef,
}

impl<'m> RealmCredential<'m> {
    /// `Some` iff `mapping` carries a `secret_ref` — the one condition
    /// under which there is a credential to resolve at all.
    fn for_mapping(mapping: &'m RepositoryUpstreamMapping) -> Option<Self> {
        mapping.secret_ref.as_ref().map(|secret_ref| Self {
            mapping,
            secret_ref,
        })
    }
}

/// Whether the operator wrote `realm`'s host into
/// `mapping.allowed_realm_hosts`.
///
/// Host only, compared ASCII-case-insensitively — the RFC 6454 §4 host
/// rule [`credential_scope`] applies, narrowed to the single component
/// the operator surface spells. The field carries bare hostnames (no
/// scheme, no port, no path; the value object and the gitops validator
/// both reject anything else via
/// `hort_domain::…::allowed_realm_host_reason`), so a host comparison
/// is the whole of what an entry can say.
///
/// **The mapping's own origin is not consulted here.** The caller has
/// already asked that question with [`credential_scope`] and only
/// reaches this function for a foreign realm, which is why the implicit
/// own-origin allowance never has to be written into the list.
///
/// Fail closed on an unparseable or host-less realm: an allowance is
/// something an operator wrote down, and a realm no host can be read
/// out of matches nothing they could have written.
fn realm_host_is_operator_allowed(mapping: &RepositoryUpstreamMapping, realm: &str) -> bool {
    let Ok(parsed) = url::Url::parse(realm) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    mapping
        .allowed_realm_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
}

/// Render `realm`'s host — and only its host — for the realm-refusal
/// log line.
///
/// The host is the exact token the operator would add to the mapping's
/// `allowedRealmHosts` to permit this exchange, which is why this line
/// carries the host rather than the origin
/// [`request_origin_for_log`] renders: the line has to *be* the remedy.
/// The path and query stay unlogged for the same reason they do there —
/// a realm arrives verbatim in a `WWW-Authenticate` header and is
/// upstream-controlled data.
fn realm_host_for_log(realm: &str) -> String {
    url::Url::parse(realm)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "<no-host>".to_string())
}

/// Render `request_url`'s origin — and only its origin — for the
/// credential-withheld log line. The path and query of a
/// metadata-supplied URL are upstream-controlled and are deliberately
/// not logged; the operator needs to know *which origin* was refused
/// the credential, which is exactly the triple
/// [`credential_scope`] compared.
fn request_origin_for_log(request_url: &str) -> String {
    let Ok(parsed) = url::Url::parse(request_url) else {
        return "<unparseable>".to_string();
    };
    match (parsed.host_str(), parsed.port_or_known_default()) {
        (Some(host), Some(port)) => format!("{}://{host}:{port}", parsed.scheme()),
        (Some(host), None) => format!("{}://{host}", parsed.scheme()),
        (None, _) => "<no-host>".to_string(),
    }
}

impl HttpUpstreamProxy {
    /// Resolve credentials for a mapping. Returns the
    /// `Authorization` header value to attach (or `None` for
    /// anonymous).
    ///
    /// `scope` is the caller's single per-request origin decision (see
    /// [`CredentialScope`] and `fetch_with_challenge`). It is what keeps
    /// this function from being URL-blind: a `ForeignOrigin` request
    /// returns `None` before the challenge memo, the bearer cache or
    /// the `SecretPort` is consulted at all, so the mapping's secret is
    /// not even resolved for a destination it does not belong to.
    ///
    /// For `BearerChallenge` mappings this is *lazy*: it returns a
    /// cached bearer header iff the proxy has already learned the
    /// realm/service/scope for this `upstream_url` (via a previous
    /// 401 dance) AND the cached token is unexpired. Cold-cache
    /// callers receive `None`; the request then 401s and the
    /// caller's challenge handler runs the exchange.
    async fn authorization_header(
        &self,
        mapping: &RepositoryUpstreamMapping,
        scope: CredentialScope,
    ) -> DomainResult<Option<String>> {
        if scope == CredentialScope::ForeignOrigin {
            return Ok(None);
        }
        match &mapping.upstream_auth {
            UpstreamAuth::Anonymous => Ok(None),
            UpstreamAuth::BearerChallenge => {
                let memo = self.challenge_memo.read().await;
                let Some(challenge) = memo.get(&mapping.upstream_url).cloned() else {
                    return Ok(None);
                };
                drop(memo);
                let key = CacheKey {
                    realm: challenge.realm,
                    service: challenge.service,
                    scope: challenge.scope,
                    cred_identity: mapping.secret_ref.clone(),
                };
                if let Some(cached) = self.bearer_cache.get(&key) {
                    metrics::counter!(
                        METRIC_BEARER_TOKEN,
                        "format" => self.config.format_label.clone(),
                        "upstream" => upstream_label(mapping),
                        "result" => RESULT_CACHE_HIT,
                    )
                    .increment(1);
                    tracing::debug!(
                        upstream = %mapping.upstream_url,
                        "bearer-token cache hit"
                    );
                    Ok(Some(format!("Bearer {}", cached.token)))
                } else {
                    Ok(None)
                }
            }
            UpstreamAuth::Basic { username } => {
                // Resolve via SecretPort. Drop the SecretValue right
                // after the header bytes are formatted; the resulting
                // base64 string carries the secret onward, but the
                // raw bytes never leave this scope.
                let Some(secret_ref) = mapping.secret_ref.as_ref() else {
                    // Mapping declares Basic auth without a secret —
                    // nothing to send. Fall through to anonymous.
                    return Ok(None);
                };
                let secret_value: SecretValue = self
                    .secret_port
                    .resolve(secret_ref)
                    .await
                    .inspect_err(|_e| {
                        tracing::warn!(
                            format = %self.config.format_label,
                            upstream = %upstream_label(mapping),
                            secret_source = secret_source_label(secret_ref.source),
                            location = %secret_ref.location,
                            "secret resolution failed for mapping with configured secret_ref"
                        );
                    })
                    .map_err(|e| {
                        classified_error(
                            UpstreamErrorKind::NetworkError,
                            &format!("SecretPort resolve failed: {e}"),
                        )
                    })?;
                tracing::info!(
                    format = %self.config.format_label,
                    upstream = %upstream_label(mapping),
                    secret_source = secret_source_label(secret_ref.source),
                    "resolved mapping credential"
                );
                let password = std::str::from_utf8(secret_value.as_bytes()).map_err(|e| {
                    DomainError::Invariant(format!("upstream secret is not UTF-8: {e}"))
                })?;
                // Every intermediate string carrying secret bytes is
                // wrapped in `Zeroizing<String>` so its backing buffer
                // is wiped on drop. Mirrors the Bearer-token discipline
                // in `fetch_bearer_token` above. The final
                // `format!("Basic {encoded}")` is unavoidable
                // (`HeaderValue` requires an owned `String`); it lives
                // only for the duration of the request and reqwest
                // releases it once the request is sent.
                use base64::Engine as _;
                use zeroize::Zeroizing;
                let raw: Zeroizing<String> = Zeroizing::new(format!("{username}:{password}"));
                let encoded: Zeroizing<String> = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()),
                );
                // `secret_value`, `raw`, and `encoded` are dropped
                // (zeroized) on scope exit. The returned `String`
                // carries the same bytes onward into the request
                // builder; reqwest owns it from this point.
                Ok(Some(format!("Basic {}", encoded.as_str())))
            }
        }
    }

    /// Whether the upstream-supplied realm's host/port is carried by
    /// this crate's test-allowlist seam (`redirect_test_allowlist`).
    ///
    /// **Empty in production**, so this answers `false` on every
    /// production path and both realm gates in
    /// [`Self::fetch_bearer_token`] are strict: a non-`https` realm and
    /// a non-routable realm are each refused before the credential is
    /// touched. The seam exists because the wiremock harness advertises
    /// its realm on `http://127.0.0.1:<ephemeral-port>`, and a dance
    /// that cannot reach its own realm is not a test of the dance —
    /// the same problem, and the same answer, as the per-hop redirect
    /// policy ([`build_redirect_policy`]) and the connect-time DNS
    /// guard ([`dns_guard::GuardedDnsResolver::permit`]), which read
    /// this very field.
    ///
    /// **No DNS, by construction.** The `SocketAddr` is formed from an
    /// IP-literal host plus `port_or_known_default()`; a domain host —
    /// `localhost` and every other name that resolves to an
    /// allowlisted address included — cannot form one and so cannot
    /// match. An upstream controlling `WWW-Authenticate` therefore has
    /// no reachable input to this predicate even in a seeded test
    /// process.
    fn realm_is_test_allowlisted(&self, realm_url: &url::Url) -> bool {
        let ip = match realm_url.host() {
            Some(url::Host::Ipv4(v4)) => IpAddr::V4(v4),
            Some(url::Host::Ipv6(v6)) => IpAddr::V6(v6),
            // A domain host would have to be resolved to be compared,
            // and resolving is exactly what must not happen here.
            _ => return false,
        };
        let Some(port) = realm_url.port_or_known_default() else {
            return false;
        };
        self.redirect_test_allowlist
            .contains(&SocketAddr::new(ip, port))
    }

    /// Exchange a parsed `Challenge` for a bearer token at the
    /// realm endpoint.
    ///
    /// `credential`, when supplied, names the mapping's `secret_ref`
    /// — not its bytes. **This function resolves it, and it does so
    /// only after every refusal is behind it**: the `https` scheme
    /// gate, the routability gate and the client build below all run
    /// first, and the operator's realm consent gate has already run in
    /// the caller. A `SecretPort::resolve` is a traced access to the
    /// operator's secret backend, so a refusal that followed one would
    /// let an upstream drive reads of the operator's credential through
    /// the `WWW-Authenticate` header it controls — and those reads look
    /// like routine resolutions in the audit log.
    ///
    /// By the GitHub PAT convention adopted across GHCR / GitLab CR /
    /// Harbor, the resolved secret is sent to the realm as
    /// `Authorization: Basic base64("oauth2:<secret>")` — the
    /// `oauth2` literal username matches GHCR's documented flow and
    /// is accepted by GitLab CR and Harbor as well. When
    /// `credential` is `None` the realm is hit anonymously
    /// (public-image flow). The `SecretValue` is consumed at
    /// header-format time and dropped (zeroized) before the realm
    /// response is read — the one `drop` in this function, and the only
    /// one it needs, because no earlier return has a secret in scope.
    ///
    /// `on` names the client this exchange runs on — the caller's
    /// single decision, made once from the realm's origin (see
    /// [`ExchangeClient`]). This function never reaches for
    /// `self.client` behind the caller's back: when the realm is the
    /// mapping's own origin the exchange runs on the TLS posture the
    /// operator configured for it, and only a realm on some other
    /// origin — whose leaf that posture does not describe — falls back
    /// to the shared client.
    ///
    /// Lifetime: `expires_in.unwrap_or(300)` seconds, minus a 30s
    /// clock-skew slack, so an in-flight request never hands back
    /// a token the upstream sees as expired.
    async fn fetch_bearer_token(
        &self,
        challenge: &Challenge,
        on: ExchangeClient<'_>,
        credential: Option<RealmCredential<'_>>,
    ) -> DomainResult<CachedToken> {
        // Build the realm URL with optional service/scope query
        // parameters. Use `Url::parse_with_params` only when at
        // least one is present so the `query_param_is_missing`
        // matcher in tests sees a query-less URL.
        let mut params: Vec<(&str, &str)> = Vec::new();
        if let Some(svc) = challenge.service.as_deref() {
            params.push(("service", svc));
        }
        if let Some(sc) = challenge.scope.as_deref() {
            params.push(("scope", sc));
        }
        let url = if params.is_empty() {
            url::Url::parse(&challenge.realm).map_err(|e| {
                tracing::error!(error = %e, realm = %challenge.realm, "realm URL parse failed");
                classified_error(UpstreamErrorKind::ParseError, &format!("realm URL: {e}"))
            })?
        } else {
            url::Url::parse_with_params(&challenge.realm, &params).map_err(|e| {
                tracing::error!(error = %e, realm = %challenge.realm, "realm URL parse failed");
                classified_error(UpstreamErrorKind::ParseError, &format!("realm URL: {e}"))
            })?
        };

        // The realm URL is operator-uncontrolled — it comes verbatim
        // from the upstream's `WWW-Authenticate` header. A malicious or
        // compromised upstream that returns `realm="http://attacker/token"`
        // would otherwise cause the proxy to send
        // `Authorization: Basic base64(oauth2:<PAT>)` over plaintext.
        // Reject any non-`https` scheme BEFORE building the request
        // and BEFORE the credential is resolved.
        //
        // The one admitted exception is an address this crate's
        // test-allowlist seam carries — empty in production and matched
        // without DNS (see `realm_is_test_allowlisted`), so production
        // refuses every non-`https` realm unconditionally, loopback IP
        // literals included. The wiremock harness reaches its own
        // `http://127.0.0.1:<port>` realm by seeding the seam, not by
        // weakening the rule. The invariant
        // (`realm="http://attacker/token"` rejected with `ParseError`
        // BEFORE the credential is resolved) is preserved.
        if url.scheme() != "https" && !self.realm_is_test_allowlisted(&url) {
            tracing::error!(
                realm = %challenge.realm,
                scheme = %url.scheme(),
                "rejecting realm with non-https scheme — credential will not be sent"
            );
            // Nothing to drop: the credential is still a `SecretRef`
            // at this point, so this refusal cannot leave secret bytes
            // behind for a later panic to resurrect.
            return Err(classified_error(
                UpstreamErrorKind::ParseError,
                &format!(
                    "realm URL must be https; got scheme `{}` for realm `{}`",
                    url.scheme(),
                    challenge.realm
                ),
            ));
        }

        // The scheme guard above blocks a plaintext-`http` credential
        // leak, but an `https` realm whose host is a non-routable
        // internal address (cloud IMDS `169.254.169.254`,
        // RFC1918, link-local, …) would still receive the
        // `Authorization: Basic base64(oauth2:<PAT>)` header below — an
        // SSRF + operator-credential-exfiltration sink driven entirely by
        // the upstream-controlled `WWW-Authenticate` realm. Run the one
        // URL-validation routability predicate the artifact-fetch path
        // uses (`check_ssrf_safe_allowing` → `is_routable`) BEFORE the
        // credential is resolved, with this crate's test-allowlist seam
        // applied exactly as `dns_guard::GuardedDnsResolver::permit`
        // applies it — routable OR allowlisted. The seam is empty in
        // production, so every non-routable realm is refused there:
        // loopback, `localhost`, an internal hostname, IMDS, RFC1918.
        if let Err(e) =
            check_ssrf_safe_allowing(url.as_str(), self.redirect_test_allowlist.as_slice()).await
        {
            tracing::error!(
                realm = %challenge.realm,
                error = %e,
                "rejecting realm resolving to a non-routable host — credential will not be sent"
            );
            return Err(classified_error(
                UpstreamErrorKind::ParseError,
                &format!("realm host is SSRF-blocked (non-routable): {e}"),
            ));
        }

        // Resolve the client the caller selected — the last question
        // that can refuse this exchange. For
        // `ExchangeClient::PerMapping` this is the same
        // `client_for_mapping` resolution every content fetch performs
        // — the mapping's `ca_bundle_ref`, mTLS identity and
        // `pinned_cert_sha256` carry the request that is about to send
        // `Authorization: Basic base64("oauth2:<secret>")`.
        //
        // It is resolved HERE, after both realm gates and before the
        // resolution below, for the same reason `fetch_with_challenge`
        // resolves the *content* request's client before
        // `authorization_header`: a mapping whose TLS material cannot
        // be resolved or parsed fails without the credential ever being
        // read out of the `SecretPort`. A build failure keeps the
        // exchange's existing failure shape — `client_for_mapping`
        // returns an already-classified `DomainError`, and the caller
        // turns any `Err` from this function into
        // `hort_upstream_bearer_token_total{result="fetch_failed"}`.
        // A plain `?` is all each arm needs: there is no secret in
        // scope yet for an early return to leave behind.
        let client = match on {
            ExchangeClient::PerMapping(mapping) => self.client_for_mapping(mapping).await?,
            // A credentialed exchange at a foreign realm is the one the
            // operator's `allowed_realm_hosts` authorised, and it
            // authorised exactly one host. The hop that leaves that
            // host is not covered by the allowance, so this client
            // refuses it — without the binding the list is a front door
            // with an open window, since the allowed realm can answer
            // `302` and carry the exchange onward.
            ExchangeClient::Shared if credential.is_some() => {
                self.origin_bound_exchange_client().await?
            }
            ExchangeClient::Shared => self.client.clone(),
        };

        // ---- The credential is resolved HERE, and only here ----
        //
        // Every question that can refuse this exchange has now been
        // answered: the `https` scheme gate, the routability gate and
        // the client build above, plus — in `fetch_with_challenge`,
        // which has the mapping and the parsed challenge in one frame —
        // the operator's realm consent gate. A `SecretPort::resolve` is
        // a traced access to the operator's secret backend (the
        // adapter-side `hort_secret_resolve_total{result=…}` counter
        // fires and the `info!` below names the source), so a refusal
        // placed after one would let an upstream drive reads of the
        // operator's credential out of Vault through the
        // `WWW-Authenticate` header it controls, for requests hort then
        // refuses — each read indistinguishable in the operator's audit
        // log from a resolution that served a real fetch.
        //
        // The ordering is also why no refusal above has anything to
        // `drop`: a gate cannot outlive a secret that does not exist
        // yet. The single `drop` further down is the only one this
        // function needs, and it drops a secret that by then is real.
        //
        // On `Err` do NOT anonymise — surface as `fetch_failed`
        // (NetworkError-mapped). The `warn!` is at this layer for
        // operator triage; the adapter-side
        // `hort_secret_resolve_total{result=…}` counter already fires,
        // and the caller's `Err` arm fires the one
        // `hort_upstream_bearer_token_total{result="fetch_failed"}`
        // increment this failure produces.
        let bearer_secret: Option<SecretValue> = match credential {
            None => None,
            Some(RealmCredential {
                mapping,
                secret_ref,
            }) => match self.secret_port.resolve(secret_ref).await {
                Ok(value) => {
                    tracing::info!(
                        format = %self.config.format_label,
                        upstream = %upstream_label(mapping),
                        secret_source = secret_source_label(secret_ref.source),
                        "resolved mapping credential"
                    );
                    Some(value)
                }
                Err(e) => {
                    tracing::warn!(
                        format = %self.config.format_label,
                        upstream = %upstream_label(mapping),
                        secret_source = secret_source_label(secret_ref.source),
                        location = %secret_ref.location,
                        "secret resolution failed for mapping with configured secret_ref"
                    );
                    return Err(classified_error(
                        UpstreamErrorKind::NetworkError,
                        &format!("SecretPort resolve failed: {e}"),
                    ));
                }
            },
        };

        let mut req = client.get(url);
        if let Some(secret) = bearer_secret.as_ref() {
            use base64::Engine as _;
            // Format the resolved secret as `oauth2:<secret>` per
            // the GHCR/GitLab/Harbor PAT convention. Bytes are
            // bracketed so the secret never appears in logs.
            let mut raw: Vec<u8> = b"oauth2:".to_vec();
            raw.extend_from_slice(secret.as_bytes());
            let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
            req = req.header(AUTHORIZATION, format!("Basic {encoded}"));
        }
        // `bearer_secret` is now consumable for `Drop` — the
        // SecretValue's `Zeroizing<Vec<u8>>` zeroes its contents on
        // scope exit. Reqwest already owns the formatted header
        // bytes, so the original SecretValue can be released.
        drop(bearer_secret);

        let resp = req.send().await.map_err(|e| {
            tracing::error!(error = %e, realm = %challenge.realm, "realm fetch transport error");
            map_reqwest_send_error(&e)
        })?;
        if !resp.status().is_success() {
            let status = resp.status();
            tracing::error!(
                status = %status,
                realm = %challenge.realm,
                "realm fetch returned non-success status"
            );
            return Err(classified_error(
                map_reqwest_status(status),
                &format!("realm fetch returned {status}"),
            ));
        }
        let body: RealmTokenResponse = resp.json().await.map_err(|e| {
            tracing::error!(error = %e, realm = %challenge.realm, "realm response JSON parse failed");
            classified_error(UpstreamErrorKind::ParseError, &format!("realm token JSON: {e}"))
        })?;
        // Prefer `access_token` over `token` when both present.
        // Empty strings are a parse error.
        let token = body
            .access_token
            .filter(|s| !s.is_empty())
            .or_else(|| body.token.filter(|s| !s.is_empty()))
            .ok_or_else(|| {
                tracing::error!(
                    realm = %challenge.realm,
                    "realm response missing both `token` and `access_token`"
                );
                classified_error(
                    UpstreamErrorKind::ParseError,
                    "realm token response missing token",
                )
            })?;
        let lifetime = Duration::from_secs(body.expires_in.unwrap_or(300));
        let expires_at = Instant::now() + lifetime.saturating_sub(Duration::from_secs(30));
        tracing::info!(
            realm = %challenge.realm,
            service = ?challenge.service,
            scope = ?challenge.scope,
            expires_in = body.expires_in.unwrap_or(300),
            "exchanged bearer token at realm"
        );
        Ok(CachedToken { token, expires_at })
    }
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

/// Map a `reqwest::Error` from a `send()` call to a domain error
/// classified by [`UpstreamErrorKind`]. The kind is encoded in the
/// returned `DomainError::Invariant` message prefix; the proxy
/// caller parses it back to fire the metric. Crude but keeps the
/// trait surface generic.
///
/// **TLS classification (ADR 0010):** before the timeout /
/// network-error fallback we walk the error chain for rustls-level
/// signals. `pin_mismatch` (custom verifier sentinel) and `ca_unknown`
/// (rustls `UnknownIssuer` certificate error) are distinct fetch-metric
/// classifications; the TLS-handshake metric emission site at the
/// entry-point fires a matching
/// `hort_upstream_tls_handshake_total{result}` row.
fn map_reqwest_send_error(e: &reqwest::Error) -> DomainError {
    if let Some(tls_kind) = classify_tls_handshake_error(e) {
        return classified_error(tls_kind, &e.to_string());
    }
    // A per-hop redirect SSRF refusal surfaces here as a redirect-class
    // `reqwest::Error` wrapping the `build_redirect_policy` message; a
    // connect-time DNS-guard refusal (INJ-1) surfaces as a connect-class
    // `reqwest::Error` wrapping the `dns_guard::GuardedDnsResolver` message.
    // Both are content-validation refusals — a poisoned/rebinding upstream
    // target, not a network failure — so classify them identically to a
    // `check_ssrf_safe` refusal (`ParseError`); the existing
    // `hort_upstream_fetch_total{result="parse_error"}` row is reused and
    // no new error/metric variant is introduced. Walk the error source
    // chain because reqwest wraps the sentinel message inside its own
    // `Error`.
    if error_chain_contains(e, REDIRECT_SSRF_SENTINEL)
        || error_chain_contains(e, dns_guard::CONNECT_SSRF_SENTINEL)
    {
        return classified_error(
            UpstreamErrorKind::ParseError,
            &format!("upstream fetch blocked (SSRF): {e}"),
        );
    }
    // A hop refused because it left the requested origin while the
    // client was carrying the mapping's TLS identity
    // ([`HopBinding::RequestedOrigin`]). Same `ParseError`
    // classification and the same reason — the upstream's `Location`
    // header is untrusted input, so refusing it is a content-validation
    // outcome — but a different detail string, because "blocked (SSRF)"
    // would describe the wrong refusal: the target is typically public
    // and routable and what was wrong with it is whose certificate it
    // would have received.
    if error_chain_contains(e, REDIRECT_OFF_ORIGIN_SENTINEL) {
        return classified_error(
            UpstreamErrorKind::ParseError,
            &format!("upstream redirect left the requested origin: {e}"),
        );
    }
    // A hop to a plaintext target the request's mapping did not consent
    // to: the same refusal, classification and remedy as an unconsented
    // first request, so where in the chain the downgrade happened does
    // not change what the operator is told to do.
    if error_chain_contains(e, REDIRECT_PLAINTEXT_SENTINEL) {
        return plaintext_refusal("redirect hop");
    }
    let kind = if e.is_timeout() {
        UpstreamErrorKind::Timeout
    } else {
        UpstreamErrorKind::NetworkError
    };
    classified_error(kind, &e.to_string())
}

/// True iff `needle` appears in `err`'s `Display` string or anywhere in
/// its `source()` chain. Used to recognise the per-hop redirect SSRF
/// refusal that reqwest re-wraps inside its own error type.
fn error_chain_contains(err: &dyn std::error::Error, needle: &str) -> bool {
    if err.to_string().contains(needle) {
        return true;
    }
    let mut src = err.source();
    while let Some(s) = src {
        if s.to_string().contains(needle) {
            return true;
        }
        src = s.source();
    }
    false
}

fn map_reqwest_status(status: StatusCode) -> UpstreamErrorKind {
    match status.as_u16() {
        // `410 Gone` is a miss, not a broken upstream. RFC 9110 §15.5.11:
        // the target resource "is no longer available at the origin server
        // and that this condition is likely to be permanent". For a registry
        // that is an inventory statement — the upstream is saying it does not
        // have this — so it takes the same answer as a `404`. Folded into the
        // generic `4xx` bucket it rendered as 502/503 at the format layers,
        // i.e. "the upstream is broken", which is both wrong and retryable.
        // `UpstreamExistence::from_http_status` has read `410` as `Absent`
        // beside `404` since the probe leg was built; this is the content leg
        // catching up to it.
        404 | 410 => UpstreamErrorKind::NotFound,
        401 | 403 => UpstreamErrorKind::Unauthorized,
        // Before the generic `4xx` arm on purpose: a `429` is the upstream
        // asking for a retry, which is the opposite verdict.
        429 => UpstreamErrorKind::RateLimited,
        s if (400..500).contains(&s) => UpstreamErrorKind::Upstream4xx,
        s if (500..600).contains(&s) => UpstreamErrorKind::Upstream5xx,
        _ => UpstreamErrorKind::ParseError,
    }
}

/// Build a `DomainError::Invariant` with a sentinel prefix the
/// caller can parse back into [`UpstreamErrorKind`]. Format:
/// `upstream:<kind>:<detail>`.
///
/// Both halves of that codec live on the enum — see
/// [`UpstreamErrorKind::into_domain_error`] — so the prefix and the kind
/// table are stated once rather than once per direction. This stays as a
/// free function because it is spelled at a dozen call sites in this file.
fn classified_error(kind: UpstreamErrorKind, detail: &str) -> DomainError {
    kind.into_domain_error(detail)
}

/// Extract an [`UpstreamErrorKind`] back out of a sentinel-prefixed
/// `DomainError`. Returns `None` for non-sentinel errors. Used here to
/// fire `hort_upstream_fetch_total` with the right `result` label without
/// a custom error type leaking past the port boundary.
///
/// The table itself lives with the enum, as
/// [`UpstreamErrorKind::from_domain_error`] — the decode half of
/// `classified_error`'s encode, in the one place both halves can be read
/// together. This re-export keeps the adapter's long-standing call sites
/// spelled as they were and gives consumers outside this crate (the scan
/// worker's constituent acquisition is the first) the same decoder rather
/// than a second one.
pub fn classify_error(err: &DomainError) -> Option<UpstreamErrorKind> {
    UpstreamErrorKind::from_domain_error(err)
}

/// Render a [`SecretSource`] as the snake_case literal that the
/// adapter layer (`hort-adapters-secrets`) emits and that the YAML
/// config spells. Keeping the consumer-layer tracing field shape
/// aligned with the adapter layer means an operator can grep
/// `secret_source = "env_var"` across both layers without learning
/// two casings.
fn secret_source_label(source: SecretSource) -> &'static str {
    match source {
        SecretSource::EnvVar => "env_var",
        SecretSource::File => "file",
    }
}

// ---------------------------------------------------------------------------
// UpstreamProxy impl
// ---------------------------------------------------------------------------

/// The existence probe's outcome in two currencies.
///
/// `existence` is the three-state answer the port returns; `classified` is
/// the same response rendered as the `DomainResult` every content leg
/// produces, and it exists for one reason — so
/// `hort_upstream_fetch_total` and `hort_upstream_tls_handshake_total`
/// classify a probe exactly as they classify a GET, rather than growing a
/// second taxonomy for the same statuses. The two are deliberately not one
/// value: `classified` collapses `404` and `405` into neighbouring error
/// kinds, which is fine for a metric label and is precisely the distinction
/// `existence` must not lose.
struct ProbeOutcome {
    existence: UpstreamExistence,
    classified: DomainResult<()>,
}

impl HttpUpstreamProxy {
    /// Issue a GET that participates in the bearer-challenge flow, and
    /// classify the outcome: a non-2xx becomes a classified `Err` via
    /// [`classify_response`].
    ///
    /// This is the entry point every **content** leg uses — blob,
    /// manifest, artifact, metadata, referrers — and its behaviour is
    /// unchanged. The request itself (credential scope, client selection,
    /// the challenge dance) is [`Self::send_with_challenge`]'s, which this
    /// calls with [`Method::GET`] and whose doc comment carries the flow.
    async fn fetch_with_challenge(
        &self,
        mapping: &RepositoryUpstreamMapping,
        url: &str,
        kind_label: &'static str,
        extra_headers: &[(&'static str, String)],
    ) -> DomainResult<reqwest::Response> {
        let resp = self
            .send_with_challenge(mapping, Method::GET, url, kind_label, extra_headers)
            .await?;
        classify_response(resp, kind_label)
    }

    /// Issue one request that participates in the bearer-challenge
    /// flow, and hand the response back **unclassified**.
    ///
    /// `extra_headers` is applied on every attempt (e.g. `Accept`
    /// for manifest fetches). The closure rebuilds the request each
    /// attempt because `reqwest::RequestBuilder` is not `Clone`.
    ///
    /// The flow:
    /// 0. Classify `url` against the mapping's own origin
    ///    ([`credential_scope`]). This is the single origin decision
    ///    for the whole call and it gates all three legs below — the
    ///    client in step 0b, the `Authorization` header in step 1, and
    ///    the realm exchange in steps 3-7. Gating only one leg would
    ///    not close anything: it would just move the operator's secret
    ///    (or identity) from the initial request onto whichever leg
    ///    stayed open.
    /// 0b. Select the client the request runs on, from the same
    ///    classification: the mapping's own TLS posture for its own
    ///    origin, the shared client for a foreign one.
    /// 1. Resolve current `Authorization` (cache hit on
    ///    `BearerChallenge`, Basic for `Basic`, none for
    ///    `Anonymous` — and none for a `ForeignOrigin` request).
    /// 2. Send. If !401 OR mapping is not `BearerChallenge` OR the
    ///    request left the mapping's origin, return the response as-is —
    ///    status classification belongs to the caller.
    /// 3. On 401 + `BearerChallenge` + same origin: parse
    ///    `WWW-Authenticate`. On parse failure surface `Unauthorized`.
    ///    If we already had a cached token (auth.is_some()),
    ///    invalidate.
    /// 4. The realm consent gate. A **credentialed** mapping whose
    ///    realm is a foreign origin the operator has not named in
    ///    `allowed_realm_hosts` ends the exchange here — before
    ///    anything has touched the `SecretPort`, so the secret is never
    ///    resolved for a destination the operator did not consent to.
    ///    An exchange with no credential is unaffected.
    /// 5. Exchange at realm, on the client the realm's own origin
    ///    selects ([`ExchangeClient`]): the mapping's TLS posture when
    ///    the realm is the mapping's origin, the shared client when it
    ///    is not. A credentialed exchange at a foreign realm runs on
    ///    the origin-bound variant of the shared client, so the one
    ///    host the operator allowed cannot redirect the credential
    ///    onward. What travels down is the mapping's
    ///    [`RealmCredential`] — a reference, not resolved bytes;
    ///    `fetch_bearer_token` performs the one `SecretPort::resolve`
    ///    after its own two realm gates and its client build have
    ///    passed, and surfaces a resolution `Err` as a classified
    ///    error (no silent anonymise). Populate caches.
    /// 6. Re-issue with new Bearer. A second 401 surfaces
    ///    `Unauthorized` (at-most-one challenge round invariant).
    ///
    /// # Why the client is resolved here and is not a parameter
    ///
    /// It used to be one, decided by each of the five `UpstreamProxy`
    /// entry points before any URL existed, and the parameter is what
    /// let the TLS decision diverge from the credential decision: every
    /// content path resolved `client_for_mapping(&mapping)` and then
    /// fetched whatever `resolve_artifact_url` produced — including an
    /// absolute, foreign-origin URL lifted out of upstream metadata
    /// (npm `dist.tarball`, PyPI `urls[].url`, the Cargo `dl`-composed
    /// URL). An upstream-nominated host therefore received the
    /// mapping's client certificate, and the mapping's private CA set
    /// and leaf pin were applied to a host they do not describe.
    ///
    /// This function is where the destination is known for every one of
    /// those paths, so the decision is made here from the data rather
    /// than travelling alongside it. There is no carrier type (unlike
    /// [`ExchangeClient`], which must reach `fetch_bearer_token` with
    /// the realm's verdict) because there is nothing to carry: the
    /// predicate, the URL and the mapping are all in this frame, and a
    /// caller that cannot pass a client cannot pass the wrong one.
    /// [`Self::fetch_with_challenge`] without the status classification:
    /// the response is handed back **raw**, so a non-2xx arrives as
    /// `Ok(resp)` rather than an `Err`.
    ///
    /// Everything that decides *what request to send* — the credential
    /// scope, the per-mapping-vs-shared TLS client selection, the bearer
    /// challenge dance and its at-most-one-round invariant — lives here,
    /// which is why the existence probe goes through this function rather
    /// than opening its own request. A second path to the upstream is a
    /// second place for the credential and TLS decisions to diverge, and
    /// that divergence is precisely the finding `credential_scope` closed.
    ///
    /// The raw response is what the probe needs and what a content fetch
    /// must not have: `UpstreamExistence::from_http_status` distinguishes
    /// `404` / `410` from `405` / `401` / `5xx`, a distinction
    /// [`UpstreamErrorKind`] does not carry (`410` and `405` are both
    /// `Upstream4xx`). Content legs keep going through
    /// [`Self::fetch_with_challenge`], which applies
    /// [`classify_response`] exactly as before.
    ///
    /// Every request and redirect hop it makes — the realm exchange's
    /// included — belongs to a logical fetch. Inside an `UpstreamProxy`
    /// entry point that is the entry point's; called from anywhere else,
    /// this call is its own, so it is observed and signals rather than
    /// sending plaintext unseen.
    async fn send_with_challenge(
        &self,
        mapping: &RepositoryUpstreamMapping,
        method: Method,
        url: &str,
        kind_label: &'static str,
        extra_headers: &[(&'static str, String)],
    ) -> DomainResult<reqwest::Response> {
        let send = self.send_within_fetch(mapping, method, url, kind_label, extra_headers);
        if LOGICAL_FETCH.try_with(|_| ()).is_ok() {
            send.await
        } else {
            observe_logical_fetch(&self.config.format_label, mapping, send).await
        }
    }

    /// [`Self::send_with_challenge`] inside its logical fetch.
    async fn send_within_fetch(
        &self,
        mapping: &RepositoryUpstreamMapping,
        method: Method,
        url: &str,
        kind_label: &'static str,
        extra_headers: &[(&'static str, String)],
    ) -> DomainResult<reqwest::Response> {
        // The transport-consent gate, ahead of everything below: a
        // plaintext request the mapping does not consent to is refused
        // before a client is chosen, before the credential is read out of
        // the `SecretPort`, and before any connection is opened. Every send
        // in this function goes through the admitted request it returns.
        let request = admit_request(mapping, url)?;

        let scope = credential_scope(url, &mapping.upstream_url);
        // One line per withheld credential. `Anonymous` mappings are
        // excluded because nothing is withheld from them — the
        // cross-origin artifact fetch is the normal, expected npm/PyPI
        // shape and logging it would be noise that reads like a fault.
        if scope == CredentialScope::ForeignOrigin
            && !matches!(mapping.upstream_auth, UpstreamAuth::Anonymous)
        {
            tracing::info!(
                upstream = %mapping.upstream_url,
                request_origin = %request_origin_for_log(url),
                "withholding upstream credential: request target is not the \
                 mapping's own origin"
            );
        }

        // The client is chosen by where the request goes, from the same
        // classification. `client_for_mapping` is resolved only for the
        // mapping's own origin — the destination its `ca_bundle_ref`,
        // `mtls_cert_ref` / `mtls_key_ref` and `pinned_cert_sha256`
        // were configured to describe. A foreign origin gets the shared
        // client: the identity stays home, the private trust anchors
        // are not extended to a host they do not describe, and the pin
        // is not applied to a leaf it does not name (which would fail
        // the fetch — an availability bug on top of the leak).
        //
        // Resolved before `authorization_header` so a mapping whose TLS
        // material cannot be resolved or parsed fails without the
        // credential ever being read out of the `SecretPort`.
        let client = match scope {
            CredentialScope::MappingOrigin => self.client_for_mapping(mapping).await?,
            CredentialScope::ForeignOrigin => self.client.clone(),
        };

        let auth = self.authorization_header(mapping, scope).await?;
        let resp = self
            .send_request(
                &client,
                method.clone(),
                &request,
                extra_headers,
                auth.as_deref(),
            )
            .await?;

        if resp.status() != StatusCode::UNAUTHORIZED
            || !matches!(mapping.upstream_auth, UpstreamAuth::BearerChallenge)
            || scope == CredentialScope::ForeignOrigin
        {
            return Ok(resp);
        }

        // 401 on a BearerChallenge mapping — run the challenge dance.
        let header_value = resp
            .headers()
            .get("WWW-Authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let challenge = match parse_www_authenticate(&header_value) {
            Ok(c) => c,
            Err(e) => {
                metrics::counter!(
                    METRIC_BEARER_TOKEN,
                    "format" => self.config.format_label.clone(),
                    "upstream" => upstream_label(mapping),
                    "result" => RESULT_PARSE_FAILED,
                )
                .increment(1);
                tracing::warn!(
                    error = %e,
                    upstream = %mapping.upstream_url,
                    "WWW-Authenticate parse failed; surfacing 401"
                );
                return Err(classified_error(
                    UpstreamErrorKind::Unauthorized,
                    &format!("malformed WWW-Authenticate: {e}"),
                ));
            }
        };

        // If we sent an Authorization header that produced this 401,
        // the cached entry is stale — invalidate it.
        if auth.is_some() {
            let key = CacheKey {
                realm: challenge.realm.clone(),
                service: challenge.service.clone(),
                scope: challenge.scope.clone(),
                cred_identity: mapping.secret_ref.clone(),
            };
            self.bearer_cache.invalidate(&key);
            metrics::counter!(
                METRIC_BEARER_TOKEN,
                "format" => self.config.format_label.clone(),
                "upstream" => upstream_label(mapping),
                "result" => RESULT_INVALIDATE,
            )
            .increment(1);
            tracing::warn!(
                upstream = %mapping.upstream_url,
                realm = %challenge.realm,
                "401-with-cached-token; invalidating cache entry"
            );
        }

        // Which origin the realm names. The same predicate as step 0 —
        // `credential_scope` — applied to the destination this leg
        // actually dials: the realm, which arrives verbatim in the
        // upstream's `WWW-Authenticate` header rather than from `url`.
        // Step 0 already established that `url` is the mapping's own
        // origin (a `ForeignOrigin` request returned above and never
        // reaches here), so what is still open at this point is only
        // whether the *realm* is. Asked once; read twice below, by the
        // consent gate and by the client selection.
        let realm_scope = credential_scope(&challenge.realm, &mapping.upstream_url);

        // ---- The realm consent gate ----
        //
        // The first of the three realm gates to run, and the only one
        // that lives here: a realm the operator has not consented to
        // ends the exchange HERE. Its two siblings — the `https` scheme
        // gate and the routability gate — run inside
        // `fetch_bearer_token`, ahead of the single
        // `SecretPort::resolve` that function performs, so all three
        // refusals precede the resolution and none of them reads the
        // operator's credential out of the port for a destination it is
        // about to refuse.
        //
        // This one stays here rather than joining its siblings because
        // it is the operator's *consent* decision and needs `mapping`
        // and the parsed challenge in one frame, which is this one.
        // Pushing it down would put a consent question inside the
        // function that performs the exchange.
        //
        // What the gate adds over its siblings: scheme and routability
        // bound *where* the credential may travel, not *to whom*. The
        // realm arrives verbatim in the upstream's `WWW-Authenticate`
        // header, so a compromised or hijacked upstream can answer
        // `401` naming any https, routable host of its choosing and
        // would otherwise receive `Authorization: Basic
        // base64("oauth2:<secret>")` — the operator's credential for
        // this mapping. A silent same-origin binding is not available
        // as the close, because a realm legitimately lives off-origin
        // (`auth.docker.io` for `registry-1.docker.io`; a GitLab
        // container registry's `/jwt/auth`), so the operator declares
        // the hosts instead.
        //
        // **It binds to the credentialed exchange, and that is
        // load-bearing rather than an optimisation.** An exchange with
        // no `secret_ref` sends no credential, so there is nothing for a
        // nominated realm to receive; and every `bearer_challenge`
        // mapping shipped in this repository is exactly that shape —
        // four of them Docker Hub, whose realm is `auth.docker.io`, off
        // the `registry-1.docker.io` origin. A gate on every exchange
        // would therefore refuse the compose E2E's own mappings while
        // protecting a credential that does not exist.
        if mapping.secret_ref.is_some()
            && realm_scope == CredentialScope::ForeignOrigin
            && !realm_host_is_operator_allowed(mapping, &challenge.realm)
        {
            metrics::counter!(
                METRIC_BEARER_TOKEN,
                "format" => self.config.format_label.clone(),
                "upstream" => upstream_label(mapping),
                "result" => RESULT_FETCH_FAILED,
            )
            .increment(1);
            tracing::error!(
                mapping_id = %mapping.id,
                upstream = %upstream_label(mapping),
                realm_host = %realm_host_for_log(&challenge.realm),
                "refusing the realm token exchange: the upstream named a realm \
                 host this mapping does not allow to receive its credential. \
                 Add that host to the mapping's `allowedRealmHosts` to permit \
                 it; the mapping's own origin never needs listing"
            );
            // Classified as the sibling realm refusals are: the
            // `WWW-Authenticate` header is untrusted input, so refusing
            // what it names is a content-validation outcome, and it
            // reuses the existing
            // `hort_upstream_fetch_total{result="parse_error"}` row
            // rather than introducing a kind for one gate.
            return Err(classified_error(
                UpstreamErrorKind::ParseError,
                &format!(
                    "realm host `{}` is not in this mapping's allowed_realm_hosts; \
                     the credential will not be sent",
                    realm_host_for_log(&challenge.realm)
                ),
            ));
        }

        // Which client carries the exchange — whose TLS posture may
        // carry the operator's secret. Decided once, here, and handed
        // down; `fetch_bearer_token` obeys it.
        //
        // `credential_scope`'s fail-closed arm answers `ForeignOrigin`
        // on an unparseable URL, which here selects the *less* strict
        // client — and cannot be reached as such. On a credentialed
        // mapping the consent gate above has already refused an
        // unparseable realm (no host can be read out of it, so it
        // matches no allowance). On an uncredentialed one an
        // unparseable realm fails `fetch_bearer_token`'s own
        // `Url::parse` / `parse_with_params` with `ParseError` before
        // the exchange is built, and an unparseable `upstream_url`
        // makes step 0 `ForeignOrigin` for the content request, which
        // returns above without ever reaching the dance (and the value
        // object rejects such a URL at construction anyway).
        let exchange_client = match realm_scope {
            CredentialScope::MappingOrigin => ExchangeClient::PerMapping(mapping),
            CredentialScope::ForeignOrigin => ExchangeClient::Shared,
        };

        // Run the realm exchange. What travels down is the mapping's
        // credential *reference*, not its bytes:
        // `fetch_bearer_token` performs the one `SecretPort::resolve`
        // after its own two realm gates and its client build have
        // passed, so no realm refusal reads the operator's secret out
        // of the port. A resolution failure returns `Err` from that
        // call and lands in the arm below, which fires the same single
        // `hort_upstream_bearer_token_total{…,result="fetch_failed"}`
        // increment this failure has always produced — it must NOT
        // anonymise, and the arm's `return` is what guarantees that.
        let cached = match self
            .fetch_bearer_token(
                &challenge,
                exchange_client,
                RealmCredential::for_mapping(mapping),
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                metrics::counter!(
                    METRIC_BEARER_TOKEN,
                    "format" => self.config.format_label.clone(),
                    "upstream" => upstream_label(mapping),
                    "result" => RESULT_FETCH_FAILED,
                )
                .increment(1);
                return Err(e);
            }
        };
        metrics::counter!(
            METRIC_BEARER_TOKEN,
            "format" => self.config.format_label.clone(),
            "upstream" => upstream_label(mapping),
            "result" => RESULT_EXCHANGE,
        )
        .increment(1);

        // Populate caches.
        let key = CacheKey {
            realm: challenge.realm.clone(),
            service: challenge.service.clone(),
            scope: challenge.scope.clone(),
            cred_identity: mapping.secret_ref.clone(),
        };
        self.bearer_cache.insert(key, cached.clone());
        self.challenge_memo
            .write()
            .await
            .insert(mapping.upstream_url.clone(), challenge);

        // Retry the original request once with the new bearer.
        let retry_auth = format!("Bearer {}", cached.token);
        let resp2 = self
            .send_request(
                &client,
                method,
                &request,
                extra_headers,
                Some(retry_auth.as_str()),
            )
            .await?;
        if resp2.status() == StatusCode::UNAUTHORIZED {
            // At-most-one challenge round invariant.
            return Err(classified_error(
                UpstreamErrorKind::Unauthorized,
                &format!("{kind_label} fetch returned 401 after re-exchange"),
            ));
        }
        Ok(resp2)
    }

    /// Send one request with the resolved client, method, headers and
    /// credential. The method is a parameter because the existence probe
    /// asks with `HEAD` and every content leg asks with `GET`; nothing else
    /// about the request differs, so nothing else is duplicated.
    ///
    /// It sends only an [`AdmittedRequest`], and records a plaintext one
    /// on the logical fetch it belongs to just before it leaves; the
    /// redirect policy judges and records each hop against the same fetch.
    async fn send_request(
        &self,
        client: &Client,
        method: Method,
        request: &AdmittedRequest<'_>,
        extra_headers: &[(&'static str, String)],
        authorization: Option<&str>,
    ) -> DomainResult<reqwest::Response> {
        let mut req = client.request(method, request.url);
        for (k, v) in extra_headers {
            req = req.header(*k, v);
        }
        if let Some(h) = authorization {
            req = req.header(AUTHORIZATION, h);
        }
        // Marked here, after the one gate this frame owns (the consent gate
        // that built `request`) and before `send()`. The guards still ahead
        // of the wire — the connector's DNS/SSRF check, a target scheme the
        // client cannot send — run inside `send()`, where this frame cannot
        // evaluate them first, so a request one of them refuses still
        // counts: the consent was exercised and the request left hort's own
        // gates. It is not unmarked on failure: `seen` is shared by every
        // request and hop of the fetch, so clearing it would erase another
        // request's legitimate mark. The redirect policy holds all of its
        // own legs and so marks a hop after the last of them.
        if request.plaintext {
            let _ = LOGICAL_FETCH.try_with(|fetch| fetch.seen.mark());
        }
        req.send().await.map_err(|e| map_reqwest_send_error(&e))
    }

    async fn do_fetch_blob(
        &self,
        mapping: &RepositoryUpstreamMapping,
        upstream_name: &str,
        digest: &str,
    ) -> DomainResult<BlobFetch> {
        let url = Self::build_url(
            &mapping.upstream_url,
            mapping.upstream_name_prefix.as_deref(),
            upstream_name,
            "blobs",
            digest,
        );
        tracing::debug!(
            upstream = %mapping.upstream_url,
            upstream_name = %upstream_name,
            digest = %digest,
            "fetching blob"
        );
        let resp = self
            .fetch_with_challenge(mapping, &url, "blob", &[])
            .await?;
        let declared_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        // OCI uses the max `Last-Modified` across config + layer blobs as
        // the image's publish-time hint. This adapter only sees one blob at
        // a time; the format crate does any aggregation. Best-effort:
        // absent / unparseable → None.
        let last_modified = parse_last_modified(
            resp.headers()
                .get(reqwest::header::LAST_MODIFIED)
                .and_then(|v| v.to_str().ok()),
        );
        // The two facts that stop being observable the moment the body
        // starts streaming. Read from the header rather than from
        // `Response::content_length()` so what travels is literally what
        // the upstream declared: a consumer comparing bytes-read against
        // it is asking "did the body end short of its own declaration?",
        // which a length reqwest derived would not answer.
        let status = resp.status().as_u16();
        let content_length = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let stream = resp
            .bytes_stream()
            .map_err(|e| std::io::Error::other(format!("upstream stream error: {e}")));
        let boxed: BlobStream = Box::pin(stream);
        Ok(BlobFetch {
            stream: boxed,
            declared_digest,
            last_modified,
            status,
            content_length,
        })
    }

    async fn do_fetch_artifact(
        &self,
        mapping: &RepositoryUpstreamMapping,
        path: &str,
    ) -> DomainResult<ArtifactFetch> {
        // Resolve the full request URL — composes onto mapping.upstream_url
        // for relative paths, or runs the mandatory SSRF check for
        // absolute URLs. SSRF is a production guarantee that must not
        // be bypassable; it lives in this resolver so the inner fetch
        // can stay testable in isolation.
        let url = self
            .resolve_artifact_url(&mapping.upstream_url, path)
            .await?;
        self.fetch_artifact_url(mapping, path, &url).await
    }

    /// Resolve `path` (relative or absolute) into an absolute URL,
    /// applying SSRF defence on the absolute-URL branch.
    async fn resolve_artifact_url(&self, upstream_base: &str, path: &str) -> DomainResult<String> {
        if is_absolute_url(path) {
            check_ssrf_safe(path).await?;
            Ok(path.to_string())
        } else {
            compose_url(upstream_base, path)
        }
    }

    /// Fetch a pre-resolved artifact URL. Separated from
    /// `do_fetch_artifact` so the success path can be exercised in
    /// tests against wiremock (which binds to loopback and would
    /// otherwise be refused by the SSRF guard); the SSRF guard has
    /// its own dedicated unit tests.
    async fn fetch_artifact_url(
        &self,
        mapping: &RepositoryUpstreamMapping,
        path_for_log: &str,
        url: &str,
    ) -> DomainResult<ArtifactFetch> {
        tracing::debug!(
            upstream = %mapping.upstream_url,
            path = %path_for_log,
            "fetching artifact"
        );
        let resp = self
            .fetch_with_challenge(mapping, url, "artifact", &[])
            .await?;
        // Cargo `.crate` tarballs are immutable on crates.io, so the
        // `Last-Modified` header ≈ upload time. The npm + PyPI
        // absolute-URL paths also surface a `Last-Modified` here; the
        // packument `time[<version>]` / `upload_time_iso_8601` fields take
        // precedence for those formats, so the value is captured but the
        // npm/pypi format crates ignore it. Best-effort: absent /
        // unparseable → None.
        let last_modified = parse_last_modified(
            resp.headers()
                .get(reqwest::header::LAST_MODIFIED)
                .and_then(|v| v.to_str().ok()),
        );
        let stream = resp
            .bytes_stream()
            .map_err(|e| std::io::Error::other(format!("upstream stream error: {e}")));
        Ok(ArtifactFetch {
            stream: Box::pin(stream),
            last_modified,
        })
    }

    /// Ask the upstream whether `path` is there, with a `HEAD` and
    /// nothing else — the implementation of
    /// [`UpstreamProxy::probe_artifact`].
    ///
    /// `HEAD` because the question is about existence: the upstream answers
    /// from the same resource a `GET` would serve, over one round trip, and
    /// sends no body. An upstream that does not implement `HEAD` answers
    /// `405`, which is an `Unknown` — the caller then does exactly what it
    /// would have done without asking.
    ///
    /// **Every failure is `Unknown`, and that is the whole safety
    /// argument.** A URL that will not compose, an SSRF refusal, a TLS
    /// material failure, a timeout, a transport error, a `401`, a `5xx` —
    /// none of them is the upstream saying "I do not have this", so none of
    /// them may be reported as `Absent`. The only `Absent` here comes from
    /// [`UpstreamExistence::from_http_status`] reading a `404` or a `410`
    /// off a response the upstream actually sent.
    ///
    /// The detail is logged here rather than returned, because this frame
    /// is the only one that has the URL and the status. The caller gets
    /// `Unknown`, runs the full pull anyway, and surfaces whatever real
    /// error that pull hits with its own detail attached.
    async fn do_probe_artifact(
        &self,
        mapping: &RepositoryUpstreamMapping,
        path: &str,
    ) -> ProbeOutcome {
        // Composed by the same resolver the body fetch uses, SSRF check
        // included, so a `Present` is about the resource
        // `do_fetch_artifact` would go on to pull.
        let url = match self.resolve_artifact_url(&mapping.upstream_url, path).await {
            Ok(url) => url,
            Err(e) => {
                tracing::debug!(
                    upstream = %mapping.upstream_url,
                    path = %path,
                    error = %e,
                    "upstream existence probe could not resolve a URL; existence unknown"
                );
                return ProbeOutcome {
                    existence: UpstreamExistence::Unknown,
                    classified: Err(e),
                };
            }
        };
        tracing::debug!(
            upstream = %mapping.upstream_url,
            path = %path,
            "probing artifact existence"
        );
        match self
            .send_with_challenge(mapping, Method::HEAD, &url, KIND_EXISTS, &[])
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                let existence = UpstreamExistence::from_http_status(status.as_u16());
                tracing::debug!(
                    upstream = %mapping.upstream_url,
                    path = %path,
                    status = %status,
                    existence = ?existence,
                    "upstream existence probe answered"
                );
                // The verdict is read off the raw status above; the metric
                // view is produced by the content legs' own
                // `classify_response`, so a probe's `result` label and its
                // TLS-handshake label read exactly as a GET's would.
                ProbeOutcome {
                    existence,
                    classified: classify_response(resp, KIND_EXISTS).map(|_| ()),
                }
            }
            Err(e) => {
                // Reached only when no response arrived at all (transport,
                // timeout, TLS, a refused realm exchange) — a status the
                // upstream *did* send travels as `Ok` above, which is why a
                // `404` can never land in this arm.
                tracing::debug!(
                    upstream = %mapping.upstream_url,
                    path = %path,
                    error = %e,
                    "upstream existence probe did not answer; existence unknown"
                );
                ProbeOutcome {
                    existence: UpstreamExistence::Unknown,
                    classified: Err(e),
                }
            }
        }
    }

    async fn do_fetch_metadata(
        &self,
        mapping: &RepositoryUpstreamMapping,
        path: &str,
        accept: &[String],
    ) -> DomainResult<MetadataFetchOutcome> {
        let url = compose_url(&mapping.upstream_url, path)?;
        tracing::debug!(
            upstream = %mapping.upstream_url,
            path = %path,
            accept_types = accept.len(),
            "fetching metadata"
        );
        let extras: Vec<(&'static str, String)> = if accept.is_empty() {
            Vec::new()
        } else {
            vec![("accept", accept.join(", "))]
        };
        let resp = self
            .fetch_with_challenge(mapping, &url, "metadata", &extras)
            .await?;
        // Surface `Last-Modified` on the metadata outcome (mirrors the
        // blob / artifact paths) so npm / PyPI / cargo consumers can
        // populate `upstream_published_at` when
        // `trust_upstream_publish_time` is set.
        let last_modified = parse_last_modified(
            resp.headers()
                .get(reqwest::header::LAST_MODIFIED)
                .and_then(|v| v.to_str().ok()),
        );
        // Stream the upstream body straight to a tempfile via
        // `write_streaming` (ADR 0026). The storage backstop
        // (`metadata_cache_max_bytes`, configurable, default 64 MiB)
        // lives inside the streaming write: on trip we delete the
        // partial file and return `DomainError::UpstreamBodyTooLarge
        // { fetch_class: Metadata, .. }` — `classify_error` reads the
        // typed variant and emits `result="metadata_too_large"`,
        // never the generic `body_too_large` sentinel + "upstream
        // unavailable" sanitisation fold that D2 closed.
        let cache_handle = write_streaming(
            resp.bytes_stream(),
            self.config.metadata_cache_max_bytes,
            FetchClass::Metadata,
            url,
        )
        .await?;
        let bytes_read = cache_handle.byte_length;
        Ok(MetadataFetchOutcome {
            cache_handle: Some(cache_handle),
            bytes_read,
            last_modified,
        })
    }

    async fn do_fetch_manifest(
        &self,
        mapping: &RepositoryUpstreamMapping,
        upstream_name: &str,
        reference: &str,
        accept: &[String],
    ) -> DomainResult<ManifestFetchOutcome> {
        let url = Self::build_url(
            &mapping.upstream_url,
            mapping.upstream_name_prefix.as_deref(),
            upstream_name,
            "manifests",
            reference,
        );
        tracing::debug!(
            upstream = %mapping.upstream_url,
            upstream_name = %upstream_name,
            reference = %reference,
            accept_types = accept.len(),
            "fetching manifest"
        );
        // Always advertise the full canonical manifest media-type set to the
        // upstream — NOT the (possibly narrower) client `Accept`. A
        // pull-through cache must fetch the canonical manifest it will STORE
        // and re-serve, not a per-client projection: a strict-content-
        // negotiation registry (Artifact Registry, which backs
        // registry.k8s.io) returns 404 — not the manifest — when the `Accept`
        // omits the manifest's actual media type (e.g. a Docker manifest-list
        // tag fetched with an OCI-only `Accept`). Serve-time `accept_matches`
        // still 406s a client that genuinely can't accept the stored type,
        // and the cached representation is now Accept-independent (closes the
        // dedup-key residual where a narrow leader `Accept` could pin a
        // multi-arch tag to a single-platform manifest). Any extra
        // client-requested types are unioned in after the canonical set for
        // forward-compatibility. (Was: forward the client `Accept` verbatim.)
        const CANONICAL_MANIFEST_ACCEPT: [&str; 4] = [
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        ];
        let mut accept_types: Vec<&str> = CANONICAL_MANIFEST_ACCEPT.to_vec();
        for t in accept {
            let t = t.trim();
            if !t.is_empty() && !accept_types.iter().any(|c| c.eq_ignore_ascii_case(t)) {
                accept_types.push(t);
            }
        }
        let accept_header = accept_types.join(", ");
        let extras = [("accept", accept_header)];
        let resp = self
            .fetch_with_challenge(mapping, &url, "manifest", &extras)
            .await?;
        let media_type = Some(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string(),
        );
        let declared_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        // Surface `Last-Modified` on the manifest envelope too. Without
        // this, under the `trust_upstream_publish_time = true` opt-in,
        // layer/config blobs would release on their upstream age while
        // the manifest stayed anchored on `ingested_at` and 503'd the
        // pull. Best-effort: absent / unparseable → None (matches the
        // blob / artifact paths above).
        let last_modified = parse_last_modified(
            resp.headers()
                .get(reqwest::header::LAST_MODIFIED)
                .and_then(|v| v.to_str().ok()),
        );
        // OCI-symmetric streaming write (ADR 0026). Storage backstop is
        // `manifest_cache_max_bytes` (default 16 MiB). On trip,
        // `DomainError::UpstreamBodyTooLarge { fetch_class: Manifest,
        // .. }` flows through `classify_error` and emits
        // `result="manifest_too_large"`.
        let cache_handle = write_streaming(
            resp.bytes_stream(),
            self.config.manifest_cache_max_bytes,
            FetchClass::Manifest,
            url,
        )
        .await?;
        let bytes_read = cache_handle.byte_length;
        Ok(ManifestFetchOutcome {
            cache_handle: Some(cache_handle),
            bytes_read,
            media_type,
            declared_digest,
            last_modified,
        })
    }

    /// Fetch the OCI referrers of `digest` on `upstream_name` (ADR 0027).
    ///
    /// 1. `GET /v2/<name>/referrers/<digest>` (Referrers API). On 200
    ///    the body is an OCI image index; its `manifests[]` become the
    ///    returned [`ReferrerDescriptor`]s.
    /// 2. On 404 (Referrers API unsupported / no referrers — Docker Hub
    ///    legacy) fall back to the cosign tag scheme
    ///    `GET /v2/<name>/manifests/sha256-<hex>.sig` (the `sha256:`
    ///    separator in the subject digest replaced with `sha256-`,
    ///    `.sig` appended). On 200 a single descriptor is synthesised
    ///    from the `.sig` manifest's `Content-Type` /
    ///    `Docker-Content-Digest`; on 404 the result is `Ok(Vec::new())`.
    /// 3. Any other status (401/403/429/5xx/…) surfaces verbatim as the
    ///    classified [`UpstreamErrorKind`] — a server failure must NOT
    ///    be swallowed as "no referrers".
    ///
    /// The referrers index + the `.sig` manifest are spec-bounded
    /// small; the body is read bounded by `manifest_cache_max_bytes`
    /// (the same backstop the manifest path uses) and parsed in memory.
    async fn do_fetch_referrers(
        &self,
        mapping: &RepositoryUpstreamMapping,
        upstream_name: &str,
        digest: &str,
    ) -> DomainResult<Vec<ReferrerDescriptor>> {
        let referrers_url = Self::build_url(
            &mapping.upstream_url,
            mapping.upstream_name_prefix.as_deref(),
            upstream_name,
            "referrers",
            digest,
        );
        tracing::debug!(
            upstream = %mapping.upstream_url,
            upstream_name = %upstream_name,
            digest = %digest,
            "fetching referrers (OCI Referrers API)"
        );
        // OCI image index is small JSON; request it explicitly.
        let extras = [(
            "accept",
            "application/vnd.oci.image.index.v1+json".to_string(),
        )];
        match self
            .fetch_with_challenge(mapping, &referrers_url, "referrers", &extras)
            .await
        {
            Ok(resp) => {
                let body = read_body_bounded(resp, self.config.manifest_cache_max_bytes).await?;
                let index: ReferrersIndexBody = serde_json::from_slice(&body).map_err(|e| {
                    classified_error(
                        UpstreamErrorKind::ParseError,
                        &format!("malformed referrers index: {e}"),
                    )
                })?;
                Ok(index
                    .manifests
                    .into_iter()
                    .map(|d| ReferrerDescriptor {
                        digest: d.digest,
                        media_type: d.media_type,
                        artifact_type: d.artifact_type,
                    })
                    .collect())
            }
            // Referrers API unsupported / no index → cosign tag scheme.
            Err(e) if classify_error(&e) == Some(UpstreamErrorKind::NotFound) => {
                self.fetch_referrers_via_tag_scheme(mapping, upstream_name, digest)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    /// Cosign `.sig` tag-scheme fallback. Derives the tag by replacing
    /// the subject digest's `sha256:` separator with `sha256-` and
    /// appending `.sig`, fetches that manifest, and synthesises a single
    /// [`ReferrerDescriptor`] from the response. A 404 means the image
    /// is genuinely unsigned upstream → `Ok(Vec::new())`.
    async fn fetch_referrers_via_tag_scheme(
        &self,
        mapping: &RepositoryUpstreamMapping,
        upstream_name: &str,
        digest: &str,
    ) -> DomainResult<Vec<ReferrerDescriptor>> {
        // `sha256:<hex>` → `sha256-<hex>.sig`. Only the first `:` is the
        // algorithm separator; `replacen` keeps a hex body intact.
        let sig_tag = format!("{}.sig", digest.replacen(':', "-", 1));
        let sig_url = Self::build_url(
            &mapping.upstream_url,
            mapping.upstream_name_prefix.as_deref(),
            upstream_name,
            "manifests",
            &sig_tag,
        );
        tracing::debug!(
            upstream = %mapping.upstream_url,
            upstream_name = %upstream_name,
            sig_tag = %sig_tag,
            "Referrers API absent; trying cosign .sig tag scheme"
        );
        let accept = [(
            "accept",
            "application/vnd.oci.image.manifest.v1+json".to_string(),
        )];
        match self
            .fetch_with_challenge(mapping, &sig_url, "referrers", &accept)
            .await
        {
            Ok(resp) => {
                // The descriptor's digest is the upstream-declared
                // `Docker-Content-Digest`; fall back to the `.sig` tag
                // when the header is absent (the caller resolves it via
                // `fetch_manifest` either way).
                let media_type = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                    .to_string();
                let descriptor_digest = resp
                    .headers()
                    .get("docker-content-digest")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
                    .unwrap_or(sig_tag);
                Ok(vec![ReferrerDescriptor {
                    digest: descriptor_digest,
                    media_type,
                    // The cosign sig artifact type the verifier filters on.
                    artifact_type: Some(SIGSTORE_BUNDLE_MEDIA_TYPE.to_string()),
                }])
            }
            // No `.sig` tag upstream → genuinely unsigned, not an error.
            Err(e) if classify_error(&e) == Some(UpstreamErrorKind::NotFound) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

/// Read a bounded response body into memory. Referrers indexes and
/// cosign `.sig` manifests are spec-bounded small JSON; this buffers
/// up to `max_bytes` and trips [`UpstreamErrorKind::ManifestTooLarge`]
/// past the cap (rather than streaming to a tempfile — the body is
/// parsed immediately, not handed to a per-format projector). Chunked
/// read so a hostile upstream cannot force an unbounded allocation by
/// withholding `Content-Length`.
async fn read_body_bounded(resp: reqwest::Response, max_bytes: u64) -> DomainResult<Vec<u8>> {
    use futures::StreamExt;
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|e| classified_error(UpstreamErrorKind::NetworkError, &e.to_string()))?;
        if buf.len() as u64 + chunk.len() as u64 > max_bytes {
            return Err(classified_error(
                UpstreamErrorKind::ManifestTooLarge,
                "referrers body exceeded the configured cache cap",
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Stream an upstream body to a tempfile, applying the configurable
/// storage backstop (ADR 0026). Returns a [`CachedBodyHandle`] whose
/// `path` points at the committed file on success; on backstop trip,
/// deletes the partial write and returns the typed
/// [`DomainError::UpstreamBodyTooLarge`] variant. Errors during read
/// (network) or write (filesystem) propagate after a best-effort
/// cleanup of the partial file.
///
/// **Why a tempfile in `std::env::temp_dir()` not a real cache.** The
/// cache layer (TTL eviction, lookup keying) lives in the format
/// crates' existing `fetch_raw_with_cache` — the adapter's
/// responsibility is only to materialise the body so the consumer's
/// per-format projector can open it and read straight from the path.
///
/// **No buffer in memory.** This writes each chunk to disk as it
/// arrives — memory is bounded by the `bytes_stream` chunk size
/// (~64 KB), not the body size, even for large packument fixtures.
async fn write_streaming<S>(
    bytes_stream: S,
    max_bytes: u64,
    fetch_class: FetchClass,
    key: String,
) -> DomainResult<hort_domain::ports::upstream_proxy::CachedBodyHandle>
where
    S: futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin + Send,
{
    let path = std::env::temp_dir().join(format!(
        "hort-upstream-{}-{}.bin",
        match fetch_class {
            FetchClass::Metadata => "meta",
            FetchClass::Manifest => "mfst",
        },
        Uuid::new_v4()
    ));
    let result = stream_to_file(&path, bytes_stream, max_bytes, fetch_class).await;
    match result {
        Ok((byte_length, body_digest)) => {
            Ok(hort_domain::ports::upstream_proxy::CachedBodyHandle {
                key,
                path,
                fetched_at: Utc::now(),
                byte_length,
                body_digest,
            })
        }
        Err(e) => {
            // Best-effort cleanup of the partial write. Failures here
            // are swallowed — the storage backstop trip / network error
            // is the operator's actionable signal; an orphan tempfile is
            // not.
            let _ = tokio::fs::remove_file(&path).await;
            Err(e)
        }
    }
}

async fn stream_to_file<S>(
    path: &std::path::Path,
    mut bytes_stream: S,
    max_bytes: u64,
    fetch_class: FetchClass,
) -> DomainResult<(u64, hort_domain::types::ContentHash)>
where
    S: futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin,
{
    use futures::StreamExt;
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    // Tempfile mode 0600 (security invariant): create owner-rw only,
    // not the world-readable default `tokio::fs::File::create` yields.
    // The body is authenticated-upstream metadata/manifest content; on a
    // shared host a 0644 tempfile in `temp_dir()` leaks it to any local
    // user. Mode is set atomically with creation via
    // `tokio::fs::OpenOptions::mode` (an inherent method — no
    // `std::os::unix::fs::OpenOptionsExt` import, no `unsafe`). On
    // non-Unix the mode is silently ignored.
    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        open_opts.mode(0o600);
    }
    let mut file = open_opts
        .open(path)
        .await
        .map_err(|e| DomainError::Invariant(format!("create upstream temp file: {e}")))?;
    let mut bytes_read: u64 = 0;
    let mut hasher = Sha256::new();
    while let Some(chunk_res) = bytes_stream.next().await {
        let chunk = chunk_res
            .map_err(|e| classified_error(UpstreamErrorKind::NetworkError, &e.to_string()))?;
        bytes_read += chunk.len() as u64;
        if bytes_read > max_bytes {
            // Storage backstop trip — honest classification (D2 close).
            tracing::warn!(
                fetch_class = ?fetch_class,
                bytes_read,
                cap = max_bytes,
                "upstream body exceeded the configured cache cap; rolling back partial write",
            );
            return Err(DomainError::UpstreamBodyTooLarge {
                fetch_class,
                bytes_read,
                cap: max_bytes,
            });
        }
        file.write_all(&chunk)
            .await
            .map_err(|e| DomainError::Invariant(format!("write upstream temp file: {e}")))?;
        hasher.update(&chunk);
    }
    file.flush()
        .await
        .map_err(|e| DomainError::Invariant(format!("flush upstream temp file: {e}")))?;
    let digest = hex::encode(hasher.finalize()).parse()?;
    Ok((bytes_read, digest))
}

/// Classify a response by status: success → pass through; non-2xx
/// → classified-error wrap with the configured kind label.
fn classify_response(
    resp: reqwest::Response,
    kind_label: &'static str,
) -> DomainResult<reqwest::Response> {
    if resp.status().is_success() {
        Ok(resp)
    } else {
        Err(classified_error(
            map_reqwest_status(resp.status()),
            &format!("{kind_label} fetch returned {}", resp.status()),
        ))
    }
}

impl UpstreamProxy for HttpUpstreamProxy {
    fn fetch_blob(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        digest: String,
    ) -> BoxFuture<'_, DomainResult<BlobFetch>> {
        Box::pin(async move {
            let upstream = upstream_label(&mapping);
            let started = Instant::now();
            // The per-mapping TLS client (ADR 0010) is resolved further
            // down, in `fetch_with_challenge`, where the request URL
            // exists: whether the mapping's own TLS posture may carry a
            // request depends on where that request goes, and an entry
            // point has no URL yet. A client-build failure therefore
            // arrives here as an ordinary `Err` in `result` and is
            // classified by the same two emissions below — it carries
            // an `upstream:<kind>:` sentinel from `tls_config`, so the
            // label is the TLS one either way.
            //
            // The fetch path emits a single
            // `hort_upstream_tls_handshake_total` row per call,
            // classified from the eventual outcome.
            let result = observe_logical_fetch(
                &self.config.format_label,
                &mapping,
                self.do_fetch_blob(&mapping, &upstream_name, &digest),
            )
            .await;
            let elapsed = started.elapsed();
            emit_tls_handshake_metric_for_result(&result);
            let label = match &result {
                Ok(_) => UpstreamErrorKind::Success.as_str(),
                Err(e) => classify_error(e)
                    .map(|k| k.as_str())
                    .unwrap_or(UpstreamErrorKind::ParseError.as_str()),
            };
            emit_metrics(
                &self.config.format_label,
                &upstream,
                KIND_BLOB,
                elapsed,
                label,
            );
            result
        })
    }

    fn fetch_manifest(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        reference: String,
        accept: Vec<String>,
    ) -> BoxFuture<'_, DomainResult<ManifestFetchOutcome>> {
        Box::pin(async move {
            let upstream = upstream_label(&mapping);
            let started = Instant::now();
            let result = observe_logical_fetch(
                &self.config.format_label,
                &mapping,
                self.do_fetch_manifest(&mapping, &upstream_name, &reference, &accept),
            )
            .await;
            let elapsed = started.elapsed();
            emit_tls_handshake_metric_for_result(&result);
            let label = match &result {
                Ok(_) => UpstreamErrorKind::Success.as_str(),
                Err(e) => classify_error(e)
                    .map(|k| k.as_str())
                    .unwrap_or(UpstreamErrorKind::ParseError.as_str()),
            };
            emit_metrics(
                &self.config.format_label,
                &upstream,
                KIND_MANIFEST,
                elapsed,
                label,
            );
            result
        })
    }

    fn fetch_artifact(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
    ) -> BoxFuture<'_, DomainResult<ArtifactFetch>> {
        Box::pin(async move {
            let upstream = upstream_label(&mapping);
            let started = Instant::now();
            let result = observe_logical_fetch(
                &self.config.format_label,
                &mapping,
                self.do_fetch_artifact(&mapping, &path),
            )
            .await;
            let elapsed = started.elapsed();
            emit_tls_handshake_metric_for_result(&result);
            let label = match &result {
                Ok(_) => UpstreamErrorKind::Success.as_str(),
                Err(e) => classify_error(e)
                    .map(|k| k.as_str())
                    .unwrap_or(UpstreamErrorKind::ParseError.as_str()),
            };
            emit_metrics(
                &self.config.format_label,
                &upstream,
                KIND_ARTIFACT,
                elapsed,
                label,
            );
            result
        })
    }

    fn fetch_metadata(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
        accept: Vec<String>,
    ) -> BoxFuture<'_, DomainResult<MetadataFetchOutcome>> {
        Box::pin(async move {
            let upstream = upstream_label(&mapping);
            let started = Instant::now();
            let result = observe_logical_fetch(
                &self.config.format_label,
                &mapping,
                self.do_fetch_metadata(&mapping, &path, &accept),
            )
            .await;
            let elapsed = started.elapsed();
            emit_tls_handshake_metric_for_result(&result);
            let label = match &result {
                Ok(_) => UpstreamErrorKind::Success.as_str(),
                Err(e) => classify_error(e)
                    .map(|k| k.as_str())
                    .unwrap_or(UpstreamErrorKind::ParseError.as_str()),
            };
            emit_metrics(
                &self.config.format_label,
                &upstream,
                KIND_METADATA,
                elapsed,
                label,
            );
            result
        })
    }

    fn fetch_referrers(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        digest: String,
    ) -> BoxFuture<'_, DomainResult<Vec<ReferrerDescriptor>>> {
        Box::pin(async move {
            let upstream = upstream_label(&mapping);
            let started = Instant::now();
            let result = observe_logical_fetch(
                &self.config.format_label,
                &mapping,
                self.do_fetch_referrers(&mapping, &upstream_name, &digest),
            )
            .await;
            let elapsed = started.elapsed();
            emit_tls_handshake_metric_for_result(&result);
            let label = match &result {
                Ok(_) => UpstreamErrorKind::Success.as_str(),
                Err(e) => classify_error(e)
                    .map(|k| k.as_str())
                    .unwrap_or(UpstreamErrorKind::ParseError.as_str()),
            };
            emit_metrics(
                &self.config.format_label,
                &upstream,
                KIND_REFERRERS,
                elapsed,
                label,
            );
            result
        })
    }

    fn probe_artifact(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
    ) -> BoxFuture<'_, UpstreamExistence> {
        Box::pin(async move {
            let upstream = upstream_label(&mapping);
            let started = Instant::now();
            let outcome = observe_logical_fetch(
                &self.config.format_label,
                &mapping,
                self.do_probe_artifact(&mapping, &path),
            )
            .await;
            let elapsed = started.elapsed();
            // Classified from the probe's `DomainResult` view, not from the
            // existence verdict: an `Absent` is a `not_found` and a `405`
            // is an `upstream_4xx`, the same labels the GET legs emit for
            // the same statuses. No new `result` values — only the new
            // `kind`, `exists`.
            emit_tls_handshake_metric_for_result(&outcome.classified);
            let label = match &outcome.classified {
                Ok(_) => UpstreamErrorKind::Success.as_str(),
                Err(e) => classify_error(e)
                    .map(|k| k.as_str())
                    .unwrap_or(UpstreamErrorKind::ParseError.as_str()),
            };
            emit_metrics(
                &self.config.format_label,
                &upstream,
                KIND_EXISTS,
                elapsed,
                label,
            );
            outcome.existence
        })
    }
}

/// Emit `hort_upstream_tls_handshake_total` on the fetch-error path
/// (ADR 0010). Walks the supplied [`DomainError`]'s classification (via
/// [`classify_error`]) and maps to a [`UpstreamTlsHandshakeResult`] when
/// the kind is one of the four transport-layer arms; for any other
/// classification the helper is a no-op (the fetch metric already covers
/// application-layer outcomes).
///
/// The `repository` label is always [`metric_values::REPOSITORY_ALL`]
/// at this layer: the upstream proxy operates on `RepositoryUpstreamMapping`
/// values that carry only the repository's UUID, not its key, and the
/// architect-skill cardinality rule forbids emitting the UUID. The
/// `_all` sentinel is the documented collapse-target the
/// `METRICS_INCLUDE_REPOSITORY_LABEL=false` toggle produces; the proxy
/// inherits it without a separate switch.
fn emit_tls_handshake_metric(err: &DomainError) {
    let Some(kind) = classify_error(err) else {
        return;
    };
    let result = match kind {
        UpstreamErrorKind::PinMismatch => UpstreamTlsHandshakeResult::PinMismatch,
        UpstreamErrorKind::CaUnknown => UpstreamTlsHandshakeResult::CaUnknown,
        UpstreamErrorKind::Unauthorized => {
            // Server-demands-cert-but-we-have-none surfaces as
            // Unauthorized at fetch level. Map it to `mtls_required`
            // on the TLS metric so the operator can distinguish
            // "auth failed" from "TLS posture missing".
            // Note: this conflates 401-after-handshake with mTLS-required.
            // Operators wanting precise discrimination read the
            // accompanying tracing line at the application layer.
            UpstreamTlsHandshakeResult::MtlsRequired
        }
        UpstreamErrorKind::NetworkError | UpstreamErrorKind::Timeout => {
            UpstreamTlsHandshakeResult::NetworkError
        }
        // Other variants — 4xx, 5xx, parse errors, body-too-large,
        // checksum-mismatch — are application-layer; do not emit.
        _ => return,
    };
    emit_upstream_tls_handshake(metric_values::REPOSITORY_ALL, result);
}

/// Emit the TLS handshake metric for a fetch result. On `Ok(_)` we fire
/// `success` (the handshake completed and produced a usable response).
/// On `Err(_)` we delegate to [`emit_tls_handshake_metric`].
fn emit_tls_handshake_metric_for_result<T>(result: &DomainResult<T>) {
    match result {
        Ok(_) => emit_upstream_tls_handshake(
            metric_values::REPOSITORY_ALL,
            UpstreamTlsHandshakeResult::Success,
        ),
        Err(e) => emit_tls_handshake_metric(e),
    }
}

/// Walk a `reqwest::Error` chain looking for rustls-level signals so
/// `map_reqwest_send_error`'s caller can emit the right TLS-handshake
/// metric label and the right [`UpstreamErrorKind`]. Returns `None` if
/// no rustls error is present in the chain — caller falls back to the
/// existing timeout / network-error classification.
///
/// The walker is deliberately string-based: `rustls::Error` is not
/// guaranteed to be in the source chain in any specific position
/// (reqwest wraps in `hyper`, then `hyper-rustls`, then `rustls`), so
/// we walk every level looking for the discriminating substrings.
/// The match strings below are stable across `rustls` 0.23.x.
pub(crate) fn classify_tls_handshake_error(err: &reqwest::Error) -> Option<UpstreamErrorKind> {
    let mut source: Option<&dyn std::error::Error> = Some(err);
    while let Some(s) = source {
        let s_msg = s.to_string();
        // Pin sentinel (custom verifier).
        if s_msg.contains(PIN_MISMATCH_SENTINEL) {
            return Some(UpstreamErrorKind::PinMismatch);
        }
        // CA-trust failure: rustls' standard message for "no trust
        // anchor matches", surfaced through `Error::InvalidCertificate(
        // CertificateError::UnknownIssuer)`. Display shape: "invalid
        // peer certificate: UnknownIssuer".
        if s_msg.contains("UnknownIssuer") {
            return Some(UpstreamErrorKind::CaUnknown);
        }
        source = s.source();
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::Utc;
    use futures::StreamExt;
    use hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE;
    use hort_domain::ports::upstream_proxy::ReferrerDescriptor;
    use uuid::Uuid;
    use wiremock::matchers::{header, header_regex, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A mapping as the constructor would admit it: a plaintext
    /// `upstream_url` carries the opt-in, an https one does not. The
    /// wiremock harness is plaintext, so most tests here send their
    /// requests under the opt-in; a test about refusal builds its
    /// mapping with [`mapping_with_insecure`] instead.
    fn mapping(url: &str, path_prefix: &str, auth: UpstreamAuth) -> RepositoryUpstreamMapping {
        mapping_with_insecure(url, path_prefix, auth, url.starts_with("http://"))
    }

    /// An https mapping that also carries the plaintext opt-in. The
    /// wiremock hosts are plaintext, so a test about a *different* refusal
    /// — SSRF, routability, origin binding — or about where an absolute
    /// URL is fetched from needs the transport consent granted: without it
    /// the consent gate refuses first, with the same `parse_error`
    /// classification, and the test passes or fails for the wrong reason.
    fn https_mapping_consenting_to_plaintext(url: &str) -> RepositoryUpstreamMapping {
        mapping_with_insecure(url, "", UpstreamAuth::Anonymous, true)
    }

    /// Test helpers that recover the body bytes from a fetch outcome by
    /// reading the cached tempfile and deleting it.
    /// Test-only because production consumers use
    /// `hort_app::project::metadata_body_bytes` / `manifest_body_bytes`
    /// — but the adapter crate can't depend on `hort-app` (would invert
    /// the dep graph), so the equivalent lives inline here.
    fn body_of_metadata(outcome: &MetadataFetchOutcome) -> Vec<u8> {
        let handle = outcome
            .cache_handle
            .as_ref()
            .expect("test fixture must carry a cache_handle");
        let bytes = std::fs::read(&handle.path).expect("read cached body");
        let _ = std::fs::remove_file(&handle.path);
        bytes
    }

    fn body_of_manifest(outcome: &ManifestFetchOutcome) -> Vec<u8> {
        let handle = outcome
            .cache_handle
            .as_ref()
            .expect("test fixture must carry a cache_handle");
        let bytes = std::fs::read(&handle.path).expect("read cached body");
        let _ = std::fs::remove_file(&handle.path);
        bytes
    }

    fn mapping_with_insecure(
        url: &str,
        path_prefix: &str,
        auth: UpstreamAuth,
        insecure_upstream_url: bool,
    ) -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path_prefix: path_prefix.into(),
            upstream_url: url.to_string(),
            upstream_name_prefix: None,
            upstream_auth: auth,
            secret_ref: None,
            managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Test stub: a `SecretPort` that always returns
    /// `Err(DomainError::Invariant(...))`. Used by tests that exercise
    /// anonymous-only flows (where the port is wired but never
    /// reached) and by tests that explicitly assert the secret-resolution
    /// failure path. Replaces the deleted `with_no_secrets` helper.
    struct AnonymousFallbackPort;
    impl SecretPort for AnonymousFallbackPort {
        fn resolve<'a>(
            &'a self,
            _reference: &'a SecretRef,
        ) -> BoxFuture<'a, DomainResult<SecretValue>> {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "anonymous-fallback test port".into(),
                ))
            })
        }
    }

    fn proxy_for(server: &MockServer) -> HttpUpstreamProxy {
        proxy_for_format(server, "oci")
    }

    /// A proxy for a test that must not reach any server.
    fn proxy_for_format_without_server(format_label: &str) -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new(format_label)
        };
        HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap()
    }

    /// `proxy_for` with an explicit `format_label` — the per-format
    /// server read path builds one instance per served format, so the
    /// metric-label tests need to construct instances that are not
    /// `"oci"`.
    fn proxy_for_format(server: &MockServer, format_label: &str) -> HttpUpstreamProxy {
        // The connect-time SSRF guard was removed; reqwest's default DNS
        // resolver connects to wiremock's loopback bind address without
        // further wiring. The `server` argument is retained for signature
        // stability across the many callers below.
        let _ = server;
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new(format_label)
        };
        HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap()
    }

    // Test caps. The per-instance configurable caps default to 64 MiB /
    // 16 MiB in production. Tests use smaller values so synthetic bodies
    // stay fast to allocate; the storage-backstop logic and the typed
    // error variant are size-independent.
    const TEST_METADATA_CAP: u64 = 1024 * 1024; // 1 MiB
    const TEST_MANIFEST_CAP: u64 = 256 * 1024; // 256 KiB

    fn proxy_for_with_caps(metadata_cap: u64, manifest_cap: u64) -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(5),
            metadata_cache_max_bytes: metadata_cap,
            manifest_cache_max_bytes: manifest_cap,
            ..HttpUpstreamProxyConfig::new("oci")
        };
        HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap()
    }

    /// Happy path: anonymous fetch_blob → 200 → stream yields the
    /// configured bytes, declared digest header round-trips.
    ///
    /// The status and the declared `Content-Length` round-trip here too,
    /// and they are asserted rather than assumed: they stop being
    /// observable the moment the body starts streaming, so a consumer
    /// comparing bytes-read against the length the upstream promised can
    /// only do it with what this envelope carried out.
    #[tokio::test]
    async fn fetch_blob_anonymous_streams_body_and_returns_declared_digest() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/blobs/sha256:abc"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("docker-content-digest", "sha256:abc")
                    .set_body_bytes(b"hello-blob".as_slice()),
            )
            .mount(&server)
            .await;

        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let BlobFetch {
            mut stream,
            declared_digest: declared,
            status,
            content_length,
            ..
        } = proxy
            .fetch_blob(m, "library/nginx".into(), "sha256:abc".into())
            .await
            .expect("fetch_blob");

        assert_eq!(declared.as_deref(), Some("sha256:abc"));
        assert_eq!(status, 200);
        assert_eq!(content_length, Some(b"hello-blob".len() as u64));
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"hello-blob");
    }

    // ---- Upstream User-Agent (global; HORT_UPSTREAM_USER_AGENT) ----

    #[test]
    fn resolve_user_agent_falls_back_to_default() {
        assert_eq!(resolve_user_agent(None), DEFAULT_UPSTREAM_USER_AGENT);
        assert_eq!(
            resolve_user_agent(Some(String::new())),
            DEFAULT_UPSTREAM_USER_AGENT
        );
        assert_eq!(
            resolve_user_agent(Some("   ".into())),
            DEFAULT_UPSTREAM_USER_AGENT
        );
    }

    #[test]
    fn resolve_user_agent_honours_and_trims_override() {
        assert_eq!(
            resolve_user_agent(Some("acme-proxy/2.0".into())),
            "acme-proxy/2.0"
        );
        assert_eq!(
            resolve_user_agent(Some("  acme-proxy/2.0  ".into())),
            "acme-proxy/2.0"
        );
    }

    #[test]
    fn resolve_user_agent_rejects_control_char_override_falls_back_to_default() {
        // A non-empty override containing a control char is not a valid HTTP
        // header value: `Client::builder().user_agent(..).build()` would fail
        // and crash boot. The resolver falls back to the default instead.
        // These are exactly the bytes `HeaderValue::from_str` (= what
        // reqwest applies) rejects: C0 controls except HTAB, plus DEL.
        // Interior newline — the CRLF header-injection vector (a trailing
        // newline would just be trimmed; an interior one survives trim):
        assert_eq!(
            resolve_user_agent(Some("hort/1.0\nX-Injected: 1".into())),
            DEFAULT_UPSTREAM_USER_AGENT
        );
        // Interior carriage return:
        assert_eq!(
            resolve_user_agent(Some("hort/1.0\rmalicious".into())),
            DEFAULT_UPSTREAM_USER_AGENT
        );
        // Embedded NUL (not whitespace — survives trim):
        assert_eq!(
            resolve_user_agent(Some("hort/1.0\u{0}".into())),
            DEFAULT_UPSTREAM_USER_AGENT
        );
    }

    #[test]
    fn resolve_user_agent_trims_trailing_control_whitespace() {
        // A *trailing* newline (the accidental copy-paste / YAML-scalar
        // case) is whitespace: it is trimmed, leaving a valid value — no
        // fallback needed, the operator's UA still applies.
        assert_eq!(resolve_user_agent(Some("acme/1.0\n".into())), "acme/1.0");
        assert_eq!(resolve_user_agent(Some("acme/1.0\r\n".into())), "acme/1.0");
    }

    #[test]
    fn resolve_user_agent_rejects_non_ascii_override_falls_back_and_reports() {
        // `HeaderValue::from_str` (and therefore reqwest) REFUSES every
        // non-ASCII character, so a non-ASCII override — e.g. an accented
        // operator contact name — is not a valid header value. reqwest
        // would refuse to send it, so the resolver falls back to the
        // default rather than crashing boot, and reports the fallback so
        // `user_agent_from_env` can `warn!`: an operator whose umlaut was
        // dropped learns it from the log instead of from upstream traffic.
        assert_eq!(
            resolve_user_agent(Some("hort/1.0 (Müller GmbH)".into())),
            DEFAULT_UPSTREAM_USER_AGENT
        );
        let (ua, rejected) = resolve_user_agent_reporting(Some("hort/1.0 (Müller GmbH)"));
        assert_eq!(ua, DEFAULT_UPSTREAM_USER_AGENT);
        assert!(rejected, "a dropped non-ASCII override must be reported");
    }

    /// The charset rule itself, stated as the set rather than as examples:
    /// `is_valid_user_agent_header` admits HTAB plus visible ASCII
    /// `0x20..=0x7e` and nothing else. The predicate delegates to reqwest,
    /// so the set moves whenever upstream moves it — and several operator-
    /// facing sites describe the set in prose while the chart's
    /// `values.schema.json` `userAgent` pattern re-implements it as a
    /// character class. An upstream re-tightening must therefore fail
    /// *here*, at the statement of the set that those sites owe their
    /// wording to, rather than in whichever example tests happen to
    /// straddle the new boundary.
    #[test]
    fn user_agent_header_predicate_admits_exactly_htab_and_visible_ascii() {
        // Exhaustive over ASCII: membership in {0x09} ∪ [0x20, 0x7e] is the
        // whole rule, so every boundary (0x00, 0x08, 0x09, 0x0a, 0x1f,
        // 0x20, 0x21, 0x7e, 0x7f) is covered by construction.
        for byte in 0x00u8..=0x7f {
            let c = char::from(byte);
            let admitted = byte == 0x09 || (0x20..=0x7e).contains(&byte);
            assert_eq!(
                is_valid_user_agent_header(&c.to_string()),
                admitted,
                "ASCII {byte:#04x} should be {}",
                if admitted { "admitted" } else { "refused" }
            );
        }

        // Above ASCII nothing is admitted. Spelled as characters, because
        // that is what the predicate refuses: `from_str` is ASCII-only, and
        // the UTF-8 bytes of these same characters (0x80..=0xff) are still
        // accepted by `HeaderValue::from_bytes` — so "obs-text is rejected"
        // is not the rule, "non-ASCII is rejected" is.
        for c in ['\u{80}', '\u{ff}', 'ü', '€', '\u{a0}', '\u{10ffff}'] {
            assert!(
                !is_valid_user_agent_header(&c.to_string()),
                "non-ASCII {:?} (U+{:04X}) must be refused",
                c,
                c as u32
            );
        }

        // And the rule composes per character, which is what lets the
        // chart express it as a character class at all: a string drawn
        // only from the admitted set is admitted, and one carrying a
        // single refused character anywhere is refused.
        assert!(is_valid_user_agent_header(
            "acme-proxy/2.0 (ops@example.com)"
        ));
        assert!(is_valid_user_agent_header("acme\tproxy/2.0"));
        assert!(!is_valid_user_agent_header("hort/1.0 (Müller GmbH)"));
    }

    #[test]
    fn resolve_user_agent_reporting_flags_only_non_empty_invalid_overrides() {
        // (resolved, rejected): empty / whitespace / None / valid → not a
        // rejection; non-empty-but-header-invalid → rejected so the caller
        // can warn.
        assert!(!resolve_user_agent_reporting(None).1);
        assert!(!resolve_user_agent_reporting(Some("")).1);
        assert!(!resolve_user_agent_reporting(Some("   ")).1);
        assert!(!resolve_user_agent_reporting(Some("acme/1.0")).1);
        let (ua, rejected) = resolve_user_agent_reporting(Some("bad\nua"));
        assert!(rejected);
        assert_eq!(ua, DEFAULT_UPSTREAM_USER_AGENT);
    }

    #[test]
    fn validate_user_agent_override_offline_contract() {
        // The validate-config offline lint: empty / valid pass; a non-empty
        // value with an interior control char OR a non-ASCII character
        // fails, so a CI gate catches a silently-inert custom UA.
        assert!(validate_user_agent_override("").is_ok());
        assert!(validate_user_agent_override("   ").is_ok());
        assert!(validate_user_agent_override("acme-proxy/2.0 (ops@example.com)").is_ok());
        assert!(validate_user_agent_override("hort/1.0 (Müller GmbH)").is_err());
        assert!(validate_user_agent_override("acme/1.0\n").is_ok()); // trailing trimmed
        assert!(validate_user_agent_override("bad\nX-Injected: 1").is_err());
        assert!(validate_user_agent_override("x\u{0}y").is_err());
    }

    #[test]
    fn default_user_agent_is_non_empty_and_identifies_hort() {
        // crates.io rejects an empty UA; the built-in default must be
        // non-empty and identify hort.
        assert!(!DEFAULT_UPSTREAM_USER_AGENT.is_empty());
        assert!(DEFAULT_UPSTREAM_USER_AGENT.starts_with("hort/"));
    }

    /// The default config sends `DEFAULT_UPSTREAM_USER_AGENT` on the wire:
    /// the mock only matches when that exact `user-agent` header is present,
    /// so a successful fetch proves it was sent.
    #[tokio::test]
    async fn upstream_fetch_sends_default_user_agent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/blobs/sha256:abc"))
            .and(header("user-agent", DEFAULT_UPSTREAM_USER_AGENT))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".as_slice()))
            .mount(&server)
            .await;

        let proxy = proxy_for(&server); // default config → default UA
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        proxy
            .fetch_blob(m, "library/nginx".into(), "sha256:abc".into())
            .await
            .expect("fetch must match the default User-Agent mock");
    }

    /// A configured `user_agent` overrides the default on the wire.
    #[tokio::test]
    async fn upstream_fetch_sends_configured_user_agent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/blobs/sha256:abc"))
            .and(header("user-agent", "acme-proxy/2.0"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".as_slice()))
            .mount(&server)
            .await;

        let cfg = HttpUpstreamProxyConfig {
            user_agent: "acme-proxy/2.0".to_string(),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        proxy
            .fetch_blob(m, "library/nginx".into(), "sha256:abc".into())
            .await
            .expect("fetch must match the configured User-Agent mock");
    }

    // ---- Upstream fetch timeout (global; HORT_UPSTREAM_TIMEOUT_SECS) ----

    #[test]
    fn resolve_timeout_defaults_to_thirty_seconds_when_unset() {
        // The literal is pinned here on purpose: the default is a
        // compatibility promise, so a change to
        // `DEFAULT_UPSTREAM_TIMEOUT_SECS` has to move a test rather than
        // ride along silently. Unset, empty and whitespace are all "use
        // the default" — the same treatment an empty
        // `HORT_UPSTREAM_USER_AGENT` gets, and not an error.
        assert_eq!(resolve_timeout(None).unwrap(), Duration::from_secs(30));
        assert_eq!(resolve_timeout(Some("")).unwrap(), Duration::from_secs(30));
        assert_eq!(
            resolve_timeout(Some("   ")).unwrap(),
            Duration::from_secs(30)
        );
        // And the constructor every caller starts from carries the same
        // number, so the two defaults cannot drift apart.
        assert_eq!(
            HttpUpstreamProxyConfig::new("oci").timeout,
            Duration::from_secs(30)
        );
    }

    #[test]
    fn resolve_timeout_honours_and_trims_a_valid_override() {
        assert_eq!(
            resolve_timeout(Some("300")).unwrap(),
            Duration::from_secs(300)
        );
        assert_eq!(
            resolve_timeout(Some("  90  ")).unwrap(),
            Duration::from_secs(90)
        );
        // The floor is one second, which is a usable deadline.
        assert_eq!(resolve_timeout(Some("1")).unwrap(), Duration::from_secs(1));
    }

    #[test]
    fn resolve_timeout_refuses_zero_naming_the_variable_and_the_value() {
        // Zero is not "no timeout" — reqwest spells that as the absence of
        // `.timeout()`, so a zero `Duration` is a zero deadline that fails
        // every fetch. Refused, and the message has to carry both the
        // variable and the value an operator typed, because the boot log is
        // the only place they will see it.
        let err = resolve_timeout(Some("0")).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("HORT_UPSTREAM_TIMEOUT_SECS"), "{msg}");
        assert!(msg.contains("\"0\""), "{msg}");
    }

    #[test]
    fn resolve_timeout_refuses_an_unparseable_override_rather_than_defaulting() {
        // Each of these would have been silently discarded back to 30s by a
        // User-Agent-style fallback, leaving an operator who raised the knob
        // watching the identical failures.
        for raw in ["abc", "-5", "1.5", "30s", "99999999999999999999"] {
            let err = resolve_timeout(Some(raw))
                .expect_err("a non-numeric or out-of-range value must refuse");
            let msg = err.to_string();
            assert!(msg.contains("HORT_UPSTREAM_TIMEOUT_SECS"), "{raw}: {msg}");
            assert!(msg.contains(raw), "{raw}: {msg}");
        }
    }

    /// A resolved override reaches the `reqwest::Client`'s deadline: the
    /// mock delays 2s, the configured timeout is the 1s the resolver
    /// returned, and the fetch is cut with the `timeout` classification.
    /// reqwest exposes no getter for a built client's timeout, so this
    /// behaviour is the only available proof that the field is applied —
    /// and it runs through the same `build_client_inner` both composition
    /// roots reach.
    #[tokio::test]
    async fn resolved_timeout_override_reaches_the_reqwest_client() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:slow"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
            .mount(&server)
            .await;
        let cfg = HttpUpstreamProxyConfig {
            timeout: resolve_timeout(Some("1")).unwrap(),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:slow".into())
            .await
            .err()
            .expect("a 2s response must not survive a 1s configured timeout");
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Timeout));
    }

    /// The other half of the same proof, and the one that pins the
    /// default's *size*: the identical 2s-delayed response SUCCEEDS when
    /// the timeout is the one `resolve_timeout(None)` returns. A default
    /// lowered anywhere near the override above fails here, which an
    /// equality assertion on the `Duration` alone cannot catch (it would
    /// keep passing against a client that ignored the field).
    #[tokio::test]
    async fn default_resolved_timeout_does_not_cut_a_two_second_fetch() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:slow"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(2))
                    .set_body_bytes(b"slow-but-fine".as_slice()),
            )
            .mount(&server)
            .await;
        let cfg = HttpUpstreamProxyConfig {
            timeout: resolve_timeout(None).unwrap(),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        proxy
            .fetch_blob(m, "p".into(), "sha256:slow".into())
            .await
            .expect("the default timeout must leave a 2s fetch alone");
    }

    /// 404 → `not_found` classified error.
    #[tokio::test]
    async fn fetch_blob_404_maps_to_not_found_kind() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/blobs/sha256:missing"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_blob(m, "library/nginx".into(), "sha256:missing".into())
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::NotFound));
    }

    /// 502 (5xx) → `upstream_5xx`.
    #[tokio::test]
    async fn fetch_blob_502_maps_to_upstream_5xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/blobs/sha256:bad"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&server)
            .await;

        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_blob(m, "library/nginx".into(), "sha256:bad".into())
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Upstream5xx));
    }

    /// 401 → `unauthorized`.
    #[tokio::test]
    async fn fetch_blob_401_maps_to_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:x"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:x".into())
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Unauthorized));
    }

    /// 429 → `rate_limited`.
    #[tokio::test]
    async fn fetch_manifest_429_maps_to_rate_limited() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/manifests/latest"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_manifest(m, "p".into(), "latest".into(), Vec::new())
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::RateLimited));
    }

    /// Timeout → `timeout` kind. The mock server delays the response
    /// past the proxy's 2s timeout.
    #[tokio::test]
    async fn fetch_blob_timeout_maps_to_timeout_kind() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:slow"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:slow".into())
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Timeout));
    }

    /// Manifest fetch round-trip: bytes + media-type + declared
    /// digest header all surface back to the caller.
    #[tokio::test]
    async fn fetch_manifest_round_trips_media_type_and_digest() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .insert_header("docker-content-digest", "sha256:deadbeef")
                    .set_body_bytes(br#"{"schemaVersion":2}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let result = proxy
            .fetch_manifest(m, "library/nginx".into(), "latest".into(), Vec::new())
            .await
            .expect("fetch_manifest");
        assert_eq!(body_of_manifest(&result), br#"{"schemaVersion":2}"#);
        assert_eq!(
            result.media_type.as_deref(),
            Some("application/vnd.oci.image.manifest.v1+json")
        );
        assert_eq!(result.declared_digest.as_deref(), Some("sha256:deadbeef"));
    }

    /// Regression: a narrow client `Accept` must NOT narrow the upstream
    /// fetch. The mock 200s ONLY when the outbound `Accept` advertises the
    /// Docker manifest-list type (mirroring Artifact Registry / registry.k8s.io
    /// strict content negotiation — a `pause`-style tag is a Docker manifest
    /// list). Called with an OCI-index-only client `Accept`, hort must still
    /// widen to the canonical set and get 200 — not forward the narrow
    /// `Accept` and 404.
    #[tokio::test]
    async fn fetch_manifest_widens_narrow_client_accept_to_canonical_set() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/pause/manifests/3.9"))
            .and(header_regex(
                "accept",
                r"application/vnd\.docker\.distribution\.manifest\.list\.v2\+json",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        CONTENT_TYPE,
                        "application/vnd.docker.distribution.manifest.list.v2+json",
                    )
                    .insert_header("docker-content-digest", "sha256:feedface")
                    .set_body_bytes(br#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json"}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        // Narrow, OCI-only client Accept — the bug case. With the old
        // pass-through this reached the upstream verbatim → no match → 404.
        let result = proxy
            .fetch_manifest(
                m,
                "pause".into(),
                "3.9".into(),
                vec!["application/vnd.oci.image.index.v1+json".to_string()],
            )
            .await
            .expect("hort must widen the upstream Accept to the canonical set and get 200");
        assert_eq!(
            result.media_type.as_deref(),
            Some("application/vnd.docker.distribution.manifest.list.v2+json")
        );
    }

    // -------------------------------------------------------------------
    // Manifest storage backstop
    //
    // The configurable per-instance backstop defaults to 16 MiB. Tests
    // use a smaller cap (TEST_MANIFEST_CAP = 256 KiB) so the synthetic
    // body allocations stay fast; the trip behaviour is size-independent.
    // A tripped backstop must surface as
    // `DomainError::UpstreamBodyTooLarge { fetch_class: Manifest, .. }`
    // and `classify_error` must return `ManifestTooLarge`, never the
    // retired `BodyTooLarge` sentinel.
    // -------------------------------------------------------------------

    /// `2x cap` manifest body → `ManifestTooLarge`. Honest classification
    /// + typed variant; not the generic `body_too_large` sentinel the
    /// retired buffer-cap path used to fold into.
    #[tokio::test]
    async fn fetch_manifest_oversize_body_maps_to_manifest_too_large() {
        let server = MockServer::start().await;
        let oversized = vec![b'x'; 2 * TEST_MANIFEST_CAP as usize];
        Mock::given(method("GET"))
            .and(path("/v2/big/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .set_body_bytes(oversized),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for_with_caps(TEST_METADATA_CAP, TEST_MANIFEST_CAP);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_manifest(m, "big".into(), "latest".into(), Vec::new())
            .await
            .expect_err("oversize manifest must error");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ManifestTooLarge)
        );
        // Typed variant — D2 close, no string-sentinel surface.
        assert!(
            matches!(
                err,
                DomainError::UpstreamBodyTooLarge {
                    fetch_class: FetchClass::Manifest,
                    ..
                }
            ),
            "expected typed UpstreamBodyTooLarge(Manifest); got {err:?}"
        );
    }

    /// Manifest body well under cap → accepted, body round-trips.
    #[tokio::test]
    async fn fetch_manifest_under_cap_is_accepted() {
        let server = MockServer::start().await;
        let body_size = TEST_MANIFEST_CAP / 2; // half the cap
        let body = vec![b'y'; body_size as usize];
        Mock::given(method("GET"))
            .and(path("/v2/mid/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .set_body_bytes(body.clone()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for_with_caps(TEST_METADATA_CAP, TEST_MANIFEST_CAP);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let result = proxy
            .fetch_manifest(m, "mid".into(), "latest".into(), Vec::new())
            .await
            .expect("under-cap manifest accepted");
        assert_eq!(body_of_manifest(&result).len(), body_size as usize);
    }

    /// Body exactly at the cap succeeds (`bytes_read > cap` semantics —
    /// boundary on the passing side). Verifies the storage backstop
    /// doesn't off-by-one.
    #[tokio::test]
    async fn fetch_manifest_body_at_cap_is_accepted() {
        let server = MockServer::start().await;
        let at_cap = vec![b'z'; TEST_MANIFEST_CAP as usize];
        Mock::given(method("GET"))
            .and(path("/v2/atcap/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .set_body_bytes(at_cap.clone()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for_with_caps(TEST_METADATA_CAP, TEST_MANIFEST_CAP);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let result = proxy
            .fetch_manifest(m, "atcap".into(), "latest".into(), Vec::new())
            .await
            .expect("at-cap manifest body accepted");
        assert_eq!(body_of_manifest(&result).len(), TEST_MANIFEST_CAP as usize);
    }

    /// `cap + 1` byte → `ManifestTooLarge`. Boundary on the failing
    /// side.
    #[tokio::test]
    async fn fetch_manifest_body_one_over_cap_maps_to_manifest_too_large() {
        let server = MockServer::start().await;
        let oversized = vec![b'!'; TEST_MANIFEST_CAP as usize + 1];
        Mock::given(method("GET"))
            .and(path("/v2/over/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .set_body_bytes(oversized),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for_with_caps(TEST_METADATA_CAP, TEST_MANIFEST_CAP);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_manifest(m, "over".into(), "latest".into(), Vec::new())
            .await
            .expect_err("cap+1 manifest must error");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ManifestTooLarge)
        );
    }

    /// Streaming check: the blob stream yields chunks incrementally,
    /// not as one buffered Vec. We assert by sending a multi-chunk
    /// body; while wiremock combines them on the wire, the
    /// `bytes_stream` adapter still exposes them through the
    /// streaming interface (the contract is "this is a Stream",
    /// regardless of how chunks are sized).
    #[tokio::test]
    async fn fetch_blob_returns_a_stream_not_a_vec() {
        let server = MockServer::start().await;
        // Build a 1 MB body; assert we can drain it via the stream
        // interface without a `bytes()` round-trip.
        let body = vec![0u8; 1_000_000];
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let mut stream = proxy
            .fetch_blob(m, "p".into(), "sha256:big".into())
            .await
            .unwrap()
            .stream;
        let mut total = 0usize;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.unwrap();
            assert!(!bytes.is_empty());
            total += bytes.len();
        }
        assert_eq!(total, body.len());
    }

    // -- BearerCache --------------------------------------------------

    #[test]
    fn bearer_cache_get_returns_none_when_empty() {
        let cache = BearerCache::new();
        let key = CacheKey {
            realm: "https://r".into(),
            service: None,
            scope: None,
            cred_identity: None,
        };
        assert!(cache.get(&key).is_none());
    }

    #[test]
    fn bearer_cache_returns_inserted_token_when_unexpired() {
        let cache = BearerCache::new();
        let key = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("repository:p:pull".into()),
            cred_identity: None,
        };
        cache.insert(
            key.clone(),
            CachedToken {
                token: "tok".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        let got = cache.get(&key).expect("cache hit");
        assert_eq!(got.token, "tok");
    }

    #[test]
    fn bearer_cache_returns_none_for_expired_entry() {
        let cache = BearerCache::new();
        let key = CacheKey {
            realm: "https://r".into(),
            service: None,
            scope: None,
            cred_identity: None,
        };
        cache.insert(
            key.clone(),
            CachedToken {
                token: "expired".into(),
                expires_at: Instant::now() - Duration::from_secs(1),
            },
        );
        assert!(cache.get(&key).is_none());
    }

    #[test]
    fn bearer_cache_invalidate_removes_entry() {
        let cache = BearerCache::new();
        let key = CacheKey {
            realm: "https://r".into(),
            service: None,
            scope: None,
            cred_identity: None,
        };
        cache.insert(
            key.clone(),
            CachedToken {
                token: "tok".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        cache.invalidate(&key);
        assert!(cache.get(&key).is_none());
    }

    #[test]
    fn bearer_cache_isolates_entries_by_cred_identity() {
        use hort_domain::ports::secret_port::SecretSource;
        let cache = BearerCache::new();
        let secret = SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_TEST_PAT".into(),
        };
        let key_pat = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: Some(secret),
        };
        let key_anon = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: None,
        };
        cache.insert(
            key_pat.clone(),
            CachedToken {
                token: "pat-token".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        cache.insert(
            key_anon.clone(),
            CachedToken {
                token: "anon-token".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        assert_eq!(cache.get(&key_pat).unwrap().token, "pat-token");
        assert_eq!(cache.get(&key_anon).unwrap().token, "anon-token");
    }

    // -- Cache-key collapse semantics ------------------------------------

    /// Two cache keys with identical `SecretRef` values (and identical
    /// realm/service/scope) collapse to one entry. Insert via one key,
    /// read via an equivalent key.
    #[test]
    fn bearer_cache_collapses_identical_secret_refs() {
        use hort_domain::ports::secret_port::SecretSource;
        let cache = BearerCache::new();
        let key_a = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: Some(SecretRef {
                source: SecretSource::EnvVar,
                location: "HORT_SAME".into(),
            }),
        };
        let key_b = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: Some(SecretRef {
                source: SecretSource::EnvVar,
                location: "HORT_SAME".into(),
            }),
        };
        cache.insert(
            key_a.clone(),
            CachedToken {
                token: "shared-tok".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        // Reading via key_b — equivalent to key_a — must hit the
        // same entry. This is the "single PAT shared across two
        // mappings" operator wiring.
        let got = cache
            .get(&key_b)
            .expect("identical SecretRef must collapse");
        assert_eq!(got.token, "shared-tok");
    }

    /// Two cache keys whose `SecretRef.location` differs (same source,
    /// different env-var name / file path) key distinctly. Each token
    /// stays bound to its own credential.
    #[test]
    fn bearer_cache_distinguishes_distinct_secret_refs() {
        use hort_domain::ports::secret_port::SecretSource;
        let cache = BearerCache::new();
        let key_a = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: Some(SecretRef {
                source: SecretSource::File,
                location: "/run/secrets/a".into(),
            }),
        };
        let key_b = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: Some(SecretRef {
                source: SecretSource::File,
                location: "/run/secrets/b".into(),
            }),
        };
        cache.insert(
            key_a.clone(),
            CachedToken {
                token: "tok-a".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        cache.insert(
            key_b.clone(),
            CachedToken {
                token: "tok-b".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        assert_eq!(cache.get(&key_a).unwrap().token, "tok-a");
        assert_eq!(cache.get(&key_b).unwrap().token, "tok-b");
    }

    /// `secret_ref = None` (anonymous) keys distinctly from
    /// `secret_ref = Some(...)` (authenticated). An anonymous mapping
    /// never sees an authenticated token, and vice-versa.
    #[test]
    fn bearer_cache_distinguishes_anonymous_from_authenticated() {
        use hort_domain::ports::secret_port::SecretSource;
        let cache = BearerCache::new();
        let key_anon = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: None,
        };
        let key_auth = CacheKey {
            realm: "https://r".into(),
            service: Some("svc".into()),
            scope: Some("scope".into()),
            cred_identity: Some(SecretRef {
                source: SecretSource::EnvVar,
                location: "HORT_TOKEN".into(),
            }),
        };
        cache.insert(
            key_anon.clone(),
            CachedToken {
                token: "anon".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        cache.insert(
            key_auth.clone(),
            CachedToken {
                token: "auth".into(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        assert_eq!(cache.get(&key_anon).unwrap().token, "anon");
        assert_eq!(cache.get(&key_auth).unwrap().token, "auth");
    }

    // -- fetch_bearer_token -------------------------------------------
    //
    // These pin the exchange's own mechanics — realm URL composition,
    // the two realm gates, the token/`access_token` precedence,
    // lifetime arithmetic — so they pass `ExchangeClient::Shared`,
    // which is `self.client` and therefore the exact request shape
    // these assertions were written against. *Which* client the
    // exchange runs on is a separate decision with its own section
    // ("Which client carries the bearer-token exchange"), driven
    // through `fetch_with_challenge` because that is where the
    // decision is made.

    /// A proxy that can reach a realm `server` advertises, with the
    /// crate's test-allowlist seam seeded with `server`'s loopback
    /// `SocketAddr`.
    ///
    /// Both realm gates in `fetch_bearer_token` are strict on an empty
    /// seam — a non-`https` realm is refused on the scheme gate and a
    /// loopback realm on the routability gate — and wiremock advertises
    /// its realm on `http://127.0.0.1:<ephemeral-port>`. Seeding the
    /// seam is how the harness reaches its own realm; every other
    /// address keeps the production behaviour, which
    /// `empty_seam_refuses_an_http_loopback_realm_and_never_calls_it`
    /// and its `https` sibling pin.
    ///
    /// The `SecretPort` is the always-`Err` stub. `fetch_bearer_token`
    /// resolves the credential itself, so that is not incidental: a
    /// test here either passes `None` (anonymous, the port is never
    /// reached) or a [`RealmCredential`] the port refuses — which is
    /// what makes the realm-refusal tests below pin the *ordering*. A
    /// resolution placed ahead of a gate would surface this stub's
    /// `NetworkError` instead of the `ParseError` they assert.
    /// [`proxy_with_realm_seam_resolving`] is the variant for the one
    /// test whose assertion is the credential on the wire.
    fn proxy_with_realm_seam(server: &MockServer) -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(AnonymousFallbackPort),
            vec![*server.address()],
        )
        .unwrap()
    }

    /// [`proxy_with_realm_seam`] whose `SecretPort` resolves any ref to
    /// `bytes` — for the one test whose assertion is the credential
    /// that reaches the realm. `fetch_bearer_token` resolves the
    /// mapping's `secret_ref` itself, so a test that wants a credential
    /// on the wire has to give the proxy a port that can serve one.
    fn proxy_with_realm_seam_resolving(server: &MockServer, bytes: &[u8]) -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(FixedSecretPort {
                bytes: bytes.to_vec(),
            }),
            vec![*server.address()],
        )
        .unwrap()
    }

    /// A `BearerChallenge` mapping on `upstream_url` carrying a
    /// `secret_ref` — the input [`RealmCredential::for_mapping`] needs
    /// to answer `Some`, which is how these tests hand
    /// `fetch_bearer_token` a credential now that it will not take
    /// resolved bytes.
    fn realm_credential_mapping(upstream_url: &str) -> RepositoryUpstreamMapping {
        let mut m = mapping(upstream_url, "", UpstreamAuth::BearerChallenge);
        m.secret_ref = Some(secret_ref_env("HORT_REALM_EXCHANGE_TEST"));
        m
    }

    #[tokio::test]
    async fn fetch_bearer_token_parses_token_field() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .and(query_param("service", "svc"))
            .and(query_param("scope", "sc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "xyz",
                "expires_in": 300,
            })))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: Some("svc".into()),
            scope: Some("sc".into()),
        };
        let before = Instant::now();
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "xyz");
        // 300s - 30s slack = 270s budget; allow a 10s test-runtime slack.
        assert!(cached.expires_at > before + Duration::from_secs(260));
        assert!(cached.expires_at <= Instant::now() + Duration::from_secs(270));
    }

    #[tokio::test]
    async fn fetch_bearer_token_parses_access_token_field() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "abc",
                "expires_in": 120,
            })))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let before = Instant::now();
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "abc");
        // 120s - 30s = 90s.
        assert!(cached.expires_at > before + Duration::from_secs(80));
        assert!(cached.expires_at <= Instant::now() + Duration::from_secs(90));
    }

    #[tokio::test]
    async fn fetch_bearer_token_prefers_access_token_over_token_when_both_present() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "alt",
                "access_token": "primary",
                "expires_in": 300,
            })))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "primary");
    }

    #[tokio::test]
    async fn fetch_bearer_token_defaults_lifetime_when_expires_in_absent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "x",
            })))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let before = Instant::now();
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "x");
        // Default 300s - 30s slack = 270s.
        assert!(cached.expires_at > before + Duration::from_secs(260));
        assert!(cached.expires_at <= Instant::now() + Duration::from_secs(270));
    }

    #[tokio::test]
    async fn fetch_bearer_token_sends_basic_auth_when_secret_provided() {
        use base64::Engine as _;
        let server = MockServer::start().await;
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("oauth2:secret-bytes")
        );
        Mock::given(method("GET"))
            .and(path("/realm"))
            .and(header(AUTHORIZATION, expected_basic.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "private-token",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;
        // The proxy's own `SecretPort` serves the bytes now — the
        // exchange resolves the mapping's `secret_ref` itself rather
        // than being handed a `SecretValue`. The `Authorization` the
        // realm must see is unchanged: `base64("oauth2:secret-bytes")`.
        let proxy = proxy_with_realm_seam_resolving(&server, b"secret-bytes");
        let m = realm_credential_mapping(&server.uri());
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let cached = proxy
            .fetch_bearer_token(
                &challenge,
                ExchangeClient::Shared,
                RealmCredential::for_mapping(&m),
            )
            .await
            .unwrap();
        assert_eq!(cached.token, "private-token");
    }

    #[tokio::test]
    async fn fetch_bearer_token_no_auth_when_secret_absent() {
        let server = MockServer::start().await;
        // Custom closure matcher: incoming request must NOT carry an
        // Authorization header. wiremock has no `not()` combinator on
        // its bundled matchers, so we use a closure (auto-`Match`).
        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        Mock::given(method("GET"))
            .and(path("/realm"))
            .and(no_authz)
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "anon-token",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "anon-token");
    }

    #[tokio::test]
    async fn fetch_bearer_token_rejects_realm_4xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let err = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Unauthorized));
    }

    #[tokio::test]
    async fn fetch_bearer_token_rejects_realm_5xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let err = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Upstream5xx));
    }

    #[tokio::test]
    async fn fetch_bearer_token_rejects_missing_token_field() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "expires_in": 300,
            })))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let err = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::ParseError));
    }

    // -- Realm scheme guard -------------------------------------------
    // The realm URL is operator-uncontrolled — it comes verbatim from the
    // upstream's `WWW-Authenticate` header. A malicious or compromised
    // upstream that returns `realm="http://attacker/token"` would, before
    // this guard, cause the proxy to send the resolved
    // `Authorization: Basic base64(oauth2:<PAT>)` over plaintext HTTP. The
    // guard rejects with `UpstreamErrorKind::ParseError` BEFORE any
    // credential leaves the process.

    #[tokio::test]
    async fn fetch_bearer_token_rejects_http_realm_before_sending_credential() {
        // The realm URL has scheme `http://`. We must reject without
        // contacting the realm — the assertion is on the returned error
        // classification; any wiremock setup is unnecessary because no
        // request should be made.
        let proxy = {
            let cfg = HttpUpstreamProxyConfig {
                timeout: Duration::from_secs(2),
                ..HttpUpstreamProxyConfig::new("oci")
            };
            HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap()
        };
        let challenge = Challenge {
            realm: "http://attacker.example.com/token".into(),
            service: Some("svc".into()),
            scope: Some("repository:foo:pull".into()),
        };
        // Hand the exchange a credential so the test fails loud on a
        // gate placed after the resolution: this proxy's `SecretPort`
        // always `Err`s, so an exchange that resolved first would
        // surface `NetworkError` here instead of the `ParseError`
        // asserted below. The guard runs before the credential is
        // resolved at all, so no bytes are ever drawn out of the port.
        let m = realm_credential_mapping("https://registry.example.com");
        let err = proxy
            .fetch_bearer_token(
                &challenge,
                ExchangeClient::Shared,
                RealmCredential::for_mapping(&m),
            )
            .await
            .err()
            .expect("http:// realm must be rejected");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn fetch_bearer_token_rejects_nonroutable_realm_before_sending_credential() {
        // The realm host is upstream-controlled (verbatim from the
        // `WWW-Authenticate` header). The scheme guard blocks a
        // plaintext-`http` credential leak, but an `https` realm whose
        // host is a non-routable internal address (cloud IMDS
        // 169.254.169.254, RFC1918, …) would otherwise still receive the
        // `Authorization: Basic base64(oauth2:<PAT>)` header — an SSRF +
        // credential-exfiltration sink. The routability guard must reject
        // it BEFORE the secret is touched, exactly like the scheme guard.
        // Uses an IP literal so the resolve is deterministic and offline
        // (no DNS, no connection attempt once the fix is in place).
        let proxy = {
            let cfg = HttpUpstreamProxyConfig {
                timeout: Duration::from_secs(2),
                ..HttpUpstreamProxyConfig::new("oci")
            };
            HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap()
        };
        let challenge = Challenge {
            realm: "https://169.254.169.254/token".into(),
            service: Some("svc".into()),
            scope: Some("repository:foo:pull".into()),
        };
        let m = realm_credential_mapping("https://registry.example.com");
        let err = proxy
            .fetch_bearer_token(
                &challenge,
                ExchangeClient::Shared,
                RealmCredential::for_mapping(&m),
            )
            .await
            .err()
            .expect("non-routable realm must be rejected before sending the credential");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "got {err:?}"
        );
    }

    // -- Realm gates on the production (empty) allowlist seam ---------
    //
    // Both realm gates used to carry a loopback exemption whose only
    // justification was where the wiremock harness binds. The exemption
    // admitted `http://127.0.0.1/...` and skipped the routability check
    // for it, so the two refusals below could not be asserted at all —
    // the gates had a hole exactly the shape of the test harness, and
    // the request they guard is the one carrying
    // `Authorization: Basic base64("oauth2:<PAT>")`. The harness now
    // reaches its realm through the injected, production-empty
    // allowlist seam instead (`proxy_with_realm_seam`), which is the
    // same answer the per-hop redirect policy and the connect-time DNS
    // guard already used for the same problem.
    //
    // Each test below runs a LIVE wiremock realm with `.expect(0)`, so
    // "refused" is observed at the realm, not just inferred from the
    // returned error.

    /// Scheme gate, production seam: an `http://` realm on loopback —
    /// precisely the class the deleted exemption admitted — is refused
    /// with `ParseError` and the realm observes nothing.
    #[tokio::test]
    async fn empty_seam_refuses_an_http_loopback_realm_and_never_calls_it() {
        let realm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "must-never-be-issued",
                "expires_in": 300,
            })))
            .expect(0)
            .mount(&realm)
            .await;
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // Production constructor — empty seam.
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let challenge = Challenge {
            realm: format!("{}/realm", realm.uri()),
            service: Some("svc".into()),
            scope: Some("repository:foo:pull".into()),
        };
        let m = realm_credential_mapping(&realm.uri());
        let err = proxy
            .fetch_bearer_token(
                &challenge,
                ExchangeClient::Shared,
                RealmCredential::for_mapping(&m),
            )
            .await
            .err()
            .expect("an http:// loopback realm must be refused on the production seam");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "got {err:?}"
        );
        // Pin the SCHEME gate specifically. A loopback realm is also
        // non-routable, so the routability gate below would refuse this
        // same URL — welcome defence in depth, but it would make a
        // classification-only assertion unable to tell the two gates
        // apart, and the deleted exemption opened BOTH.
        assert!(
            format!("{err}").contains("realm URL must be https"),
            "the scheme gate must be the refusal: got {err}"
        );
        assert!(
            realm.received_requests().await.unwrap().is_empty(),
            "the realm must observe nothing — that request is where the \
             operator's credential would have travelled in plaintext"
        );
    }

    /// Routability gate, production seam: an `https` realm on loopback
    /// passes the scheme gate and must then be refused as non-routable,
    /// with the same `ParseError` classification.
    ///
    /// The host is a live wiremock's loopback address, which speaks
    /// plaintext: if the routability gate were absent the attempt would
    /// surface as a TLS/transport failure (`NetworkError` / `CaUnknown`),
    /// so the classification assertion — not merely the `is_err()` —
    /// is what pins the gate.
    #[tokio::test]
    async fn empty_seam_refuses_an_https_loopback_realm_and_never_calls_it() {
        let realm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "must-never-be-issued",
                "expires_in": 300,
            })))
            .expect(0)
            .mount(&realm)
            .await;
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // Production constructor — empty seam.
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let challenge = Challenge {
            realm: format!("https://{}/realm", realm.address()),
            service: Some("svc".into()),
            scope: Some("repository:foo:pull".into()),
        };
        let m = realm_credential_mapping(&realm.uri());
        let err = proxy
            .fetch_bearer_token(
                &challenge,
                ExchangeClient::Shared,
                RealmCredential::for_mapping(&m),
            )
            .await
            .err()
            .expect("an https loopback realm must be refused on the production seam");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "a non-routable realm is a content-validation refusal, not a \
             transport failure — a transport classification here means the \
             routability gate did not run; got {err:?}"
        );
        // Pin the ROUTABILITY gate specifically: `https` already
        // satisfies the scheme gate, so this is the only gate that can
        // produce this message.
        assert!(
            format!("{err}").contains("realm host is SSRF-blocked"),
            "the routability gate must be the refusal: got {err}"
        );
        assert!(
            realm.received_requests().await.unwrap().is_empty(),
            "the realm must observe nothing"
        );
    }

    /// A realm on a non-routable **host name**, on the production seam:
    /// still refused, and refused before a client is selected.
    ///
    /// The realm is the one destination in this crate that is always
    /// upstream-nominated — a `WWW-Authenticate` header names it — so
    /// nothing about the operator having configured their own upstream
    /// reaches it. Both clients the exchange can run on keep
    /// `EgressPosture::UpstreamNominated` for that reason
    /// (`self.client`, and `exchange_client_origin_bound` for the
    /// credentialed foreign-realm arm), which makes the connect-time
    /// guard the second refusal standing behind the URL-level gate
    /// asserted here.
    ///
    /// A host *name* rather than the loopback literal its sibling above
    /// uses: that is the shape the resolver sees, and the shape an
    /// upstream would use to point the exchange at an internal service
    /// by name.
    #[tokio::test]
    async fn a_nonroutable_hostname_realm_is_refused_on_the_production_seam() {
        let realm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "must-never-be-issued",
                "expires_in": 300,
            })))
            .expect(0)
            .mount(&realm)
            .await;
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // Production constructor — empty seam.
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let challenge = Challenge {
            realm: format!("https://localhost:{}/realm", realm.address().port()),
            service: Some("svc".into()),
            scope: Some("repository:foo:pull".into()),
        };
        // A mapping whose own origin is elsewhere, so the realm is
        // foreign on every reading of it.
        let m = realm_credential_mapping("https://ghcr.io");
        let err = proxy
            .fetch_bearer_token(
                &challenge,
                ExchangeClient::Shared,
                RealmCredential::for_mapping(&m),
            )
            .await
            .err()
            .expect("a realm host resolving to loopback must be refused");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "a non-routable realm is a content-validation refusal, not a \
             transport failure; got {err:?}"
        );
        assert!(
            format!("{err}").contains("realm host is SSRF-blocked"),
            "the routability gate must be the refusal: got {err}"
        );
        assert!(
            realm.received_requests().await.unwrap().is_empty(),
            "the realm must observe nothing — that request is where the \
             operator's credential would have travelled"
        );
    }

    /// The seam must stay empty on every production constructor. If a
    /// future edit seeds it — from config, from an env var, from a
    /// `Default` — the two realm gates, the per-hop redirect policy and
    /// the connect-time DNS guard all loosen at once, because all four
    /// read this one field. This test is what notices.
    #[test]
    fn production_constructors_seed_an_empty_test_allowlist() {
        let cfg = HttpUpstreamProxyConfig::new("oci");
        let from_new =
            HttpUpstreamProxy::new(cfg.clone(), Arc::new(AnonymousFallbackPort)).unwrap();
        assert!(
            from_new.redirect_test_allowlist.is_empty(),
            "HttpUpstreamProxy::new must build an empty allowlist seam"
        );
        let shared = HttpUpstreamProxy::build_client(&cfg).expect("shared client builds");
        let from_with_client =
            HttpUpstreamProxy::with_client(shared, cfg, Arc::new(AnonymousFallbackPort));
        assert!(
            from_with_client.redirect_test_allowlist.is_empty(),
            "HttpUpstreamProxy::with_client must build an empty allowlist seam"
        );
    }

    /// The seam is matched without DNS: only an IP-literal realm host
    /// whose `(ip, port_or_known_default)` pair is listed matches. A
    /// domain host — `localhost` and every other name that resolves to
    /// an allowlisted address included — cannot match, so an upstream
    /// choosing the `WWW-Authenticate` realm has no reachable input to
    /// the predicate even in a seeded process.
    #[test]
    fn realm_test_allowlist_matches_ip_literals_only_and_never_resolves() {
        let v4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let v6: SocketAddr = "[::1]:9443".parse().unwrap();
        let proxy = HttpUpstreamProxy::new_with_redirect_test_allowlist(
            HttpUpstreamProxyConfig::new("oci"),
            Arc::new(AnonymousFallbackPort),
            vec![v4, v6],
        )
        .unwrap();
        let matches = |u: &str| {
            proxy.realm_is_test_allowlisted(&url::Url::parse(u).expect("test URL parses"))
        };
        assert!(matches("http://127.0.0.1:8080/realm"), "seeded v4 literal");
        assert!(matches("http://[::1]:9443/realm"), "seeded v6 literal");
        assert!(
            !matches("http://127.0.0.1:8081/realm"),
            "the port is part of the entry"
        );
        assert!(
            !matches("http://127.0.0.2:8080/realm"),
            "the address is part of the entry"
        );
        assert!(
            !matches("http://localhost:8080/realm"),
            "a domain host must never match — the predicate does not resolve"
        );
        assert!(
            !matches("some-scheme://127.0.0.1/realm"),
            "no port and no known default port means no SocketAddr to match"
        );
        assert!(!matches("file:///realm"), "a host-less URL cannot match");
        // And the production posture of the same predicate.
        let strict = HttpUpstreamProxy::new(
            HttpUpstreamProxyConfig::new("oci"),
            Arc::new(AnonymousFallbackPort),
        )
        .unwrap();
        assert!(
            !strict.realm_is_test_allowlisted(
                &url::Url::parse("http://127.0.0.1:8080/realm").unwrap()
            ),
            "an empty seam admits nothing"
        );
    }

    #[tokio::test]
    async fn fetch_bearer_token_accepts_https_realm() {
        // The admitted-realm control for the two `empty_seam_*`
        // refusals above.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "ok",
            })))
            .mount(&server)
            .await;
        // wiremock cannot serve TLS in-process, so the realm this
        // exercises is `http://127.0.0.1:<port>` reached through the
        // seeded allowlist seam. What the assertion buys is the inverse
        // of the two `empty_seam_*` refusals above: a realm the gates
        // admit really does complete the exchange, so those refusals
        // are refusals and not a dance that never worked. The
        // `https`-scheme branch itself is covered by
        // `empty_seam_refuses_an_https_loopback_realm_and_never_calls_it`
        // (passes the scheme gate, stops on the routability gate) and
        // by `fetch_bearer_token_rejects_http_realm_before_sending_credential`
        // (the converse).
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "ok");
    }

    #[tokio::test]
    async fn fetch_bearer_token_passes_service_and_scope_query_params() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .and(query_param("service", "registry.docker.io"))
            .and(query_param("scope", "repository:library/alpine:pull"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "ok",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: Some("registry.docker.io".into()),
            scope: Some("repository:library/alpine:pull".into()),
        };
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "ok");
    }

    #[tokio::test]
    async fn fetch_bearer_token_omits_query_params_when_challenge_lacks_them() {
        let server = MockServer::start().await;
        // Mock with explicit absence: incoming GET /realm with no
        // service/scope query parameters must match.
        Mock::given(method("GET"))
            .and(path("/realm"))
            .and(wiremock::matchers::query_param_is_missing("service"))
            .and(wiremock::matchers::query_param_is_missing("scope"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "ok",
            })))
            .expect(1)
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let challenge = Challenge {
            realm: format!("{}/realm", server.uri()),
            service: None,
            scope: None,
        };
        let cached = proxy
            .fetch_bearer_token(&challenge, ExchangeClient::Shared, None)
            .await
            .unwrap();
        assert_eq!(cached.token, "ok");
    }

    // -- 401-driven challenge dance -----------------------------------

    /// Helper: build a `WWW-Authenticate: Bearer ...` header pointing
    /// the realm at the given path on the wiremock server.
    fn challenge_header(server: &MockServer, scope: &str) -> String {
        format!(
            r#"Bearer realm="{}/realm",service="svc",scope="{}""#,
            server.uri(),
            scope
        )
    }

    /// Cold cache: GHCR-style realm response with `token` field.
    /// 401 → parse → exchange → retry with Bearer → 200 stream body.
    #[tokio::test]
    async fn bearer_challenge_cold_cache_does_401_dance_then_succeeds_token_field() {
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");
        // First-attempt 401 (no Authorization header).
        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:abc"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .mount(&server)
            .await;
        // Realm endpoint (returns `token`).
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "ghcr-tok",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;
        // Retry with Bearer succeeds.
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:abc"))
            .and(header(AUTHORIZATION, "Bearer ghcr-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"blob-bytes".as_slice()))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        let mut stream = proxy
            .fetch_blob(m, "p".into(), "sha256:abc".into())
            .await
            .expect("cold cache flow")
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"blob-bytes");
    }

    /// Cold cache: Docker Hub-style realm response with `access_token`.
    #[tokio::test]
    async fn bearer_challenge_cold_cache_does_401_dance_then_succeeds_access_token_field() {
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:library/alpine:pull");
        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        Mock::given(method("GET"))
            .and(path("/v2/library/alpine/blobs/sha256:dh"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "dh-tok",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2/library/alpine/blobs/sha256:dh"))
            .and(header(AUTHORIZATION, "Bearer dh-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"dh-blob".as_slice()))
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        let mut stream = proxy
            .fetch_blob(m, "library/alpine".into(), "sha256:dh".into())
            .await
            .expect("docker hub flow")
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"dh-blob");
    }

    /// Warm cache: prime via a 401 dance, then assert the second
    /// fetch sends `Authorization: Bearer <token>` directly with no
    /// realm round-trip.
    #[tokio::test]
    async fn bearer_challenge_warm_cache_skips_401_and_uses_cached_token() {
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");
        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        // 401 only fires for the cold-cache request.
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:warm"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        // Realm fires exactly once.
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "warm-tok",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;
        // Both fetches succeed when carrying Bearer.
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:warm"))
            .and(header(AUTHORIZATION, "Bearer warm-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"warm".as_slice()))
            .expect(2)
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        // Cold-cache fetch.
        let _ = proxy
            .fetch_blob(m.clone(), "p".into(), "sha256:warm".into())
            .await
            .expect("first fetch");
        // Warm-cache fetch — should NOT trigger another 401 dance.
        let _ = proxy
            .fetch_blob(m, "p".into(), "sha256:warm".into())
            .await
            .expect("second fetch");
        // wiremock's `.expect(N)` assertions are verified on drop.
    }

    /// Stale-token 401: prime cache, then upstream returns 401 again
    /// with cached token. Adapter invalidates, re-exchanges, retries.
    #[tokio::test]
    async fn bearer_challenge_stale_token_401_invalidates_and_re_exchanges() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");

        // First-attempt 401 (no Authorization). Fires once on the
        // prime fetch.
        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:stale"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Stateful responder for the Bearer first-tok blob: first
        // call (the prime's retry) returns 200; second call (the
        // second fetch's stale-token attempt) returns 401.
        let blob_phase = Arc::new(AtomicUsize::new(0));
        let blob_phase_clone = blob_phase.clone();
        let challenge_for_resp = challenge.clone();
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:stale"))
            .and(header(AUTHORIZATION, "Bearer first-tok"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = blob_phase_clone.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    ResponseTemplate::new(200).set_body_bytes(b"primed".as_slice())
                } else {
                    ResponseTemplate::new(401)
                        .insert_header("WWW-Authenticate", challenge_for_resp.as_str())
                }
            })
            .expect(2)
            .mount(&server)
            .await;

        // After invalidate + re-exchange, second token wins.
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:stale"))
            .and(header(AUTHORIZATION, "Bearer second-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"finally".as_slice()))
            .expect(1)
            .mount(&server)
            .await;

        // Realm endpoint: first call returns first-tok, second returns second-tok.
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_clone = phase.clone();
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = phase_clone.fetch_add(1, Ordering::SeqCst);
                let tok = if n == 0 { "first-tok" } else { "second-tok" };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "token": tok,
                    "expires_in": 300,
                }))
            })
            .expect(2)
            .mount(&server)
            .await;

        let proxy = proxy_with_realm_seam(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        // Cold-cache fetch primes "first-tok".
        let mut s1 = proxy
            .fetch_blob(m.clone(), "p".into(), "sha256:stale".into())
            .await
            .expect("prime")
            .stream;
        let mut prime_bytes = Vec::new();
        while let Some(c) = s1.next().await {
            prime_bytes.extend_from_slice(&c.unwrap());
        }
        assert_eq!(prime_bytes, b"primed");
        // Second fetch: stale-token 401 → invalidate → re-exchange → success.
        let mut stream = proxy
            .fetch_blob(m, "p".into(), "sha256:stale".into())
            .await
            .expect("re-exchange flow")
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"finally");
    }

    /// At-most-one challenge round per request: stale-token 401 →
    /// invalidate → re-exchange → second 401 with
    /// `error="insufficient_scope"` surfaces as `Unauthorized`.
    /// No third re-exchange.
    #[tokio::test]
    async fn bearer_challenge_second_401_after_re_exchange_surfaces_unauthorized() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");
        let challenge_with_err = format!(
            r#"Bearer realm="{}/realm",service="svc",scope="repository:p:pull",error="insufficient_scope""#,
            server.uri()
        );

        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        // Cold-cache 401 (prime fetch only).
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:never"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        // Bearer first-tok: prime succeeds, second-fetch's stale-attempt 401s.
        let blob_phase = Arc::new(AtomicUsize::new(0));
        let blob_phase_clone = blob_phase.clone();
        let challenge_for_first = challenge.clone();
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:never"))
            .and(header(AUTHORIZATION, "Bearer first-tok"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = blob_phase_clone.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    ResponseTemplate::new(200).set_body_bytes(b"primed".as_slice())
                } else {
                    ResponseTemplate::new(401)
                        .insert_header("WWW-Authenticate", challenge_for_first.as_str())
                }
            })
            .expect(2)
            .mount(&server)
            .await;
        // After re-exchange to second-tok: 401 again carrying error="...".
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:never"))
            .and(header(AUTHORIZATION, "Bearer second-tok"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", challenge_with_err.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let phase = Arc::new(AtomicUsize::new(0));
        let phase_clone = phase.clone();
        // Realm hit exactly twice (prime + post-stale re-exchange).
        // A third hit would violate the at-most-one-challenge invariant.
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = phase_clone.fetch_add(1, Ordering::SeqCst);
                let tok = if n == 0 { "first-tok" } else { "second-tok" };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "token": tok,
                    "expires_in": 300,
                }))
            })
            .expect(2)
            .mount(&server)
            .await;

        let proxy = proxy_with_realm_seam(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        // Prime.
        let mut s1 = proxy
            .fetch_blob(m.clone(), "p".into(), "sha256:never".into())
            .await
            .expect("prime")
            .stream;
        let mut bytes = Vec::new();
        while let Some(c) = s1.next().await {
            bytes.extend_from_slice(&c.unwrap());
        }
        assert_eq!(bytes, b"primed");
        // Second fetch: stale 401 → re-exchange → second 401 → Unauthorized.
        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:never".into())
            .await
            .err()
            .expect("must surface 401 verbatim");
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Unauthorized));
    }

    /// Two mappings, same upstream URL, same challenge, different
    /// `secret_ref` values: the cache MUST keep them separate.
    /// PAT-mapping carries the PAT-issued token; anonymous mapping
    /// carries the anonymous-issued token. Neither sees the other's
    /// bearer.
    #[tokio::test]
    async fn bearer_challenge_cred_identity_isolation() {
        use hort_domain::ports::secret_port::SecretSource;
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");
        let pat_ref = SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_PAT_TEST".into(),
        };

        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        // Both fetches start with a 401.
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:iso"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(2)
            .mount(&server)
            .await;

        // Realm receives PAT request → issues "pat-tok"; anon
        // request → issues "anon-tok". Match on Basic header presence.
        let pat_basic = {
            use base64::Engine as _;
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("oauth2:my-pat")
            )
        };
        Mock::given(method("GET"))
            .and(path("/realm"))
            .and(header(AUTHORIZATION, pat_basic.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "pat-tok",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;
        let realm_anon = |req: &wiremock::Request| -> bool {
            req.url.path() == "/realm" && !req.headers.contains_key(AUTHORIZATION)
        };
        Mock::given(method("GET"))
            .and(realm_anon)
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "anon-tok",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&server)
            .await;

        // Resource fetch must carry the right token per mapping.
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:iso"))
            .and(header(AUTHORIZATION, "Bearer pat-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pat-blob".as_slice()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:iso"))
            .and(header(AUTHORIZATION, "Bearer anon-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"anon-blob".as_slice()))
            .expect(1)
            .mount(&server)
            .await;

        // Stub `SecretPort` that resolves the PAT ref to "my-pat" and
        // returns NotFound for any other ref.
        struct StubSecretPort {
            target: SecretRef,
            value: Vec<u8>,
        }
        impl SecretPort for StubSecretPort {
            fn resolve<'a>(
                &'a self,
                reference: &'a SecretRef,
            ) -> BoxFuture<'a, DomainResult<SecretValue>> {
                let matched = reference == &self.target;
                let bytes = self.value.clone();
                Box::pin(async move {
                    if matched {
                        Ok(SecretValue::from_bytes(bytes))
                    } else {
                        Err(DomainError::Invariant("secret not found".into()))
                    }
                })
            }
        }
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // Seeded seam: the realm wiremock advertises is
        // `http://127.0.0.1:<port>`, which both realm gates refuse on
        // the production (empty) seam. See `proxy_with_realm_seam`.
        let proxy = HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(StubSecretPort {
                target: pat_ref.clone(),
                value: b"my-pat".to_vec(),
            }),
            vec![*server.address()],
        )
        .unwrap();

        let mut m_pat = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        m_pat.secret_ref = Some(pat_ref);
        let m_anon = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);

        let mut s_pat = proxy
            .fetch_blob(m_pat, "p".into(), "sha256:iso".into())
            .await
            .expect("pat fetch")
            .stream;
        let mut pat_bytes = Vec::new();
        while let Some(c) = s_pat.next().await {
            pat_bytes.extend_from_slice(&c.unwrap());
        }
        assert_eq!(pat_bytes, b"pat-blob");

        let mut s_anon = proxy
            .fetch_blob(m_anon, "p".into(), "sha256:iso".into())
            .await
            .expect("anon fetch")
            .stream;
        let mut anon_bytes = Vec::new();
        while let Some(c) = s_anon.next().await {
            anon_bytes.extend_from_slice(&c.unwrap());
        }
        assert_eq!(anon_bytes, b"anon-blob");
    }

    /// `secret_ref = Some(...)` but the `SecretPort` returns
    /// `Err(NotFound)`: the realm exchange MUST NOT silently anonymise.
    /// The error surfaces as fetch_failed (NetworkError). Operator-wired
    /// secret resolution is fail-fast; there is no fall-through-to-
    /// anonymous path.
    #[tokio::test]
    async fn bearer_challenge_secret_not_found_surfaces_fetch_failed() {
        use hort_domain::ports::secret_port::SecretSource;
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");

        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:orph"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Stub `SecretPort` always returns NotFound-shaped Err.
        struct AlwaysNone;
        impl SecretPort for AlwaysNone {
            fn resolve<'a>(
                &'a self,
                _reference: &'a SecretRef,
            ) -> BoxFuture<'a, DomainResult<SecretValue>> {
                Box::pin(async { Err(DomainError::Invariant("not found".into())) })
            }
        }
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // Seeded seam. The realm `challenge_header` advertises is
        // `http://127.0.0.1:<port>`, which the scheme gate refuses on
        // the production (empty) seam — and that refusal would preempt
        // the resolution failure this test is about, since the gates
        // now run first. Seeding the seam makes the broken `SecretPort`
        // the only thing left that can end the exchange.
        let proxy = HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(AlwaysNone),
            vec![*server.address()],
        )
        .unwrap();
        let mut m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        m.secret_ref = Some(SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_MISSING".into(),
        });

        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:orph".into())
            .await
            .err()
            .expect("must surface secret-not-found as fetch_failed");
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::NetworkError));
    }

    /// Secret resolution `Err`: adapter MUST NOT silently anonymise.
    /// Surface a classified error (we map this to NetworkError —
    /// infrastructure dependency failure).
    #[tokio::test]
    async fn bearer_challenge_secret_resolution_err_surfaces_fetch_failed() {
        use hort_domain::ports::secret_port::SecretSource;
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");

        let no_authz =
            |req: &wiremock::Request| -> bool { !req.headers.contains_key(AUTHORIZATION) };
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:dep"))
            .and(no_authz)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Realm must NOT be hit — the secret resolution failure
        // short-circuits before we get there.
        struct AlwaysErr;
        impl SecretPort for AlwaysErr {
            fn resolve<'a>(
                &'a self,
                _reference: &'a SecretRef,
            ) -> BoxFuture<'a, DomainResult<SecretValue>> {
                Box::pin(async { Err(DomainError::Invariant("read failure".into())) })
            }
        }
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // Seeded seam. The realm `challenge_header` advertises is
        // `http://127.0.0.1:<port>`, which the scheme gate refuses on
        // the production (empty) seam — and that refusal would preempt
        // the resolution failure this test is about, since the gates
        // now run first. Seeding the seam makes the broken `SecretPort`
        // the only thing left that can end the exchange.
        let proxy = HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(AlwaysErr),
            vec![*server.address()],
        )
        .unwrap();
        let mut m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        m.secret_ref = Some(SecretRef {
            source: SecretSource::File,
            location: "/run/secrets/never".into(),
        });

        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:dep".into())
            .await
            .err()
            .expect("must propagate secrets-store error");
        // Mapped to NetworkError (infrastructure dependency failure).
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::NetworkError));
    }

    /// Basic-auth resolve `Err`: must surface a sentinel-prefixed
    /// classified error, NOT a bare `DomainError::Invariant`. Without
    /// the wrap, `classify_error` returns `None` and the metric label
    /// defaults to `parse_error` — wrong kind for an
    /// infrastructure-dependency failure. Mirrors the BearerChallenge
    /// realm-exchange wrap (see
    /// `bearer_challenge_secret_resolution_err_surfaces_fetch_failed`).
    #[tokio::test]
    async fn basic_secret_resolution_err_surfaces_classified_network_error() {
        use hort_domain::ports::secret_port::SecretSource;
        let server = MockServer::start().await;

        // The realm/upstream must NOT be hit — the secret-resolution
        // failure short-circuits inside `authorization_header` before
        // any HTTP traffic.
        struct AlwaysErr;
        impl SecretPort for AlwaysErr {
            fn resolve<'a>(
                &'a self,
                _reference: &'a SecretRef,
            ) -> BoxFuture<'a, DomainResult<SecretValue>> {
                Box::pin(async { Err(DomainError::Invariant("read failure".into())) })
            }
        }
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AlwaysErr)).unwrap();
        let mut m = mapping(
            &server.uri(),
            "",
            UpstreamAuth::Basic {
                username: "oauth2".into(),
            },
        );
        m.secret_ref = Some(SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_MISSING_BASIC".into(),
        });

        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:dep".into())
            .await
            .err()
            .expect("must propagate secrets-store error");
        // Sentinel must round-trip through classify_error — without
        // the wrap this returns None and the metric label degenerates
        // to `parse_error`.
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::NetworkError));
    }

    // ----------------------------------------------------------------------
    // Basic-auth header construction
    //
    // Exercises the Basic-auth path inside `authorization_header`. The
    // assertion is the *value* of the constructed header — the Zeroizing
    // wrapping itself is not portably testable (drop-time memory clearing
    // leaves no observable side-effect at the type level), so the
    // contract is pinned by:
    //   1. This wire-format test (the bytes look right).
    //   2. The source-level `Zeroizing<String>` annotations on every
    //      intermediate (reviewer enforces).
    // ----------------------------------------------------------------------

    /// Stub `SecretPort` that returns a fixed byte payload — used to
    /// exercise the Basic-auth path of `authorization_header` end-to-
    /// end without touching any process env.
    struct FixedSecretPort {
        bytes: Vec<u8>,
    }
    impl SecretPort for FixedSecretPort {
        fn resolve<'a>(
            &'a self,
            _reference: &'a SecretRef,
        ) -> BoxFuture<'a, DomainResult<SecretValue>> {
            let bytes = self.bytes.clone();
            Box::pin(async move { Ok(SecretValue::from_bytes(bytes)) })
        }
    }

    #[tokio::test]
    async fn basic_auth_header_value_matches_base64_username_colon_password() {
        use base64::Engine as _;
        use hort_domain::ports::secret_port::SecretSource;

        // Wire the upstream to expect exactly one request carrying the
        // Basic-auth header for `myuser:hunter2`. wiremock's
        // `header(...)` matcher checks an exact-string match; if the
        // adapter's intermediate-string handling drops a byte (or
        // adds whitespace) the mock returns 4xx and the test fails.
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("myuser:hunter2")
        );

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:basic"))
            .and(header(AUTHORIZATION, expected_basic.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("docker-content-digest", "sha256:basic")
                    .set_body_bytes(b"basic-blob".as_slice()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let port = Arc::new(FixedSecretPort {
            bytes: b"hunter2".to_vec(),
        });
        let proxy = HttpUpstreamProxy::new(cfg, port).unwrap();

        let mut m = mapping(
            &server.uri(),
            "",
            UpstreamAuth::Basic {
                username: "myuser".into(),
            },
        );
        m.secret_ref = Some(SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_BASIC_TEST".into(),
        });

        let mut stream = proxy
            .fetch_blob(m, "p".into(), "sha256:basic".into())
            .await
            .expect("fetch_blob with Basic auth")
            .stream;
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(body, b"basic-blob");
    }

    /// Boundary: empty password still produces a syntactically valid
    /// `Basic base64("user:")` header. The Zeroizing<String> wrapping
    /// does not change the encoded bytes — this test guards against a
    /// future refactor that accidentally trims trailing empties.
    #[tokio::test]
    async fn basic_auth_header_handles_empty_password() {
        use base64::Engine as _;
        use hort_domain::ports::secret_port::SecretSource;

        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("u:")
        );

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:empty"))
            .and(header(AUTHORIZATION, expected_basic.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("docker-content-digest", "sha256:empty")
                    .set_body_bytes(b"e".as_slice()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let port = Arc::new(FixedSecretPort { bytes: vec![] });
        let proxy = HttpUpstreamProxy::new(cfg, port).unwrap();

        let mut m = mapping(
            &server.uri(),
            "",
            UpstreamAuth::Basic {
                username: "u".into(),
            },
        );
        m.secret_ref = Some(SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_EMPTY".into(),
        });

        let mut stream = proxy
            .fetch_blob(m, "p".into(), "sha256:empty".into())
            .await
            .expect("fetch_blob")
            .stream;
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(body, b"e");
    }

    /// Malformed `WWW-Authenticate` header (Basic instead of Bearer):
    /// surface 401 verbatim, no exchange attempt.
    #[tokio::test]
    async fn bearer_challenge_malformed_www_authenticate_header_surfaces_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:bad"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", "Basic realm=\"x\""),
            )
            .expect(1)
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:bad".into())
            .await
            .err()
            .expect("malformed challenge surfaces 401");
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Unauthorized));
    }

    /// Realm 5xx: classified error surfaces, NOT a silent retry.
    #[tokio::test]
    async fn bearer_challenge_realm_5xx_surfaces_classified_error() {
        let server = MockServer::start().await;
        let challenge = challenge_header(&server, "repository:p:pull");
        Mock::given(method("GET"))
            .and(path("/v2/p/blobs/sha256:r5xx"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        let proxy = proxy_with_realm_seam(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        let err = proxy
            .fetch_blob(m, "p".into(), "sha256:r5xx".into())
            .await
            .err()
            .expect("realm 5xx propagates");
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Upstream5xx));
    }

    // -- classify_error round-trip --------------------------------------

    #[test]
    fn classify_error_round_trips_known_kinds() {
        for kind in [
            UpstreamErrorKind::NotFound,
            UpstreamErrorKind::Unauthorized,
            UpstreamErrorKind::RateLimited,
            UpstreamErrorKind::Upstream4xx,
            UpstreamErrorKind::Upstream5xx,
            UpstreamErrorKind::NetworkError,
            UpstreamErrorKind::Timeout,
            UpstreamErrorKind::BodyTooLarge,
        ] {
            let err = classified_error(kind, "x");
            assert_eq!(classify_error(&err), Some(kind));
        }
    }

    #[test]
    fn classify_error_returns_none_for_unrelated_invariants() {
        let err = DomainError::Invariant("something else".into());
        assert!(classify_error(&err).is_none());
    }

    // -- Trait-object plumbing ------------------------------------------

    #[test]
    fn adapter_implements_port() {
        fn _assert_port<T: UpstreamProxy>() {}
        _assert_port::<HttpUpstreamProxy>();
    }

    // -- Metric emission ------------------------------------------------

    /// fetch_blob fires `hort_upstream_fetch_total` with
    /// `result=success` on a happy-path 200 and the configured
    /// `format` label.
    #[test]
    fn fetch_blob_emits_success_metric_with_format_label() {
        use metrics::{Key, Label};
        use metrics_util::debugging::DebuggingRecorder;
        use metrics_util::CompositeKey;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let server = MockServer::start().await;
                    Mock::given(method("GET"))
                        .and(path("/v2/p/blobs/sha256:ok"))
                        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".as_slice()))
                        .mount(&server)
                        .await;
                    let proxy = proxy_for(&server);
                    let m = mapping(&server.uri(), "ghcr/", UpstreamAuth::Anonymous);
                    let _ = proxy
                        .fetch_blob(m, "p".into(), "sha256:ok".into())
                        .await
                        .expect("happy path");
                });
        });

        let mut found = false;
        for (key, _, _, _) in snapshotter.snapshot().into_vec() {
            let CompositeKey { .. } = &key;
            let inner: &Key = key.key();
            if inner.name() != METRIC_FETCH {
                continue;
            }
            let mut format_ok = false;
            let mut upstream_ok = false;
            let mut result_ok = false;
            for label in inner.labels() {
                let Label { .. } = label;
                match label.key() {
                    "format" if label.value() == "oci" => format_ok = true,
                    "upstream" if label.value() == "ghcr" => upstream_ok = true,
                    "result" if label.value() == "success" => result_ok = true,
                    _ => {}
                }
            }
            if format_ok && upstream_ok && result_ok {
                found = true;
            }
        }
        assert!(
            found,
            "expected hort_upstream_fetch_total{{format=oci,upstream=ghcr,result=success}}"
        );
    }

    /// `hort_upstream_bearer_token_total` fires with the right labels:
    /// `result=exchange` on the cold-cache 401 dance, `result=cache_hit`
    /// on the subsequent warm-cache fetch.
    #[test]
    fn bearer_token_metric_fires_with_correct_labels_on_cache_miss_then_hit() {
        use metrics::{Key, Label};
        use metrics_util::debugging::DebuggingRecorder;
        use metrics_util::CompositeKey;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let server = MockServer::start().await;
                    let challenge = challenge_header(&server, "repository:p:pull");
                    let no_authz = |req: &wiremock::Request| -> bool {
                        !req.headers.contains_key(AUTHORIZATION)
                    };
                    Mock::given(method("GET"))
                        .and(path("/v2/p/blobs/sha256:m"))
                        .and(no_authz)
                        .respond_with(
                            ResponseTemplate::new(401)
                                .insert_header("WWW-Authenticate", challenge.as_str()),
                        )
                        .expect(1)
                        .mount(&server)
                        .await;
                    Mock::given(method("GET"))
                        .and(path("/realm"))
                        .respond_with(ResponseTemplate::new(200).set_body_json(
                            serde_json::json!({"token":"metric-tok","expires_in":300}),
                        ))
                        .expect(1)
                        .mount(&server)
                        .await;
                    Mock::given(method("GET"))
                        .and(path("/v2/p/blobs/sha256:m"))
                        .and(header(AUTHORIZATION, "Bearer metric-tok"))
                        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".as_slice()))
                        .expect(2)
                        .mount(&server)
                        .await;

                    let proxy = proxy_with_realm_seam(&server);
                    let m = mapping(&server.uri(), "ghcr/", UpstreamAuth::BearerChallenge);
                    let _ = proxy
                        .fetch_blob(m.clone(), "p".into(), "sha256:m".into())
                        .await
                        .expect("cold-cache");
                    let _ = proxy
                        .fetch_blob(m, "p".into(), "sha256:m".into())
                        .await
                        .expect("warm-cache");
                });
        });

        let mut exchange_count: u64 = 0;
        let mut cache_hit_count: u64 = 0;
        for (key, _, _, value) in snapshotter.snapshot().into_vec() {
            let CompositeKey { .. } = &key;
            let inner: &Key = key.key();
            if inner.name() != METRIC_BEARER_TOKEN {
                continue;
            }
            let mut format_ok = false;
            let mut upstream_ok = false;
            let mut which = None::<&str>;
            for label in inner.labels() {
                let Label { .. } = label;
                match label.key() {
                    "format" if label.value() == "oci" => format_ok = true,
                    "upstream" if label.value() == "ghcr" => upstream_ok = true,
                    "result" => which = Some(label.value()),
                    _ => {}
                }
            }
            if !(format_ok && upstream_ok) {
                continue;
            }
            let n = match value {
                metrics_util::debugging::DebugValue::Counter(n) => n,
                _ => 0,
            };
            match which {
                Some("exchange") => exchange_count += n,
                Some("cache_hit") => cache_hit_count += n,
                _ => {}
            }
        }
        assert_eq!(exchange_count, 1, "exchange counter should fire once");
        assert_eq!(cache_hit_count, 1, "cache_hit counter should fire once");
    }

    // -- Transport consent and the plaintext signal ----------------------
    //
    // A request that is not https is sent only under the mapping's
    // `insecure_upstream_url`; otherwise it is refused before a client is
    // chosen or a credential read. `hort_upstream_insecure_total` ticks
    // once per logical fetch — one `UpstreamProxy` call — that sent at
    // least one plaintext request: never for a refused one, never for a
    // consenting mapping's https request, and once however many plaintext
    // requests the fetch made.

    /// Run `scenario` on a current-thread runtime under a local debugging
    /// recorder and return the total of
    /// `hort_upstream_insecure_total{reason="scheme_http"}` it produced.
    fn insecure_ticks<F, Fut>(scenario: F) -> u64
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(scenario());
        });
        let mut total = 0;
        for (key, _, _, value) in snapshotter.snapshot().into_vec() {
            let inner = key.key();
            let scheme_http = inner
                .labels()
                .any(|l| l.key() == "reason" && l.value() == "scheme_http");
            if inner.name() == "hort_upstream_insecure_total" && scheme_http {
                if let DebugValue::Counter(n) = value {
                    total += n;
                }
            }
        }
        total
    }

    /// The remedy every transport-consent refusal must name.
    fn assert_is_a_plaintext_refusal(err: &DomainError) {
        assert_eq!(
            classify_error(err),
            Some(UpstreamErrorKind::ParseError),
            "a refused plaintext request is classified as the other refusals \
             of untrusted destinations are; got {err}"
        );
        assert!(
            err.to_string().contains("insecureUpstreamUrl: true"),
            "the refusal names the remedy; got {err}"
        );
    }

    /// Two consented plaintext fetches, two increments: the signal is per
    /// fetch, not one-shot per mapping.
    #[test]
    fn each_fetch_that_sent_plaintext_ticks_the_insecure_counter() {
        let ticks = insecure_ticks(|| async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v2/p/blobs/sha256:abc"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".as_slice()))
                .expect(2)
                .mount(&server)
                .await;
            let proxy = proxy_for(&server);
            let m = mapping_with_insecure(&server.uri(), "ghcr/", UpstreamAuth::Anonymous, true);
            for n in 1..=2 {
                proxy
                    .fetch_blob(m.clone(), "p".into(), "sha256:abc".into())
                    .await
                    .unwrap_or_else(|e| panic!("fetch {n} of 2: {e}"));
            }
        });
        assert_eq!(ticks, 2, "one increment per fetch that sent plaintext");
    }

    /// A consented plaintext fetch that is cancelled after its request
    /// left still ticks, once. The caller's deadline drops the fetch while
    /// the upstream is still answering — the shape of a `timeout_at`
    /// around upstream work, or of a client hanging up on a handler whose
    /// pull runs inline — and by then the request is on the wire. The
    /// signal is emitted by the fetch's drop guard, so it does not depend
    /// on the fetch running to the end.
    #[test]
    fn a_cancelled_fetch_that_sent_plaintext_still_ticks_once() {
        let ticks = insecure_ticks(|| async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v2/p/blobs/sha256:abc"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(b"x".as_slice())
                        .set_delay(Duration::from_secs(5)),
                )
                .mount(&server)
                .await;
            let proxy = proxy_for(&server);
            let m = mapping_with_insecure(&server.uri(), "ghcr/", UpstreamAuth::Anonymous, true);
            let fetch = proxy.fetch_blob(m, "p".into(), "sha256:abc".into());
            assert!(
                tokio::time::timeout(Duration::from_millis(400), fetch)
                    .await
                    .is_err(),
                "the upstream answers after the deadline"
            );
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                1,
                "the plaintext request left before the fetch was dropped"
            );
        });
        assert_eq!(
            ticks, 1,
            "a cancelled fetch reports the plaintext it sent, once"
        );
    }

    /// One logical fetch that sends two plaintext requests — the referrers
    /// API and then its tag-scheme fallback — ticks once. The counter
    /// counts fetches, so a fallback leg cannot double one.
    #[test]
    fn a_fetch_with_two_plaintext_requests_ticks_the_insecure_counter_once() {
        let ticks = insecure_ticks(|| async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!(
                    "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
                )))
                .respond_with(ResponseTemplate::new(404))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!(
                    "/v2/library/nginx/manifests/{REFERRERS_SIG_TAG}"
                )))
                .respond_with(ResponseTemplate::new(404))
                .expect(1)
                .mount(&server)
                .await;
            let proxy = proxy_for(&server);
            let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
            proxy
                .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
                .await
                .expect("both legs 404 → no referrers");
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        });
        assert_eq!(
            ticks, 1,
            "two plaintext requests in one fetch are one fetch"
        );
    }

    /// A plaintext request the mapping does not consent to is refused
    /// before it is sent — the server sees nothing — and ticks nothing:
    /// no plaintext byte left. This is the shape a mapping re-pointed at
    /// an `http://` host by field assignment had.
    #[test]
    fn a_refused_plaintext_request_reaches_no_server_and_ticks_nothing() {
        let ticks = insecure_ticks(|| async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".as_slice()))
                .expect(0)
                .mount(&server)
                .await;
            let proxy = proxy_for(&server);
            let m = mapping_with_insecure(&server.uri(), "ghcr/", UpstreamAuth::Anonymous, false);
            let Err(err) = proxy.fetch_blob(m, "p".into(), "sha256:abc".into()).await else {
                panic!("a plaintext request without the opt-in must be refused");
            };
            assert_is_a_plaintext_refusal(&err);
        });
        assert_eq!(ticks, 0, "a refused request sent nothing in plaintext");
    }

    /// The flag widens what may be sent; it is not the signal. A consenting
    /// mapping whose request is https sends nothing in the clear and ticks
    /// nothing — the counter means "a plaintext request got through", not "the
    /// flag is set".
    #[test]
    fn an_https_fetch_under_the_opt_in_ticks_nothing() {
        let ticks = insecure_ticks(|| async {
            let fixture = make_tls_fixture("127.0.0.1");
            let addr = tls_test_server(&fixture).await;
            let url = format!("https://127.0.0.1:{}", addr.port());
            let mut m = mapping_with_insecure(&url, "", UpstreamAuth::Anonymous, true);
            m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
            let proxy = proxy_for_tls_with_secrets(
                addr,
                StaticSecretPort {
                    ca_pem: Some(fixture.ca_pem.into_bytes()),
                    cert_pem: None,
                    key_pem: None,
                },
            );
            let fetch = proxy
                .fetch_artifact(m, "/pkg.tgz".into())
                .await
                .expect("an https fetch under the opt-in succeeds");
            assert_eq!(drain_artifact(fetch).await, b"tls-ok");
        });
        assert_eq!(ticks, 0, "an encrypted request is not a plaintext one");
    }

    /// The Cargo client-driven pull hands `fetch_artifact` the absolute
    /// download URL it composed from the index's `config.json`. A `dl`
    /// naming `http://` under an https mapping without the opt-in is
    /// refused at the port, ahead of any request: the public IP literal
    /// passes the SSRF guard without a DNS lookup, so the consent gate is
    /// the only thing left that can refuse it, and nothing is dialled.
    #[test]
    fn a_plaintext_download_url_under_a_non_consenting_mapping_is_refused_at_the_port() {
        let ticks = insecure_ticks(|| async {
            let proxy = proxy_for_format_without_server("cargo");
            let m = mapping("https://index.crates.io", "", UpstreamAuth::Anonymous);
            let Err(err) = proxy
                .fetch_artifact(
                    m,
                    "http://1.1.1.1/api/v1/crates/serde/1.0.0/download".into(),
                )
                .await
            else {
                panic!("a plaintext dl URL must be refused without the opt-in");
            };
            assert_is_a_plaintext_refusal(&err);
        });
        assert_eq!(ticks, 0);
    }

    /// The same refusal observed at the server: an absolute plaintext URL
    /// under an https mapping without the opt-in is never requested.
    /// Driven through `fetch_artifact_url` because wiremock binds loopback,
    /// which the SSRF guard on the public entry point refuses first.
    #[tokio::test]
    async fn a_plaintext_absolute_url_under_a_non_consenting_mapping_is_never_requested() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".as_slice()))
            .expect(0)
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping("https://index.crates.io", "", UpstreamAuth::Anonymous);
        let absolute = format!("{}/crates/serde/serde-1.0.0.crate", server.uri());
        let Err(err) = proxy.fetch_artifact_url(&m, &absolute, &absolute).await else {
            panic!("a plaintext absolute URL must be refused without the opt-in");
        };
        assert_is_a_plaintext_refusal(&err);
    }

    /// The credential is never sent in the clear without consent. A
    /// Basic-auth mapping pointed at a plaintext host without the opt-in —
    /// what an `http://` index override assigned onto the catch-all
    /// mapping produced — sends no request at all, so no `Authorization`
    /// header can reach one, and the secret is never even read out of the
    /// `SecretPort`.
    #[tokio::test]
    async fn a_credentialed_mapping_without_the_opt_in_never_reads_or_sends_its_secret() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"{}".as_slice()))
            .expect(0)
            .mount(&server)
            .await;
        let (proxy, resolves) = counting_realm_proxy(&[]);
        let mut m = basic_oauth2_mapping(&server.uri());
        m.insecure_upstream_url = false;
        let Err(err) = proxy
            .fetch_metadata(m, "/config.json".into(), Vec::new())
            .await
        else {
            panic!("a plaintext request without the opt-in must be refused");
        };
        assert_is_a_plaintext_refusal(&err);
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "no request, so no Authorization header, reached the plaintext host"
        );
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            0,
            "the refusal precedes the credential read"
        );
    }

    /// A send outside any `UpstreamProxy` entry point is its own logical
    /// fetch; it signals rather than leaving unseen.
    #[test]
    fn a_plaintext_send_outside_an_entry_point_still_signals() {
        let ticks = insecure_ticks(|| async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
            let proxy = proxy_for(&server);
            let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
            let url = format!("{}/x", server.uri());
            proxy
                .send_with_challenge(&m, Method::GET, &url, "artifact", &[])
                .await
                .expect("consented plaintext send");
        });
        assert_eq!(ticks, 1);
    }

    // -- Per-hop transport consent ----------------------------------------
    //
    // The origin is https (an in-process rustls server under a test CA)
    // and answers `302` to a plaintext wiremock. The mapping carries only
    // a CA bundle, so its client presents no identity and keeps
    // `HopBinding::AnyOrigin`, and it runs on the operator-configured
    // posture, which has no routability leg — the transport-consent leg is
    // the only thing left that can refuse the hop.

    /// An https origin whose every path redirects to `location`, a proxy
    /// that trusts it, and its CA-only mapping with or without the opt-in.
    async fn https_origin_redirecting_to(
        location: String,
        insecure: bool,
    ) -> (HttpUpstreamProxy, RepositoryUpstreamMapping) {
        let fixture = make_tls_fixture("127.0.0.1");
        let app = axum::Router::new().fallback(move || {
            let location = location.clone();
            async move { (StatusCode::FOUND, [(reqwest::header::LOCATION, location)]) }
        });
        let addr = tls_server_with(&fixture, app).await;
        let url = format!("https://127.0.0.1:{}", addr.port());
        let mut m = mapping_with_insecure(&url, "", UpstreamAuth::Anonymous, insecure);
        m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
        let proxy = proxy_for_tls_with_secrets(
            addr,
            StaticSecretPort {
                ca_pem: Some(fixture.ca_pem.into_bytes()),
                cert_pem: None,
                key_pem: None,
            },
        );
        (proxy, m)
    }

    /// The downgrade: an https request redirected to `http://` under a
    /// mapping without the opt-in is refused with the same classified
    /// error and remedy as an unconsented first request, the plaintext
    /// target is never connected to, and nothing ticks.
    #[test]
    fn an_https_request_redirected_to_plaintext_is_refused_without_consent() {
        let ticks = insecure_ticks(|| async {
            let plaintext = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"downgraded".as_slice()))
                .expect(0)
                .mount(&plaintext)
                .await;
            let (proxy, m) =
                https_origin_redirecting_to(format!("{}/pkg.tgz", plaintext.uri()), false).await;
            let Err(err) = proxy.fetch_artifact(m, "/pkg.tgz".into()).await else {
                panic!("a redirect to plaintext without the opt-in must be refused");
            };
            assert_is_a_plaintext_refusal(&err);
            assert!(
                err.to_string().contains("redirect hop"),
                "the refusal says it was the hop; got {err}"
            );
            assert!(
                plaintext.received_requests().await.unwrap().is_empty(),
                "the plaintext target must never be reached"
            );
        });
        assert_eq!(ticks, 0, "a refused hop sent nothing in plaintext");
    }

    /// The same hop under the opt-in is followed, and signals: the first
    /// request was https, so the one tick is the hop's — the counter means
    /// "a plaintext hop happened", wherever in the chain it was.
    #[test]
    fn an_https_request_redirected_to_plaintext_proceeds_with_the_signal_under_consent() {
        let ticks = insecure_ticks(|| async {
            let plaintext = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/pkg.tgz"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"downgraded".as_slice()))
                .expect(1)
                .mount(&plaintext)
                .await;
            let (proxy, m) =
                https_origin_redirecting_to(format!("{}/pkg.tgz", plaintext.uri()), true).await;
            let fetch = proxy
                .fetch_artifact(m, "/pkg.tgz".into())
                .await
                .expect("a consented plaintext hop is followed");
            assert_eq!(drain_artifact(fetch).await, b"downgraded");
        });
        assert_eq!(ticks, 1, "the consented plaintext hop signals once");
    }

    /// A plaintext request whose plaintext hop is followed under consent is
    /// still one logical fetch with plaintext in it: one tick, not two.
    #[test]
    fn a_plaintext_request_and_its_plaintext_hop_tick_once() {
        let ticks = insecure_ticks(|| async {
            let origin = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/final"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"hop".as_slice()))
                .expect(1)
                .mount(&origin)
                .await;
            mount_redirect(&origin, &format!("{}/final", origin.uri())).await;
            let proxy = proxy_for(&origin);
            let m = mapping(&origin.uri(), "", UpstreamAuth::Anonymous);
            let fetch = proxy
                .fetch_artifact(m, "/pkg.tgz".into())
                .await
                .expect("a consented plaintext chain is followed");
            assert_eq!(drain_artifact(fetch).await, b"hop");
        });
        assert_eq!(ticks, 1);
    }

    /// The leg admits an encrypted hop under the opt-in and records
    /// nothing: a consenting mapping whose redirect stays on https sends
    /// nothing in the clear, so nothing ticks.
    #[test]
    fn an_encrypted_hop_under_the_opt_in_is_followed_and_ticks_nothing() {
        let ticks = insecure_ticks(|| async {
            let fixture = make_tls_fixture("127.0.0.1");
            let app = axum::Router::new()
                .route(
                    "/pkg.tgz",
                    axum::routing::get(|| async {
                        (StatusCode::FOUND, [(reqwest::header::LOCATION, "/final")])
                    }),
                )
                .fallback(|| async { (StatusCode::OK, "final") });
            let addr = tls_server_with(&fixture, app).await;
            let url = format!("https://127.0.0.1:{}", addr.port());
            let mut m = mapping_with_insecure(&url, "", UpstreamAuth::Anonymous, true);
            m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
            let proxy = proxy_for_tls_with_secrets(
                addr,
                StaticSecretPort {
                    ca_pem: Some(fixture.ca_pem.into_bytes()),
                    cert_pem: None,
                    key_pem: None,
                },
            );
            let fetch = proxy
                .fetch_artifact(m, "/pkg.tgz".into())
                .await
                .expect("an https hop is followed");
            assert_eq!(drain_artifact(fetch).await, b"final");
        });
        assert_eq!(ticks, 0, "an encrypted hop is not a plaintext one");
    }

    /// A plaintext hop the consent leg admits and the routability leg
    /// then refuses sent nothing in plaintext, and ticks nothing. This
    /// pins the hop side's ordering: the policy marks the fetch only after
    /// every leg it owns has admitted the hop, so a mark made as soon as
    /// the consent leg admitted it — ahead of routability — turns this
    /// red.
    ///
    /// The origin is `https`, so the request leg sends nothing in the
    /// clear and the hop is the only thing that could mark the fetch. It
    /// is named by its loopback IP literal on a foreign-origin request, so
    /// the request runs on the upstream-nominated client — the posture
    /// that holds the routability leg — and the initial dial is not what
    /// refuses. That client trusts the test CA through the process-wide
    /// bundle, as it would trust an internal CA in production.
    #[test]
    fn a_consented_plaintext_hop_refused_by_routability_ticks_nothing() {
        let ticks = insecure_ticks(|| async {
            let fixture = make_tls_fixture("127.0.0.1");
            let app = axum::Router::new().fallback(|| async {
                (
                    StatusCode::FOUND,
                    [(
                        reqwest::header::LOCATION,
                        "http://169.254.169.254/latest/meta-data/",
                    )],
                )
            });
            let addr = tls_server_with(&fixture, app).await;
            let anchors =
                ExtraTrustAnchors::parse_pem(fixture.ca_pem.as_bytes()).expect("parse test CA PEM");
            let proxy = HttpUpstreamProxy::new(
                HttpUpstreamProxyConfig {
                    extra_trust_anchors: Some(anchors),
                    ..redirect_cfg(5)
                },
                Arc::new(AnonymousFallbackPort),
            )
            .unwrap();
            let m = https_mapping_consenting_to_plaintext("https://pypi.org");
            let absolute = format!("https://127.0.0.1:{}/index/foo-1.0.tar.gz", addr.port());

            let Err(err) = proxy.fetch_artifact_url(&m, &absolute, &absolute).await else {
                panic!("a hop to link-local IMDS must be refused, not followed");
            };
            assert_eq!(classify_error(&err), Some(UpstreamErrorKind::ParseError));
            assert!(
                err.to_string().contains("blocked (SSRF)"),
                "the routability leg refused the hop, not the consent leg: {err}"
            );
        });
        assert_eq!(
            ticks, 0,
            "a hop refused after the consent leg admitted it sent nothing in plaintext"
        );
    }

    // -- The WARN lines an operator reads ------------------------------------

    /// A subscriber that keeps every event as its level and its fields
    /// rendered `name=value`. Hand-rolled on `tracing`'s own trait so the
    /// crate needs no subscriber dependency for one test.
    #[derive(Clone, Default)]
    struct EventCapture(Arc<Mutex<Vec<(tracing::Level, String)>>>);

    impl tracing::Subscriber for EventCapture {
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = String::new();
            event.record(
                &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                    line.push_str(&format!("{}={value:?} ", field.name()));
                },
            );
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), line));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// A process-global subscriber interested in every callsite that
    /// enables no event. Without one, a sibling test thread that first
    /// reaches a WARN callsite with no subscriber of its own caches
    /// `Interest::never` for it, and can do so after the capture below has
    /// rebuilt the cache — silencing the very line the capture looks for.
    /// Interested-but-disabled keeps every callsite open without recording
    /// a sibling's events.
    struct InterestKeeper;

    impl tracing::Subscriber for InterestKeeper {
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            false
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, _: &tracing::Event<'_>) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn keep_every_callsite_interested() {
        static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INSTALLED.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(InterestKeeper);
        });
    }

    /// The WARN lines of a refused request, a refused hop, and a fetch
    /// that sent plaintext under the opt-in — each naming what an operator
    /// greps for: the remedy on a refusal, the mapping on the signal.
    #[test]
    fn each_refusal_and_the_signal_log_a_warn_naming_what_to_do() {
        keep_every_callsite_interested();
        let capture = EventCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        tracing::callsite::rebuild_interest_cache();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let server = MockServer::start().await;
                Mock::given(method("GET"))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".as_slice()))
                    .mount(&server)
                    .await;
                let proxy = proxy_for(&server);
                let refused =
                    mapping_with_insecure(&server.uri(), "", UpstreamAuth::Anonymous, false);
                assert!(proxy
                    .fetch_blob(refused, "p".into(), "sha256:abc".into())
                    .await
                    .is_err());
                let consenting = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
                proxy
                    .fetch_blob(consenting, "p".into(), "sha256:abc".into())
                    .await
                    .expect("consented plaintext fetch");

                let (proxy, m) =
                    https_origin_redirecting_to(format!("{}/pkg.tgz", server.uri()), false).await;
                assert!(proxy.fetch_artifact(m, "/pkg.tgz".into()).await.is_err());
            });

        let lines = capture.0.lock().unwrap().clone();
        let warn_containing = |needle: &str| {
            lines
                .iter()
                .find(|(level, line)| *level == tracing::Level::WARN && line.contains(needle))
                .map(|(_, line)| line.clone())
                .unwrap_or_else(|| panic!("no WARN containing {needle:?} in {lines:#?}"))
        };
        let request = warn_containing("refusing a plaintext upstream request");
        assert!(request.contains("insecureUpstreamUrl: true"), "{request}");
        assert!(request.contains("mapping_id="), "{request}");
        assert!(request.contains("upstream=_default"), "{request}");
        assert!(
            request.contains("request_origin=http://127.0.0.1"),
            "{request}"
        );
        let hop = warn_containing("upstream redirect hop refused");
        assert!(hop.contains("insecureUpstreamUrl: true"), "{hop}");
        assert!(hop.contains("requested_origin=https://127.0.0.1"), "{hop}");
        assert!(hop.contains("hop_origin=http://127.0.0.1"), "{hop}");
        let signal = warn_containing("let a plaintext (non-https) request through");
        assert!(signal.contains(r#"format="oci""#), "{signal}");
        assert!(signal.contains("mapping_id="), "{signal}");
        assert!(signal.contains("upstream=_default"), "{signal}");
    }

    /// A send made outside any logical fetch carries no mapping's consent
    /// into the policy, and is judged as consenting to nothing: a
    /// plaintext hop is refused.
    #[tokio::test]
    async fn a_hop_judged_with_no_consent_in_scope_is_refused() {
        let target = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&target)
            .await;
        let origin = MockServer::start().await;
        mount_redirect(&origin, &format!("{}/elsewhere", target.uri())).await;
        let proxy = proxy_for(&origin);
        let err = proxy
            .client
            .get(format!("{}/pkg.tgz", origin.uri()))
            .send()
            .await
            .expect_err("a plaintext hop with no consent in scope must be refused");
        assert_is_a_plaintext_refusal(&map_reqwest_send_error(&err));
        assert!(target.received_requests().await.unwrap().is_empty());
    }

    // -- Per-format instances ------------------------------------------
    // The `format` label is taken at construction, so the server read
    // path builds ONE INSTANCE PER SERVED FORMAT rather than fanning a
    // single instance out to the five inbound format crates. These tests
    // pin that the label an instance emits is its own — including on
    // `hort_upstream_insecure_total`, where an operator triaging "which
    // upstream is plaintext?" needs the format that actually fetched.

    /// One `Snapshotter::snapshot()` call's rows. Taken ONCE per test and
    /// passed to both helpers below: the debugging snapshotter drains
    /// counter values as it reads them, so a second `snapshot()` sees the
    /// same keys with zeroed counters.
    type SnapshotRows = Vec<(
        metrics_util::CompositeKey,
        Option<metrics::Unit>,
        Option<metrics::SharedString>,
        metrics_util::debugging::DebugValue,
    )>;

    /// Sum of `<metric>{format=<format>}` counter values in the snapshot.
    fn counter_total_for_format(rows: &SnapshotRows, metric: &str, format: &str) -> u64 {
        let mut total = 0u64;
        for (key, _, _, value) in rows {
            let inner: &metrics::Key = key.key();
            if inner.name() != metric {
                continue;
            }
            if !inner
                .labels()
                .any(|l| l.key() == "format" && l.value() == format)
            {
                continue;
            }
            if let metrics_util::debugging::DebugValue::Counter(n) = value {
                total += n;
            }
        }
        total
    }

    /// Every distinct `format` label value seen on `metric` — the
    /// negative half: proves no stray `oci` series was emitted alongside
    /// the expected ones.
    fn format_labels_seen(rows: &SnapshotRows, metric: &str) -> std::collections::BTreeSet<String> {
        let mut seen = std::collections::BTreeSet::new();
        for (key, _, _, _) in rows {
            let inner: &metrics::Key = key.key();
            if inner.name() != metric {
                continue;
            }
            for label in inner.labels() {
                if label.key() == "format" {
                    seen.insert(label.value().to_string());
                }
            }
        }
        seen
    }

    /// An insecure (plaintext) npm upstream must tick
    /// `hort_upstream_insecure_total{format="npm"}` — NOT `oci`.
    #[test]
    fn insecure_non_oci_upstream_emits_its_own_format_label() {
        use metrics_util::debugging::DebuggingRecorder;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let server = MockServer::start().await;
                    Mock::given(method("GET"))
                        .and(path("/left-pad/-/left-pad-1.3.0.tgz"))
                        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"tgz".as_slice()))
                        .mount(&server)
                        .await;
                    let proxy = proxy_for_format(&server, "npm");
                    let m = mapping_with_insecure(
                        &server.uri(),
                        "npmjs/",
                        UpstreamAuth::Anonymous,
                        true,
                    );
                    let _ = proxy
                        .fetch_artifact(m, "/left-pad/-/left-pad-1.3.0.tgz".into())
                        .await
                        .expect("npm tarball fetch");
                });
        });

        let rows = snapshotter.snapshot().into_vec();
        assert_eq!(
            counter_total_for_format(&rows, "hort_upstream_insecure_total", "npm"),
            1,
            "an insecure npm upstream must tick the counter under format=npm"
        );
        assert_eq!(
            format_labels_seen(&rows, "hort_upstream_insecure_total"),
            ["npm".to_string()].into_iter().collect(),
            "no other format label may appear — a hardcoded oci is the defect being closed"
        );
    }

    /// One `reqwest::Client` built once, N instances constructed on
    /// clones of it: every instance emits ITS OWN `format` label on the
    /// read-path fetch counter, and the shared connection pool is the
    /// only thing they have in common.
    #[test]
    fn instances_sharing_one_client_each_emit_their_own_format_label() {
        use metrics_util::debugging::DebuggingRecorder;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let server = MockServer::start().await;
                    Mock::given(method("GET"))
                        .and(path("/pkg.tar"))
                        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"body".as_slice()))
                        .mount(&server)
                        .await;

                    let config_for = |format_label: &str| HttpUpstreamProxyConfig {
                        timeout: Duration::from_secs(2),
                        ..HttpUpstreamProxyConfig::new(format_label)
                    };
                    // ONE client for the whole family.
                    let shared = HttpUpstreamProxy::build_client(&config_for("npm"))
                        .expect("shared client builds");
                    let secret_port: Arc<dyn SecretPort> = Arc::new(AnonymousFallbackPort);

                    for format_label in ["npm", "pypi", "cargo"] {
                        let proxy = HttpUpstreamProxy::with_client(
                            shared.clone(),
                            config_for(format_label),
                            secret_port.clone(),
                        );
                        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
                        let _ = proxy
                            .fetch_artifact(m, "/pkg.tar".into())
                            .await
                            .unwrap_or_else(|e| panic!("{format_label} fetch: {e:?}"));
                    }
                });
        });

        let rows = snapshotter.snapshot().into_vec();
        for format_label in ["npm", "pypi", "cargo"] {
            assert_eq!(
                counter_total_for_format(&rows, "hort_upstream_fetch_total", format_label),
                1,
                "each instance must attribute its fetch to its own format label",
            );
        }
        assert_eq!(
            format_labels_seen(&rows, "hort_upstream_fetch_total"),
            ["cargo", "npm", "pypi"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            "exactly the three constructed formats — no shared fallback label",
        );
    }

    // -------------------------------------------------------------------
    // fetch_metadata
    // -------------------------------------------------------------------

    /// Tripwire: a traversal-shaped `path` on `fetch_metadata` (which
    /// drives `do_fetch_metadata` -> `compose_url`) must reject with
    /// `Validation` and the wiremock upstream must record ZERO requests —
    /// proving the reject fires before any network I/O, not merely before
    /// a successful response.
    #[tokio::test]
    async fn fetch_metadata_rejects_traversal_path_before_any_request() {
        let server = MockServer::start().await;
        // Deliberately no `Mock::given(...).mount(...)` — any request that
        // reaches the server at all is itself the tripwire failure (wiremock
        // returns 501 for an unmatched request, which would also fail this
        // test's error-kind assertion below).
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_metadata(m, "/pypi/../../../etc/passwd".into(), Vec::new())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(err, DomainError::Validation(_)),
            "traversal path must reject with Validation, got {err:?}"
        );
        let recorded = server.received_requests().await.unwrap();
        assert_eq!(
            recorded.len(),
            0,
            "no upstream request must fire when the path is rejected before composition"
        );
    }

    /// 200 with body and an empty `accept` list → adapter does not
    /// specify a concrete media type. reqwest defaults to `Accept:
    /// */*`, which per RFC 7231 §5.3.2 is identical to omitting the
    /// header entirely ("client accepts all media types") and lets the
    /// upstream default decide content negotiation. Verified by the
    /// absence of any caller-supplied Accept value, not the literal
    /// absence of the header.
    #[tokio::test]
    async fn fetch_metadata_empty_accept_does_not_specify_a_media_type() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pypi/foo/1.0/json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/json")
                    .set_body_bytes(br#"{"info":{}}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let outcome = proxy
            .fetch_metadata(m, "/pypi/foo/1.0/json".into(), Vec::new())
            .await
            .expect("fetch_metadata");
        assert_eq!(body_of_metadata(&outcome), br#"{"info":{}}"#);
        let recorded = server.received_requests().await.unwrap();
        assert_eq!(recorded.len(), 1);
        let accept = recorded[0]
            .headers
            .get("accept")
            .map(|v| v.to_str().unwrap_or(""));
        // reqwest's default; semantically equivalent to omitted header.
        // Non-default value would mean we leaked extras into the request.
        assert!(
            matches!(accept, None | Some("*/*")),
            "empty accept list must not select a concrete media type, got: {accept:?}"
        );
    }

    /// 200 with body and a non-empty `accept` list → comma-joined
    /// header reaches the upstream verbatim per RFC 7231 §5.3.2.
    #[tokio::test]
    async fn fetch_metadata_non_empty_accept_is_comma_joined() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/simple/requests/"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(br#"{"files":[]}"#.as_slice()))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let outcome = proxy
            .fetch_metadata(
                m,
                "/simple/requests/".into(),
                vec![
                    "application/vnd.pypi.simple.v1+json".into(),
                    "text/html".into(),
                ],
            )
            .await
            .expect("fetch_metadata");
        assert_eq!(body_of_metadata(&outcome), br#"{"files":[]}"#);
        let recorded = server.received_requests().await.unwrap();
        assert_eq!(recorded.len(), 1);
        let accept = recorded[0]
            .headers
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(
            accept, "application/vnd.pypi.simple.v1+json, text/html",
            "non-empty accept list must be comma-joined per RFC 7231 §5.3.2"
        );
    }

    /// 404 → `not_found`.
    #[tokio::test]
    async fn fetch_metadata_404_maps_to_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pypi/missing/1.0/json"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_metadata(m, "/pypi/missing/1.0/json".into(), Vec::new())
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::NotFound));
    }

    /// 502 → `upstream_5xx`.
    #[tokio::test]
    async fn fetch_metadata_502_maps_to_upstream_5xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/foo"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_metadata(m, "/foo".into(), Vec::new())
            .await
            .err()
            .unwrap();
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Upstream5xx));
    }

    /// Body > cap → `MetadataTooLarge`. D2: honest classification +
    /// typed variant.
    #[tokio::test]
    async fn fetch_metadata_body_over_cap_maps_to_metadata_too_large() {
        let server = MockServer::start().await;
        // cap + 1 → just over.
        let oversized = vec![b'x'; TEST_METADATA_CAP as usize + 1];
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized))
            .mount(&server)
            .await;
        let proxy = proxy_for_with_caps(TEST_METADATA_CAP, TEST_MANIFEST_CAP);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_metadata(m, "/big".into(), Vec::new())
            .await
            .expect_err("oversize body must error");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::MetadataTooLarge)
        );
        assert!(
            matches!(
                err,
                DomainError::UpstreamBodyTooLarge {
                    fetch_class: FetchClass::Metadata,
                    ..
                }
            ),
            "expected typed UpstreamBodyTooLarge(Metadata); got {err:?}"
        );
    }

    /// Body exactly at the cap is accepted.
    #[tokio::test]
    async fn fetch_metadata_body_at_cap_is_accepted() {
        let server = MockServer::start().await;
        let at_cap = vec![b'x'; TEST_METADATA_CAP as usize];
        Mock::given(method("GET"))
            .and(path("/exact"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(at_cap.clone()))
            .mount(&server)
            .await;
        let proxy = proxy_for_with_caps(TEST_METADATA_CAP, TEST_MANIFEST_CAP);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let outcome = proxy
            .fetch_metadata(m, "/exact".into(), Vec::new())
            .await
            .expect("at-cap body accepted");
        assert_eq!(body_of_metadata(&outcome).len(), TEST_METADATA_CAP as usize);
    }

    /// Outbound TLS + streaming (ADR 0010 + ADR 0026): `do_fetch_metadata`
    /// must bail **mid-stream** when the cumulative bytes-read crosses
    /// the configured cap — not after `resp.bytes().await` has already
    /// buffered the whole thing into memory. A hostile upstream that
    /// opens the body and keeps streaming indefinitely must not be
    /// able to OOM the worker.
    ///
    /// The trivial `MetadataTooLarge` assertion alone does not
    /// distinguish streaming from buffered — both shapes would return
    /// the same error kind. The load-bearing assertion here is the
    /// *server-side observation*: a hand-rolled chunked-encoding
    /// server tracks how many bytes it managed to write before the
    /// client closed the connection. With the streaming pattern the
    /// client drops the connection right after crossing the cap; the
    /// buffered shape would read everything before checking length.
    ///
    /// The failure-on-buffered-impl story is intentional — this test
    /// goes red against any future regression that re-introduces a
    /// `bytes()/Vec<u8>` buffer before the cap check, even when the
    /// trivial cap-trip tests still pass.
    #[tokio::test]
    async fn fetch_metadata_streams_and_bails_mid_body_without_buffering_full_response() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // Stream 64 MiB in 64 KiB chunks against a 4 MiB cap. The
        // streaming implementation bails at the cap and closes the
        // connection, so the server observes only the cap plus a
        // transient in-flight window (kernel TCP send/receive buffers +
        // reqwest's `bytes_stream` read-ahead) — empirically ~3x cap on
        // fast loopback, and notably larger under CI buffer sizing. A
        // buffered `resp.bytes().await` shape, by contrast, reads the
        // full 64 MiB (16x cap) before the length check. We assert the
        // server pushed < 8x cap = 32 MiB: comfortably above realistic
        // in-flight buffering, yet far below the 16x-cap full body, so the
        // streaming-vs-buffered distinction stays unambiguous without
        // being fragile to kernel/CI buffer variance (the prior 3x-cap
        // threshold flaked when CI buffered ~3.1x cap).
        const STREAMING_TEST_CAP: u64 = 4 * 1024 * 1024;
        const TOTAL_BODY_BYTES: usize = 64 * 1024 * 1024;
        const CHUNK_SIZE: usize = 64 * 1024;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let bytes_pushed = Arc::new(AtomicUsize::new(0));
        let bytes_pushed_for_task = bytes_pushed.clone();

        let server_handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();

            // Drain the request — we do not parse it; the path is
            // fixed and there is exactly one expected request. Read
            // until CRLF-CRLF then stop reading the request.
            let mut req = Vec::with_capacity(256);
            let mut tmp = [0u8; 1024];
            loop {
                use tokio::io::AsyncReadExt;
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&tmp[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }

            // Write the response head with chunked transfer encoding
            // — Content-Length unknown / not pre-buffered, so the
            // server keeps streaming until either it is done or the
            // peer closes the socket.
            let head = b"HTTP/1.1 200 OK\r\n\
                Content-Type: application/json\r\n\
                Transfer-Encoding: chunked\r\n\
                Connection: close\r\n\
                \r\n";
            if sock.write_all(head).await.is_err() {
                return;
            }

            let chunk_payload = vec![b'x'; CHUNK_SIZE];
            let chunk_size_hex = format!("{CHUNK_SIZE:x}\r\n");
            let mut total = 0usize;
            while total < TOTAL_BODY_BYTES {
                if sock.write_all(chunk_size_hex.as_bytes()).await.is_err() {
                    break;
                }
                if sock.write_all(&chunk_payload).await.is_err() {
                    break;
                }
                if sock.write_all(b"\r\n").await.is_err() {
                    break;
                }
                total += CHUNK_SIZE;
                bytes_pushed_for_task.store(total, Ordering::SeqCst);
                // Yield so the client gets a chance to read between
                // chunks; without this the server can pre-stage the
                // entire 50 MiB into the kernel send buffer in one
                // tight loop on Linux and the streaming-vs-buffered
                // distinction is masked by buffering at a lower
                // layer.
                tokio::task::yield_now().await;
            }
            // Best-effort terminating chunk; the client may have
            // already dropped the connection.
            let _ = sock.write_all(b"0\r\n\r\n").await;
            let _ = sock.shutdown().await;
        });

        // Build a proxy with the streaming test cap — same trick
        // proxy_for uses for wiremock, but inlined because we are
        // using a raw TcpListener, not a MockServer.
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(5),
            metadata_cache_max_bytes: STREAMING_TEST_CAP,
            manifest_cache_max_bytes: TEST_MANIFEST_CAP,
            ..HttpUpstreamProxyConfig::new("test")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let m = mapping(
            &format!("http://{server_addr}"),
            "",
            UpstreamAuth::Anonymous,
        );

        let err = proxy
            .fetch_metadata(m, "/streaming-cap".into(), Vec::new())
            .await
            .expect_err("oversize streaming body must error");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::MetadataTooLarge),
            "cap overflow must classify as MetadataTooLarge: {err:?}"
        );

        // Give the server task a moment to observe the dropped
        // connection and stop pushing chunks. Without this, the test
        // can race against the server still being in its write loop
        // when we sample the counter.
        let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;

        let pushed = bytes_pushed.load(Ordering::SeqCst);
        // Memory-bounding assertion. With streaming + bail, the server
        // pushed roughly cap + a transient in-flight window (kernel TCP
        // send + receive buffers + reqwest's `bytes_stream` read-ahead).
        // The buffered shape (`resp.bytes().await`) pushes the full
        // TOTAL_BODY_BYTES = 16x cap = 64 MiB, so any threshold strictly
        // between the in-flight noise and 16x cap distinguishes streaming
        // from buffered. We use 8x cap (= TOTAL/2 = 32 MiB): a wide middle
        // that absorbs kernel/CI buffer variation without false positives
        // (the prior 3x-cap threshold flaked at ~3.1x cap).
        let upper = (8 * STREAMING_TEST_CAP) as usize;
        assert!(
            pushed < upper,
            "streaming bail must close the connection near the cap; \
             server observed {pushed} bytes pushed, expected < {upper} \
             ({} MiB cap, {} MiB total streamable). \
             A buffered `resp.bytes().await` impl reads the full \
             {} MiB before the length check, which is exactly the OOM \
             exposure this test catches.",
            STREAMING_TEST_CAP / (1024 * 1024),
            TOTAL_BODY_BYTES / (1024 * 1024),
            TOTAL_BODY_BYTES / (1024 * 1024),
        );
    }

    /// `compose_url` joins base and path with exactly one slash, even
    /// when base has a trailing slash and path lacks a leading one.
    #[test]
    fn compose_url_normalises_slashes() {
        assert_eq!(compose_url("https://h", "/a/b").unwrap(), "https://h/a/b");
        assert_eq!(compose_url("https://h/", "/a/b").unwrap(), "https://h/a/b");
        assert_eq!(compose_url("https://h", "a/b").unwrap(), "https://h/a/b");
        assert_eq!(compose_url("https://h/", "a/b").unwrap(), "https://h/a/b");
    }

    /// A `path` whose `/`-delimited segments contain a traversal-shaped
    /// segment — raw `..`/`.`, percent-encoded (`%2e%2e`, mixed-case hex),
    /// or spliced via a percent-encoded `/` — must reject before any URL
    /// is composed.
    #[test]
    fn compose_url_rejects_traversal_segments() {
        for bad in [
            "..",
            "../x",
            "a/../b",
            "a/..",
            "%2e%2e",
            "a/%2E%2e/b",
            "..%2fx",
        ] {
            let err =
                compose_url("https://h", bad).expect_err(&format!("{bad:?} must be rejected"));
            assert!(
                matches!(err, DomainError::Validation(_)),
                "{bad:?} must reject with Validation, got {err:?}"
            );
        }
    }

    /// A legitimate dot embedded WITHIN a segment (not a whole segment by
    /// itself) must not be rejected — the guard is per-segment equality,
    /// not substring matching.
    #[test]
    fn compose_url_accepts_embedded_dots() {
        assert_eq!(
            compose_url("https://h", "requests-2.31.0.tar.gz").unwrap(),
            "https://h/requests-2.31.0.tar.gz"
        );
        assert_eq!(
            compose_url("https://h", ".well-known/x").unwrap(),
            "https://h/.well-known/x"
        );
        assert_eq!(compose_url("https://h", "a..b").unwrap(), "https://h/a..b");
    }

    /// A `%` that is not part of a well-formed `%XX` escape (not enough
    /// trailing bytes, or the trailing bytes are not hex digits) passes
    /// through literally rather than being decoded or rejected — it can
    /// never decode to a `.`/`..` segment, so there is nothing to guard
    /// against, and a literal `%` in a filename is legitimate input.
    #[test]
    fn compose_url_leaves_malformed_percent_escapes_literal() {
        assert_eq!(
            compose_url("https://h", "50%off").unwrap(),
            "https://h/50%off"
        );
        assert_eq!(compose_url("https://h", "abc%").unwrap(), "https://h/abc%");
        assert_eq!(
            compose_url("https://h", "%zzpkg").unwrap(),
            "https://h/%zzpkg"
        );
    }

    // -------------------------------------------------------------------
    // parse_last_modified
    //
    // RFC 7231 §7.1.1.1 permits three HTTP-date forms; `httpdate` parses
    // all three. The contract is best-effort — None on absent, None on
    // unparseable, Some(DateTime<Utc>) on parseable.
    // -------------------------------------------------------------------

    /// IMF-fixdate (RFC 1123) — the modern preferred form. crates.io
    /// and most CDNs serve this shape.
    #[test]
    fn parse_last_modified_imf_fixdate_yields_utc() {
        let parsed = parse_last_modified(Some("Sun, 06 Nov 1994 08:49:37 GMT"))
            .expect("RFC 1123 IMF-fixdate must parse");
        let expected: DateTime<Utc> = DateTime::parse_from_rfc3339("1994-11-06T08:49:37Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(parsed, expected);
    }

    /// Absent header → `None`, no log noise.
    #[test]
    fn parse_last_modified_none_when_absent() {
        assert!(parse_last_modified(None).is_none());
    }

    /// Unparseable value → `None` (debug-logged at the call site,
    /// never an error).
    #[test]
    fn parse_last_modified_none_when_unparseable() {
        assert!(parse_last_modified(Some("not-a-date")).is_none());
        assert!(parse_last_modified(Some("")).is_none());
        assert!(parse_last_modified(Some("2024-13-99T99:99:99Z")).is_none());
    }

    // -------------------------------------------------------------------
    // Last-Modified on the response is surfaced through the envelope
    // returned by fetch_artifact / fetch_blob. Two wiremock tests pin
    // the present + absent cases for each method.
    // -------------------------------------------------------------------

    /// `fetch_artifact` returns the parsed Last-Modified when present.
    /// This is the cargo `.crate` tarball path's hint source.
    #[tokio::test]
    async fn fetch_artifact_surfaces_last_modified_when_present() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/serde-1.0.214.crate"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Last-Modified", "Mon, 06 Nov 2023 12:34:56 GMT")
                    .set_body_bytes(b"crate-bytes".as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let fetch = proxy
            .fetch_artifact(m, "/serde-1.0.214.crate".into())
            .await
            .expect("fetch_artifact");
        let expected: DateTime<Utc> = DateTime::parse_from_rfc3339("2023-11-06T12:34:56Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(fetch.last_modified, Some(expected));
    }

    /// `fetch_artifact` returns `last_modified = None` when the upstream
    /// omits the header — common case, must not log-spam.
    #[tokio::test]
    async fn fetch_artifact_last_modified_none_when_header_absent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/no-last-modified.crate"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"no-hint".as_slice()))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let fetch = proxy
            .fetch_artifact(m, "/no-last-modified.crate".into())
            .await
            .expect("fetch_artifact");
        assert_eq!(fetch.last_modified, None);
    }

    /// `fetch_blob` returns the parsed Last-Modified when present. This
    /// is the OCI config + layer blob path's hint source.
    #[tokio::test]
    async fn fetch_blob_surfaces_last_modified_when_present() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/blobs/sha256:lm"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                    .insert_header("docker-content-digest", "sha256:lm")
                    .set_body_bytes(b"blob-with-lm".as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let fetch = proxy
            .fetch_blob(m, "library/nginx".into(), "sha256:lm".into())
            .await
            .expect("fetch_blob");
        let expected: DateTime<Utc> = DateTime::parse_from_rfc3339("2015-10-21T07:28:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(fetch.last_modified, Some(expected));
    }

    /// `fetch_blob` `last_modified = None` when the upstream omits
    /// the header.
    #[tokio::test]
    async fn fetch_blob_last_modified_none_when_header_absent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/blobs/sha256:nolm"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("docker-content-digest", "sha256:nolm")
                    .set_body_bytes(b"blob-no-lm".as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let fetch = proxy
            .fetch_blob(m, "library/nginx".into(), "sha256:nolm".into())
            .await
            .expect("fetch_blob");
        assert_eq!(fetch.last_modified, None);
    }

    /// Unparseable `Last-Modified` → `None` (best-effort by contract).
    /// The fetch must still succeed.
    #[tokio::test]
    async fn fetch_artifact_unparseable_last_modified_is_none_not_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/garbled-lm.crate"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Last-Modified", "not-a-real-http-date")
                    .set_body_bytes(b"bytes".as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let fetch = proxy
            .fetch_artifact(m, "/garbled-lm.crate".into())
            .await
            .expect("fetch_artifact must succeed despite unparseable header");
        assert_eq!(
            fetch.last_modified, None,
            "unparseable header must yield None (best-effort by contract)"
        );
    }

    /// `fetch_manifest` surfaces the parsed `Last-Modified` when the
    /// upstream sets it. Mirrors `fetch_blob` / `fetch_artifact` so the
    /// OCI manifest path can anchor on its own publish-time hint under
    /// the `trust_upstream_publish_time` opt-in; without this, manifests
    /// would stay anchored on `ingested_at` while every blob in the same
    /// image released on its own age.
    #[tokio::test]
    async fn fetch_manifest_surfaces_last_modified_when_present() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .insert_header("docker-content-digest", "sha256:lmlm")
                    .insert_header("Last-Modified", "Tue, 15 Nov 2022 12:45:26 GMT")
                    .set_body_bytes(br#"{"schemaVersion":2}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let result = proxy
            .fetch_manifest(m, "library/nginx".into(), "latest".into(), Vec::new())
            .await
            .expect("fetch_manifest");
        let expected: DateTime<Utc> = DateTime::parse_from_rfc3339("2022-11-15T12:45:26Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            result.last_modified,
            Some(expected),
            "manifest Last-Modified must round-trip through ManifestFetch"
        );
    }

    /// `fetch_manifest` returns `last_modified = None` when the upstream
    /// omits the header. Common case (e.g. Docker Hub's `Last-Modified`
    /// is on the blob, not always the manifest); must not error or
    /// log-spam.
    #[tokio::test]
    async fn fetch_manifest_last_modified_none_when_header_absent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/manifests/no-lm"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .insert_header("docker-content-digest", "sha256:nolm")
                    .set_body_bytes(br#"{"schemaVersion":2}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let result = proxy
            .fetch_manifest(m, "library/nginx".into(), "no-lm".into(), Vec::new())
            .await
            .expect("fetch_manifest");
        assert_eq!(result.last_modified, None);
    }

    /// Unparseable `Last-Modified` on a manifest response yields `None`
    /// (best-effort), not an error. Mirrors the `fetch_artifact`
    /// precedent above.
    #[tokio::test]
    async fn fetch_manifest_unparseable_last_modified_is_none_not_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/library/nginx/manifests/garbled"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .insert_header("docker-content-digest", "sha256:garbled")
                    .insert_header("Last-Modified", "totally-not-an-http-date")
                    .set_body_bytes(br#"{"schemaVersion":2}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let result = proxy
            .fetch_manifest(m, "library/nginx".into(), "garbled".into(), Vec::new())
            .await
            .expect("fetch_manifest must succeed despite unparseable header");
        assert_eq!(
            result.last_modified, None,
            "unparseable header must yield None, not an ingest failure"
        );
    }

    // -------------------------------------------------------------------
    // fetch_artifact
    // -------------------------------------------------------------------

    /// Mapping-relative path success → composes onto upstream_url and
    /// streams the body.
    #[tokio::test]
    async fn fetch_artifact_relative_path_streams_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/foo-1.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"the-bytes".as_slice()))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let mut stream = proxy
            .fetch_artifact(m, "/foo-1.0.tar.gz".into())
            .await
            .expect("fetch_artifact")
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"the-bytes");
    }

    /// Absolute URL success on a public host (`127.0.0.1` is the only
    /// host wiremock binds to, so we have to allow it for the test by
    /// using a relative path; this case asserts the relative composition
    /// path is preferred when the path doesn't start with a scheme).
    /// The absolute-URL branch is exercised below by the SSRF test.
    #[tokio::test]
    async fn fetch_artifact_404_maps_to_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/missing.tar.gz"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let Err(err) = proxy.fetch_artifact(m, "/missing.tar.gz".into()).await else {
            panic!("404 must error")
        };
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::NotFound));
    }

    /// **A `410 Gone` on the content leg is a miss, not a broken upstream.**
    /// RFC 9110 §15.5.11: the resource "is no longer available at the origin
    /// server and that this condition is likely to be permanent" — for a
    /// registry that is an inventory statement, so it earns the same
    /// `not_found` classification as a `404`. Folded into the generic `4xx`
    /// bucket it rendered as a retryable 502/503 at the format layers.
    #[tokio::test]
    async fn fetch_artifact_410_maps_to_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gone.tar.gz"))
            .respond_with(ResponseTemplate::new(410))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let Err(err) = proxy.fetch_artifact(m, "/gone.tar.gz".into()).await else {
            panic!("410 must error")
        };
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::NotFound));
    }

    /// The classifier table itself, so the arms that must NOT move are
    /// pinned beside the one that did.
    ///
    /// `429` is the counter-case that matters: it is matched *before* the
    /// generic `(400..500)` arm, and it is the one `4xx` whose verdict is the
    /// opposite of a miss — the upstream asking for a retry. Reordering the
    /// arms so `429` fell into the generic bucket, or widening the
    /// `not_found` arm to a range, would turn a rate-limit into a permanent
    /// answer; that is what these rows are here to catch.
    #[test]
    fn the_status_classifier_reads_404_and_410_as_not_found_and_nothing_else() {
        for (status, expected) in [
            (404, UpstreamErrorKind::NotFound),
            // RFC 9110 §15.5.11 — permanently gone is an inventory
            // statement, so it is a miss.
            (410, UpstreamErrorKind::NotFound),
            (401, UpstreamErrorKind::Unauthorized),
            (403, UpstreamErrorKind::Unauthorized),
            (429, UpstreamErrorKind::RateLimited),
            // The `4xx` neighbours of `410` on both sides stay generic: the
            // arm is the two codes that state an inventory fact, not a range.
            (400, UpstreamErrorKind::Upstream4xx),
            (409, UpstreamErrorKind::Upstream4xx),
            (411, UpstreamErrorKind::Upstream4xx),
            (451, UpstreamErrorKind::Upstream4xx),
            (500, UpstreamErrorKind::Upstream5xx),
            (503, UpstreamErrorKind::Upstream5xx),
        ] {
            assert_eq!(
                map_reqwest_status(StatusCode::from_u16(status).unwrap()),
                expected,
                "status {status}"
            );
        }
    }

    /// The probe leg already read `410` as `Absent`
    /// ([`UpstreamExistence::from_http_status`]) while the content leg read
    /// it as a generic `4xx`. The two legs answer the same question about
    /// the same upstream, so a reader has to be able to see that they now
    /// agree — and that they still disagree about a `405`, which is an
    /// upstream refusing to answer rather than making a statement.
    #[test]
    fn the_content_leg_and_the_probe_leg_agree_on_404_and_410() {
        for status in [404u16, 410] {
            assert_eq!(
                map_reqwest_status(StatusCode::from_u16(status).unwrap()),
                UpstreamErrorKind::NotFound,
                "content leg, status {status}"
            );
            assert_eq!(
                UpstreamExistence::from_http_status(status),
                UpstreamExistence::Absent,
                "probe leg, status {status}"
            );
        }
        assert_eq!(
            UpstreamExistence::from_http_status(405),
            UpstreamExistence::Unknown,
            "a HEAD refusal is not a statement about the artifact"
        );
        assert_eq!(
            map_reqwest_status(StatusCode::from_u16(405).unwrap()),
            UpstreamErrorKind::Upstream4xx,
            "and on the content leg it is not a miss either"
        );
    }

    /// Absolute URL pointing at loopback → SSRF refusal before the
    /// network call, surfaced as Validation (parse_error metric).
    #[tokio::test]
    async fn fetch_artifact_absolute_url_loopback_is_refused() {
        let proxy = proxy_with_no_server();
        let m = mapping("http://example.invalid", "", UpstreamAuth::Anonymous);
        let Err(err) = proxy
            .fetch_artifact(m, "http://127.0.0.1:9/whatever".into())
            .await
        else {
            panic!("loopback URL must be refused")
        };
        assert!(
            matches!(err, DomainError::Validation(_)),
            "loopback refusal must produce DomainError::Validation, got {err:?}"
        );
    }

    /// Absolute URL pointing at link-local (169.254.169.254 — the
    /// canonical AWS IMDS address) is refused.
    #[tokio::test]
    async fn fetch_artifact_absolute_url_link_local_is_refused() {
        let proxy = proxy_with_no_server();
        let m = mapping("http://example.invalid", "", UpstreamAuth::Anonymous);
        let Err(err) = proxy
            .fetch_artifact(m, "http://169.254.169.254/latest/meta-data/".into())
            .await
        else {
            panic!("link-local URL must be refused")
        };
        assert!(matches!(err, DomainError::Validation(_)));
    }

    /// Absolute URL pointing at RFC 1918 private space is refused.
    #[tokio::test]
    async fn fetch_artifact_absolute_url_rfc1918_is_refused() {
        let proxy = proxy_with_no_server();
        let m = mapping("http://example.invalid", "", UpstreamAuth::Anonymous);
        let Err(err) = proxy
            .fetch_artifact(m, "http://10.0.0.1/secrets".into())
            .await
        else {
            panic!("RFC 1918 URL must be refused")
        };
        assert!(matches!(err, DomainError::Validation(_)));
    }

    fn proxy_with_no_server() -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(1),
            ..HttpUpstreamProxyConfig::new("test")
        };
        HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap()
    }

    // -- The connect-time DNS guard's scope: who chose the destination --
    //
    // The guard exists for the TOCTOU on a *metadata-supplied* absolute
    // URL: `check_ssrf_safe` resolves that host once at URL-validation
    // time and reqwest re-resolves independently at dial time, so a
    // rebind in between pivots to IMDS / RFC1918 / loopback. It is bound
    // to the clients that carry such a dial and to no others
    // (`EgressPosture`).
    //
    // The pair below is that boundary, driven on the production
    // constructor (`HttpUpstreamProxy::new`, empty allowlist seam) in
    // both directions, with the SAME host name on both sides so the only
    // difference is who named it:
    //
    //   - as `mapping.upstream_url` reached by a relative path, the dial
    //     happens — the operator wrote that destination down, and
    //     `resolve_artifact_url` already trusts it enough to compose onto
    //     it without calling `check_ssrf_safe` at all;
    //   - as an absolute URL out of upstream metadata, the dial is
    //     refused before any bytes leave the process.
    //
    // Neither test seeds the test-allowlist seam: each passes because of
    // the posture of the client its request was routed to, which is the
    // only thing that can carry this distinction (a resolver is bound at
    // `Client::builder()` time and cannot be varied per request). A test
    // that reached its own loopback through the seam would pass on either
    // posture and prove nothing about production.

    /// An operator-configured upstream whose host *name* resolves to a
    /// non-routable address — an internal Artifactory, an in-cluster
    /// verdaccio, an on-prem npm proxy — must be dialed.
    ///
    /// `localhost` is a host name, so hyper-util routes it through the
    /// bound `reqwest::dns::Resolve` (IP literals bypass any custom
    /// resolver); a **relative** path composes onto `upstream_url` and
    /// never reaches `check_ssrf_safe`. So this request's only possible
    /// refusal is the connect-time guard, and the body arriving is the
    /// proof the guard is not on this client.
    #[tokio::test]
    async fn relative_path_to_a_nonroutable_hostname_upstream_is_dialed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"internal-bytes".as_slice()))
            .mount(&server)
            .await;

        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // Production constructor — empty seam. Reach the server by host
        // NAME so the resolver path is the one under test; the port is
        // wiremock's.
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let upstream = format!("http://localhost:{}", server.address().port());
        let m = mapping(&upstream, "", UpstreamAuth::Anonymous);

        let mut stream = proxy
            .fetch_artifact(m, "/pkg.tgz".into())
            .await
            .expect(
                "an upstream the operator configured must be dialed even when \
                 its host name resolves to a non-routable address",
            )
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"internal-bytes");
    }

    /// INJ-1 regression, and the counter-assertion to the test above:
    /// the *same* host name arriving as a metadata-supplied absolute URL
    /// is still refused at connect, with the `ParseError` classification
    /// the SSRF-refusal contract fixes.
    ///
    /// Driven through `fetch_artifact_url` rather than the public
    /// `fetch_artifact` because the threat is precisely a URL that
    /// *passed* `check_ssrf_safe` and then resolved somewhere else at
    /// dial time — entering below that gate is how an offline test
    /// stands where the rebind would have left it. The mapping's own
    /// origin is elsewhere, so `credential_scope` routes the request to
    /// the shared client, which is the guarded one.
    #[tokio::test]
    async fn metadata_supplied_absolute_url_on_a_nonroutable_hostname_is_blocked_at_connect() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"must-not-be-read".as_slice()))
            .expect(0)
            .mount(&server)
            .await;

        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap();
        let m = https_mapping_consenting_to_plaintext("https://pypi.org");
        let absolute = format!("http://localhost:{}/pkg.tgz", server.address().port());

        // `ArtifactFetch` carries a stream and is not `Debug`.
        let Err(err) = proxy.fetch_artifact_url(&m, &absolute, &absolute).await else {
            panic!(
                "a metadata-supplied absolute URL whose host name resolves to \
                 loopback must be refused by the connect-time DNS guard"
            );
        };
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "a connect-time SSRF refusal must classify as ParseError (the \
             check_ssrf_safe refusal contract), not as a network failure; \
             got {err:?}"
        );
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "the dial must never be made — the refusal is the resolver's, \
             before any bytes leave the process"
        );
    }

    #[test]
    fn is_absolute_url_recognises_http_and_https() {
        assert!(is_absolute_url("http://example.com/x"));
        assert!(is_absolute_url("https://example.com/x"));
        assert!(!is_absolute_url("/relative/path"));
        assert!(!is_absolute_url("ftp://example.com"));
    }

    /// The URL-input-validation layer must reject an IPv4-mapped IPv6
    /// literal that projects to AWS IMDS. `check_ssrf_safe` is the sole
    /// URL-input egress filter — the routability invariant rides entirely
    /// on `hort_net_egress::is_routable`. The canonical
    /// `hort_net_egress::is_routable` implementation handles the
    /// IPv4-mapped projection check so `::ffff:169.254.169.254` is
    /// correctly classified as non-routable.
    #[tokio::test]
    async fn check_ssrf_safe_rejects_ipv4_mapped_imds() {
        let result = check_ssrf_safe("http://[::ffff:169.254.169.254]/").await;
        match result {
            Err(DomainError::Validation(_)) => {}
            other => {
                panic!("expected Validation rejection for IPv4-mapped IMDS literal, got {other:?}")
            }
        }
    }

    /// Sibling positive case so the negative isn't tautological:
    /// a legitimately-routable URL must NOT be rejected. Uses a
    /// well-known public-resolver IP so the `lookup_host` step
    /// returns a routable address; if `check_ssrf_safe` over-blocked
    /// public IPs (e.g. a regression in `hort_net_egress::is_routable`)
    /// this would fail.
    #[tokio::test]
    async fn check_ssrf_safe_accepts_public_address() {
        check_ssrf_safe("http://1.1.1.1/")
            .await
            .expect("public IPv4 literal must pass the SSRF guard");
    }

    /// Positive coverage for the absolute-URL branch of
    /// `fetch_artifact`. Wiremock binds to loopback and would be
    /// refused by the SSRF guard, so the test calls
    /// `fetch_artifact_url` directly — the SSRF check has its own
    /// unit tests above; the inner fetch is what this exercises.
    /// Asserts that bytes returned by an absolute-URL fetch reach
    /// the caller via the `BlobStream` and don't get re-composed
    /// onto `mapping.upstream_url`.
    #[tokio::test]
    async fn fetch_artifact_url_absolute_streams_body_from_arbitrary_host() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/files/files.pythonhosted.org/foo-1.0.tar.gz"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(b"absolute-url-bytes".as_slice()),
            )
            .mount(&server)
            .await;

        let proxy = proxy_for(&server);
        // The mapping's upstream_url is *not* the wiremock host —
        // intentional: an absolute URL must NOT be composed onto the
        // mapping base. If `fetch_artifact_url` mistakenly re-composed,
        // the mock above would not match and the test would 404.
        let m = https_mapping_consenting_to_plaintext("https://pypi.org");
        let absolute = format!(
            "{}/files/files.pythonhosted.org/foo-1.0.tar.gz",
            server.uri()
        );
        // `fetch_artifact_url` resolves its own client by destination:
        // this URL is foreign to `https://pypi.org`, so the fetch runs
        // on the shared client — and for a mapping with no TLS material
        // that is the only client there has ever been.
        let mut stream = proxy
            .fetch_artifact_url(&m, &absolute, &absolute)
            .await
            .expect("absolute-URL fetch should succeed")
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"absolute-url-bytes");
    }

    // ---- probe_artifact: the existence probe -----------------------------
    //
    // The probe is the one upstream leg whose wrong answer is worse than no
    // answer at all: an invented `Absent` makes hort deny content it holds a
    // working path to. So every status that is not a clean `404` / `410`
    // gets a case here, against a real server, through the public port
    // method.

    /// A `200` on the HEAD is `Present` — and the request really is a
    /// `HEAD`, not a GET that would pull the body to find out.
    #[tokio::test]
    async fn probe_artifact_head_200_is_present() {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/com/example/foo/1.0/foo-1.0.jar"))
            .respond_with(ResponseTemplate::new(200).insert_header("content-length", "1024"))
            .mount(&server)
            .await;

        let proxy = proxy_for_format(&server, "maven");
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        assert_eq!(
            proxy
                .probe_artifact(m, "com/example/foo/1.0/foo-1.0.jar".into())
                .await,
            UpstreamExistence::Present
        );
        // Exactly one request, and it was the HEAD the mock matched. A GET
        // would not have matched the mock above and would have answered 404
        // → `Absent`, so this also pins the method.
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// A `404` is the upstream saying it does not have this — the one
    /// answer that earns a short-circuit.
    #[tokio::test]
    async fn probe_artifact_head_404_is_absent() {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/com/example/foo/1.0/foo-1.0.jar"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let proxy = proxy_for_format(&server, "maven");
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        assert_eq!(
            proxy
                .probe_artifact(m, "com/example/foo/1.0/foo-1.0.jar".into())
                .await,
            UpstreamExistence::Absent
        );
    }

    /// `410 Gone` states the same inventory fact as a `404`.
    #[tokio::test]
    async fn probe_artifact_head_410_is_absent() {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(410))
            .mount(&server)
            .await;

        let proxy = proxy_for_format(&server, "maven");
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        assert_eq!(
            proxy.probe_artifact(m, "a/b/1.0/b-1.0.jar".into()).await,
            UpstreamExistence::Absent
        );
    }

    /// **The regression this unit could introduce, pinned against a real
    /// server.** Plenty of Maven mirrors and CDNs refuse `HEAD` outright;
    /// reading that refusal as `Absent` would invent a miss for an artifact
    /// that is there.
    #[tokio::test]
    async fn probe_artifact_head_405_is_unknown_not_absent() {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(405).insert_header("allow", "GET"))
            .mount(&server)
            .await;

        let proxy = proxy_for_format(&server, "maven");
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let existence = proxy.probe_artifact(m, "a/b/1.0/b-1.0.jar".into()).await;
        assert_eq!(
            existence,
            UpstreamExistence::Unknown,
            "an upstream that will not answer HEAD has said nothing about the artifact"
        );
        assert_ne!(existence, UpstreamExistence::Absent);
    }

    /// A refused question is not an answered one: `401` and `403` are
    /// `Unknown`. An upstream that requires a credential we do not have, or
    /// an mTLS posture we are not presenting, still holds the artifact.
    #[tokio::test]
    async fn probe_artifact_head_401_and_403_are_unknown() {
        for status in [401_u16, 403] {
            let server = MockServer::start().await;
            Mock::given(method("HEAD"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;

            let proxy = proxy_for_format(&server, "maven");
            // Anonymous, so a 401 does not start a challenge dance — the
            // status reaches the classifier as-is.
            let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
            assert_eq!(
                proxy.probe_artifact(m, "a/b/1.0/b-1.0.jar".into()).await,
                UpstreamExistence::Unknown,
                "{status} must not be read as a miss"
            );
        }
    }

    /// A failing upstream is `Unknown`: an artifact it cannot serve this
    /// second may be there the next.
    #[tokio::test]
    async fn probe_artifact_head_5xx_is_unknown() {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let proxy = proxy_for_format(&server, "maven");
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        assert_eq!(
            proxy.probe_artifact(m, "a/b/1.0/b-1.0.jar".into()).await,
            UpstreamExistence::Unknown
        );
    }

    /// A transport failure — nothing listening — is `Unknown`, not
    /// `Absent`. This is the arm that proves the fold is on the *error*
    /// path too: no response arrived, so no status was read, so no
    /// inventory statement exists to act on.
    #[tokio::test]
    async fn probe_artifact_transport_failure_is_unknown() {
        let proxy = proxy_with_no_server();
        // A routable-but-dead address: the connect fails rather than
        // resolving to a loopback the SSRF guard would refuse.
        let m = mapping("http://192.0.2.1:9", "", UpstreamAuth::Anonymous);
        assert_eq!(
            proxy.probe_artifact(m, "a/b/1.0/b-1.0.jar".into()).await,
            UpstreamExistence::Unknown
        );
    }

    /// An SSRF refusal is `Unknown` too. The probe composes its URL
    /// through the same resolver the body fetch uses, so an absolute
    /// upstream-nominated URL pointing at loopback is refused before any
    /// request is sent — and a refusal to ask is not an answer.
    #[tokio::test]
    async fn probe_artifact_ssrf_refusal_is_unknown() {
        let proxy = proxy_with_no_server();
        let m = mapping(
            "https://repo1.maven.org/maven2",
            "",
            UpstreamAuth::Anonymous,
        );
        assert_eq!(
            proxy
                .probe_artifact(m, "http://127.0.0.1:1/evil.jar".into())
                .await,
            UpstreamExistence::Unknown
        );
    }

    /// `resolve_artifact_url` returns the absolute URL verbatim when
    /// SSRF passes (test against a public IP literal — no DNS lookup
    /// would normally hit a non-loopback). For the relative case it
    /// composes onto the mapping's base.
    #[tokio::test]
    async fn resolve_artifact_url_routes_relative_and_absolute() {
        let proxy = proxy_with_no_server();
        // Relative: composes onto the upstream_url base.
        let composed = proxy
            .resolve_artifact_url("https://example.com", "/foo/bar.tgz")
            .await
            .unwrap();
        assert_eq!(composed, "https://example.com/foo/bar.tgz");

        // Absolute pointing at loopback → SSRF refusal (covered in
        // dedicated tests above; here it confirms the resolver is
        // wired to the SSRF guard).
        let err = proxy
            .resolve_artifact_url("https://example.com", "http://127.0.0.1:9/x")
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- Custom CA / mTLS / cert-pinning (ADR 0010) -------------------
    //
    // CA-bundle, mTLS, and cert-pinning behaviour. These tests stand up an
    // in-process HTTPS server with a self-signed cert (rcgen) and verify
    // each TLS posture fires the right `hort_upstream_tls_handshake_total`
    // result and the right `UpstreamErrorKind`-classified `DomainError`.
    //
    // Why a TLS test server instead of wiremock: wiremock is HTTP-only.
    // The narrow primitive below (`tls_test_server`) exists so the tests
    // pin the rustls integration, not the higher-level reqwest config.

    /// A freshly-minted self-signed CA + leaf cert. Mirrors what an
    /// operator's private CA + private-mirror leaf might look like — but
    /// generated from scratch in the test process so no PEM fixtures
    /// land in the repo.
    struct TlsFixture {
        /// PEM bytes of the CA root certificate (operator-supplied
        /// `ca_bundle_ref` material).
        ca_pem: String,
        /// PEM bytes of the leaf cert (signed by the CA above) — what
        /// the test server presents during handshake.
        leaf_pem: String,
        /// PEM bytes of the leaf cert's private key.
        leaf_key_pem: String,
        /// SHA-256 thumbprint of the leaf cert's DER bytes — the
        /// expected pin for the success-pin test.
        leaf_pin_sha256_lower_hex: String,
    }

    /// Generate an in-process TLS fixture. `subject_alt_name` is the
    /// hostname / IP literal the leaf cert is valid for — tests pass
    /// `127.0.0.1` so the connect-side server name matches.
    fn make_tls_fixture(subject_alt_name: &str) -> TlsFixture {
        // Generate a CA (self-signed root).
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "hort test CA".to_string());
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().expect("generate CA keypair");
        let ca = ca_params.self_signed(&ca_key).expect("self-sign CA");

        // Generate leaf signed by CA.
        let mut leaf_params = rcgen::CertificateParams::new(vec![subject_alt_name.to_string()])
            .expect("leaf CertificateParams::new");
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "hort test leaf".to_string());
        let leaf_key = rcgen::KeyPair::generate().expect("generate leaf keypair");
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf = leaf_params
            .signed_by(&leaf_key, &ca_issuer)
            .expect("CA-sign leaf cert");

        let ca_pem = ca.pem();
        let leaf_pem = leaf.pem();
        let leaf_key_pem = leaf_key.serialize_pem();

        // Compute SHA-256 of the leaf DER bytes for the pinning test.
        let leaf_der = leaf.der();
        let leaf_pin_sha256_lower_hex = tls_config::sha256_lower_hex(leaf_der.as_ref());

        TlsFixture {
            ca_pem,
            leaf_pem,
            leaf_key_pem,
            leaf_pin_sha256_lower_hex,
        }
    }

    /// Spawn a minimal HTTPS server bound to a free loopback port.
    /// Returns the bound `SocketAddr`. Single response shape for the
    /// TLS tests: GET on any path → 200 with body `b"tls-ok"`.
    async fn tls_test_server(fixture: &TlsFixture) -> SocketAddr {
        tls_server_with(
            fixture,
            axum::Router::new().fallback(|| async { (StatusCode::OK, "tls-ok") }),
        )
        .await
    }

    /// [`tls_test_server`] serving `app` instead of the fixed `tls-ok`.
    async fn tls_server_with(fixture: &TlsFixture, app: axum::Router) -> SocketAddr {
        // axum-server's RustlsConfig::from_pem panics if no
        // process-level rustls crypto provider is installed. Install
        // aws-lc-rs lazily — `install_default` is idempotent on the
        // second call (returns Err with the existing provider, which
        // we ignore).
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Build axum-server tls config from the in-memory PEM bytes —
        // no temp files on disk.
        let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem(
            fixture.leaf_pem.as_bytes().to_vec(),
            fixture.leaf_key_pem.as_bytes().to_vec(),
        )
        .await
        .expect("RustlsConfig::from_pem with rcgen-generated PEM");

        // Bind to a free loopback port.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral loopback port");
        let addr = listener.local_addr().expect("local_addr");
        // axum-server's API takes a std listener.
        let std_listener = listener
            .into_std()
            .expect("convert tokio listener to std listener");
        std_listener
            .set_nonblocking(true)
            .expect("set non-blocking");

        tokio::spawn(async move {
            let _ = axum_server::from_tcp_rustls(std_listener, tls_config)
                .expect("from_tcp_rustls with a non-blocking std listener")
                .serve(app.into_make_service())
                .await;
        });
        // Yield once so the listener task has a chance to be polled
        // before the first connect attempt.
        tokio::task::yield_now().await;
        addr
    }

    /// Build a proxy for a TLS test server bound to a loopback address.
    /// The connect-time SSRF guard was removed; reqwest's default DNS
    /// resolver connects to loopback addresses without further wiring.
    /// The `addr` argument is retained so test signatures stay stable,
    /// even though it is now only consumed by callers building the test
    /// URL.
    fn proxy_for_tls(addr: SocketAddr) -> HttpUpstreamProxy {
        let _ = addr;
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(5),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // The TLS tests don't exercise SecretPort failure paths; the
        // anonymous fallback port serves any unexpected resolve attempts.
        HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort)).unwrap()
    }

    /// In-process SecretPort that returns the supplied bytes for any
    /// `SecretRef`. The TLS tests resolve `ca_bundle_ref` /
    /// `mtls_cert_ref` / `mtls_key_ref` against this; the value-object
    /// constructor's pairing rule keeps the request sequence
    /// deterministic.
    struct StaticSecretPort {
        ca_pem: Option<Vec<u8>>,
        cert_pem: Option<Vec<u8>>,
        key_pem: Option<Vec<u8>>,
    }
    impl SecretPort for StaticSecretPort {
        fn resolve<'a>(
            &'a self,
            reference: &'a SecretRef,
        ) -> BoxFuture<'a, DomainResult<SecretValue>> {
            Box::pin(async move {
                // Disambiguate by the test-supplied location strings.
                // The mapping helpers below pass `HORT_TEST_CA`,
                // `HORT_TEST_MTLS_CERT`, `HORT_TEST_MTLS_KEY` so the
                // SecretPort can route deterministically.
                let bytes = match reference.location.as_str() {
                    "HORT_TEST_CA" => self.ca_pem.clone(),
                    "HORT_TEST_MTLS_CERT" => self.cert_pem.clone(),
                    "HORT_TEST_MTLS_KEY" => self.key_pem.clone(),
                    _ => None,
                };
                bytes.map(SecretValue::from_bytes).ok_or_else(|| {
                    DomainError::Invariant(format!(
                        "static secret port: no value for {}",
                        reference.location
                    ))
                })
            })
        }
    }

    fn secret_ref_env(name: &str) -> SecretRef {
        SecretRef {
            source: SecretSource::EnvVar,
            location: name.to_string(),
        }
    }

    /// Build a TLS-aware proxy whose SecretPort serves the supplied PEM
    /// bytes for the matching mapping refs. The `addr` argument is
    /// retained for signature stability.
    fn proxy_for_tls_with_secrets(
        addr: SocketAddr,
        secrets: StaticSecretPort,
    ) -> HttpUpstreamProxy {
        let _ = addr;
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(5),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        HttpUpstreamProxy::new(cfg, Arc::new(secrets)).unwrap()
    }

    /// Test A (custom CA): mapping carries `ca_bundle_ref` pointing at
    /// the test CA. The fetch must succeed because the augmented root
    /// store accepts the leaf signed by that CA.
    #[tokio::test]
    async fn fetch_artifact_with_custom_ca_bundle_succeeds() {
        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;
        let url = format!("https://127.0.0.1:{}", addr.port());

        let mut m = mapping(&url, "", UpstreamAuth::Anonymous);
        m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));

        let secrets = StaticSecretPort {
            ca_pem: Some(fixture.ca_pem.into_bytes()),
            cert_pem: None,
            key_pem: None,
        };
        let proxy = proxy_for_tls_with_secrets(addr, secrets);

        let mut stream = proxy
            .fetch_artifact(m, "/blob".to_string())
            .await
            .expect("fetch with custom CA must succeed")
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"tls-ok");
    }

    /// Test B (no CA augmentation): default mapping with no
    /// `ca_bundle_ref` against the same self-signed test server. The
    /// system trust store does not include the test CA, so the
    /// handshake fails and the result classifies as `CaUnknown`.
    #[tokio::test]
    async fn fetch_artifact_without_custom_ca_classifies_as_ca_unknown() {
        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;
        let url = format!("https://127.0.0.1:{}", addr.port());

        let m = mapping(&url, "", UpstreamAuth::Anonymous);
        // Default proxy: no SecretPort routing — the AnonymousFallbackPort
        // is fine because we configure no `*_ref` on the mapping.
        let proxy = proxy_for_tls(addr);

        // BlobStream isn't Debug so we can't `.expect_err`; use let-else.
        let result = proxy.fetch_artifact(m, "/blob".to_string()).await;
        let Err(err) = result else {
            panic!("fetch without custom CA must fail");
        };
        let kind = classify_error(&err);
        assert_eq!(
            kind,
            Some(UpstreamErrorKind::CaUnknown),
            "expected CaUnknown classification, got {kind:?} for err={err}"
        );
    }

    /// Test C (pinning success): mapping carries the correct SHA-256
    /// thumbprint of the leaf cert. The fetch succeeds; the pinning
    /// verifier runs the thumbprint check and delegates name + chain
    /// validation to WebPKI.
    #[tokio::test]
    async fn fetch_artifact_with_correct_pin_succeeds() {
        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;
        let url = format!("https://127.0.0.1:{}", addr.port());

        let mut m = mapping(&url, "", UpstreamAuth::Anonymous);
        m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
        m.pinned_cert_sha256 = Some(fixture.leaf_pin_sha256_lower_hex.clone());

        let secrets = StaticSecretPort {
            ca_pem: Some(fixture.ca_pem.into_bytes()),
            cert_pem: None,
            key_pem: None,
        };
        let proxy = proxy_for_tls_with_secrets(addr, secrets);

        let mut stream = proxy
            .fetch_artifact(m, "/blob".to_string())
            .await
            .expect("fetch with correct pin must succeed")
            .stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"tls-ok");
    }

    /// Test D (pinning mismatch): mapping carries a pin that is the
    /// correct shape (64 hex chars, value-object accepts it) but
    /// disagrees with the leaf cert's actual thumbprint by one byte.
    /// The handshake fails and classifies as `PinMismatch`.
    #[tokio::test]
    async fn fetch_artifact_with_wrong_pin_classifies_as_pin_mismatch() {
        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;
        let url = format!("https://127.0.0.1:{}", addr.port());

        // Mutate one byte of the correct pin. Replace the first
        // hex-pair `aa..ff` deterministically — flipping the leading
        // nibble from whatever it is to `0`.
        let mut wrong_pin = fixture.leaf_pin_sha256_lower_hex.clone();
        let first = wrong_pin.chars().next().unwrap();
        let mutated = if first == '0' { '1' } else { '0' };
        wrong_pin.replace_range(0..1, &mutated.to_string());
        assert_ne!(wrong_pin, fixture.leaf_pin_sha256_lower_hex);

        let mut m = mapping(&url, "", UpstreamAuth::Anonymous);
        m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
        m.pinned_cert_sha256 = Some(wrong_pin);

        let secrets = StaticSecretPort {
            ca_pem: Some(fixture.ca_pem.into_bytes()),
            cert_pem: None,
            key_pem: None,
        };
        let proxy = proxy_for_tls_with_secrets(addr, secrets);

        let result = proxy.fetch_artifact(m, "/blob".to_string()).await;
        let Err(err) = result else {
            panic!("fetch with wrong pin must fail");
        };
        let kind = classify_error(&err);
        assert_eq!(
            kind,
            Some(UpstreamErrorKind::PinMismatch),
            "expected PinMismatch classification, got {kind:?} for err={err}"
        );
    }

    /// TLS-handshake metric collapse test: every TLS-handshake metric
    /// emission goes out with `repository="_all"` because the proxy
    /// operates at the mapping layer (no resolved repository key) and
    /// inherits the `METRICS_INCLUDE_REPOSITORY_LABEL=false` collapse
    /// semantics by always emitting the sentinel.
    #[test]
    fn fetch_emits_tls_handshake_metric_with_repository_all_sentinel() {
        use metrics::Key;
        use metrics_util::debugging::DebuggingRecorder;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let fixture = make_tls_fixture("127.0.0.1");
                    let addr = tls_test_server(&fixture).await;
                    let url = format!("https://127.0.0.1:{}", addr.port());
                    let mut m = mapping(&url, "", UpstreamAuth::Anonymous);
                    m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
                    let secrets = StaticSecretPort {
                        ca_pem: Some(fixture.ca_pem.clone().into_bytes()),
                        cert_pem: None,
                        key_pem: None,
                    };
                    let proxy = proxy_for_tls_with_secrets(addr, secrets);
                    let _ = proxy
                        .fetch_artifact(m, "/blob".to_string())
                        .await
                        .expect("fetch must succeed for the metric to fire success");
                });
        });

        let mut found = false;
        for (key, _, _, _) in snapshotter.snapshot().into_vec() {
            let inner: &Key = key.key();
            if inner.name() != "hort_upstream_tls_handshake_total" {
                continue;
            }
            let mut repo_ok = false;
            let mut result_ok = false;
            for label in inner.labels() {
                match label.key() {
                    "repository" if label.value() == "_all" => repo_ok = true,
                    "result" if label.value() == "success" => result_ok = true,
                    _ => {}
                }
            }
            if repo_ok && result_ok {
                found = true;
            }
        }
        assert!(
            found,
            "expected hort_upstream_tls_handshake_total{{repository=_all,result=success}} \
             after a successful TLS handshake against the in-process test server"
        );
    }

    /// Pin mismatch metric mapping: a pin mismatch fires
    /// `hort_upstream_tls_handshake_total{result=pin_mismatch}` and the
    /// fetch metric `hort_upstream_fetch_total{result=pin_mismatch}` —
    /// both sides of the taxonomy stay consistent.
    #[test]
    fn pin_mismatch_emits_pin_mismatch_label_on_both_metrics() {
        use metrics::Key;
        use metrics_util::debugging::DebuggingRecorder;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let fixture = make_tls_fixture("127.0.0.1");
                    let addr = tls_test_server(&fixture).await;
                    let url = format!("https://127.0.0.1:{}", addr.port());
                    let mut wrong_pin = fixture.leaf_pin_sha256_lower_hex.clone();
                    let first = wrong_pin.chars().next().unwrap();
                    let mutated = if first == '0' { '1' } else { '0' };
                    wrong_pin.replace_range(0..1, &mutated.to_string());
                    let mut m = mapping(&url, "", UpstreamAuth::Anonymous);
                    m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
                    m.pinned_cert_sha256 = Some(wrong_pin);
                    let secrets = StaticSecretPort {
                        ca_pem: Some(fixture.ca_pem.clone().into_bytes()),
                        cert_pem: None,
                        key_pem: None,
                    };
                    let proxy = proxy_for_tls_with_secrets(addr, secrets);
                    let result = proxy.fetch_artifact(m, "/blob".to_string()).await;
                    assert!(
                        result.is_err(),
                        "must fail with pin mismatch, got Ok(_) instead"
                    );
                });
        });

        let snapshot = snapshotter.snapshot().into_vec();
        let mut tls_metric_found = false;
        let mut fetch_metric_found = false;
        for (key, _, _, _) in &snapshot {
            let inner: &Key = key.key();
            match inner.name() {
                "hort_upstream_tls_handshake_total" => {
                    let mut result_ok = false;
                    for label in inner.labels() {
                        if label.key() == "result" && label.value() == "pin_mismatch" {
                            result_ok = true;
                        }
                    }
                    if result_ok {
                        tls_metric_found = true;
                    }
                }
                "hort_upstream_fetch_total" => {
                    let mut result_ok = false;
                    for label in inner.labels() {
                        if label.key() == "result" && label.value() == "pin_mismatch" {
                            result_ok = true;
                        }
                    }
                    if result_ok {
                        fetch_metric_found = true;
                    }
                }
                _ => {}
            }
        }
        assert!(
            tls_metric_found,
            "expected hort_upstream_tls_handshake_total{{result=pin_mismatch}}"
        );
        assert!(
            fetch_metric_found,
            "expected hort_upstream_fetch_total{{result=pin_mismatch}}"
        );
    }

    /// Ensure no regression: a plain anonymous fetch with no TLS
    /// material still uses the proxy's default client and does NOT
    /// build a per-mapping client. Asserts via the `tls_client_cache`
    /// staying empty after the fetch.
    #[tokio::test]
    async fn fetch_without_tls_material_does_not_populate_per_mapping_cache() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".as_slice()))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "ghcr/", UpstreamAuth::Anonymous);
        let _ = proxy
            .fetch_blob(m, "p".into(), "sha256:ok".into())
            .await
            .expect("happy path");
        let cache = proxy.tls_client_cache.read().await;
        assert!(
            cache.is_empty(),
            "no TLS material on mapping → cache must stay empty; \
             got {} entries",
            cache.len()
        );
    }

    /// mTLS test scaffolding caveat. A complete mTLS exercise requires
    /// the test server to be configured with a `ClientCertVerifier`
    /// that demands a client cert, plus a separate mTLS-rejection path
    /// for the no-client-cert branch. axum-server 0.7's
    /// `RustlsConfig::from_pem` builds a server config without
    /// client-cert verification, so a faithful mTLS-required server
    /// would require lower-level rustls server-side wiring beyond the
    /// scope of this slice. The mTLS *resolution* path
    /// (`SecretPort::resolve` for cert + key, PEM parse, rustls
    /// `with_client_auth_cert`) is exercised by
    /// [`tls_config::tests::pinning_verifier_accepts_valid_lowercase_pin`]
    /// and the value-object pairing tests in
    /// `crates/hort-domain/src/ports/repository_upstream_mapping_repository.rs`.
    /// A full mTLS-required E2E test is a future work item; this
    /// slice's scope ends at the unit-level mTLS resolution.
    #[test]
    fn mtls_required_e2e_test_documented_as_skipped() {
        // No assertion — the doc-comment on this test is the test:
        // it pins the rationale for not standing up a mutual-TLS
        // server in this slice. The slice is otherwise complete; mTLS
        // path coverage is at the unit level (cert / key resolution
        // and rustls config build).
    }

    // -- Extra-CA-only path (ADR 0010) ---------------------------------
    //
    // Verify that `extra_anchors` (`Option<&ExtraTrustAnchors>` on
    // `build_rustls_client_config`) is sufficient to trust a self-signed
    // server when the mapping has NO `ca_bundle_ref`. This mirrors the
    // production flow where the process-wide `HORT_EXTRA_CA_BUNDLE` is
    // the only source of the corporate CA cert.

    /// Test E —
    ///
    /// A mapping with no `ca_bundle_ref` succeeds when the CA cert is
    /// supplied exclusively via `extra_anchors`. Without `extra_anchors`
    /// the same mapping fails (the self-signed test CA is not in any
    /// OS trust store). Confirms the new parameter in
    /// `build_rustls_client_config` is load-bearing.
    #[tokio::test]
    async fn build_rustls_client_config_extra_anchors_only_path_succeeds() {
        use hort_config::ExtraTrustAnchors;
        use tls_config::build_rustls_client_config;

        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;
        let url = format!("https://127.0.0.1:{}/", addr.port());

        // Parse the test CA PEM into ExtraTrustAnchors — simulates the
        // process-wide bundle loaded from HORT_EXTRA_CA_BUNDLE.
        let anchors =
            ExtraTrustAnchors::parse_pem(fixture.ca_pem.as_bytes()).expect("parse test CA PEM");

        // Build a rustls config with no per-mapping CA (empty ca_certs_der)
        // but with extra_anchors carrying the test CA.
        let no_mapping_material = ResolvedTlsMaterial {
            ca_certs_der: Vec::new(),
            mtls_cert_chain_der: Vec::new(),
            mtls_key_der: None,
            pin_sha256_lower_hex: None,
        };
        let rustls_cfg = build_rustls_client_config(&no_mapping_material, Some(&anchors))
            .expect("build_rustls_client_config with extra_anchors must succeed");

        // Build a reqwest Client using the rustls config and assert the
        // TLS handshake succeeds against the test server. The
        // `GuardedDnsResolver` wrapper was removed; reqwest's default
        // resolver connects to `127.0.0.1` directly.
        let _ = addr; // bound port already encoded in `url`
        let client = Client::builder()
            .use_preconfigured_tls(rustls_cfg)
            .build()
            .expect("reqwest Client build");

        let resp = client
            .get(&url)
            .send()
            .await
            .expect("fetch with extra_anchors-only trust must succeed");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 from TLS test server"
        );
        let body = resp.bytes().await.expect("body");
        assert_eq!(body.as_ref(), b"tls-ok");
    }

    /// Test F — extra-CA-only baseline failure:
    ///
    /// Without `extra_anchors` and without `ca_bundle_ref`, the same
    /// self-signed test server must fail with a TLS error. This is the
    /// mirror of Test E: confirms the parameter is the only thing making
    /// Test E succeed (i.e. Test E doesn't accidentally pass because the
    /// OS trust store contains our test CA somehow).
    #[tokio::test]
    async fn build_rustls_client_config_no_extra_anchors_fails_for_self_signed() {
        use tls_config::build_rustls_client_config;

        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;
        let url = format!("https://127.0.0.1:{}/", addr.port());

        let no_material = ResolvedTlsMaterial {
            ca_certs_der: Vec::new(),
            mtls_cert_chain_der: Vec::new(),
            mtls_key_der: None,
            pin_sha256_lower_hex: None,
        };
        // Pass None for extra_anchors — the test CA is not in the OS store.
        let rustls_cfg = build_rustls_client_config(&no_material, None)
            .expect("build without extra_anchors must construct (no soft error at build time)");

        let _ = addr; // bound port already encoded in `url`
        let client = Client::builder()
            .use_preconfigured_tls(rustls_cfg)
            .build()
            .expect("reqwest Client build");

        let result = client.get(&url).send().await;
        assert!(
            result.is_err(),
            "fetch with no CA trust for self-signed cert must fail (extra_anchors=None)"
        );
    }

    // -- Extra-CA proxy-level path (ADR 0010) --------------------------
    //
    // Verify that `HttpUpstreamProxyConfig::extra_trust_anchors` is
    // properly wired through `HttpUpstreamProxy` so that a mapping with
    // no `ca_bundle_ref` can still reach a TLS server signed exclusively
    // by the process-wide CA bundle.
    //
    // Two tests mirror Tests E + F above but at the full-adapter level:
    //  - Test G: `HttpUpstreamProxy` with `extra_trust_anchors` set succeeds.
    //  - Test H: `HttpUpstreamProxy` with `extra_trust_anchors = None` fails.
    //
    // The test server is the same rcgen + axum-server stack used above.
    // The mapping is anonymous (no `ca_bundle_ref`), so the only source
    // of trust for the self-signed CA is `extra_trust_anchors` on the
    // proxy config.

    /// Test G —
    ///
    /// An `HttpUpstreamProxy` with `extra_trust_anchors` carrying the test CA
    /// successfully fetches a blob from a server presenting a cert signed by
    /// that CA. The mapping has no `ca_bundle_ref`, so the only path to trust
    /// is through the process-wide bundle.
    #[tokio::test]
    async fn http_upstream_proxy_extra_trust_anchors_enables_tls_fetch() {
        use hort_config::ExtraTrustAnchors;

        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;

        // Parse the test CA PEM into ExtraTrustAnchors — simulates the
        // process-wide bundle loaded from HORT_EXTRA_CA_BUNDLE.
        let anchors =
            ExtraTrustAnchors::parse_pem(fixture.ca_pem.as_bytes()).expect("parse test CA PEM");

        let cfg = HttpUpstreamProxyConfig {
            extra_trust_anchors: Some(anchors),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort))
            .expect("proxy construction with extra_trust_anchors must succeed");

        // Build a mapping that points at the test HTTPS server.
        // No `ca_bundle_ref`, `mtls_*_ref`, or `pinned_cert_sha256` —
        // the proxy must succeed through extra_trust_anchors alone.
        let m = mapping(
            &format!("https://127.0.0.1:{}/", addr.port()),
            "",
            UpstreamAuth::Anonymous,
        );
        // BlobStream doesn't implement Debug — use explicit match rather than
        // `.expect` / `{result:?}`.
        match proxy.fetch_artifact(m, "/blob".to_string()).await {
            Ok(_) => {} // success — expected
            Err(e) => {
                panic!("fetch via extra_trust_anchors-only CA trust must succeed; got err={e}")
            }
        }
    }

    /// Test H — proxy-level no-CA failure:
    ///
    /// Without `extra_trust_anchors` (and without `ca_bundle_ref`), the same
    /// self-signed test server must cause the proxy fetch to fail. The failure
    /// classifies as `UpstreamErrorKind::CaUnknown` (TLS handshake rejection)
    /// or `UpstreamErrorKind::NetworkError` depending on how reqwest surfaces
    /// the underlying TLS error. Both are acceptable failure classifications;
    /// the key assertion is that the fetch does NOT succeed.
    #[tokio::test]
    async fn http_upstream_proxy_no_extra_trust_anchors_fails_for_self_signed() {
        let fixture = make_tls_fixture("127.0.0.1");
        let addr = tls_test_server(&fixture).await;

        // No extra_trust_anchors — only public CAs are trusted.
        let cfg = HttpUpstreamProxyConfig {
            extra_trust_anchors: None,
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new(cfg, Arc::new(AnonymousFallbackPort))
            .expect("proxy construction must succeed even without extra_trust_anchors");

        let m = mapping(
            &format!("https://127.0.0.1:{}/", addr.port()),
            "",
            UpstreamAuth::Anonymous,
        );
        // BlobStream doesn't implement Debug — use let-else.
        let Err(err) = proxy.fetch_artifact(m, "/blob".to_string()).await else {
            panic!(
                "fetch without CA trust for self-signed cert must succeed; extra_trust_anchors=None"
            );
        };
        // The failure must classify as CaUnknown or NetworkError — NOT
        // as a successful response. Either classification is acceptable
        // because reqwest can surface TLS cert-rejection errors either way.
        let kind = classify_error(&err);
        assert!(
            matches!(
                kind,
                Some(UpstreamErrorKind::CaUnknown) | Some(UpstreamErrorKind::NetworkError)
            ),
            "TLS failure must classify as CaUnknown or NetworkError; got {kind:?} (err={err})"
        );
    }

    // ----------------------------------------------------------------------
    // Cross-host redirect Authorization-strip
    //
    // Pins reqwest's documented behaviour: when the redirect-policy follows
    // a redirect that crosses to a different origin, the `Authorization`
    // header attached to the original request is NOT replayed on the
    // redirected request.
    //
    // This is the credential-leak defence that backs the decision to drop
    // the upstream-http `GuardedDnsResolver` redirect guard. If reqwest
    // ever stops stripping Authorization on cross-origin redirects, the
    // threat model behind that decision is broken — this regression test
    // trips first.
    //
    // References:
    //   - RFC 7235 §2.2 ("Protection Space (Realm)") establishes that the
    //     Authorization header is scoped to a single protection space; a
    //     redirect to a different origin is, by definition, a different
    //     protection space. Replaying credentials there is a known
    //     credential-leak class — see the IETF httpbis security
    //     considerations and OWASP cheat-sheet treatment of "credential
    //     leakage via redirect".
    //   - RFC 6454 §4 defines origin as the (scheme, host, port) triple.
    //     Two `MockServer` instances on `127.0.0.1` differ by port and
    //     are therefore distinct origins. reqwest's same-origin check
    //     uses this triple.
    //   - reqwest's documented contract: the default redirect policy
    //     (and any custom policy that calls `attempt.follow()`) drops
    //     `Authorization`, `Cookie`, `Cookie2`, `Proxy-Authorization`
    //     and `WWW-Authenticate` whenever the previous and next URLs
    //     differ in origin. Source of truth:
    //     `reqwest::redirect::Policy` docs and the
    //     `remove_sensitive_headers` call in reqwest's redirect machinery.
    //
    // The test drives Authorization through the public `fetch_metadata`
    // path (Basic auth, exercised at `send_get` lib.rs:1227-1242). Two
    // distinct `MockServer` instances guarantee a different `host:port`
    // pair (same loopback IP, different ephemeral ports) — sufficient to
    // make them cross-origin.
    // ----------------------------------------------------------------------

    #[tokio::test]
    async fn cross_host_redirect_strips_authorization_header() {
        use hort_domain::ports::secret_port::SecretSource;

        // Stand up the redirect target FIRST so we know its uri/port for
        // the 302 Location header.
        let server_b = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/redirected"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"final-body".as_slice()))
            .expect(1)
            .mount(&server_b)
            .await;

        // Now stand up the redirector. wiremock binds each MockServer on
        // a fresh ephemeral port; server_a.address().port() !=
        // server_b.address().port() — making them distinct origins by
        // RFC 6454 §4 even though both share `127.0.0.1`.
        let server_a = MockServer::start().await;
        let location = format!("{}/redirected", server_b.uri());
        Mock::given(method("GET"))
            .and(path("/start"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", location.as_str()))
            .expect(1)
            .mount(&server_a)
            .await;

        // The test-allowlist constructor with both wiremock servers'
        // loopback addresses, so this test pins reqwest's cross-origin
        // Authorization-strip across a *real* redirect chain and nothing
        // else. The seam is belt-and-braces here rather than load-bearing:
        // the mapping is `server_a`'s own origin, so the request runs on
        // the own-origin client, whose posture carries no routability
        // refusal anyway (`EgressPosture`). Seeding it keeps the test
        // independent of that posture — a future change to which client
        // this request takes must not turn a credential-strip assertion
        // into a `parse_error`. The routability behaviour itself is
        // pinned by the dedicated `redirect_hop_to_*` tests and the
        // posture A/B beside them, not weakened here.
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        // FixedSecretPort returns the byte payload as a SecretValue; the
        // Basic-auth path in `authorization_header` formats it as
        // `Basic base64("oauth2:hunter2")` and attaches it via
        // `send_get` (lib.rs:1227-1242). The token is therefore present
        // on the FIRST hop and absent (per reqwest's contract) on the
        // SECOND hop.
        let port = Arc::new(FixedSecretPort {
            bytes: b"hunter2".to_vec(),
        });
        let proxy = HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            port,
            vec![*server_a.address(), *server_b.address()],
        )
        .unwrap();

        let mut m = mapping(
            &server_a.uri(),
            "",
            UpstreamAuth::Basic {
                username: "oauth2".into(),
            },
        );
        m.secret_ref = Some(SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_AUTHZ_STRIP_TEST".into(),
        });

        // Drive the request through the public `fetch_metadata` API so
        // the full Auth-resolution + send_get + redirect-policy stack is
        // exercised. Empty `accept` keeps the wiremock matchers minimal.
        let outcome = proxy
            .fetch_metadata(m, "/start".into(), Vec::new())
            .await
            .expect("fetch_metadata across redirect must succeed");
        assert_eq!(
            body_of_metadata(&outcome),
            b"final-body",
            "body must be the redirected target's response, proving the chain followed end-to-end"
        );

        // (a) Both servers were hit. wiremock's `.expect(1)` mounts
        // already enforce this on Drop, but we make the request-count
        // assertion explicit so a future maintainer reading the test
        // sees the chain shape without grepping for `expect(1)`.
        let recorded_a = server_a.received_requests().await.unwrap();
        let recorded_b = server_b.received_requests().await.unwrap();
        assert_eq!(
            recorded_a.len(),
            1,
            "first server (redirector) must observe exactly one request"
        );
        assert_eq!(
            recorded_b.len(),
            1,
            "second server (redirect target) must observe exactly one request"
        );

        // The first hop carried the Basic-auth header — sanity-check
        // that auth was actually attached, otherwise the cross-origin
        // strip assertion below is vacuous (we'd be observing absence
        // because we never sent the header at all).
        assert!(
            recorded_a[0].headers.contains_key(AUTHORIZATION),
            "regression check: Authorization header must be sent on the first hop \
             (otherwise the strip-on-redirect assertion below is vacuous)"
        );

        // (b) The PIN: the second server (different origin by port) must
        // NOT have observed the Authorization header. If a future reqwest
        // version drops this strip behaviour, this assertion fails and
        // the security assumption documented above is broken — do NOT
        // relax this assertion; investigate the reqwest changelog.
        assert!(
            !recorded_b[0].headers.contains_key(AUTHORIZATION),
            "reqwest must strip the Authorization header on cross-origin redirects \
             (RFC 7235 §2.2 + reqwest documented contract); observed headers: {:?}",
            recorded_b[0].headers
        );
    }

    // ----------------------------------------------------------------------
    // Credential ↔ origin binding
    //
    // The cross-origin redirect strip above is reqwest's contract for a
    // *redirect hop*. The initial request needs the same rule for its own
    // reason: on the artifact path the request URL can be an absolute URL
    // lifted out of upstream metadata (npm `dist.tarball`, PyPI
    // `urls[].url`, the Cargo `dl`-composed URL), which
    // `resolve_artifact_url` accepts after `check_ssrf_safe` alone.
    // `check_ssrf_safe` answers "is this destination internal?"; a public,
    // upstream-nominated host passes it and must still not receive the
    // operator's credential (RFC 7235 §2.2 protection space, RFC 6454 §4
    // origin).
    //
    // Both legs are covered because closing only the first moves the
    // secret instead of withholding it: with the header suppressed but the
    // challenge dance still reachable, a foreign `401` summons the realm
    // exchange and the secret travels there instead.
    //
    //   - `cross_origin_artifact_url_is_fetched_without_the_mapping_credential`
    //     — leg 1, and the proof the fetch itself is NOT forbidden.
    //   - `same_origin_artifact_url_still_carries_the_mapping_credential`
    //     — the over-reach guard, and what makes the absence assertion in
    //     the test above non-vacuous (same proxy, same mapping shape, same
    //     call; only the target origin differs).
    //   - `cross_origin_401_on_bearer_challenge_mapping_never_reaches_the_realm`
    //     — leg 2. The same-origin positive control for the dance is
    //     `bearer_challenge_cold_cache_does_401_dance_then_succeeds_token_field`.
    //
    // Two `MockServer` instances are a cross-origin pair by port, per the
    // RFC 6454 §4 reasoning recorded above the redirect test.
    // ----------------------------------------------------------------------

    /// A proxy whose `SecretPort` hands back `hunter2`, so a credentialed
    /// mapping really does produce a header and an "absent header"
    /// assertion is not observing a credential that was never built.
    ///
    /// Production posture: an empty allowlist seam, which is exactly
    /// what `HttpUpstreamProxy::new` builds (pinned by
    /// `production_constructors_seed_an_empty_test_allowlist`).
    fn credentialed_proxy() -> HttpUpstreamProxy {
        credentialed_proxy_allowing(&[])
    }

    /// [`credentialed_proxy`] with the crate's test-allowlist seam
    /// seeded with `allow`.
    ///
    /// Needed by the leg-2 test below: its realm sits on
    /// `http://127.0.0.1:<port>`, so on an empty seam the realm gates
    /// in `fetch_bearer_token` would refuse the exchange and the test
    /// would no longer be able to tell the credential ↔ origin binding
    /// from the realm gates. Seeding the seam makes the origin binding
    /// the only thing left that can stop the dance.
    fn credentialed_proxy_allowing(allow: &[SocketAddr]) -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            ..HttpUpstreamProxyConfig::new("npm")
        };
        let port = Arc::new(FixedSecretPort {
            bytes: b"hunter2".to_vec(),
        });
        HttpUpstreamProxy::new_with_redirect_test_allowlist(cfg, port, allow.to_vec()).unwrap()
    }

    /// A mapping on `upstream_url` carrying a resolvable `secret_ref`.
    fn credentialed_mapping(upstream_url: &str, auth: UpstreamAuth) -> RepositoryUpstreamMapping {
        use hort_domain::ports::secret_port::SecretSource;
        let mut m = mapping(upstream_url, "", auth);
        m.secret_ref = Some(SecretRef {
            source: SecretSource::EnvVar,
            location: "HORT_CREDENTIAL_ORIGIN_TEST".into(),
        });
        m
    }

    fn basic_oauth2_mapping(upstream_url: &str) -> RepositoryUpstreamMapping {
        credentialed_mapping(
            upstream_url,
            UpstreamAuth::Basic {
                username: "oauth2".into(),
            },
        )
    }

    async fn drain_artifact(fetch: ArtifactFetch) -> Vec<u8> {
        let mut stream = fetch.stream;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.expect("artifact chunk"));
        }
        bytes
    }

    /// The artifact tarball lives on the metadata-supplied host, not on
    /// the mapping's own: the request must arrive there with no
    /// `Authorization` header AND must still succeed — withholding the
    /// credential is the whole change; forbidding the fetch would break
    /// npm and PyPI pull-through, which serve bytes from
    /// `files.pythonhosted.org`-style hosts by design.
    #[tokio::test]
    async fn cross_origin_artifact_url_is_fetched_without_the_mapping_credential() {
        // The operator-configured origin. It must see zero requests —
        // the absolute URL points somewhere else and must not be
        // re-composed onto this base.
        let configured = MockServer::start().await;
        // The metadata-supplied origin (the `files.pythonhosted.org`
        // role): same loopback IP, different ephemeral port.
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/packages/foo-1.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"foreign-bytes".as_slice()))
            .expect(1)
            .mount(&files)
            .await;

        let proxy = credentialed_proxy();
        let m = basic_oauth2_mapping(&configured.uri());
        let absolute = format!("{}/packages/foo-1.0.tar.gz", files.uri());

        // `fetch_artifact_url` rather than the public `fetch_artifact`:
        // wiremock binds loopback, which `check_ssrf_safe` refuses on the
        // absolute-URL branch (that guard has its own tests). The inner
        // fetch is where the credential decision lives.
        let fetch = proxy
            .fetch_artifact_url(&m, &absolute, &absolute)
            .await
            .expect("a cross-origin artifact URL must still be fetched");
        assert_eq!(drain_artifact(fetch).await, b"foreign-bytes");

        let recorded = files.received_requests().await.unwrap();
        assert_eq!(
            recorded.len(),
            1,
            "the metadata-supplied host must observe exactly one request"
        );
        assert!(
            !recorded[0].headers.contains_key(AUTHORIZATION),
            "the mapping's credential must not travel to an origin the \
             operator did not configure; observed headers: {:?}",
            recorded[0].headers
        );
        assert!(
            configured.received_requests().await.unwrap().is_empty(),
            "an absolute artifact URL must not be re-composed onto the \
             mapping's base"
        );
    }

    /// The over-reach guard for the test above: the same proxy, the same
    /// mapping shape and the same call against the mapping's OWN origin
    /// must still attach the credential, byte-for-byte.
    #[tokio::test]
    async fn same_origin_artifact_url_still_carries_the_mapping_credential() {
        use base64::Engine as _;

        let configured = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/packages/foo-1.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"own-origin-bytes".as_slice()))
            .expect(1)
            .mount(&configured)
            .await;

        let proxy = credentialed_proxy();
        let m = basic_oauth2_mapping(&configured.uri());
        // Absolute, not relative — so the only difference from the
        // cross-origin test is the origin itself, not the URL shape.
        let absolute = format!("{}/packages/foo-1.0.tar.gz", configured.uri());

        let fetch = proxy
            .fetch_artifact_url(&m, &absolute, &absolute)
            .await
            .expect("a same-origin artifact URL must be fetched");
        assert_eq!(drain_artifact(fetch).await, b"own-origin-bytes");

        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("oauth2:hunter2")
        );
        let recorded = configured.received_requests().await.unwrap();
        assert_eq!(
            recorded[0]
                .headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some(expected.as_str()),
            "the origin-binding check must not withhold the credential \
             from the mapping's own origin"
        );
    }

    /// Leg 2. A foreign `401` on a `BearerChallenge` mapping must not
    /// start the realm dance: the realm endpoint is never called and the
    /// outcome is the plain `Unauthorized` classification the
    /// non-challenge path produces.
    ///
    /// The realm is advertised on the mapping's OWN origin, so nothing
    /// but the credential ↔ origin binding stops the exchange: the
    /// proxy is built with the realm's loopback `SocketAddr` seeded
    /// into the test-allowlist seam, so BOTH realm gates (scheme and
    /// routability) admit `http://127.0.0.1:<port>/realm`, and
    /// `FixedSecretPort` resolves — an unguarded dance would reach the
    /// realm carrying `Basic base64("oauth2:hunter2")`. Without the
    /// seeding this assertion would be satisfied by the realm gates
    /// instead and would stop testing the origin binding at all.
    #[tokio::test]
    async fn cross_origin_401_on_bearer_challenge_mapping_never_reaches_the_realm() {
        let configured = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "must-never-be-issued",
                "expires_in": 300,
            })))
            .expect(0)
            .mount(&configured)
            .await;

        let files = MockServer::start().await;
        // A well-formed Docker-token-spec challenge: the dance has
        // everything it needs and must still not run.
        let challenge = format!(
            r#"Bearer realm="{}/realm",service="svc",scope="repository:p:pull""#,
            configured.uri()
        );
        Mock::given(method("GET"))
            .and(path("/packages/foo-1.0.tar.gz"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&files)
            .await;

        let proxy = credentialed_proxy_allowing(&[*configured.address(), *files.address()]);
        let m = credentialed_mapping(&configured.uri(), UpstreamAuth::BearerChallenge);
        let absolute = format!("{}/packages/foo-1.0.tar.gz", files.uri());

        // `ArtifactFetch` is not `Debug` (it carries a stream) — let-else
        // rather than `expect_err`.
        let Err(err) = proxy.fetch_artifact_url(&m, &absolute, &absolute).await else {
            panic!("a cross-origin 401 must not be turned into a realm exchange");
        };
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::Unauthorized),
            "a foreign 401 must surface as Unauthorized, exactly as the \
             non-challenge path classifies it; got {err}"
        );

        assert!(
            configured.received_requests().await.unwrap().is_empty(),
            "the realm must never be called for a request that left the \
             mapping's origin — that exchange is where the operator's \
             secret would have gone"
        );
        let recorded = files.received_requests().await.unwrap();
        assert_eq!(
            recorded.len(),
            1,
            "no re-issue: the foreign host must see exactly one request"
        );
        assert!(
            !recorded[0].headers.contains_key(AUTHORIZATION),
            "leg 1 still applies on the challenge path; observed headers: {:?}",
            recorded[0].headers
        );
    }

    /// The origin triple, case and default-port normalisation, and the
    /// fail-closed arms — the branches the wiremock tests above cannot
    /// reach (they all run on loopback with explicit ports).
    #[test]
    fn credential_scope_compares_scheme_host_and_normalised_port() {
        use CredentialScope::{ForeignOrigin, MappingOrigin};
        let cases: &[(&str, &str, CredentialScope, &str)] = &[
            (
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                "https://registry.npmjs.org",
                MappingOrigin,
                "same origin, path ignored",
            ),
            (
                "https://REGISTRY.npmjs.ORG/pkg.tgz",
                "https://registry.npmjs.org",
                MappingOrigin,
                "host comparison is ASCII-case-insensitive",
            ),
            (
                "https://registry.npmjs.org:443/pkg.tgz",
                "https://registry.npmjs.org",
                MappingOrigin,
                "explicit default port equals the implied one",
            ),
            (
                "https://files.pythonhosted.org/packages/foo.tar.gz",
                "https://pypi.org",
                ForeignOrigin,
                "different host — the npm/PyPI shape this unit exists for",
            ),
            (
                "https://registry.npmjs.org:8443/pkg.tgz",
                "https://registry.npmjs.org",
                ForeignOrigin,
                "different port is a different protection space",
            ),
            (
                "http://registry.npmjs.org/pkg.tgz",
                "https://registry.npmjs.org",
                ForeignOrigin,
                "scheme downgrade is a different origin",
            ),
            (
                "not-a-url",
                "https://registry.npmjs.org",
                ForeignOrigin,
                "fail closed on an unparseable request URL",
            ),
            (
                "https://registry.npmjs.org/pkg.tgz",
                "registry.npmjs.org",
                ForeignOrigin,
                "fail closed on an unparseable upstream_url",
            ),
            (
                "data:text/plain,x",
                "data:text/plain,x",
                ForeignOrigin,
                "a host-less URL has no protection space to match, even \
                 against itself",
            ),
        ];
        for (request, configured, expected, why) in cases {
            assert_eq!(
                credential_scope(request, configured),
                *expected,
                "{why}: request={request} upstream_url={configured}"
            );
        }
    }

    /// The withheld-credential log line carries the origin and nothing
    /// else — the path and query of a metadata-supplied URL are
    /// upstream-controlled and must not be logged.
    #[test]
    fn request_origin_for_log_renders_origin_only() {
        assert_eq!(
            request_origin_for_log("https://files.pythonhosted.org/packages/secret-path.tar.gz"),
            "https://files.pythonhosted.org:443"
        );
        assert_eq!(
            request_origin_for_log("http://127.0.0.1:35717/packages/foo.tgz"),
            "http://127.0.0.1:35717"
        );
        assert_eq!(request_origin_for_log("not-a-url"), "<unparseable>");
        assert_eq!(request_origin_for_log("data:text/plain,x"), "<no-host>");
    }

    // ===================================================================
    // Which client carries the bearer-token exchange
    // ===================================================================
    //
    // A mapping's TLS material is the operator's statement about who
    // its own upstream origin is: `ca_bundle_ref` adds that origin's
    // private CA, `mtls_cert_ref` / `mtls_key_ref` present a client
    // identity to it, and `pinned_cert_sha256` replaces the certificate
    // verifier with one that compares that origin's leaf thumbprint.
    // Every content fetch runs on that posture (`client_for_mapping`);
    // the realm exchange is the request that carries the operator's
    // credential, so it must run on it too — but only when the realm is
    // the mapping's own origin, because a pin is a statement about one
    // leaf and an mTLS identity must not be presented to a host the
    // operator did not configure (see `ExchangeClient`).
    //
    // wiremock cannot serve TLS in-process, so these tests prove
    // **client selection**, not handshake behaviour.
    //
    // They used to read selection off `tls_client_cache` presence: the
    // content legs were driven on `proxy.client` explicitly, which left
    // the exchange as the only thing that could write an entry. The
    // content-client selection retired that technique — a same-origin
    // content fetch now resolves `client_for_mapping` itself, so an
    // entry appears either way and no longer tells the two legs apart
    // (and `fetch_with_challenge` no longer takes a client to drive it
    // with). The replacement is `seed_per_mapping_client`: a cached
    // entry whose `User-Agent` differs from the proxy's, so *which*
    // client carried a request is an assertion on the request wiremock
    // recorded, per leg, instead of on a single process-wide fact.
    // ===================================================================

    /// The `User-Agent` a seeded per-mapping client is recognisable by
    /// at the wire. Nothing in production sets a per-client agent; the
    /// value matters only in that it differs from the proxy's
    /// configured one.
    const PER_MAPPING_UA: &str = "hort-test-per-mapping-client";

    /// Seed `tls_client_cache[mapping_id]` with a client whose requests
    /// are identifiable at the wire by their `User-Agent`.
    ///
    /// `client_for_mapping` hands a cache hit back verbatim, so after
    /// this every request that runs on the per-mapping client arrives
    /// carrying [`PER_MAPPING_UA`] and every request on the shared
    /// client arrives carrying `proxy.config.user_agent`.
    ///
    /// Seeding skips the *build* — the PEM parse and rustls-config
    /// assembly, which have their own tests above — and leaves the
    /// *selection* running exactly as it does against a warm cache,
    /// which is the thing under test. The seeded client is built
    /// through the proxy's own `base_client_builder` with the same
    /// arguments `client_for_mapping` passes, so it carries the same
    /// timeout, egress posture and redirect policy a real per-mapping
    /// client would; only the TLS config (irrelevant over wiremock's
    /// plaintext) and the agent differ.
    async fn seed_per_mapping_client(proxy: &HttpUpstreamProxy, mapping_id: Uuid) {
        let marked = proxy
            .base_client_builder(HopBinding::AnyOrigin, EgressPosture::OperatorConfigured)
            .expect("base client builder")
            .user_agent(PER_MAPPING_UA)
            .build()
            .expect("marked per-mapping client builds");
        proxy
            .tls_client_cache
            .write()
            .await
            .insert(mapping_id, marked);
    }

    /// The `User-Agent` wiremock recorded on `path_suffix`, so a test
    /// can say which client carried it.
    ///
    /// One leg can be more than one request — the bearer dance hits the
    /// content path twice, once credential-free and once with the
    /// Bearer — and both must have run on the same client, so this
    /// asserts a single distinct agent across the whole leg rather than
    /// reading the first request's.
    fn agent_of(requests: &[wiremock::Request], path_suffix: &str) -> String {
        let agents: std::collections::BTreeSet<String> = requests
            .iter()
            .filter(|r| r.url.path().ends_with(path_suffix))
            .map(|r| {
                r.headers
                    .get(reqwest::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<absent>")
                    .to_string()
            })
            .collect();
        assert_eq!(
            agents.len(),
            1,
            "expected one client across every request on {path_suffix}, \
             saw {agents:?}"
        );
        agents.into_iter().next().expect("one agent")
    }

    /// The content path these tests drive the dance on.
    const DANCE_PATH: &str = "/v2/p/blobs/sha256:abc";

    /// Matcher: the request carries no `Authorization` header. How the
    /// harness tells the first (credential-free) attempt apart from the
    /// Bearer retry on the same path.
    fn without_authorization(req: &wiremock::Request) -> bool {
        !req.headers.contains_key(AUTHORIZATION)
    }

    /// A `SecretPort` that serves both kinds of material one mapping
    /// needs here: a real CA PEM for `ca_bundle_ref` (without it
    /// `client_for_mapping` cannot build a per-mapping client at all)
    /// and `hunter2` for the credential (without it the "the realm did
    /// receive the credential" assertions would be observing a header
    /// that was never built).
    struct CaAndCredentialPort {
        ca_pem: Vec<u8>,
    }
    impl SecretPort for CaAndCredentialPort {
        fn resolve<'a>(
            &'a self,
            reference: &'a SecretRef,
        ) -> BoxFuture<'a, DomainResult<SecretValue>> {
            let bytes = if reference.location == "HORT_TEST_CA" {
                self.ca_pem.clone()
            } else {
                b"hunter2".to_vec()
            };
            Box::pin(async move { Ok(SecretValue::from_bytes(bytes)) })
        }
    }

    /// The credential the realm must (or must not) observe.
    fn expected_realm_credential() -> String {
        use base64::Engine as _;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("oauth2:hunter2")
        )
    }

    /// A proxy whose `SecretPort` resolves the mapping's CA bundle and
    /// credential, with the realm seam seeded with `allow` (the realm
    /// gates refuse a loopback `http` realm on an empty seam — see
    /// `proxy_with_realm_seam`).
    fn exchange_client_proxy(ca_pem: &str, allow: &[SocketAddr]) -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(5),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(CaAndCredentialPort {
                ca_pem: ca_pem.as_bytes().to_vec(),
            }),
            allow.to_vec(),
        )
        .unwrap()
    }

    /// A `BearerChallenge` mapping carrying a credential and a TLS
    /// field, so `client_for_mapping` takes the build-and-cache path
    /// rather than the no-TLS fast path.
    fn tls_bearer_mapping(upstream_url: &str) -> RepositoryUpstreamMapping {
        let mut m = mapping(upstream_url, "", UpstreamAuth::BearerChallenge);
        m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
        m.secret_ref = Some(secret_ref_env("HORT_EXCHANGE_CLIENT_TEST"));
        m
    }

    /// Mount a complete 401 dance: `content` answers the
    /// credential-free first attempt with a well-formed
    /// `WWW-Authenticate` naming `realm_host`'s `/realm`, that realm
    /// issues `exchange-tok`, and the Bearer retry on `content`
    /// succeeds. Returns the content URL.
    ///
    /// The realm mock carries **no** credential matcher on purpose: a
    /// missing credential must surface as a failed assertion on the
    /// recorded request, not as a 404 the exchange reports as a realm
    /// error (which would read identically to a dozen other faults).
    async fn mount_bearer_dance(content: &MockServer, realm_host: &MockServer) -> String {
        let challenge = format!(
            r#"Bearer realm="{}/realm",service="svc",scope="repository:p:pull""#,
            realm_host.uri()
        );
        Mock::given(method("GET"))
            .and(path(DANCE_PATH))
            .and(without_authorization)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .mount(content)
            .await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "exchange-tok",
                "expires_in": 300,
            })))
            .mount(realm_host)
            .await;
        Mock::given(method("GET"))
            .and(path(DANCE_PATH))
            .and(header(AUTHORIZATION, "Bearer exchange-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"dance-ok".as_slice()))
            .mount(content)
            .await;
        format!("{}{DANCE_PATH}", content.uri())
    }

    /// The pin / private CA / mTLS identity must cover the one request
    /// that carries the operator's credential. A realm on the mapping's
    /// own origin — the only shape a self-hosted, pinned or
    /// mTLS-protected registry can have — therefore runs the exchange
    /// on `client_for_mapping`, observable here as the realm request
    /// arriving with the seeded per-mapping agent.
    #[tokio::test]
    async fn credentialed_exchange_on_the_mappings_own_origin_uses_the_per_mapping_client() {
        let fixture = make_tls_fixture("127.0.0.1");
        let server = MockServer::start().await;
        let url = mount_bearer_dance(&server, &server).await;
        let proxy = exchange_client_proxy(&fixture.ca_pem, &[*server.address()]);
        let m = tls_bearer_mapping(&server.uri());
        seed_per_mapping_client(&proxy, m.id).await;

        let resp = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect("the dance must complete over the per-mapping client");
        assert_eq!(resp.status(), StatusCode::OK);

        let recorded = server.received_requests().await.unwrap();

        // The exchange really happened, and it carried the credential —
        // without this the agent assertion below could be satisfied by
        // a request that was not the credentialed exchange.
        let realm_hits: Vec<_> = recorded
            .iter()
            .filter(|r| r.url.path() == "/realm")
            .collect();
        assert_eq!(realm_hits.len(), 1, "exactly one realm exchange");
        assert_eq!(
            realm_hits[0]
                .headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some(expected_realm_credential().as_str()),
            "the exchange under test is the credentialed one"
        );

        assert_eq!(
            agent_of(&recorded, "/realm"),
            PER_MAPPING_UA,
            "the credentialed exchange must run on the mapping's own TLS \
             posture — the pin covers the request the secret travels on"
        );
        // And the content leg, on the same origin, is on it too — the
        // content-client selection's positive arm, asserted here
        // because this test already has a same-origin content request.
        assert_eq!(
            agent_of(&recorded, DANCE_PATH),
            PER_MAPPING_UA,
            "a content request on the mapping's own origin runs on the \
             mapping's own client"
        );
    }

    /// A realm on a different origin than `mapping.upstream_url` keeps
    /// the shared client. This is load-bearing, not an optimisation: a
    /// `pinned_cert_sha256` is the thumbprint of the *upstream's* leaf,
    /// so pinning a foreign realm would refuse the legitimate
    /// `auth.docker.io`-for-`registry-1.docker.io` exchange, and the
    /// mapping's mTLS identity must not be presented to a host the
    /// operator did not configure.
    ///
    /// The credential itself still travels (that is the Docker token
    /// spec's own shape, and withholding it would break every
    /// authenticated Docker Hub / GitLab CR pull-through); what stays
    /// behind is the mapping's TLS material.
    #[tokio::test]
    async fn credentialed_exchange_at_a_foreign_realm_keeps_the_shared_client() {
        let fixture = make_tls_fixture("127.0.0.1");
        // Two servers: the same loopback IP on different ephemeral
        // ports is a cross-origin pair by RFC 6454 §4 (the reasoning
        // recorded above `cross_host_redirect_strips_authorization_header`).
        let upstream = MockServer::start().await;
        let realm_host = MockServer::start().await;
        let url = mount_bearer_dance(&upstream, &realm_host).await;
        let proxy = exchange_client_proxy(
            &fixture.ca_pem,
            &[*upstream.address(), *realm_host.address()],
        );
        let mut m = tls_bearer_mapping(&upstream.uri());
        // The realm consent gate is a different question from the one
        // under test here, and on a credentialed mapping it has to be
        // satisfied before any exchange runs at all: the realm is a
        // foreign origin, so the operator must have named its host.
        // Listing it is what leaves *which client* as the only open
        // question — and the client the exchange then runs on is the
        // origin-bound variant of the shared posture (same trust set,
        // same agent, hops bound to the realm), which is why the agent
        // assertion below still reads the shared client's agent.
        m.allowed_realm_hosts = vec!["127.0.0.1".into()];

        seed_per_mapping_client(&proxy, m.id).await;

        let resp = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect("a foreign realm must remain reachable");
        assert_eq!(resp.status(), StatusCode::OK);

        let realm_hits = realm_host.received_requests().await.unwrap();
        assert_eq!(realm_hits.len(), 1, "exactly one realm exchange");
        assert_eq!(
            realm_hits[0]
                .headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some(expected_realm_credential().as_str()),
            "the credential still reaches the registry's own auth service \
             — that is the Docker token spec's shape and the reason this \
             branch exists at all"
        );
        assert_eq!(
            agent_of(&realm_hits, "/realm"),
            proxy.config.user_agent,
            "no per-mapping client for a destination the operator did not \
             configure: its pin names a different leaf and its mTLS \
             identity is not ours to present there"
        );
        // Non-vacuity: the same proxy, the same mapping and the same
        // call DID put the per-mapping client on the content leg, which
        // is on the mapping's own origin. The realm's agent above is an
        // observation about the destination, not about the seeding
        // having failed.
        assert_eq!(
            agent_of(&upstream.received_requests().await.unwrap(), DANCE_PATH),
            PER_MAPPING_UA,
            "the content leg is on the mapping's own origin and must run \
             on its own client"
        );
    }

    /// Unit 1's property, re-asserted at the site where it would
    /// regress: a request that left the mapping's origin never reaches
    /// the exchange at all, so no client is selected, the realm is
    /// never called and no credential leaves. A TLS-bearing mapping is
    /// used so a selection that ran too early would be visible as a
    /// cache entry.
    #[tokio::test]
    async fn a_foreign_request_selects_no_exchange_client_and_never_calls_the_realm() {
        let fixture = make_tls_fixture("127.0.0.1");
        let upstream = MockServer::start().await;
        let files = MockServer::start().await;
        // The challenge is well-formed and the realm sits on the
        // mapping's OWN origin, so nothing but the request's origin can
        // stop the dance.
        let challenge = format!(
            r#"Bearer realm="{}/realm",service="svc",scope="repository:p:pull""#,
            upstream.uri()
        );
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "must-never-be-issued",
                "expires_in": 300,
            })))
            .expect(0)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(DANCE_PATH))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .expect(1)
            .mount(&files)
            .await;

        let proxy =
            exchange_client_proxy(&fixture.ca_pem, &[*upstream.address(), *files.address()]);
        let m = tls_bearer_mapping(&upstream.uri());
        let foreign_url = format!("{}{DANCE_PATH}", files.uri());

        let err = proxy
            .fetch_with_challenge(&m, &foreign_url, "blob", &[])
            .await
            .expect_err("a foreign 401 must not become a realm exchange");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::Unauthorized),
            "got {err}"
        );
        assert!(
            upstream.received_requests().await.unwrap().is_empty(),
            "the realm must never be called for a request that left the \
             mapping's origin"
        );
        // Unseeded on purpose: nothing may build a per-mapping client
        // here. The content request is foreign, so the content-client
        // selection hands it the shared client, and the exchange that
        // would have selected one never runs. An empty cache is both
        // facts at once.
        let cache = proxy.tls_client_cache.read().await;
        assert!(
            cache.is_empty(),
            "a foreign content request runs on the shared client and no \
             exchange ran, so nothing selected the mapping's own client; \
             got {} entries",
            cache.len()
        );
        assert_eq!(
            agent_of(&files.received_requests().await.unwrap(), DANCE_PATH),
            proxy.config.user_agent,
            "the foreign host must be talked to by the shared client"
        );
    }

    /// A mapping with no TLS field at all: byte-identical to the
    /// behaviour that predates the selection. `client_for_mapping`'s
    /// fast path hands back the shared client and writes nothing, so
    /// the exchange is the same request it always was.
    #[tokio::test]
    async fn exchange_for_a_mapping_without_tls_material_writes_no_cache_entry() {
        let server = MockServer::start().await;
        let url = mount_bearer_dance(&server, &server).await;
        let proxy = exchange_client_proxy("unused-ca", &[*server.address()]);
        let mut m = mapping(&server.uri(), "", UpstreamAuth::BearerChallenge);
        m.secret_ref = Some(secret_ref_env("HORT_EXCHANGE_CLIENT_TEST"));

        let resp = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect("the dance must complete unchanged");
        assert_eq!(resp.status(), StatusCode::OK);
        let cache = proxy.tls_client_cache.read().await;
        assert!(
            cache.is_empty(),
            "no TLS material on the mapping → no per-mapping client; got \
             {} entries",
            cache.len()
        );
    }

    // ===================================================================
    // Leg A — the content client is chosen by the request's destination
    // ===================================================================
    //
    // `resolve_artifact_url` accepts an absolute URL lifted straight out
    // of upstream metadata (npm `dist.tarball`, PyPI `urls[].url`, the
    // Cargo `dl`-composed URL), so an artifact request's target is
    // upstream-controlled data. Unit 1 stopped the mapping's
    // *credential* from travelling there; its TLS material travelled
    // anyway, because all five entry points resolved
    // `client_for_mapping` before any URL existed. An attacker-nominated
    // host therefore received the mapping's client certificate, and its
    // pin and private CA set were applied to a host they do not
    // describe.
    //
    // `credential_scope` now picks the client too, in
    // `fetch_with_challenge` where the URL is. Observable as the
    // exchange-client tests above describe: building a per-mapping
    // client writes `tls_client_cache[mapping.id]`, so "ran on the
    // shared client" is an absent entry and "ran on its own" is a
    // present one. These tests deliberately do NOT seed the cache — an
    // absent entry is the assertion, and seeding one would answer the
    // question before the fetch.

    /// A `Basic` mapping carrying both a credential and TLS material.
    /// Both halves are load-bearing: the credential is what makes an
    /// "attaches / does not attach `Authorization`" pair of assertions
    /// non-vacuous (a cold `BearerChallenge` mapping sends no header on
    /// its own origin either), and the `ca_bundle_ref` is what makes the
    /// per-mapping client observable at all.
    fn tls_basic_mapping(upstream_url: &str) -> RepositoryUpstreamMapping {
        let mut m = mapping(
            upstream_url,
            "",
            UpstreamAuth::Basic {
                username: "oauth2".into(),
            },
        );
        m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
        m.secret_ref = Some(secret_ref_env("HORT_CONTENT_CLIENT_TEST"));
        m
    }

    /// A TLS-bearing mapping whose artifact URL is foreign: the fetch
    /// runs on the shared client, so nothing builds a per-mapping client
    /// and the cache stays empty. The fetch must still SUCCEED — npm and
    /// PyPI serve artifact bytes from a different host than their
    /// metadata host by design — and unit 1's property is re-asserted
    /// here because this is the site where it would regress.
    #[tokio::test]
    async fn a_foreign_artifact_url_runs_on_the_shared_client() {
        let fixture = make_tls_fixture("127.0.0.1");
        // The operator-configured origin: it must see zero requests.
        let configured = MockServer::start().await;
        // The metadata-supplied origin (the `files.pythonhosted.org`
        // role): same loopback IP, different ephemeral port, which is a
        // distinct origin by RFC 6454 §4.
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/packages/foo-1.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"foreign-bytes".as_slice()))
            .expect(1)
            .mount(&files)
            .await;

        let proxy =
            exchange_client_proxy(&fixture.ca_pem, &[*configured.address(), *files.address()]);
        let m = tls_basic_mapping(&configured.uri());
        let absolute = format!("{}/packages/foo-1.0.tar.gz", files.uri());

        // `fetch_artifact_url` rather than the public `fetch_artifact`:
        // wiremock binds loopback, which `check_ssrf_safe` refuses on
        // the absolute-URL branch (that guard has its own tests).
        let fetch = proxy
            .fetch_artifact_url(&m, &absolute, &absolute)
            .await
            .expect("a cross-origin artifact URL must still be fetched");
        assert_eq!(drain_artifact(fetch).await, b"foreign-bytes");

        {
            let cache = proxy.tls_client_cache.read().await;
            assert!(
                cache.is_empty(),
                "the mapping's TLS identity, private CA set and leaf pin \
                 describe its own origin — none of them may be built for, \
                 or presented to, a host the operator did not configure; \
                 got {} entries",
                cache.len()
            );
        }

        let recorded = files.received_requests().await.unwrap();
        assert_eq!(recorded.len(), 1, "exactly one request at the foreign host");
        assert!(
            !recorded[0].headers.contains_key(AUTHORIZATION),
            "unit 1's property, re-asserted where the client selection \
             could regress it; observed headers: {:?}",
            recorded[0].headers
        );
        assert!(
            configured.received_requests().await.unwrap().is_empty(),
            "an absolute artifact URL must not be re-composed onto the \
             mapping's base"
        );
    }

    /// The over-reach guard for the test above: the same proxy, the same
    /// mapping and the same call against the mapping's OWN origin must
    /// still build and use the per-mapping client, and must still carry
    /// the credential. Only the target origin differs.
    #[tokio::test]
    async fn a_same_origin_artifact_url_runs_on_the_per_mapping_client() {
        let fixture = make_tls_fixture("127.0.0.1");
        let configured = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/packages/foo-1.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"own-origin-bytes".as_slice()))
            .expect(1)
            .mount(&configured)
            .await;

        let proxy = exchange_client_proxy(&fixture.ca_pem, &[*configured.address()]);
        let m = tls_basic_mapping(&configured.uri());
        // Absolute, not relative, so the only difference from the test
        // above is the origin itself and not the URL shape.
        let absolute = format!("{}/packages/foo-1.0.tar.gz", configured.uri());

        let fetch = proxy
            .fetch_artifact_url(&m, &absolute, &absolute)
            .await
            .expect("a same-origin artifact URL must be fetched");
        assert_eq!(drain_artifact(fetch).await, b"own-origin-bytes");

        {
            let cache = proxy.tls_client_cache.read().await;
            assert!(
                cache.contains_key(&m.id),
                "the destination is the one the operator configured the \
                 TLS material for, so the fetch runs on it; cache held {} \
                 entries",
                cache.len()
            );
        }

        let recorded = configured.received_requests().await.unwrap();
        assert_eq!(
            recorded[0]
                .headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some(expected_realm_credential().as_str()),
            "the client selection must not have cost the credential on \
             the mapping's own origin"
        );
    }

    /// The population that must not notice this unit at all: a mapping
    /// with no TLS field. `client_for_mapping`'s fast path hands back
    /// the shared client and writes nothing, so BOTH destinations are
    /// byte-identical to the behaviour that predates the selection —
    /// same single client, same credential decision, same empty cache.
    #[tokio::test]
    async fn a_mapping_without_tls_material_is_unchanged_on_both_destinations() {
        let configured = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"own".as_slice()))
            .expect(1)
            .mount(&configured)
            .await;
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"foreign".as_slice()))
            .expect(1)
            .mount(&files)
            .await;

        let proxy = credentialed_proxy();
        let m = basic_oauth2_mapping(&configured.uri());
        let own = format!("{}/pkg.tgz", configured.uri());
        let foreign = format!("{}/pkg.tgz", files.uri());

        let own_fetch = proxy
            .fetch_artifact_url(&m, &own, &own)
            .await
            .expect("same-origin fetch on a TLS-free mapping");
        assert_eq!(drain_artifact(own_fetch).await, b"own");
        let foreign_fetch = proxy
            .fetch_artifact_url(&m, &foreign, &foreign)
            .await
            .expect("foreign fetch on a TLS-free mapping");
        assert_eq!(drain_artifact(foreign_fetch).await, b"foreign");

        let cache = proxy.tls_client_cache.read().await;
        assert!(
            cache.is_empty(),
            "no TLS material on the mapping → no per-mapping client on \
             either destination; got {} entries",
            cache.len()
        );
        // The credential decision is unit 1's and is unchanged by the
        // client selection sitting beside it.
        assert!(
            configured.received_requests().await.unwrap()[0]
                .headers
                .contains_key(AUTHORIZATION),
            "the mapping's own origin still gets the credential"
        );
        assert!(
            !files.received_requests().await.unwrap()[0]
                .headers
                .contains_key(AUTHORIZATION),
            "a foreign origin still does not"
        );
    }

    // ===================================================================
    // Leg B — a redirect hop does not carry the identity off its origin
    // ===================================================================
    //
    // reqwest strips `Authorization` across origins, so unit 1's header
    // is safe on a hop. A client certificate is not: it is presented at
    // handshake time to whatever host the hop names, before any
    // application-level decision exists, and cannot be withheld
    // afterwards. A same-origin artifact URL answering `302` to a CDN
    // would therefore hand the mapping's mTLS identity to the CDN, and
    // the per-hop policy checked only routability.
    //
    // The foreign target is a LIVE wiremock on `127.0.0.2` — the same
    // loopback interface as `127.0.0.1`, so the hop *would* land, and
    // its address is seeded into the test-allowlist seam so the
    // routability leg admits it. The only thing left that can refuse the
    // hop is the origin in the `Location` header, which is exactly what
    // an attacker controls. `.expect(0)` asserts "never reached" at the
    // target rather than inferring it from the error, and the
    // `ca_bundle_ref`-only test below follows the same hop successfully,
    // so the refusal is attributable to the identity and not to the
    // hosts.

    /// Stand up a wiremock on a loopback host literal DIFFERENT from the
    /// `127.0.0.1` that `MockServer::start()` binds, so a cross-host hop
    /// has a genuinely live target. No DNS is involved, so the test does
    /// not depend on how any name resolves.
    async fn server_on_foreign_loopback_host() -> MockServer {
        let listener = std::net::TcpListener::bind("127.0.0.2:0")
            .expect("127.0.0.2 is loopback — binding it must succeed");
        MockServer::builder().listener(listener).start().await
    }

    /// A mapping presenting a client certificate, so
    /// `client_for_mapping` builds its client with
    /// [`HopBinding::RequestedOrigin`].
    fn mtls_mapping(upstream_url: &str) -> RepositoryUpstreamMapping {
        let mut m = mapping(upstream_url, "", UpstreamAuth::Anonymous);
        m.mtls_cert_ref = Some(secret_ref_env("HORT_TEST_MTLS_CERT"));
        m.mtls_key_ref = Some(secret_ref_env("HORT_TEST_MTLS_KEY"));
        m
    }

    /// A mapping whose only TLS material is a private CA: it presents no
    /// identity, so its hops keep [`HopBinding::AnyOrigin`].
    fn ca_only_mapping(upstream_url: &str) -> RepositoryUpstreamMapping {
        let mut m = mapping(upstream_url, "", UpstreamAuth::Anonymous);
        m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
        m
    }

    /// A proxy whose `SecretPort` serves the fixture's leaf cert + key
    /// (for [`mtls_mapping`]) and CA PEM (for [`ca_only_mapping`]), with
    /// the redirect seam seeded so a loopback hop is
    /// routability-admitted and the origin binding is the only thing
    /// that can refuse it.
    fn hop_binding_proxy(fixture: &TlsFixture, allow: &[SocketAddr]) -> HttpUpstreamProxy {
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(5),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(StaticSecretPort {
                ca_pem: Some(fixture.ca_pem.as_bytes().to_vec()),
                cert_pem: Some(fixture.leaf_pem.as_bytes().to_vec()),
                key_pem: Some(fixture.leaf_key_pem.as_bytes().to_vec()),
            }),
            allow.to_vec(),
        )
        .expect("proxy with the redirect seam")
    }

    /// Mount `302 Location: <location>` on `/pkg.tgz`.
    async fn mount_redirect(server: &MockServer, location: &str) {
        Mock::given(method("GET"))
            .and(path("/pkg.tgz"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", location))
            .expect(1)
            .mount(server)
            .await;
    }

    /// The leak: a hop to a different host literal, on a client that
    /// presents the mapping's client certificate, is refused — and the
    /// foreign target is never reached.
    #[tokio::test]
    async fn a_cross_host_hop_is_refused_when_the_client_presents_a_certificate() {
        let fixture = make_tls_fixture("127.0.0.1");
        let foreign = server_on_foreign_loopback_host().await;
        Mock::given(method("GET"))
            .and(path("/elsewhere"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"never-served".as_slice()))
            .expect(0)
            .mount(&foreign)
            .await;
        let origin = MockServer::start().await;
        mount_redirect(&origin, &format!("{}/elsewhere", foreign.uri())).await;

        let proxy = hop_binding_proxy(&fixture, &[*origin.address(), *foreign.address()]);
        let m = mtls_mapping(&origin.uri());

        // `ArtifactFetch` carries a stream and is not `Debug`.
        let Err(err) = proxy.fetch_artifact(m, "/pkg.tgz".into()).await else {
            panic!(
                "a hop off the requested origin must be refused, not \
                 followed with the mapping's client certificate"
            );
        };
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "the refusal reuses the existing content-validation \
             classification — the upstream's `Location` is untrusted \
             input — and introduces no new error variant; got {err}"
        );
        assert!(
            foreign.received_requests().await.unwrap().is_empty(),
            "the hop target must never be connected to: a certificate is \
             presented during the handshake, so 'refused after connecting' \
             would be no refusal at all"
        );
    }

    /// The binding is the origin triple, not the host: a hop to a
    /// different port on the SAME host is refused too. Two `MockServer`
    /// instances share `127.0.0.1` and differ only by ephemeral port,
    /// which is a distinct origin by RFC 6454 §4 and the same triple
    /// `credential_scope` compares for the credential.
    #[tokio::test]
    async fn a_same_host_different_port_hop_is_refused_when_the_client_presents_a_certificate() {
        let fixture = make_tls_fixture("127.0.0.1");
        let other_port = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/elsewhere"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"never-served".as_slice()))
            .expect(0)
            .mount(&other_port)
            .await;
        let origin = MockServer::start().await;
        mount_redirect(&origin, &format!("{}/elsewhere", other_port.uri())).await;

        let proxy = hop_binding_proxy(&fixture, &[*origin.address(), *other_port.address()]);
        let m = mtls_mapping(&origin.uri());

        let Err(err) = proxy.fetch_artifact(m, "/pkg.tgz".into()).await else {
            panic!("a hop to another port on the same host must be refused");
        };
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "got {err}"
        );
        assert!(
            other_port.received_requests().await.unwrap().is_empty(),
            "another listener on the same host is another service — the \
             operator configured one origin, not one machine"
        );
    }

    /// The control: a hop that stays on the requested origin is still
    /// followed, and the redirected body still reaches the caller. A
    /// registry's own canonicalising rewrite must not become a refusal.
    #[tokio::test]
    async fn a_same_origin_hop_is_still_followed_when_the_client_presents_a_certificate() {
        let fixture = make_tls_fixture("127.0.0.1");
        let origin = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/final"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"same-origin-hop".as_slice()))
            .expect(1)
            .mount(&origin)
            .await;
        mount_redirect(&origin, &format!("{}/final", origin.uri())).await;

        let proxy = hop_binding_proxy(&fixture, &[*origin.address()]);
        let m = mtls_mapping(&origin.uri());

        let fetch = proxy
            .fetch_artifact(m, "/pkg.tgz".into())
            .await
            .expect("a hop that stays on the requested origin must follow");
        assert_eq!(drain_artifact(fetch).await, b"same-origin-hop");
    }

    /// The deliberate decision for a `ca_bundle_ref`-only mapping: the
    /// cross-origin hop IS followed. No identity is presented — a root
    /// store is what we accept, not what we send — and refusing it would
    /// break the ordinary private-registry shape of a blob `GET`
    /// answered with a `302` to object storage on another host, which
    /// the augmented root store exists to make work. See
    /// [`hop_binding_for`] for the full rationale and the residual.
    ///
    /// This is also the control for the two refusals above: the same
    /// foreign loopback host, reached over the same seam, so what
    /// refuses the hop there is the identity and not the hosts.
    #[tokio::test]
    async fn a_cross_host_hop_is_followed_for_a_ca_bundle_only_mapping() {
        let fixture = make_tls_fixture("127.0.0.1");
        let foreign = server_on_foreign_loopback_host().await;
        Mock::given(method("GET"))
            .and(path("/elsewhere"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"cdn-bytes".as_slice()))
            .expect(1)
            .mount(&foreign)
            .await;
        let origin = MockServer::start().await;
        mount_redirect(&origin, &format!("{}/elsewhere", foreign.uri())).await;

        let proxy = hop_binding_proxy(&fixture, &[*origin.address(), *foreign.address()]);
        let m = ca_only_mapping(&origin.uri());
        let mapping_id = m.id;

        let fetch = proxy
            .fetch_artifact(m, "/pkg.tgz".into())
            .await
            .expect("a CA bundle presents no identity, so the hop follows");
        assert_eq!(drain_artifact(fetch).await, b"cdn-bytes");
        // And it really did run on a per-mapping client — otherwise this
        // would be the shared client's `AnyOrigin` policy under test and
        // would say nothing about the binding.
        let cache = proxy.tls_client_cache.read().await;
        assert!(
            cache.contains_key(&mapping_id),
            "the hop was followed on the mapping's own client"
        );
    }

    /// The decision table, directly: which TLS material earns a bound
    /// hop. The wiremock tests above cover the two ends; this pins every
    /// arm, including the `mtls_key_ref`-without-cert shape the value
    /// object's pairing rule forbids but which must not read as
    /// identity-free if it ever arrives.
    #[test]
    fn hop_binding_follows_the_identity_and_the_pin_only() {
        let base = mapping("https://registry.example.com", "", UpstreamAuth::Anonymous);
        assert_eq!(hop_binding_for(&base), HopBinding::AnyOrigin);

        let mut ca_only = base.clone();
        ca_only.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
        assert_eq!(
            hop_binding_for(&ca_only),
            HopBinding::AnyOrigin,
            "a private CA is whom we trust, not what we present"
        );

        for mutate in [
            (|m: &mut RepositoryUpstreamMapping| {
                m.mtls_cert_ref = Some(secret_ref_env("HORT_TEST_MTLS_CERT"));
            }) as fn(&mut RepositoryUpstreamMapping),
            |m: &mut RepositoryUpstreamMapping| {
                m.mtls_key_ref = Some(secret_ref_env("HORT_TEST_MTLS_KEY"));
            },
            |m: &mut RepositoryUpstreamMapping| {
                m.pinned_cert_sha256 = Some("ab".repeat(32));
            },
        ] {
            let mut m = base.clone();
            mutate(&mut m);
            assert_eq!(
                hop_binding_for(&m),
                HopBinding::RequestedOrigin,
                "an identity or a leaf pin binds every hop to the \
                 requested origin"
            );
            // …and it keeps binding when a CA bundle sits beside it.
            m.ca_bundle_ref = Some(secret_ref_env("HORT_TEST_CA"));
            assert_eq!(hop_binding_for(&m), HopBinding::RequestedOrigin);
        }
    }

    // ===================================================================
    // The realm consent gate — `allowed_realm_hosts`
    // ===================================================================
    //
    // The realm of a bearer-challenge exchange arrives verbatim in the
    // upstream's `WWW-Authenticate` header, and the exchange is the one
    // request that carries `Authorization: Basic
    // base64("oauth2:<secret>")`. The scheme and routability gates in
    // `fetch_bearer_token` bound *where* that may travel; this gate
    // bounds *to whom*, and only the operator can answer it — a realm
    // legitimately lives off-origin (`auth.docker.io` for
    // `registry-1.docker.io`).
    //
    // The gate binds to the **credentialed** exchange. The anonymous
    // case below is not a courtesy: every `bearer_challenge` mapping in
    // this repository is credential-free and four of them are Docker
    // Hub, so a gate on every exchange would refuse the compose E2E's
    // own mappings while protecting a credential that does not exist.
    // ===================================================================

    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A `SecretPort` that counts resolutions, so a test can assert the
    /// secret was **never read** rather than inferring it from an error
    /// string. That assertion is what pins the gate's ordering: a gate
    /// that refused after resolving would produce the same `Err`.
    ///
    /// `fail` makes every resolution `Err` while still counting it —
    /// the broken-secret-backend case, where "it was asked exactly
    /// once" is as much of the observation as the failure itself.
    struct CountingSecretPort {
        resolves: Arc<AtomicUsize>,
        fail: bool,
    }
    impl SecretPort for CountingSecretPort {
        fn resolve<'a>(
            &'a self,
            _reference: &'a SecretRef,
        ) -> BoxFuture<'a, DomainResult<SecretValue>> {
            self.resolves.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    Err(DomainError::Invariant("secret backend unavailable".into()))
                } else {
                    Ok(SecretValue::from_bytes(b"hunter2".to_vec()))
                }
            })
        }
    }

    /// A proxy whose `SecretPort` counts resolutions. `allow` seeds the
    /// realm seam so a loopback `http` realm is reachable at all — the
    /// scheme and routability gates would otherwise refuse it first and
    /// the test would be observing the wrong refusal.
    fn counting_realm_proxy(allow: &[SocketAddr]) -> (HttpUpstreamProxy, Arc<AtomicUsize>) {
        realm_proxy_counting_resolves(allow, false)
    }

    /// [`counting_realm_proxy`] whose every resolution fails — a
    /// credentialed mapping pointed at a secret backend that is down.
    fn failing_realm_proxy(allow: &[SocketAddr]) -> (HttpUpstreamProxy, Arc<AtomicUsize>) {
        realm_proxy_counting_resolves(allow, true)
    }

    fn realm_proxy_counting_resolves(
        allow: &[SocketAddr],
        fail: bool,
    ) -> (HttpUpstreamProxy, Arc<AtomicUsize>) {
        let resolves = Arc::new(AtomicUsize::new(0));
        let cfg = HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(5),
            ..HttpUpstreamProxyConfig::new("oci")
        };
        let proxy = HttpUpstreamProxy::new_with_redirect_test_allowlist(
            cfg,
            Arc::new(CountingSecretPort {
                resolves: resolves.clone(),
                fail,
            }),
            allow.to_vec(),
        )
        .expect("proxy with the realm seam");
        (proxy, resolves)
    }

    /// A credentialed `BearerChallenge` mapping with no TLS material —
    /// the shape the gate is about, and the shape four in-repo Docker
    /// Hub mappings would have if an operator added a PAT.
    fn credentialed_bearer_mapping(upstream_url: &str) -> RepositoryUpstreamMapping {
        let mut m = mapping(upstream_url, "", UpstreamAuth::BearerChallenge);
        m.secret_ref = Some(secret_ref_env("HORT_REALM_GATE_TEST"));
        m
    }

    /// Mount the 401 leg only: the content path answers a
    /// credential-free `GET` with a `WWW-Authenticate` naming
    /// `realm_url`. Nothing mounts the Bearer retry, because a refused
    /// exchange must never get that far. Returns the content URL.
    async fn mount_challenge_only(content: &MockServer, realm_url: &str) -> String {
        let challenge = format!(r#"Bearer realm="{realm_url}",service="svc""#);
        Mock::given(method("GET"))
            .and(path(DANCE_PATH))
            .and(without_authorization)
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .mount(content)
            .await;
        format!("{}{DANCE_PATH}", content.uri())
    }

    /// Mount a realm that issues a token, with the supplied expectation
    /// on how many times it may be hit.
    async fn mount_realm(realm_host: &MockServer, hits: u64) {
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "exchange-tok",
                "expires_in": 300,
            })))
            .expect(hits)
            .mount(realm_host)
            .await;
    }

    /// Mount the Bearer retry on the content path, so a completed dance
    /// has somewhere to land.
    async fn mount_bearer_retry(content: &MockServer) {
        Mock::given(method("GET"))
            .and(path(DANCE_PATH))
            .and(header(AUTHORIZATION, "Bearer exchange-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"dance-ok".as_slice()))
            .mount(content)
            .await;
    }

    /// The finding, closed. A credentialed mapping, a realm on a host
    /// the operator never named: the exchange is refused, the realm is
    /// never contacted (`.expect(0)`), and — the assertion that pins the
    /// ordering — the `SecretPort` is never asked for the credential.
    #[tokio::test]
    async fn an_unlisted_off_origin_realm_is_refused_before_the_secret_is_resolved() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        mount_realm(&realm_host, 0).await;
        let url = mount_challenge_only(&upstream, &format!("{}/realm", realm_host.uri())).await;

        let (proxy, resolves) = counting_realm_proxy(&[*upstream.address(), *realm_host.address()]);
        // No `allowed_realm_hosts`: the operator has consented to their
        // own origin and to nothing else.
        let m = credentialed_bearer_mapping(&upstream.uri());

        let err = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect_err("an unlisted realm must not receive the credential");
        // Asserted first because it is the strongest of the three and
        // the only one a refusal placed *after* the secret resolution
        // would not satisfy: the error and the untouched realm look the
        // same either way.
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            0,
            "the secret must never be read out of the SecretPort for a \
             realm the operator did not name — a gate that refused after \
             resolving would return the same error and leak the same \
             credential on the next code path that forgets to"
        );
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "the refusal reuses the classification its two sibling realm \
             gates use — the `WWW-Authenticate` header is untrusted input \
             — and introduces no new variant; got {err}"
        );
        assert!(
            err.to_string().contains("127.0.0.2"),
            "the refusal must name the realm host the operator would add \
             to `allowedRealmHosts`; got {err}"
        );
        // `.expect(0)` on the realm is verified by wiremock at drop; the
        // explicit read says the same thing where a reader looks for it.
        assert!(
            realm_host.received_requests().await.unwrap().is_empty(),
            "the realm must never be contacted"
        );
    }

    /// The same mapping, the same upstream, the same realm — with the
    /// host listed. The dance completes and the credential arrives, so
    /// the refusal above is the allowlist deciding and not the harness
    /// failing to reach a loopback realm.
    #[tokio::test]
    async fn a_listed_off_origin_realm_completes_the_dance_with_the_credential() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        mount_realm(&realm_host, 1).await;
        mount_bearer_retry(&upstream).await;
        let url = mount_challenge_only(&upstream, &format!("{}/realm", realm_host.uri())).await;

        let (proxy, resolves) = counting_realm_proxy(&[*upstream.address(), *realm_host.address()]);
        let mut m = credentialed_bearer_mapping(&upstream.uri());
        m.allowed_realm_hosts = vec!["127.0.0.2".into()];

        let resp = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect("a listed realm must complete the dance");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            1,
            "the credential is resolved exactly once, for the exchange"
        );
        let realm_hits = realm_host.received_requests().await.unwrap();
        assert_eq!(realm_hits.len(), 1, "exactly one realm exchange");
        assert_eq!(
            realm_hits[0]
                .headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some(expected_realm_credential().as_str()),
            "the listed realm receives the credential — that is what the \
             operator consented to"
        );
    }

    /// The list is case-insensitive on the host, the RFC 6454 §4 rule
    /// `credential_scope` applies to the same comparison. An entry the
    /// operator typed in a different case is an allowance they wrote and
    /// must get.
    #[tokio::test]
    async fn a_listed_realm_host_matches_case_insensitively() {
        let m = {
            let mut m = credentialed_bearer_mapping("https://registry.example.com");
            m.allowed_realm_hosts = vec!["Auth.Docker.IO".into()];
            m
        };
        assert!(realm_host_is_operator_allowed(
            &m,
            "https://auth.docker.io/token?service=registry.docker.io"
        ));
        assert!(
            !realm_host_is_operator_allowed(&m, "https://auth.docker.io.evil.test/token"),
            "a suffix match is not a host match"
        );
        assert!(
            !realm_host_is_operator_allowed(&m, "not a url"),
            "fail closed: a realm no host can be read out of matches no \
             allowance"
        );
    }

    /// The mapping's own origin is implicit and is never written in the
    /// list: a credentialed mapping whose realm sits on its own origin
    /// completes the dance with an **empty** list. This is the
    /// self-hosted-registry shape (Harbor's `/service/token`, Zot, a
    /// GHCR-style `/token` on the registry host itself).
    #[tokio::test]
    async fn an_own_origin_realm_is_allowed_with_an_empty_list() {
        let server = MockServer::start().await;
        mount_realm(&server, 1).await;
        mount_bearer_retry(&server).await;
        let url = mount_challenge_only(&server, &format!("{}/realm", server.uri())).await;

        let (proxy, resolves) = counting_realm_proxy(&[*server.address()]);
        let m = credentialed_bearer_mapping(&server.uri());
        assert!(
            m.allowed_realm_hosts.is_empty(),
            "the point of this test is the empty list"
        );

        let resp = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect("the mapping's own origin needs no list entry");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resolves.load(Ordering::SeqCst), 1);
        let realm_hits = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path() == "/realm")
            .count();
        assert_eq!(realm_hits, 1, "exactly one realm exchange");
    }

    /// The four-in-repo case: an **anonymous** `bearer_challenge`
    /// mapping (no `secret_ref`) with an off-origin, unlisted realm is
    /// unchanged — the dance completes. Every `bearer_challenge` mapping
    /// shipped in this repository is this shape, four of them Docker Hub
    /// against `auth.docker.io`, so if this test fails the design is
    /// wrong and the compose E2E is broken, not the test.
    #[tokio::test]
    async fn an_anonymous_exchange_at_an_unlisted_off_origin_realm_is_unchanged() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        mount_realm(&realm_host, 1).await;
        mount_bearer_retry(&upstream).await;
        let url = mount_challenge_only(&upstream, &format!("{}/realm", realm_host.uri())).await;

        let (proxy, resolves) = counting_realm_proxy(&[*upstream.address(), *realm_host.address()]);
        // `mapping()` leaves `secret_ref` unset — an exchange with no
        // credential has nothing a nominated realm could receive.
        let m = mapping(&upstream.uri(), "", UpstreamAuth::BearerChallenge);
        assert!(m.secret_ref.is_none() && m.allowed_realm_hosts.is_empty());

        let resp = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect("an anonymous exchange keeps today's behaviour");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            0,
            "there is no secret_ref to resolve"
        );
        let realm_hits = realm_host.received_requests().await.unwrap();
        assert_eq!(realm_hits.len(), 1, "the realm exchange still runs");
        assert!(
            !realm_hits[0].headers.contains_key(AUTHORIZATION),
            "and it is anonymous"
        );
    }

    /// The window beside the front door: the operator listed one host,
    /// so a `302` from that host onto a host they did not list is
    /// refused, and the hop target is never contacted (`.expect(0)`).
    /// Inherits unit 7's pattern — `HopBinding::RequestedOrigin` plus
    /// `credential_scope` at the hop — on a third client rather than a
    /// second mechanism.
    #[tokio::test]
    async fn an_allowed_realm_may_not_redirect_the_exchange_off_its_own_origin() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        // A third origin: the same loopback address as the realm but a
        // different ephemeral port, which is a distinct origin by RFC
        // 6454 §4 — and a host the operator did list, so what refuses
        // the hop is the binding and not the allowlist a second time.
        let hop_target = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/elsewhere"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "attacker-tok",
                "expires_in": 300,
            })))
            .expect(0)
            .mount(&hop_target)
            .await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/elsewhere", hop_target.uri())),
            )
            .expect(1)
            .mount(&realm_host)
            .await;
        let url = mount_challenge_only(&upstream, &format!("{}/realm", realm_host.uri())).await;

        let (proxy, _resolves) = counting_realm_proxy(&[
            *upstream.address(),
            *realm_host.address(),
            *hop_target.address(),
        ]);
        let mut m = credentialed_bearer_mapping(&upstream.uri());
        // Both hosts listed. `127.0.0.1` is the hop target's host, so
        // only the per-request origin binding can refuse the hop.
        m.allowed_realm_hosts = vec!["127.0.0.2".into(), "127.0.0.1".into()];

        let err = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect_err("a hop off the allowed realm's origin must be refused");
        // Asserted first: it is the claim, and it is the one a
        // `302`-following exchange breaks. Both outcomes produce an
        // `Err` from this call, so reading the error alone would not
        // tell a refused hop from a followed one whose token the
        // content retry then rejected.
        assert!(
            hop_target.received_requests().await.unwrap().is_empty(),
            "an allowance for one host is not an allowance for wherever \
             that host redirects to — the target must never be contacted"
        );
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "same content-validation classification as the other hop \
             refusals; got {err}"
        );
    }

    /// The control for the test above: with the same client and the same
    /// seam, a `302` that stays on the allowed realm's own origin IS
    /// followed. Without this the refusal could be the exchange having
    /// lost the ability to follow redirects at all.
    #[tokio::test]
    async fn an_allowed_realm_may_still_redirect_the_exchange_within_its_own_origin() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        Mock::given(method("GET"))
            .and(path("/realm"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/realm-v2", realm_host.uri())),
            )
            .expect(1)
            .mount(&realm_host)
            .await;
        Mock::given(method("GET"))
            .and(path("/realm-v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "exchange-tok",
                "expires_in": 300,
            })))
            .expect(1)
            .mount(&realm_host)
            .await;
        mount_bearer_retry(&upstream).await;
        let url = mount_challenge_only(&upstream, &format!("{}/realm", realm_host.uri())).await;

        let (proxy, _resolves) =
            counting_realm_proxy(&[*upstream.address(), *realm_host.address()]);
        let mut m = credentialed_bearer_mapping(&upstream.uri());
        m.allowed_realm_hosts = vec!["127.0.0.2".into()];

        let resp = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect("a realm's own canonicalising redirect must still follow");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ===================================================================
    // Every realm refusal precedes the one `SecretPort::resolve`
    // ===================================================================
    //
    // A `SecretPort::resolve` is a **traced access** to the operator's
    // secret backend: the adapter fires
    // `hort_secret_resolve_total{result=…}` and the proxy logs an
    // `info!` naming the secret's source. So an exchange that resolves
    // and only then refuses the realm lets an upstream drive reads of
    // the operator's credential out of Vault — as often as it likes,
    // through the `WWW-Authenticate` header it controls, for requests
    // hort then refuses — with each read indistinguishable from a
    // routine resolution in the operator's audit log.
    //
    // Three refusals can end a credentialed exchange, and the assertion
    // for each is the same one: the counting `SecretPort` was asked
    // **zero** times. An `Err` alone cannot tell the orderings apart,
    // and neither can an untouched realm.
    //
    //   1. the operator did not allow the realm host —
    //      `an_unlisted_off_origin_realm_is_refused_before_the_secret_is_resolved`
    //      above, which also serves as this set's control: it shares
    //      this stub and this harness, and the `… completes_the_dance
    //      _with_the_credential` test beside it observes the same stub
    //      counting to exactly 1, so a zero here is a refusal and not a
    //      stub that never counts.
    //   2. the realm is plaintext — below.
    //   3. the realm is non-routable — below.
    //
    // Both tests below list the realm's host in `allowedRealmHosts` so
    // gate 1 passes: what refuses them has to be the gate each one
    // names, and the error message assertion pins which.
    // ===================================================================

    /// The realm is `http://`, so the credential would travel in
    /// plaintext. Refused — and the secret is never read out of the
    /// port, which is the claim a classification-only assertion cannot
    /// make.
    #[tokio::test]
    async fn a_plaintext_realm_is_refused_before_the_secret_is_resolved() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        mount_realm(&realm_host, 0).await;
        // `uri()` is `http://127.0.0.2:<port>`, and the seam below
        // carries only the upstream — so the scheme gate refuses.
        let url = mount_challenge_only(&upstream, &format!("{}/realm", realm_host.uri())).await;

        let (proxy, resolves) = counting_realm_proxy(&[*upstream.address()]);
        let mut m = credentialed_bearer_mapping(&upstream.uri());
        m.allowed_realm_hosts = vec!["127.0.0.2".into()];

        let err = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect_err("a plaintext realm must not receive the credential");
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            0,
            "the credential must never be read out of the SecretPort for a \
             realm that cannot carry it — a refusal placed after the \
             resolution returns this same error while still handing the \
             upstream a read of the operator's secret per 401"
        );
        assert!(
            err.to_string().contains("realm URL must be https"),
            "the scheme gate must be the refusal: got {err}"
        );
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "got {err}"
        );
        assert!(
            realm_host.received_requests().await.unwrap().is_empty(),
            "the realm must observe nothing"
        );
    }

    /// The realm is `https` but its host is non-routable (here a
    /// loopback literal on the production-empty seam; in production the
    /// class includes IMDS `169.254.169.254` and RFC1918). Refused, and
    /// again no resolution.
    #[tokio::test]
    async fn a_non_routable_realm_is_refused_before_the_secret_is_resolved() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        mount_realm(&realm_host, 0).await;
        // `https` on the realm's own address: the scheme gate passes
        // and only the routability gate can refuse, which is what the
        // message assertion below pins.
        let url = mount_challenge_only(
            &upstream,
            &format!("https://{}/realm", realm_host.address()),
        )
        .await;

        let (proxy, resolves) = counting_realm_proxy(&[*upstream.address()]);
        let mut m = credentialed_bearer_mapping(&upstream.uri());
        m.allowed_realm_hosts = vec!["127.0.0.2".into()];

        let err = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect_err("a non-routable realm must not receive the credential");
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            0,
            "an SSRF-blocked realm is refused before the credential is \
             resolved, so an upstream naming IMDS cannot drive reads of \
             the operator's secret"
        );
        assert!(
            err.to_string().contains("realm host is SSRF-blocked"),
            "the routability gate must be the refusal: got {err}"
        );
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "a non-routable realm is a content-validation refusal, not a \
             transport failure; got {err}"
        );
        assert!(
            realm_host.received_requests().await.unwrap().is_empty(),
            "the realm must observe nothing"
        );
    }

    /// The other half of the contract the hoist must not disturb: once
    /// every gate has passed, a resolution that *fails* surfaces as
    /// `fetch_failed` (`NetworkError`-classified) and the exchange does
    /// **not** fall back to hitting the realm anonymously. Operator-
    /// wired secret resolution is fail-fast.
    ///
    /// The realm here is live, listed and reachable through the seam, so
    /// "no anonymous exchange happened" is observed at the realm
    /// (`.expect(0)` plus the explicit read) rather than inferred from
    /// the returned error — an anonymous fallback would have produced a
    /// token and a `200`, not an `Err`, so the error alone would say it
    /// too; the point is that nothing reached the realm at all.
    #[tokio::test]
    async fn a_resolution_failure_surfaces_fetch_failed_and_never_anonymises() {
        let upstream = MockServer::start().await;
        let realm_host = server_on_foreign_loopback_host().await;
        mount_realm(&realm_host, 0).await;
        mount_bearer_retry(&upstream).await;
        let url = mount_challenge_only(&upstream, &format!("{}/realm", realm_host.uri())).await;

        let (proxy, resolves) = failing_realm_proxy(&[*upstream.address(), *realm_host.address()]);
        let mut m = credentialed_bearer_mapping(&upstream.uri());
        m.allowed_realm_hosts = vec!["127.0.0.2".into()];

        let err = proxy
            .fetch_with_challenge(&m, &url, "blob", &[])
            .await
            .expect_err("a failed secret resolution must not be anonymised away");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::NetworkError),
            "a secret-backend failure is an infrastructure-dependency \
             failure, and the caller turns this `Err` into \
             `hort_upstream_bearer_token_total{{result=\"fetch_failed\"}}`; \
             got {err}"
        );
        assert!(
            err.to_string().contains("SecretPort resolve failed"),
            "the resolution must be what failed: got {err}"
        );
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            1,
            "asked exactly once — there is no retry and no second \
             resolution path"
        );
        assert!(
            realm_host.received_requests().await.unwrap().is_empty(),
            "the realm must see no request at all after the failure — an \
             anonymous retry here would silently downgrade a credentialed \
             upstream to a public one"
        );
    }

    // ===================================================================
    // `build_url` — `upstream_name_prefix` composition
    // ===================================================================
    //
    // Composes
    //   None    → `<base>/v2/<name>/<kind>/<value>`
    //   Some(p) → `<base>/v2/<p>/<name>/<kind>/<value>`
    //
    // Constructor validation guarantees the prefix has no leading or
    // trailing slash so the `format!` produces exactly one `/` between
    // segments. Trailing-slash on `base` is trimmed. `is_args` /
    // query-string preservation is a property of `compose_url` (the
    // non-OCI metadata path), not `build_url` — covered by
    // `compose_url`'s own tests.

    #[test]
    fn build_url_none_matches_baseline_shape() {
        // Regression pin: `None` must compose the standard OCI URL shape.
        let url = HttpUpstreamProxy::build_url(
            "https://registry-1.docker.io",
            None,
            "library/alpine",
            "manifests",
            "3.19",
        );
        assert_eq!(
            url,
            "https://registry-1.docker.io/v2/library/alpine/manifests/3.19"
        );
    }

    #[test]
    fn build_url_some_single_segment_prefix() {
        let url = HttpUpstreamProxy::build_url(
            "https://zot.example.com",
            Some("docker.io"),
            "library/alpine",
            "manifests",
            "3.19",
        );
        assert_eq!(
            url,
            "https://zot.example.com/v2/docker.io/library/alpine/manifests/3.19"
        );
    }

    #[test]
    fn build_url_some_multi_segment_prefix() {
        let url = HttpUpstreamProxy::build_url(
            "https://gitlab.example.com",
            Some("acme/internal/proxy"),
            "library/alpine",
            "blobs",
            "sha256:abc",
        );
        assert_eq!(
            url,
            "https://gitlab.example.com/v2/acme/internal/proxy/library/alpine/blobs/sha256:abc"
        );
    }

    #[test]
    fn build_url_trims_trailing_slash_on_base() {
        // A trailing slash on the upstream URL is tolerated. Verify it
        // still holds when the prefix is set.
        let url_none = HttpUpstreamProxy::build_url(
            "https://registry-1.docker.io/",
            None,
            "name",
            "blobs",
            "v",
        );
        assert_eq!(url_none, "https://registry-1.docker.io/v2/name/blobs/v");

        let url_some = HttpUpstreamProxy::build_url(
            "https://zot.example.com/",
            Some("docker.io"),
            "name",
            "blobs",
            "v",
        );
        assert_eq!(
            url_some,
            "https://zot.example.com/v2/docker.io/name/blobs/v"
        );
    }

    /// What `NAME_PREFIXED_PROTOCOL` states, observed on the wire: with a
    /// prefix on the mapping, the three registry-API fetches carry it and
    /// the three caller-composed fetches do not. Gitops apply admits the
    /// field exactly where the declared protocol is spoken, so a fourth
    /// fetch that spliced the prefix — or one of these three that stopped —
    /// would make that admission wrong without failing anything else.
    #[tokio::test]
    async fn the_name_prefix_reaches_the_registry_api_fetches_and_no_other() {
        assert_eq!(
            NAME_PREFIXED_PROTOCOL,
            hort_domain::entities::repository::RepositoryFormat::Oci
        );

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.index.v1+json")
                    .insert_header("docker-content-digest", "sha256:abc")
                    .set_body_bytes(br#"{"schemaVersion":2,"manifests":[]}"#.as_slice()),
            )
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let proxy = proxy_for(&server);
        let mut m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        m.upstream_name_prefix = Some("docker.io".into());
        let name = || "library/nginx".to_string();

        proxy
            .fetch_blob(m.clone(), name(), "sha256:abc".into())
            .await
            .expect("fetch_blob");
        let manifest = proxy
            .fetch_manifest(m.clone(), name(), "latest".into(), Vec::new())
            .await
            .expect("fetch_manifest");
        let _ = body_of_manifest(&manifest);
        proxy
            .fetch_referrers(m.clone(), name(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect("fetch_referrers");
        let metadata = proxy
            .fetch_metadata(m.clone(), "/pypi/foo/1.0/json".into(), Vec::new())
            .await
            .expect("fetch_metadata");
        let _ = body_of_metadata(&metadata);
        proxy
            .fetch_artifact(m.clone(), "/serde-1.0.214.crate".into())
            .await
            .expect("fetch_artifact");
        proxy.probe_artifact(m, "/serde-1.0.214.crate".into()).await;

        let paths: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| format!("{} {}", r.method, r.url.path()))
            .collect();
        assert_eq!(
            paths,
            [
                "GET /v2/docker.io/library/nginx/blobs/sha256:abc".to_string(),
                "GET /v2/docker.io/library/nginx/manifests/latest".to_string(),
                format!("GET /v2/docker.io/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"),
                "GET /pypi/foo/1.0/json".to_string(),
                "GET /serde-1.0.214.crate".to_string(),
                "HEAD /serde-1.0.214.crate".to_string(),
            ]
        );
    }

    // ===================================================================
    // Per-hop SSRF re-validation on redirect-following
    // ===================================================================
    //
    // `check_ssrf_safe` runs once on the initial absolute artifact URL.
    // Without a per-hop redirect SSRF re-check, a poisoned upstream index
    // could `302 Location:` the client onto an internal IMDS / RFC1918
    // target and stream the response back as artifact/metadata content.
    // These tests pin that per-hop `is_routable` re-check — and its
    // scope, which is the same one the connect-time guard has: the leg
    // runs on the clients that dial a destination upstream data
    // nominated (`EgressPosture::UpstreamNominated`) and not on the
    // clients that dial the operator's own upstream. A mirror that
    // answers a blob `GET` with a `302` to object storage on its own
    // internal network would otherwise be refused one hop after the
    // initial dial was allowed, which is half a fix.
    //
    // Test wiring: wiremock binds on loopback, which `is_routable`
    // classifies as non-routable. Two consequences, and which one a test
    // relies on is the thing to read first:
    //
    //   - a test that needs a loopback hop to count as *routable* (the
    //     CDN case — wiremock cannot bind a public address) builds the
    //     policy with a *test-only* allowlist of the wiremock
    //     `SocketAddr`s, scoped private to this crate, NOT re-exported,
    //     NOT in `hort-net-egress`;
    //   - a test whose subject is the posture itself uses the production
    //     constructor and its empty allowlist, because a loopback hop
    //     refused on one posture and followed on the other is exactly
    //     what it has to show. `nonroutable_hop_posture_pair` below is
    //     that A/B.
    //
    // The "blocked" cases redirect to a host that is NOT in any
    // allowlist, so they exercise the real refusal path even on loopback.

    /// Build a proxy whose redirect policy treats the supplied wiremock
    /// servers' loopback addresses as routable (test-only), so the
    /// allow path can be exercised against wiremock while a redirect to
    /// any OTHER non-routable host is still refused.
    fn proxy_with_redirect_test_allowlist(
        servers: &[&MockServer],
        max_redirect_hops: usize,
    ) -> HttpUpstreamProxy {
        let allow: Vec<SocketAddr> = servers.iter().map(|s| *s.address()).collect();
        HttpUpstreamProxy::new_with_redirect_test_allowlist(
            redirect_cfg(max_redirect_hops),
            Arc::new(AnonymousFallbackPort),
            allow,
        )
        .unwrap()
    }

    /// The production constructor at a chosen hop cap — empty allowlist
    /// seam, as [`HttpUpstreamProxy::new`] builds it.
    fn production_proxy_with_hop_cap(max_redirect_hops: usize) -> HttpUpstreamProxy {
        HttpUpstreamProxy::new(
            redirect_cfg(max_redirect_hops),
            Arc::new(AnonymousFallbackPort),
        )
        .unwrap()
    }

    fn redirect_cfg(max_redirect_hops: usize) -> HttpUpstreamProxyConfig {
        HttpUpstreamProxyConfig {
            timeout: Duration::from_secs(2),
            max_redirect_hops,
            ..HttpUpstreamProxyConfig::new("oci")
        }
    }

    /// Case 1: a 302 `Location:` to a non-routable host
    /// (169.254.169.254 — AWS IMDS) is BLOCKED on a dial to a
    /// destination upstream data nominated. The internal target's body
    /// must NOT be streamed back; the fetch surfaces as a
    /// content-validation refusal classified `ParseError` (the same
    /// classification a `check_ssrf_safe` refusal uses).
    ///
    /// Driven through `fetch_artifact_url` with the mapping's own origin
    /// elsewhere, which is the shape the threat has: a poisoned index
    /// names an absolute URL, `credential_scope` classifies it foreign,
    /// and the request runs on the guarded shared client. The redirector
    /// is reached by its loopback IP *literal*, which bypasses any
    /// custom resolver — so the initial dial is not what refuses here and
    /// the production constructor needs no allowlist seam.
    #[tokio::test]
    async fn redirect_hop_to_link_local_imds_is_blocked() {
        let redirector = MockServer::start().await;
        // Redirect to the canonical AWS IMDS address. 169.254.169.254
        // is link-local; `is_routable` rejects it.
        Mock::given(method("GET"))
            .and(path("/poisoned-index/foo-1.0.tar.gz"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&redirector)
            .await;

        let proxy = production_proxy_with_hop_cap(5);
        let m = https_mapping_consenting_to_plaintext("https://pypi.org");
        let absolute = format!("{}/poisoned-index/foo-1.0.tar.gz", redirector.uri());

        let Err(err) = proxy.fetch_artifact_url(&m, &absolute, &absolute).await else {
            panic!("redirect to link-local IMDS must be refused, not followed");
        };
        // Same classification as a `check_ssrf_safe` refusal — the
        // refusal reuses the existing `ParseError` mapping; no new
        // error/metric variant is introduced.
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "blocked redirect hop must classify as ParseError (the \
             check_ssrf_safe refusal contract), got {err:?}"
        );
    }

    /// Case 1b: a 302 to an RFC1918 private host is likewise blocked on
    /// an upstream-nominated dial (the same refusal class as IMDS).
    #[tokio::test]
    async fn redirect_hop_to_rfc1918_is_blocked() {
        let redirector = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/idx/pkg.tgz"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "http://10.0.0.1/internal-secret"),
            )
            .mount(&redirector)
            .await;

        let proxy = production_proxy_with_hop_cap(5);
        let m = https_mapping_consenting_to_plaintext("https://registry.npmjs.org");
        let absolute = format!("{}/idx/pkg.tgz", redirector.uri());

        let Err(err) = proxy.fetch_artifact_url(&m, &absolute, &absolute).await else {
            panic!("redirect to RFC1918 must be refused");
        };
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "blocked RFC1918 redirect must classify as ParseError, got {err:?}"
        );
    }

    /// Case 2: a 302 to a *routable* host is ALLOWED — legitimate CDN
    /// redirect still works (no false-positive). npm / PyPI / crates
    /// routinely 302 to a CDN, and the URL that gets there is typically
    /// the metadata-supplied one, so this is the guarded posture doing
    /// the following. Both wiremock servers are in the test allowlist
    /// (they stand in for "routable" public hosts since wiremock can only
    /// bind loopback); the policy follows the hop and the redirected body
    /// reaches the caller.
    #[tokio::test]
    async fn redirect_hop_to_routable_cdn_is_allowed() {
        let cdn = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/cdn/foo-1.0.tar.gz"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(b"cdn-artifact-bytes".as_slice()),
            )
            .mount(&cdn)
            .await;

        let redirector = MockServer::start().await;
        let location = format!("{}/cdn/foo-1.0.tar.gz", cdn.uri());
        Mock::given(method("GET"))
            .and(path("/index/foo-1.0.tar.gz"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", location.as_str()))
            .mount(&redirector)
            .await;

        let proxy = proxy_with_redirect_test_allowlist(&[&redirector, &cdn], 5);
        let m = https_mapping_consenting_to_plaintext("https://pypi.org");
        let absolute = format!("{}/index/foo-1.0.tar.gz", redirector.uri());

        let fetch = proxy
            .fetch_artifact_url(&m, &absolute, &absolute)
            .await
            .expect("redirect to a routable CDN host must be followed");
        assert_eq!(
            drain_artifact(fetch).await,
            b"cdn-artifact-bytes",
            "the routable-CDN redirect target's body must reach the caller"
        );
    }

    // -- The posture A/B on one identical hop -----------------------------
    //
    // Both tests below use the production constructor (empty allowlist
    // seam) and an identical, non-routable redirect target: a second
    // wiremock on loopback, named by its IP literal exactly as an
    // internal mirror's `302` to on-network object storage would name it.
    // The ONLY difference between them is who chose the URL the request
    // was sent to, and therefore which client — and which posture — it
    // runs on. Seeding the seam in either would collapse the pair: both
    // would pass, and the seam would be standing in for the origin
    // distinction that is the whole subject.

    /// The redirector and the non-routable hop target it points at.
    /// `/start` 302s to `/final` on a different loopback origin.
    async fn nonroutable_hop_pair() -> (MockServer, MockServer) {
        let target = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/final"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"after-the-hop".as_slice()))
            .mount(&target)
            .await;

        let redirector = MockServer::start().await;
        let location = format!("{}/final", target.uri());
        Mock::given(method("GET"))
            .and(path("/start"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", location.as_str()))
            .mount(&redirector)
            .await;
        (redirector, target)
    }

    /// Own-origin dial: the hop to a non-routable host is FOLLOWED.
    ///
    /// This is the internal mirror that answers a blob `GET` with a
    /// `302` to object storage on its own network. Fixing only the
    /// initial dial would leave this request refused one hop later, with
    /// the same `parse_error` classification and the same operator
    /// confusion.
    #[tokio::test]
    async fn nonroutable_redirect_hop_is_followed_on_an_own_origin_dial() {
        let (redirector, target) = nonroutable_hop_pair().await;
        let proxy = production_proxy_with_hop_cap(5);
        // The mapping IS the redirector's origin and the path is
        // relative, so `credential_scope` says `MappingOrigin` and the
        // request runs on the own-origin client.
        let m = mapping(&redirector.uri(), "", UpstreamAuth::Anonymous);

        let fetch = proxy.fetch_artifact(m, "/start".into()).await.expect(
            "a hop the operator's own upstream chose must be followed — \
                 an internal mirror redirecting to on-network storage is the \
                 supported topology",
        );
        assert_eq!(drain_artifact(fetch).await, b"after-the-hop");
        assert_eq!(
            target.received_requests().await.unwrap().len(),
            1,
            "the hop target must have served the body"
        );
    }

    /// Foreign-origin dial: the SAME hop is REFUSED.
    ///
    /// Same proxy shape, same redirector, same `Location` — only the
    /// origin of the URL the request was asked for differs, so the
    /// request runs on the guarded client and the hop is a pivot rather
    /// than a deployment.
    #[tokio::test]
    async fn nonroutable_redirect_hop_is_refused_on_a_foreign_origin_dial() {
        let (redirector, target) = nonroutable_hop_pair().await;
        let proxy = production_proxy_with_hop_cap(5);
        let m = https_mapping_consenting_to_plaintext("https://pypi.org");
        let absolute = format!("{}/start", redirector.uri());

        let Err(err) = proxy.fetch_artifact_url(&m, &absolute, &absolute).await else {
            panic!(
                "a hop to a non-routable host must be refused when the URL \
                 the request was asked for came out of upstream metadata"
            );
        };
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ParseError),
            "got {err:?}"
        );
        assert!(
            target.received_requests().await.unwrap().is_empty(),
            "the hop target must never be reached on this posture"
        );
    }

    /// Case 3: the hop CAP is still enforced, and on the own-origin
    /// posture it is the only refusal left — the posture drops the
    /// routability leg and a mapping with no TLS material keeps
    /// `AnyOrigin`, so nothing else can terminate this chain.
    #[tokio::test]
    async fn redirect_chain_exceeding_hop_cap_is_rejected() {
        // A single server that always 302s back to a path on itself,
        // forming an unbounded redirect loop. With `max_redirect_hops`
        // small, the policy must stop the chain.
        let looper = MockServer::start().await;
        let self_loop = format!("{}/loop", looper.uri());
        Mock::given(method("GET"))
            .and(path("/loop"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", self_loop.as_str()))
            .mount(&looper)
            .await;

        // Production constructor: no allowlist seam to short-circuit the
        // chain, and none needed — the chain must terminate purely on
        // the hop cap.
        let proxy = production_proxy_with_hop_cap(2);
        let m = mapping(&looper.uri(), "", UpstreamAuth::Anonymous);

        let Err(err) = proxy.fetch_artifact(m, "/loop".into()).await else {
            panic!("an unbounded redirect loop must be rejected by the hop cap");
        };
        // reqwest surfaces a too-many-redirects condition as a redirect
        // error; our mapping classifies it (network-layer) — the key
        // assertion is that the loop terminated with an error rather
        // than hanging / following indefinitely.
        assert!(
            classify_error(&err).is_some(),
            "hop-cap rejection must be a classified upstream error, got {err:?}"
        );
    }

    /// Tempfile mode 0600 (security invariant): the streamed upstream
    /// metadata/manifest body holds authenticated-upstream content; the
    /// tempfile must be created mode `0o600` (owner rw only), never the
    /// default `0o644` (world-readable) that `tokio::fs::File::create`
    /// yields. On a shared host a 0644 tempfile leaks authenticated-
    /// upstream metadata to any local user. Mirrors the
    /// `FilesystemMetadataMirror::put` mode-0600 assertion
    /// (`metadata_mirror.rs`).
    #[cfg(unix)]
    #[tokio::test]
    async fn write_streaming_creates_tempfile_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let stream = futures::stream::iter(vec![Ok::<_, reqwest::Error>(
            bytes::Bytes::from_static(b"authenticated-upstream-secret"),
        )]);
        let handle = write_streaming(
            stream,
            TEST_METADATA_CAP,
            FetchClass::Metadata,
            "f-44-mode-test".to_string(),
        )
        .await
        .expect("write_streaming must succeed for an under-cap body");

        let meta = std::fs::metadata(&handle.path).expect("stat the committed tempfile");
        let mode = meta.permissions().mode() & 0o777;
        // Best-effort cleanup before the assertion so a failure does not
        // leak the fixture file.
        let _ = std::fs::remove_file(&handle.path);
        assert_eq!(
            mode, 0o600,
            "upstream-body tempfile must be mode 0o600, got {mode:o}"
        );
    }

    // -------------------------------------------------------------------
    // `fetch_referrers` — OCI referrers API + tag-scheme fallback (ADR 0027)
    //
    // OCI Distribution Spec v1.1 §referrers-api:
    //   GET /v2/<name>/referrers/<digest> → an OCI image index whose
    //   `manifests[]` are referrer descriptors.
    // Cosign tag-scheme fallback (Docker Hub legacy / no Referrers API):
    //   GET /v2/<name>/manifests/sha256-<hex>.sig  (the `sha256:`
    //   separator in the subject digest replaced by `sha256-`, `.sig`
    //   appended) → on 200 a single synthesised descriptor.
    // -------------------------------------------------------------------

    // The subject image digest the referrers are fetched for. The
    // tag-scheme fallback derives the `.sig` tag by replacing the
    // `sha256:` algorithm separator with `sha256-` and appending `.sig`.
    const REFERRERS_SUBJECT_DIGEST: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const REFERRERS_SIG_TAG: &str =
        "sha256-1111111111111111111111111111111111111111111111111111111111111111.sig";

    /// (a) Referrers API 200 → the image index's `manifests[]` are
    /// parsed into `ReferrerDescriptor`s (digest + mediaType +
    /// artifactType).
    #[tokio::test]
    async fn fetch_referrers_api_200_returns_parsed_descriptors() {
        let server = MockServer::start().await;
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:aaaa",
                    "size": 7682,
                    "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json"
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:bbbb",
                    "size": 42
                }
            ]
        });
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.index.v1+json")
                    .set_body_bytes(serde_json::to_vec(&index).unwrap()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let out = proxy
            .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect("fetch_referrers");
        assert_eq!(
            out,
            vec![
                ReferrerDescriptor {
                    digest: "sha256:aaaa".into(),
                    media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                    artifact_type: Some("application/vnd.dev.sigstore.bundle.v0.3+json".into()),
                },
                ReferrerDescriptor {
                    digest: "sha256:bbbb".into(),
                    media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                    artifact_type: None,
                },
            ]
        );
    }

    /// (b) Referrers API 404 → tag-scheme fallback. The `.sig` tag is
    /// `sha256-<hex>.sig` derived from the subject digest. On 200 a
    /// single descriptor is synthesised from the `.sig` manifest's
    /// `Content-Type` + `Docker-Content-Digest`.
    #[tokio::test]
    async fn fetch_referrers_api_404_falls_back_to_sig_tag_scheme() {
        let server = MockServer::start().await;
        // Referrers API not supported / no referrers → 404.
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
            )))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        // The cosign `.sig` tag exists → 200 with the sig manifest.
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/manifests/{REFERRERS_SIG_TAG}"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
                    .insert_header("docker-content-digest", "sha256:sigsigsig")
                    .set_body_bytes(br#"{"schemaVersion":2}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let out = proxy
            .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect("fetch_referrers tag fallback");
        // One synthesised descriptor for the `.sig` manifest. Its digest
        // is the upstream `Docker-Content-Digest`; the artifact type is
        // the cosign sig media type the verifier filters on.
        assert_eq!(
            out,
            vec![ReferrerDescriptor {
                digest: "sha256:sigsigsig".into(),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                artifact_type: Some(SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
            }]
        );
    }

    /// (c) Referrers API 404 AND the tag-scheme `.sig` also 404 →
    /// `Ok(vec![])` (no signature upstream — not an error).
    #[tokio::test]
    async fn fetch_referrers_api_and_tag_both_404_returns_empty() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
            )))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/manifests/{REFERRERS_SIG_TAG}"
            )))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let out = proxy
            .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect("fetch_referrers both-404");
        assert!(
            out.is_empty(),
            "no upstream signature → empty vec, got {out:?}"
        );
    }

    /// (d) Upstream 5xx on the Referrers API → mapped
    /// `UpstreamErrorKind::Upstream5xx` (a transport/server failure
    /// must NOT be silently swallowed as "no referrers").
    #[tokio::test]
    async fn fetch_referrers_api_5xx_maps_to_upstream_5xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
            )))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect_err("5xx must surface as an error");
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::Upstream5xx));
    }

    /// Referrers API 200 with a body that is not a valid OCI image index
    /// → `UpstreamErrorKind::ParseError` (a malformed upstream response
    /// is a parse outcome, not "no referrers").
    #[tokio::test]
    async fn fetch_referrers_api_malformed_body_maps_to_parse_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.index.v1+json")
                    // `manifests` must be an array — a string trips serde.
                    .set_body_bytes(br#"{"manifests":"not-an-array"}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect_err("malformed index must error");
        assert_eq!(classify_error(&err), Some(UpstreamErrorKind::ParseError));
    }

    /// Referrers index body over the configured cache cap →
    /// `UpstreamErrorKind::ManifestTooLarge` (the bounded read trips
    /// rather than allocating an unbounded buffer).
    #[tokio::test]
    async fn fetch_referrers_oversize_body_maps_to_manifest_too_large() {
        let server = MockServer::start().await;
        let oversized = vec![b'x'; 2 * TEST_MANIFEST_CAP as usize];
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(CONTENT_TYPE, "application/vnd.oci.image.index.v1+json")
                    .set_body_bytes(oversized),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for_with_caps(TEST_METADATA_CAP, TEST_MANIFEST_CAP);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let err = proxy
            .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect_err("oversize referrers body must error");
        assert_eq!(
            classify_error(&err),
            Some(UpstreamErrorKind::ManifestTooLarge)
        );
    }

    /// Tag-scheme fallback where the `.sig` response carries no
    /// `Docker-Content-Digest` header → the synthesised descriptor's
    /// digest falls back to the `.sig` tag itself (the caller resolves
    /// the real digest via `fetch_manifest` regardless).
    #[tokio::test]
    async fn fetch_referrers_tag_scheme_without_digest_header_uses_sig_tag() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/referrers/{REFERRERS_SUBJECT_DIGEST}"
            )))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v2/library/nginx/manifests/{REFERRERS_SIG_TAG}"
            )))
            .respond_with(
                // No CONTENT_TYPE, no docker-content-digest header.
                ResponseTemplate::new(200).set_body_bytes(br#"{"schemaVersion":2}"#.as_slice()),
            )
            .mount(&server)
            .await;
        let proxy = proxy_for(&server);
        let m = mapping(&server.uri(), "", UpstreamAuth::Anonymous);
        let out = proxy
            .fetch_referrers(m, "library/nginx".into(), REFERRERS_SUBJECT_DIGEST.into())
            .await
            .expect("fetch_referrers tag fallback without digest header");
        assert_eq!(
            out,
            vec![ReferrerDescriptor {
                digest: REFERRERS_SIG_TAG.into(),
                // CONTENT_TYPE absent → the documented manifest-mediatype default.
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                artifact_type: Some(SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
            }]
        );
    }
}
