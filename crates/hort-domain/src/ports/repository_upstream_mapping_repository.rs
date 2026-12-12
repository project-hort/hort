//! Repository upstream-mapping repository port.
//!
//! Format-agnostic CRUD over the `repository_upstream_mappings` table.
//! The first consumer is the OCI pull-through-mirror flow, but the
//! port deliberately does NOT name OCI: single-upstream
//! formats (npm, PyPI, Cargo) reuse the same table with empty
//! `path_prefix` to surface their pre-existing single-upstream
//! configuration through the same admin surface.
//!
//! # Design
//!
//! - One row per `(repository_id, path_prefix)` — uniqueness enforced
//!   at the schema layer.
//! - `path_prefix = ""` doubles as the single-upstream catch-all.
//! - `UpstreamAuth` discriminates how the upstream-proxy adapter
//!   builds outbound credentials. The variant set is closed at the
//!   port level (`Anonymous`, `BearerChallenge`, `Basic`); new
//!   variants land in the same change as their consumer.
//!
//! # Provenance + write contract
//!
//! There are no admin REST writers; the gitops apply pipeline is the
//! sole writer. `managed_by` mirrors `Repository` / `GroupMapping` /
//! `CurationRule`; `list_managed_by_gitops` is the diff query
//! `ApplyConfigUseCase` runs every boot.
//!
//! **The gitops-partition write is not on this port.** It is
//! [`AuthorityLifecyclePort::commit_upstream_mappings`], which commits
//! the per-row upsert/delete set **and** the attesting
//! `RepositoryUpstreamMappingChanged` events in one transaction. A
//! mapping names the upstream a proxy repository will trust and fetch
//! from, with its credential reference and TLS material, so a mapping
//! that commits unattested is a changed trust anchor the authorization
//! stream is silent about. See
//! [`crate::ports::permission_grant_repository`] for why the write
//! methods are *removed* from this trait rather than left unused.
//!
//! What stays here is the `managed_by = 'local'` CRUD pair
//! ([`RepositoryUpstreamMappingRepository::upsert`] /
//! [`RepositoryUpstreamMappingRepository::delete`]): an
//! operator-managed row outside the gitops partition, which carries no
//! digest, no provenance and no audit event, so it is not the shape the
//! authority port exists to close.
//!
//! [`AuthorityLifecyclePort::commit_upstream_mappings`]:
//!     crate::ports::authority_lifecycle::AuthorityLifecyclePort::commit_upstream_mappings
//!
//! # Caching
//!
//! Reads are NOT cached at this layer. The upstream resolver
//! (`crate::ports::upstream_resolver`) holds an `ArcSwap`-backed cache
//! refreshed via [`RepositoryUpstreamMappingRepository::list_all`] on
//! a `HORT_UPSTREAM_RESOLVER_REFRESH_SECS` cadence. Per-request reads
//! against this port go through the resolver's cache, not the DB.
//!
//! See `docs/architecture/how-to/oci-pull-through.md` and
//! `docs/architecture/how-to/declare-gitops-config.md`.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::entities::managed_by::ManagedBy;
use crate::error::{DomainError, DomainResult};
use crate::ports::secret_port::SecretRef;

use super::BoxFuture;

/// How the upstream proxy adapter authenticates outbound requests.
///
/// Variants are closed at the port level. Adding a new auth strategy
/// requires:
/// 1. A new variant here.
/// 2. A new `UPSTREAM_AUTH_*` constant + parser in the Postgres
///    adapter.
/// 3. Handling in the upstream-proxy adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamAuth {
    /// No credentials sent. Plain HTTP/S registries, public mirrors,
    /// and Docker Hub for the simple anonymous-pull case (the
    /// `BearerChallenge` variant is reserved for registries that
    /// mandate the RFC 7235 + Docker token-spec challenge handshake).
    Anonymous,
    /// Generalised bearer-challenge flow (RFC 7235 §4.1 + Docker
    /// token spec): on a 401 response the proxy adapter parses the
    /// `WWW-Authenticate: Bearer realm=…,service=…,scope=…` header,
    /// fetches a token from the realm endpoint advertised by the
    /// upstream, and retries the original request with
    /// `Authorization: Bearer <token>`. Tokens are cached in-process
    /// keyed by `(realm, service, scope, cred_identity)` so
    /// subsequent requests skip the 401 round-trip. Covers Docker
    /// Hub, GHCR, Quay, GitLab CR, Harbor, Nexus, ECR Public, and
    /// every other registry that follows the Docker token spec.
    /// When `secret_ref` is set on the mapping, the realm exchange
    /// carries `Authorization: Basic <user:secret>` (cache-key
    /// semantics: distinct `SecretRef`
    /// values key distinctly; identical `(source, location)` pairs
    /// collapse to a single cache entry).
    BearerChallenge,
    /// HTTP Basic auth with credentials drawn from the encrypted
    /// secrets table. `username` is plaintext (low value to attackers,
    /// safe to log at debug); the password is referenced by the row's
    /// `secret_ref`; `SecretPort::resolve` reads the
    /// bytes from the configured env var or mounted file at fetch
    /// time.
    Basic { username: String },
}

/// One pull-through upstream attached to a repository.
///
/// `path_prefix` is empty for single-upstream formats and non-empty
/// for OCI multi-upstream mirrors (e.g. `dockerhub/`, `ghcr/`). The
/// resolver matches by longest-prefix; an empty-prefix row is the
/// catch-all and must not shadow a more-specific one.
///
/// `managed_by` + `managed_by_digest` carry gitops provenance.
/// `managed_by_digest` is `Some(_)` exactly when `managed_by` is
/// `GitOps` — the schema CHECK constraint enforces this in lockstep
/// with the in-memory invariant; adapters constructing the struct from
/// rows MUST preserve the pairing.
#[derive(Debug, Clone)]
pub struct RepositoryUpstreamMapping {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub path_prefix: String,
    pub upstream_url: String,
    /// Optional outbound path segment(s) inserted
    /// between `/v2/` and `<name>` in OCI requests. `None` matches
    /// today's behaviour byte-for-byte; `Some("docker.io")` produces
    /// `<base>/v2/docker.io/<name>/<kind>/<value>`. **Format-effective
    /// for OCI only**: non-OCI adapters accept the field but must NOT
    /// consume it in URL composition (the operator can achieve the
    /// same shape by including the prefix in `upstream_url` because
    /// their format-native paths don't pin a fixed root).
    ///
    /// Validation in [`RepositoryUpstreamMapping::new`] mirrors the
    /// schema CHECK constraint
    /// `chk_repository_upstream_mappings_name_prefix` so a row inserted
    /// via raw SQL cannot escape the guard.
    pub upstream_name_prefix: Option<String>,
    pub upstream_auth: UpstreamAuth,
    /// Reference to a secret used to authenticate the upstream pull.
    /// Resolved at fetch time via [`SecretPort`].
    /// `None` for the `Anonymous` variant; for `BearerChallenge` /
    /// `Basic` the `SecretPort` adapter resolves the bytes on each
    /// fetch (file source) or once at process startup (env-var
    /// source). Operators wire whatever sync mechanism they prefer —
    /// the `SecretPort` only reads from env vars and mounted files.
    ///
    /// [`SecretPort`]: crate::ports::secret_port::SecretPort
    pub secret_ref: Option<SecretRef>,
    /// Provenance discriminator. `GitOps` rows are
    /// produced by `ApplyConfigUseCase`; `Local` is reserved for any
    /// future non-gitops bootstrap path.
    pub managed_by: ManagedBy,
    /// SHA-256 over the canonicalised YAML spec that produced this
    /// row, set in lockstep with the gitops-partition write
    /// (`AuthorityLifecyclePort::commit_upstream_mappings`).
    /// `Some(_)` exactly
    /// when `managed_by == ManagedBy::GitOps`; the schema's
    /// `chk_repository_upstream_mappings_managed_digest` mirrors that
    /// invariant.
    pub managed_by_digest: Option<[u8; 32]>,
    /// Operator-explicit opt-in to a
    /// plaintext (`http://`) upstream. Default `false`: the constructor
    /// rejects non-`https://` upstreams. When set to `true` the
    /// constructor accepts an `http://` upstream.
    ///
    /// It is also the only consent for a plaintext request **anywhere** a
    /// fetch through this mapping goes — an absolute download URL the
    /// upstream's metadata names, and every redirect hop — judged per
    /// request by [`Self::transport_consent`]. Without it such a request
    /// is refused before it is sent; with it, the proxy adapter emits a
    /// `WARN` line plus `hort_upstream_insecure_total{format,reason}` once
    /// per fetch that let one through.
    /// Per-mapping rather than process-wide so an operator with one
    /// legitimate internal plaintext mirror among many `https`
    /// upstreams cannot silently widen the posture for the rest.
    pub insecure_upstream_url: bool,
    /// Per-upstream opt-in: when `true`, ingests
    /// served by this mapping use `upstream_published_at` (clamped to
    /// `ingested_at` to defeat future-skew) as the quarantine anchor;
    /// when `false` (default), the anchor is `ingested_at`, unchanged
    /// from Phase 1. Mirrors the `insecure_upstream_url` per-upstream
    /// opt-in shape — per-mapping rather than process-wide so a
    /// publish-time trust decision for one upstream cannot silently
    /// widen the posture for the rest. The `IngestUseCase` anchor
    /// computation is the consumer (ADR 0007).
    pub trust_upstream_publish_time: bool,
    /// Reference to the PEM-encoded mTLS
    /// client certificate the proxy adapter presents on the outbound
    /// TLS handshake. Resolved at fetch time via [`SecretPort`] and
    /// cached per-mapping. **Pairing invariant:** must be `Some(_)` iff
    /// [`Self::mtls_key_ref`] is `Some(_)` — supplying a cert without
    /// a key (or vice versa) is rejected at construction. Any TLS
    /// field set requires `upstream_url` to be `https://`. Behaviour
    /// (cert load, rustls integration, metric emission) lives in the
    /// upstream-http adapter's TLS config module.
    ///
    /// [`SecretPort`]: crate::ports::secret_port::SecretPort
    pub mtls_cert_ref: Option<SecretRef>,
    /// Reference to the PEM-encoded mTLS
    /// client private key paired with [`Self::mtls_cert_ref`]. The
    /// key bytes never leave the SecretPort adapter; they are loaded
    /// into the rustls config and dropped (zeroized) on cache eviction.
    /// **Pairing invariant:** see [`Self::mtls_cert_ref`].
    pub mtls_key_ref: Option<SecretRef>,
    /// Reference to a PEM-encoded
    /// custom CA bundle that augments (not replaces) the system trust
    /// roots when this mapping's upstream is reached. `None` keeps
    /// the system CA store unmodified. Independent of mTLS — operators
    /// with a private CA but no client-cert requirement set only this.
    pub ca_bundle_ref: Option<SecretRef>,
    /// Pinned SHA-256 thumbprint of the
    /// upstream's leaf certificate (DER bytes), as a 64-character
    /// lowercase hex string. When `Some(_)`, the adapter's rustls
    /// `ServerCertVerifier` rejects any handshake
    /// whose leaf cert thumbprint does not match — this is operator-
    /// explicit pinning, defence-in-depth on top of CA-trust validation.
    /// Validation: exactly 64 chars, charset `[0-9a-f]`. Schema CHECK
    /// mirrors the same regex.
    pub pinned_cert_sha256: Option<String>,
    /// Hosts the operator consents to as the
    /// `WWW-Authenticate` realm of a **credentialed** bearer-challenge
    /// exchange, in addition to the mapping's own origin (which is
    /// always allowed and is never written here).
    ///
    /// Bare hostnames — no scheme, no port, no path (`auth.docker.io`,
    /// not `https://auth.docker.io/token`). Validated entry-by-entry by
    /// [`allowed_realm_host_reason`], which the gitops validator calls
    /// too so the apply-time rejection and this invariant are one rule.
    ///
    /// # Why the field exists
    ///
    /// The realm of a bearer-challenge exchange arrives verbatim in the
    /// upstream's `WWW-Authenticate` header, so it is
    /// upstream-controlled data, and the exchange is the request that
    /// carries `Authorization: Basic base64("oauth2:<secret>")`. Scheme
    /// and routability bound *where* that may go but not *to whom*: a
    /// compromised upstream answering `401` with any https, routable
    /// realm would otherwise receive the operator's credential. A
    /// silent same-origin binding is not available as the close —
    /// `auth.docker.io` for `registry-1.docker.io` and a GitLab
    /// container registry's `/jwt/auth` are legitimate off-origin
    /// realms — so the operator declares the hosts instead.
    ///
    /// # Empty is the default and stays correct for an anonymous
    /// exchange
    ///
    /// The consuming gate (`hort-adapters-upstream-http`) applies this
    /// list **iff** [`Self::secret_ref`] is `Some(_)`: an exchange with
    /// no credential has nothing to leak and keeps the scheme +
    /// routability gates alone. So an empty list never breaks a
    /// public-registry proxy, and a non-empty list on a mapping with no
    /// `secret_ref` is accepted (not inert — its consumer reads it the
    /// moment a secret is added).
    pub allowed_realm_hosts: Vec<String>,
    /// How long a `404` from this upstream stays
    /// negative-cached, in seconds. `None` — the default — means the
    /// deployment-wide `HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS`, so an
    /// absent value reproduces the pre-field behaviour exactly.
    ///
    /// # Why the TTL belongs here
    ///
    /// Absence is a property of the *upstream*, not of the deployment.
    /// A release repository never gains a coordinate it refused — an
    /// immutable release that is absent today is absent tomorrow — so a
    /// long TTL costs nothing. A snapshot repository gains coordinates
    /// constantly, and the same long TTL would answer `404` for a
    /// snapshot that has since been published. One deployment-wide
    /// number cannot be right for both, and a virtual repository
    /// routinely mixes them.
    ///
    /// Validated by [`not_found_cache_seconds_reason`], which the gitops
    /// validator calls too so the apply-time rejection and this
    /// invariant are one rule. Zero is refused: a zero TTL re-fetches on
    /// every retry inside the negative-cache window, defeating the
    /// coalescing benefit on 404 storms — the same reason
    /// `HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS` refuses it. The schema CHECK
    /// `chk_repository_upstream_mappings_not_found_cache_seconds`
    /// mirrors the rule so a row inserted by raw SQL cannot escape it.
    ///
    /// # Consumer
    ///
    /// `PullDedup`'s negative-cache TTL resolution, reached through
    /// [`Self::not_found_ttl`] by every format's pull-through legs, each
    /// of which already holds this mapping. The override is a mandatory
    /// parameter of every `PullDedup` coalesce entry point
    /// (`coalesce_metadata` / `coalesce_blob` / `coalesce_to_hash`), so
    /// no leg can omit it by calling a shorter form. Both the
    /// cluster-wide negative-cache entry and the in-process broadcast to
    /// Layer-A followers are computed from the same override, so an
    /// in-process follower and a second replica cannot disagree about
    /// how long one coordinate stays absent.
    pub not_found_cache_seconds: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Constructor argument bundle for [`RepositoryUpstreamMapping::new`].
///
/// The struct exists so the constructor is keyword-arg-shaped at the
/// call site without taking 11 positional parameters. Validation is
/// performed inside `new`; bypassing the constructor by struct-literal
/// is only safe in test-scaffolding and adapter row-decoding paths
/// where the upstream URL came from a previously-validated source.
#[derive(Debug, Clone)]
pub struct RepositoryUpstreamMappingArgs {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub path_prefix: String,
    pub upstream_url: String,
    /// See [`RepositoryUpstreamMapping::upstream_name_prefix`].
    pub upstream_name_prefix: Option<String>,
    pub upstream_auth: UpstreamAuth,
    pub secret_ref: Option<SecretRef>,
    pub managed_by: ManagedBy,
    pub managed_by_digest: Option<[u8; 32]>,
    pub insecure_upstream_url: bool,
    /// See [`RepositoryUpstreamMapping::trust_upstream_publish_time`].
    pub trust_upstream_publish_time: bool,
    /// See [`RepositoryUpstreamMapping::mtls_cert_ref`].
    pub mtls_cert_ref: Option<SecretRef>,
    /// See [`RepositoryUpstreamMapping::mtls_key_ref`].
    pub mtls_key_ref: Option<SecretRef>,
    /// See [`RepositoryUpstreamMapping::ca_bundle_ref`].
    pub ca_bundle_ref: Option<SecretRef>,
    /// See [`RepositoryUpstreamMapping::pinned_cert_sha256`].
    pub pinned_cert_sha256: Option<String>,
    /// See [`RepositoryUpstreamMapping::allowed_realm_hosts`].
    pub allowed_realm_hosts: Vec<String>,
    /// See [`RepositoryUpstreamMapping::not_found_cache_seconds`].
    pub not_found_cache_seconds: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Outbound-path-prefix validation, mirrored 1:1 in
/// the schema CHECK constraint `chk_repository_upstream_mappings_name_prefix`.
///
/// Equivalent to the regex
/// `^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$` plus two extra guards
/// (`..` substring forbidden; segments of one-or-more dots forbidden).
/// Hand-rolled to avoid pulling `regex` into `hort-domain`.
fn validate_upstream_name_prefix(prefix: &str) -> DomainResult<()> {
    if prefix.is_empty() {
        return Err(DomainError::Validation(
            "RepositoryUpstreamMapping.upstream_name_prefix must not be empty; \
             use None instead of Some(\"\")"
                .into(),
        ));
    }
    if prefix.starts_with('/') || prefix.ends_with('/') {
        return Err(DomainError::Validation(format!(
            "RepositoryUpstreamMapping.upstream_name_prefix must not start or \
             end with `/`; got `{prefix}`"
        )));
    }
    if prefix.contains("..") {
        return Err(DomainError::Validation(format!(
            "RepositoryUpstreamMapping.upstream_name_prefix must not contain \
             `..` (path traversal); got `{prefix}`"
        )));
    }
    for segment in prefix.split('/') {
        if segment.is_empty() {
            return Err(DomainError::Validation(format!(
                "RepositoryUpstreamMapping.upstream_name_prefix must not \
                 contain empty segments (consecutive `/`); got `{prefix}`"
            )));
        }
        if segment.chars().all(|c| c == '.') {
            return Err(DomainError::Validation(format!(
                "RepositoryUpstreamMapping.upstream_name_prefix must not \
                 contain a segment of only dots; got `{prefix}`"
            )));
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        {
            return Err(DomainError::Validation(format!(
                "RepositoryUpstreamMapping.upstream_name_prefix segments must \
                 match [A-Za-z0-9_.-]; got `{prefix}`"
            )));
        }
    }
    Ok(())
}

/// Validate one [`RepositoryUpstreamMapping::allowed_realm_hosts`]
/// entry. Returns `None` on accept, `Some(reason)` on reject.
///
/// **One definition, two callers.** The value-object constructor below
/// and the gitops validator
/// (`hort_config::upstream_mapping::validate_upstream_mapping`) both
/// call this function rather than each spelling the rule. The sibling
/// rules on this type — `validate_upstream_name_prefix`, the TLS
/// invariants — are hand-maintained mirrors held together by an
/// agreement corpus, and the drift that costs is the failure mode the
/// mirrors exist to remove: a YAML that validates clean and then fails
/// inside the constructor. `hort-config` already depends on
/// `hort-domain`, so a shared function is available here and removes
/// the drift surface instead of testing for it.
///
/// # The accepted form
///
/// A bare hostname: ASCII letters, digits, `.` and `-`, not starting or
/// ending with `.` or `-`, no empty label. That rejects, by
/// construction, every shape an operator reaches for by habit —
/// `https://auth.docker.io` (scheme: `/` and `:`), `auth.docker.io:443`
/// (port: `:`), `auth.docker.io/token` (path: `/`) and `""` — and the
/// reason text names the accepted form so the message is the remedy.
///
/// The comparison the consumer performs is ASCII-case-insensitive (the
/// RFC 6454 §4 host rule, as `credential_scope` applies it in the
/// upstream-http adapter), so a mixed-case entry is accepted as written
/// rather than being rejected or silently rewritten.
///
/// An IPv6 literal is **not** accepted: its URL host form is
/// bracketed (`[::1]`) and the brackets and colons fall outside the
/// charset. A realm on a bare IPv6 literal is not a shape any registry
/// in the Docker token-spec family serves, and admitting it would mean
/// carrying address parsing into a hostname list.
pub fn allowed_realm_host_reason(host: &str) -> Option<String> {
    const FORM: &str = "entries are bare hostnames — no scheme, no port, no path \
                        (e.g. `auth.docker.io`)";
    if host.is_empty() {
        return Some(format!("{FORM}; got an empty string"));
    }
    if host.starts_with('.') || host.ends_with('.') || host.starts_with('-') || host.ends_with('-')
    {
        return Some(format!("{FORM}; `{host}` starts or ends with `.` or `-`"));
    }
    if host.split('.').any(str::is_empty) {
        return Some(format!("{FORM}; `{host}` has an empty label"));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Some(format!(
            "{FORM}; `{host}` contains a character outside [A-Za-z0-9.-]"
        ));
    }
    None
}

/// Validate a [`RepositoryUpstreamMapping::not_found_cache_seconds`]
/// value. Returns `None` on accept, `Some(reason)` on reject.
///
/// **One definition, two callers** — the value-object constructor below
/// and the gitops validator
/// (`hort_config::upstream_mapping::validate_upstream_mapping`) both
/// call this function, for the same reason
/// [`allowed_realm_host_reason`] above is shared: a hand-maintained
/// mirror drifts into a YAML that validates clean and then fails inside
/// the constructor, and `hort-config` already depends on `hort-domain`,
/// so sharing the function removes that surface instead of testing for
/// it.
///
/// # Why zero is refused
///
/// A zero TTL would re-fetch on every retry within the negative-cache
/// window, defeating the coalescing benefit on 404 storms. That is the
/// deployment knob's own reason for refusing `0`
/// (`HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS` surfaces
/// `ConfigError::ValueNotPositive`), and it does not change when the
/// value moves to a single upstream. An operator who wants no negative
/// caching for an upstream is asking for something the window cannot
/// give; refusing the value at apply time is what keeps them from
/// setting it and getting coalescing loss instead.
///
/// The accepted range is bounded above by `i32::MAX`: the column is a
/// PostgreSQL `integer`, so a larger value cannot round-trip through
/// the row at all. The bound is a storage fact rather than a policy —
/// `i32::MAX` seconds is ~68 years, far past any TTL an operator means.
pub fn not_found_cache_seconds_reason(seconds: u32) -> Option<String> {
    if seconds == 0 {
        return Some(
            "must be a positive number of seconds — a zero TTL re-fetches on every \
             retry within the negative-cache window, defeating the coalescing \
             benefit on 404 storms. Omit the field to use the deployment default."
                .into(),
        );
    }
    if seconds > i32::MAX as u32 {
        return Some(format!(
            "must not exceed {} seconds (the column is a PostgreSQL `integer`); \
             got {seconds}",
            i32::MAX
        ));
    }
    None
}

impl RepositoryUpstreamMapping {
    /// Construct a [`RepositoryUpstreamMapping`] enforcing the
    /// transport-scheme invariant.
    /// Returns [`DomainError::Validation`] when the URL is
    /// unparseable, the scheme is something other than `http`/`https`,
    /// or the scheme is `http` and `insecure_upstream_url` is `false`.
    ///
    /// This is the production-side construction path. Test scaffolding
    /// across the workspace continues to use struct-literal
    /// construction for brevity; the security guarantee is that every
    /// row that originates from operator input — gitops apply
    /// (`ApplyConfigUseCase`), Postgres row decode, and any future REST
    /// writer — flows through `new`.
    pub fn new(args: RepositoryUpstreamMappingArgs) -> DomainResult<Self> {
        let parsed = url::Url::parse(&args.upstream_url).map_err(|e| {
            DomainError::Validation(format!(
                "RepositoryUpstreamMapping.upstream_url is not a valid URL: {e}"
            ))
        })?;
        // Invariant 2 below ("any TLS field set ⇒ scheme is https") is
        // judged before the scheme's own opt-in rule, because it is the
        // one no opt-in lifts. A plaintext URL on a mapping carrying TLS
        // material is refused for that reason whether or not the mapping
        // opted in, so the first error names a remedy that works:
        // reporting the opt-in first would send the operator to set a
        // flag and meet this refusal next. `with_upstream_url` re-points
        // an existing mapping through here, so its caller's reason is
        // this error verbatim.
        let any_tls_field = args.mtls_cert_ref.is_some()
            || args.mtls_key_ref.is_some()
            || args.ca_bundle_ref.is_some()
            || args.pinned_cert_sha256.is_some();
        if any_tls_field && parsed.scheme() != "https" {
            return Err(DomainError::Validation(format!(
                "RepositoryUpstreamMapping carries mTLS / CA-bundle / \
                 cert-pinning material but upstream_url scheme is `{}`; \
                 these fields require https, and insecure_upstream_url does \
                 not lift that.",
                parsed.scheme()
            )));
        }

        match parsed.scheme() {
            "https" => {}
            "http" => {
                if !args.insecure_upstream_url {
                    return Err(DomainError::Validation(format!(
                        "RepositoryUpstreamMapping.upstream_url scheme must be \
                         https; got `{}`. Set insecure_upstream_url=true on the \
                         mapping to opt in to a plaintext upstream.",
                        parsed.scheme()
                    )));
                }
            }
            other => {
                return Err(DomainError::Validation(format!(
                    "RepositoryUpstreamMapping.upstream_url scheme must be \
                     https (or http with insecure_upstream_url=true); got `{other}`"
                )));
            }
        }

        // TLS-field invariants:
        //
        //   1. mtls_cert_ref.is_some() ⇔ mtls_key_ref.is_some()
        //      Supplying half the pair is an operator error; the proxy
        //      adapter cannot construct a usable rustls client config
        //      from an asymmetric pairing.
        //
        //   2. Any TLS field set ⇒ scheme is "https". TLS material on
        //      a plaintext upstream is incoherent — pinning a cert
        //      that will never be presented, or trusting a private CA
        //      for an http:// connection that does no TLS handshake.
        //
        //   3. pinned_cert_sha256, when Some(_), is exactly 64
        //      lowercase hex chars (raw SHA-256 thumbprint of the
        //      leaf certificate's DER bytes). Schema CHECK mirrors
        //      the same regex as defence-in-depth.
        match (args.mtls_cert_ref.is_some(), args.mtls_key_ref.is_some()) {
            (true, true) | (false, false) => {}
            (true, false) | (false, true) => {
                return Err(DomainError::Validation(
                    "RepositoryUpstreamMapping.mtls_cert_ref and \
                     mtls_key_ref must be set together: supply both PEM \
                     references for outbound mTLS, or neither."
                        .into(),
                ));
            }
        }

        if let Some(pin) = args.pinned_cert_sha256.as_deref() {
            if pin.len() != 64 || !pin.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
                return Err(DomainError::Validation(format!(
                    "RepositoryUpstreamMapping.pinned_cert_sha256 must be \
                     exactly 64 lowercase hex characters (SHA-256 of the \
                     leaf certificate's DER bytes); got `{pin}` ({} chars)",
                    pin.len()
                )));
            }
        }

        if let Some(prefix) = args.upstream_name_prefix.as_deref() {
            validate_upstream_name_prefix(prefix)?;
        }

        // `allowed_realm_hosts` names the hosts that may receive this
        // mapping's credential as the realm of a bearer-challenge
        // exchange. Two invariants, both mirrored by the gitops
        // validator and by the schema CHECK constraints:
        //
        //   1. Only `BearerChallenge` has a realm at all. On
        //      `Anonymous` or `Basic` there is no consumer that can
        //      ever read the list, so accepting it would leave the
        //      operator believing a control is in force that nothing
        //      enforces (ADR 0015).
        //   2. Every entry is a bare hostname. The consumer compares
        //      against a URL's host, so a scheme, a port or a path in
        //      the entry can never match — an entry that cannot match
        //      is an allowance the operator wrote and did not get.
        if !args.allowed_realm_hosts.is_empty()
            && !matches!(args.upstream_auth, UpstreamAuth::BearerChallenge)
        {
            return Err(DomainError::Validation(
                "RepositoryUpstreamMapping.allowed_realm_hosts is only read on a \
                 bearer_challenge mapping — the realm it names exists only in \
                 that flow. Drop the field, or switch upstream_auth to \
                 bearer_challenge."
                    .into(),
            ));
        }
        for host in &args.allowed_realm_hosts {
            if let Some(reason) = allowed_realm_host_reason(host) {
                return Err(DomainError::Validation(format!(
                    "RepositoryUpstreamMapping.allowed_realm_hosts: {reason}"
                )));
            }
        }

        // The per-upstream negative-cache TTL. `None` is the default and
        // means the deployment-wide knob; a present value must be a
        // positive number of seconds the column can hold. Same rule as
        // the gitops validator, because both call the one function.
        if let Some(seconds) = args.not_found_cache_seconds {
            if let Some(reason) = not_found_cache_seconds_reason(seconds) {
                return Err(DomainError::Validation(format!(
                    "RepositoryUpstreamMapping.not_found_cache_seconds: {reason}"
                )));
            }
        }

        Ok(Self {
            id: args.id,
            repository_id: args.repository_id,
            path_prefix: args.path_prefix,
            upstream_url: args.upstream_url,
            upstream_name_prefix: args.upstream_name_prefix,
            upstream_auth: args.upstream_auth,
            secret_ref: args.secret_ref,
            managed_by: args.managed_by,
            managed_by_digest: args.managed_by_digest,
            insecure_upstream_url: args.insecure_upstream_url,
            trust_upstream_publish_time: args.trust_upstream_publish_time,
            mtls_cert_ref: args.mtls_cert_ref,
            mtls_key_ref: args.mtls_key_ref,
            ca_bundle_ref: args.ca_bundle_ref,
            pinned_cert_sha256: args.pinned_cert_sha256,
            allowed_realm_hosts: args.allowed_realm_hosts,
            not_found_cache_seconds: args.not_found_cache_seconds,
            created_at: args.created_at,
            updated_at: args.updated_at,
        })
    }

    /// The negative-cache TTL this upstream declares for a `404`, in the
    /// `Option<Duration>` shape `PullDedup`'s coalesce entry points take
    /// as their mandatory not-found override. `None` — the mapping
    /// omitting [`Self::not_found_cache_seconds`] — is the
    /// deployment-wide `HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS`.
    ///
    /// One conversion, read by every format's pull-through legs: a `404`
    /// means the same thing in every protocol, so no leg has a reason to
    /// read the field differently from another, and a second spelling
    /// of the seconds-to-`Duration` step per crate is a place for one
    /// leg to quietly drift from the rest.
    pub fn not_found_ttl(&self) -> Option<std::time::Duration> {
        self.not_found_cache_seconds
            .map(|secs| std::time::Duration::from_secs(u64::from(secs)))
    }

    /// This mapping with its `upstream_url` replaced, **re-checked by
    /// [`Self::new`]** — the only production way to point a mapping at a
    /// different upstream.
    ///
    /// A consumer that needs the mapping's credential, TLS posture and
    /// opt-ins aimed at another host (the cargo index override is the one
    /// today) derives it here. Assigning the field on a clone instead
    /// skips every invariant the constructor guards, and the one that
    /// matters most is the transport rule: an `http://` URL needs
    /// [`Self::insecure_upstream_url`]. A clone pointed at a plaintext
    /// host by assignment carried the operator's credential into the clear
    /// with no opt-in, because the adapter attaches the credential to the
    /// mapping's own origin and the clone's origin *was* the plaintext
    /// host. Here that derivation is refused with the constructor's own
    /// error, which names the remedy.
    ///
    /// Every other field is carried over unchanged and re-validated with
    /// it, so a mapping whose TLS material requires `https` refuses an
    /// `http://` replacement for that reason too — opt-in or not, and
    /// with an error naming that conflict rather than the opt-in. A
    /// caller reporting a refusal surfaces this error as its reason
    /// instead of guessing a remedy: the error is the only place that
    /// knows which invariant failed.
    ///
    /// The field stays `pub` rather than being made unreachable because
    /// Rust has no write-only visibility: a private field would also end
    /// the struct-literal construction the test scaffolding across the
    /// workspace relies on (see [`Self::new`]). The structural guard
    /// `crates/hort-app/tests/mapping_upstream_url_is_never_assigned.rs`
    /// holds the write side instead.
    pub fn with_upstream_url(&self, upstream_url: impl Into<String>) -> DomainResult<Self> {
        Self::new(RepositoryUpstreamMappingArgs {
            id: self.id,
            repository_id: self.repository_id,
            path_prefix: self.path_prefix.clone(),
            upstream_url: upstream_url.into(),
            upstream_name_prefix: self.upstream_name_prefix.clone(),
            upstream_auth: self.upstream_auth.clone(),
            secret_ref: self.secret_ref.clone(),
            managed_by: self.managed_by,
            managed_by_digest: self.managed_by_digest,
            insecure_upstream_url: self.insecure_upstream_url,
            trust_upstream_publish_time: self.trust_upstream_publish_time,
            mtls_cert_ref: self.mtls_cert_ref.clone(),
            mtls_key_ref: self.mtls_key_ref.clone(),
            ca_bundle_ref: self.ca_bundle_ref.clone(),
            pinned_cert_sha256: self.pinned_cert_sha256.clone(),
            allowed_realm_hosts: self.allowed_realm_hosts.clone(),
            not_found_cache_seconds: self.not_found_cache_seconds,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }

    /// The operator's transport consent this mapping carries, for
    /// [`TransportConsent::admit`] to judge each outbound request by.
    ///
    /// Judged per request, not from [`Self::upstream_url`]: the URL a
    /// fetch goes to is often not the mapping's own. An absolute download
    /// URL lifted out of upstream metadata (a Cargo `dl`, an npm tarball,
    /// a PyPI file URL) and every redirect hop name their own scheme, and
    /// the constructor's `http`-needs-the-opt-in rule only ever saw the
    /// configured one.
    pub fn transport_consent(&self) -> TransportConsent {
        TransportConsent {
            plaintext: self.insecure_upstream_url,
        }
    }
}

/// What an operator must change to permit a plaintext request a mapping
/// refused — the remedy every refusal of [`TransportAdmission::Refused`]
/// names, stated once so the adapter's error and the consumers' log
/// lines say the same thing.
pub const PLAINTEXT_CONSENT_REMEDY: &str = "set insecureUpstreamUrl: true on that UpstreamMapping \
     to permit a plaintext upstream, or have the upstream serve https://";

/// A mapping's consent to plaintext transport, detached from the mapping
/// so it can travel where the mapping does not: a redirect policy sees
/// only the hop's URL.
///
/// The single rule for every outbound upstream request: **a request that
/// is not `https` is sent only if the mapping carries
/// `insecure_upstream_url`.** A format's own scheme declaration
/// (`UrlSchemeRule`) says what its protocol tolerates; it never grants
/// the consent this decides.
///
/// The default consents to nothing: a request that reaches a judge with
/// no mapping's consent in hand is judged as one no operator opted in for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransportConsent {
    plaintext: bool,
}

/// [`TransportConsent::admit`]'s verdict on one request URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportAdmission {
    /// The request is `https`; it needs no consent.
    Encrypted,
    /// The request is not `https` and the mapping consents. It may be
    /// sent, and the sender signals that it let a plaintext request through.
    ConsentedPlaintext,
    /// The request is not `https` and the mapping does not consent. It
    /// must not be sent; the refusal names [`PLAINTEXT_CONSENT_REMEDY`].
    Refused,
}

impl TransportConsent {
    /// Judge one request URL.
    ///
    /// Only `https` is encrypted. Every other scheme — `http`, and
    /// anything else, including a URL that does not parse — needs the
    /// consent: the one transport that needs none is the one that is
    /// encrypted, and a scheme no client here can send fails at the
    /// client rather than being waved through as if it were `https`.
    /// The scheme is read off the parsed URL, so case does not matter.
    pub fn admit(self, url: &str) -> TransportAdmission {
        let encrypted = url::Url::parse(url).is_ok_and(|parsed| parsed.scheme() == "https");
        match (encrypted, self.plaintext) {
            (true, _) => TransportAdmission::Encrypted,
            (false, true) => TransportAdmission::ConsentedPlaintext,
            (false, false) => TransportAdmission::Refused,
        }
    }
}

/// Outbound port: reads plus the `managed_by = 'local'` CRUD pair on
/// `repository_upstream_mappings`.
///
/// Every method is async-fallible via [`BoxFuture`] +
/// [`DomainResult`]. Callers serialize through a single instance
/// (Postgres pool's connection management); concurrency is the
/// adapter's problem, not this port's.
pub trait RepositoryUpstreamMappingRepository: Send + Sync {
    /// All mappings for a single repository, in insertion order. The
    /// resolver's longest-prefix-match algorithm sorts them by
    /// `path_prefix.len()` desc on the read side — the adapter does
    /// NOT pre-sort.
    fn list_for_repository(
        &self,
        repository_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Vec<RepositoryUpstreamMapping>>>;

    /// Every mapping across every repository, in arbitrary order.
    /// Used by the resolver's cache-refresh task
    /// (`HORT_UPSTREAM_RESOLVER_REFRESH_SECS`).
    /// At scale this is bounded by the operator's repository count
    /// times average mappings-per-repo — typical deployments have
    /// O(10s) repositories with O(1–5) upstream mappings each.
    fn list_all(&self) -> BoxFuture<'_, DomainResult<Vec<RepositoryUpstreamMapping>>>;

    /// Upsert by `(repository_id, path_prefix)` — re-running with the
    /// same key updates the existing row in place rather than
    /// failing on the unique constraint. `created_at` is preserved on
    /// update; `updated_at` is bumped to NOW(). The supplied `id` is
    /// honoured on insert and ignored on update (the existing row's
    /// id stays stable so cache invalidation by id keeps working).
    fn upsert(&self, mapping: RepositoryUpstreamMapping) -> BoxFuture<'_, DomainResult<()>>;

    /// Remove the mapping at `(repository_id, path_prefix)`.
    /// No-op when the row does not exist — admins re-issuing DELETE
    /// after a cache refresh window must not see spurious failures.
    fn delete(&self, repository_id: Uuid, path_prefix: &str) -> BoxFuture<'_, DomainResult<()>>;

    // ---- Gitops-managed read surface ----

    /// Every `managed_by = 'gitops'` mapping plus its digest. Bounded
    /// by the partial index `idx_repository_upstream_mappings_managed_by`
    /// (`007_upstream_mappings.sql`). This is the diff query
    /// [`ApplyConfigUseCase`] runs on every boot.
    ///
    /// [`ApplyConfigUseCase`]: hort-app::use_cases::apply_config_use_case::ApplyConfigUseCase
    fn list_managed_by_gitops(&self)
        -> BoxFuture<'_, DomainResult<Vec<RepositoryUpstreamMapping>>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DomainError;

    /// Compile-time assertion that the port is dyn-compatible —
    /// held as `Arc<dyn RepositoryUpstreamMappingRepository>` on
    /// `AppContext`.
    #[test]
    fn port_is_dyn_compatible() {
        let _ = size_of::<&dyn RepositoryUpstreamMappingRepository>();
    }

    #[test]
    fn upstream_auth_variants_are_pattern_exhaustive() {
        // Encodes the closed-variant invariant — adding a variant
        // forces this test to fail until the new arm is documented.
        let cases = [
            UpstreamAuth::Anonymous,
            UpstreamAuth::BearerChallenge,
            UpstreamAuth::Basic {
                username: "alice".into(),
            },
        ];
        for c in cases {
            match c {
                UpstreamAuth::Anonymous
                | UpstreamAuth::BearerChallenge
                | UpstreamAuth::Basic { .. } => {}
            }
        }
    }

    // -- Transport-scheme posture ------------------------------------------
    //
    // Transport-scheme posture rules:
    //   - `upstream_url.scheme() == "https"` is a value-object invariant.
    //   - Operators may opt in to plaintext per-mapping via
    //     `insecure_upstream_url: true`; constructor accepts http://
    //     only when that flag is set.
    //   - The same flag is the consent every outbound request is judged
    //     by (`transport_consent`), whatever URL it goes to.
    //
    // These tests pin the constructor-time enforcement and the per-request
    // predicate; the adapter's refusal and its WARN + counter are covered
    // by the `hort-adapters-upstream-http` test suite.

    fn make_args(upstream_url: &str, insecure: bool) -> RepositoryUpstreamMappingArgs {
        RepositoryUpstreamMappingArgs {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path_prefix: String::new(),
            upstream_url: upstream_url.to_string(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url: insecure,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn secret(name: &str) -> SecretRef {
        use crate::ports::secret_port::SecretSource;
        SecretRef {
            source: SecretSource::EnvVar,
            location: name.to_string(),
        }
    }

    #[test]
    fn constructor_accepts_https_upstream() {
        let args = make_args("https://registry.example.com", false);
        let m = RepositoryUpstreamMapping::new(args).expect("https must be accepted");
        assert_eq!(m.upstream_url, "https://registry.example.com");
        assert!(!m.insecure_upstream_url);
    }

    #[test]
    fn constructor_rejects_http_upstream_without_opt_in() {
        let args = make_args("http://internal.example.com", false);
        let err = RepositoryUpstreamMapping::new(args)
            .expect_err("http:// must be rejected without insecure_upstream_url");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        let msg = format!("{err}");
        assert!(
            msg.contains("https") || msg.contains("scheme") || msg.contains("insecure"),
            "error message must reference the scheme rule, got `{msg}`"
        );
    }

    #[test]
    fn constructor_accepts_http_upstream_when_insecure_opt_in_set() {
        let args = make_args("http://internal-mirror.example.com", true);
        let m = RepositoryUpstreamMapping::new(args)
            .expect("http:// must be accepted when insecure_upstream_url=true");
        assert!(m.insecure_upstream_url);
        assert_eq!(m.upstream_url, "http://internal-mirror.example.com");
    }

    #[test]
    fn constructor_rejects_unparseable_upstream_url() {
        let args = make_args("not a url", false);
        let err = RepositoryUpstreamMapping::new(args).expect_err("malformed URL must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn constructor_rejects_non_http_scheme_even_with_insecure_opt_in() {
        // The insecure opt-in widens the scheme set from
        // {https} to {https, http} only — `file://`, `ftp://`, etc.
        // remain unconditionally rejected.
        let args = make_args("ftp://example.com", true);
        let err = RepositoryUpstreamMapping::new(args)
            .expect_err("ftp:// must be rejected even with insecure opt-in");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    // -- `with_upstream_url`: the checked way to re-point a mapping ---------

    /// A mapping carrying every field a re-pointing must not lose, so the
    /// carry-over assertions below compare something other than defaults.
    fn fully_populated_https_mapping() -> RepositoryUpstreamMapping {
        let mut args = make_args("https://registry.example.com", false);
        args.path_prefix = "crates/".into();
        args.upstream_auth = UpstreamAuth::Basic {
            username: "mirror".into(),
        };
        args.secret_ref = Some(secret("HORT_TEST_UPSTREAM_PASSWORD"));
        args.trust_upstream_publish_time = true;
        args.not_found_cache_seconds = Some(120);
        RepositoryUpstreamMapping::new(args).expect("fixture constructs")
    }

    #[test]
    fn with_upstream_url_refuses_plaintext_without_the_opt_in() {
        let base = fully_populated_https_mapping();
        let err = base
            .with_upstream_url("http://index.example.com")
            .expect_err("a plaintext re-point needs insecure_upstream_url");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        assert!(
            format!("{err}").contains("insecure_upstream_url=true"),
            "the refusal names the remedy: {err}"
        );
    }

    #[test]
    fn with_upstream_url_accepts_plaintext_under_the_opt_in() {
        let mut args = make_args("http://mirror.internal", true);
        args.upstream_auth = UpstreamAuth::Basic {
            username: "mirror".into(),
        };
        args.secret_ref = Some(secret("HORT_TEST_UPSTREAM_PASSWORD"));
        let base = RepositoryUpstreamMapping::new(args).expect("opted-in plaintext constructs");
        let derived = base
            .with_upstream_url("http://index.internal")
            .expect("the opt-in covers the re-pointed host too");
        assert_eq!(derived.upstream_url, "http://index.internal");
        assert!(derived.insecure_upstream_url);
    }

    #[test]
    fn with_upstream_url_carries_every_other_field_over() {
        let base = fully_populated_https_mapping();
        let derived = base
            .with_upstream_url("https://index.example.com")
            .expect("an https re-point constructs");
        assert_eq!(derived.upstream_url, "https://index.example.com");
        assert_eq!(derived.id, base.id);
        assert_eq!(derived.repository_id, base.repository_id);
        assert_eq!(derived.path_prefix, base.path_prefix);
        assert_eq!(derived.upstream_auth, base.upstream_auth);
        assert_eq!(derived.secret_ref, base.secret_ref);
        assert_eq!(derived.managed_by, base.managed_by);
        assert_eq!(derived.managed_by_digest, base.managed_by_digest);
        assert_eq!(derived.insecure_upstream_url, base.insecure_upstream_url);
        assert_eq!(
            derived.trust_upstream_publish_time,
            base.trust_upstream_publish_time
        );
        assert_eq!(
            derived.not_found_cache_seconds,
            base.not_found_cache_seconds
        );
        assert_eq!(derived.created_at, base.created_at);
        assert_eq!(derived.updated_at, base.updated_at);
    }

    /// The other invariants re-run too: TLS material describes an `https`
    /// origin, so a plaintext re-point is refused for that reason even
    /// under the transport opt-in.
    #[test]
    fn with_upstream_url_refuses_plaintext_for_a_mapping_carrying_tls_material() {
        let mut args = make_args("https://registry.example.com", true);
        args.ca_bundle_ref = Some(secret("HORT_TEST_CA"));
        let base = RepositoryUpstreamMapping::new(args).expect("https + CA bundle constructs");
        let err = base
            .with_upstream_url("http://index.example.com")
            .expect_err("TLS material requires https");
        assert!(format!("{err}").contains("require https"), "{err}");
    }

    /// The refusal a re-pointed mapping carrying TLS material meets names
    /// the conflict, whether or not the mapping opted in to plaintext:
    /// the opt-in cannot lift it, so an error naming the opt-in would
    /// send the operator to set a flag and meet this refusal next. Its
    /// callers surface this error as their reason, so its remedy has to
    /// be the one that works.
    #[test]
    fn a_plaintext_url_on_a_mapping_carrying_tls_material_names_the_conflict_not_the_opt_in() {
        for insecure in [false, true] {
            let mut args = make_args("https://registry.example.com", insecure);
            args.pinned_cert_sha256 = Some(valid_pin());
            let base = RepositoryUpstreamMapping::new(args).expect("https + pin constructs");
            let err = format!(
                "{}",
                base.with_upstream_url("http://index.example.com")
                    .expect_err("TLS material requires https")
            );
            assert!(err.contains("require https"), "insecure={insecure}: {err}");
            assert!(
                err.contains("insecure_upstream_url does not lift that"),
                "insecure={insecure}: {err}"
            );
            assert!(
                !err.contains("Set insecure_upstream_url=true"),
                "insecure={insecure}: the opt-in is not this refusal's remedy: {err}"
            );
        }
    }

    // -- Per-request transport consent -------------------------------------

    fn consent(insecure: bool) -> TransportConsent {
        let url = if insecure {
            "http://mirror.internal"
        } else {
            "https://registry.example.com"
        };
        RepositoryUpstreamMapping::new(make_args(url, insecure))
            .expect("fixture mapping constructs")
            .transport_consent()
    }

    /// The consent is judged on the request's URL, not on the mapping's
    /// own: an https mapping does not vouch for a plaintext URL its
    /// upstream's metadata names.
    #[test]
    fn a_plaintext_request_under_a_non_consenting_mapping_is_refused() {
        assert_eq!(
            consent(false).admit("http://static.crates.io/crates/a/a-1.0.0.crate"),
            TransportAdmission::Refused
        );
    }

    #[test]
    fn a_plaintext_request_under_the_opt_in_is_admitted_as_plaintext() {
        assert_eq!(
            consent(true).admit("http://mirror.internal/a.crate"),
            TransportAdmission::ConsentedPlaintext
        );
    }

    /// The opt-in widens what may be sent; it does not relabel an
    /// encrypted request as plaintext, so a consenting mapping's https
    /// request signals nothing.
    #[test]
    fn an_https_request_is_encrypted_with_or_without_the_opt_in() {
        for insecure in [false, true] {
            assert_eq!(
                consent(insecure).admit("https://static.crates.io/a.crate"),
                TransportAdmission::Encrypted,
                "insecure={insecure}"
            );
        }
    }

    /// The scheme is read off the parsed URL, so an upper-case spelling
    /// cannot pass as `https` or slip past as something other than
    /// plaintext.
    #[test]
    fn the_scheme_is_judged_case_insensitively() {
        assert_eq!(
            consent(false).admit("HTTPS://static.crates.io/a.crate"),
            TransportAdmission::Encrypted
        );
        assert_eq!(
            consent(false).admit("HTTP://static.crates.io/a.crate"),
            TransportAdmission::Refused
        );
    }

    /// Only `https` needs no consent: anything else, an unparseable URL
    /// included, is judged as plaintext rather than waved through.
    #[test]
    fn anything_that_is_not_https_needs_the_consent() {
        for url in ["ftp://mirror.internal/a.crate", "not a url", ""] {
            assert_eq!(
                consent(false).admit(url),
                TransportAdmission::Refused,
                "{url:?}"
            );
            assert_eq!(
                consent(true).admit(url),
                TransportAdmission::ConsentedPlaintext,
                "{url:?}"
            );
        }
    }

    /// A judge holding no mapping's consent refuses everything that is
    /// not https: the fail-closed answer for a request sent outside any
    /// mapping's fetch.
    #[test]
    fn the_default_consent_admits_only_https() {
        let none = TransportConsent::default();
        assert_eq!(
            none.admit("http://a.example/x"),
            TransportAdmission::Refused
        );
        assert_eq!(
            none.admit("https://a.example/x"),
            TransportAdmission::Encrypted
        );
    }

    #[test]
    fn the_remedy_names_the_operator_field() {
        assert!(PLAINTEXT_CONSENT_REMEDY.contains("insecureUpstreamUrl: true"));
    }

    // -- `trust_upstream_publish_time` opt-in ------------------------------
    //
    // Per-upstream opt-in flag (default `false`) that gates the
    // publish-anchored quarantine window (ADR 0007).
    // The field is a plain bool — no validation, no cross-field rules
    // — so the value-object surface is just the constructor default
    // and the round-trip from `Args`. The `IngestUseCase` anchor
    // computation is the consumer.

    #[test]
    fn constructor_defaults_trust_upstream_publish_time_to_false() {
        // make_args constructs the Args with trust_upstream_publish_time
        // unset (the test-helper default mirrors the operator default).
        // The constructor must round-trip `false` without surprises.
        let args = make_args("https://registry.example.com", false);
        assert!(
            !args.trust_upstream_publish_time,
            "test fixture pre-condition: default Args carries false"
        );
        let m = RepositoryUpstreamMapping::new(args).expect("https must construct");
        assert!(
            !m.trust_upstream_publish_time,
            "default constructor must leave trust_upstream_publish_time = false"
        );
    }

    #[test]
    fn constructor_round_trips_trust_upstream_publish_time_true() {
        let mut args = make_args("https://registry.example.com", false);
        args.trust_upstream_publish_time = true;
        let m = RepositoryUpstreamMapping::new(args).expect("https + opt-in must construct");
        assert!(
            m.trust_upstream_publish_time,
            "opt-in `true` must survive the constructor"
        );
    }

    // -- mTLS / cert-pinning value-object plumbing --------------------------
    //
    // The four optional fields land here at the value-object layer;
    // behaviour (cert load, rustls verifier, metric emission) lives in
    // the upstream-http adapter's TLS config module.
    //
    // Invariants enforced by `RepositoryUpstreamMapping::new`:
    //   - `mtls_cert_ref.is_some() ⇔ mtls_key_ref.is_some()` (both or neither)
    //   - Any of {mtls_cert_ref, mtls_key_ref, ca_bundle_ref,
    //     pinned_cert_sha256} set ⇒ upstream URL scheme is `https`
    //     (plaintext + cert-pinning is an operator error)
    //   - `pinned_cert_sha256`, when `Some(_)`, is a 64-char lowercase
    //     hex string (raw SHA-256 of the leaf certificate's DER bytes)

    fn make_args_with_tls(
        upstream_url: &str,
        insecure: bool,
        mtls_cert_ref: Option<SecretRef>,
        mtls_key_ref: Option<SecretRef>,
        ca_bundle_ref: Option<SecretRef>,
        pinned_cert_sha256: Option<String>,
    ) -> RepositoryUpstreamMappingArgs {
        RepositoryUpstreamMappingArgs {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path_prefix: String::new(),
            upstream_url: upstream_url.to_string(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url: insecure,
            trust_upstream_publish_time: false,
            mtls_cert_ref,
            mtls_key_ref,
            ca_bundle_ref,
            pinned_cert_sha256,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn valid_pin() -> String {
        // 64 lowercase hex chars — a syntactically valid SHA-256 thumbprint.
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string()
    }

    #[test]
    fn constructor_accepts_all_tls_fields_unset() {
        // Default posture: no operator-supplied TLS material; any
        // `https://` upstream constructs cleanly.
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            None,
            None,
            None,
        );
        let m = RepositoryUpstreamMapping::new(args).expect("default posture must accept");
        assert!(m.mtls_cert_ref.is_none());
        assert!(m.mtls_key_ref.is_none());
        assert!(m.ca_bundle_ref.is_none());
        assert!(m.pinned_cert_sha256.is_none());
    }

    #[test]
    fn constructor_accepts_mtls_cert_and_key_paired() {
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            Some(secret("HORT_MTLS_CERT")),
            Some(secret("HORT_MTLS_KEY")),
            None,
            None,
        );
        let m = RepositoryUpstreamMapping::new(args).expect("paired mTLS refs must accept");
        assert!(m.mtls_cert_ref.is_some());
        assert!(m.mtls_key_ref.is_some());
    }

    #[test]
    fn constructor_rejects_mtls_cert_without_key() {
        // `mtls_cert_ref.is_some() ⇔ mtls_key_ref.is_some()` — supplying
        // a cert without a key (or vice versa) is an operator error.
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            Some(secret("HORT_MTLS_CERT")),
            None,
            None,
            None,
        );
        let err =
            RepositoryUpstreamMapping::new(args).expect_err("cert without key must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        let msg = format!("{err}");
        assert!(
            msg.contains("mtls_cert_ref") && msg.contains("mtls_key_ref"),
            "error must reference both ref names; got `{msg}`"
        );
    }

    #[test]
    fn constructor_rejects_mtls_key_without_cert() {
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            Some(secret("HORT_MTLS_KEY")),
            None,
            None,
        );
        let err =
            RepositoryUpstreamMapping::new(args).expect_err("key without cert must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn constructor_accepts_ca_bundle_alone() {
        // `ca_bundle_ref` is independent of mTLS — operators with a
        // private CA but no client-cert requirement set only this.
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            None,
            Some(secret("HORT_CA_BUNDLE")),
            None,
        );
        let m = RepositoryUpstreamMapping::new(args).expect("CA-only must accept");
        assert!(m.ca_bundle_ref.is_some());
    }

    #[test]
    fn constructor_accepts_pinned_cert_alone() {
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            None,
            None,
            Some(valid_pin()),
        );
        let m = RepositoryUpstreamMapping::new(args).expect("pin-only must accept");
        assert_eq!(m.pinned_cert_sha256.as_deref(), Some(valid_pin().as_str()));
    }

    #[test]
    fn constructor_rejects_mtls_with_plaintext_upstream() {
        // Operator error: TLS fields require https. With http+insecure
        // opt-in, the scheme is plaintext and any TLS field is incoherent.
        let args = make_args_with_tls(
            "http://internal-mirror.example.com",
            true,
            Some(secret("HORT_MTLS_CERT")),
            Some(secret("HORT_MTLS_KEY")),
            None,
            None,
        );
        let err =
            RepositoryUpstreamMapping::new(args).expect_err("mTLS + http:// must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        let msg = format!("{err}");
        assert!(
            msg.contains("https"),
            "error must reference the https requirement; got `{msg}`"
        );
    }

    #[test]
    fn constructor_rejects_ca_bundle_with_plaintext_upstream() {
        let args = make_args_with_tls(
            "http://internal-mirror.example.com",
            true,
            None,
            None,
            Some(secret("HORT_CA_BUNDLE")),
            None,
        );
        let err =
            RepositoryUpstreamMapping::new(args).expect_err("CA bundle + http:// must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn constructor_rejects_pinned_cert_with_plaintext_upstream() {
        let args = make_args_with_tls(
            "http://internal-mirror.example.com",
            true,
            None,
            None,
            None,
            Some(valid_pin()),
        );
        let err =
            RepositoryUpstreamMapping::new(args).expect_err("pinning + http:// must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn constructor_rejects_pin_too_short() {
        let mut short = valid_pin();
        short.pop();
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            None,
            None,
            Some(short),
        );
        let err = RepositoryUpstreamMapping::new(args)
            .expect_err("pin shorter than 64 chars must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        let msg = format!("{err}");
        assert!(
            msg.contains("pinned_cert_sha256"),
            "error must reference the field; got `{msg}`"
        );
    }

    #[test]
    fn constructor_rejects_pin_too_long() {
        let long = format!("{}f", valid_pin());
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            None,
            None,
            Some(long),
        );
        let err = RepositoryUpstreamMapping::new(args)
            .expect_err("pin longer than 64 chars must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn constructor_rejects_pin_with_uppercase_hex() {
        // Schema-level CHECK enforces lowercase via the regex
        // `^[0-9a-f]+$`; mirror that at the value-object boundary.
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            None,
            None,
            Some(valid_pin().to_uppercase()),
        );
        let err =
            RepositoryUpstreamMapping::new(args).expect_err("uppercase hex pin must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn constructor_rejects_pin_with_non_hex_chars() {
        let mut bad = valid_pin();
        bad.replace_range(0..1, "z");
        let args = make_args_with_tls(
            "https://registry.example.com",
            false,
            None,
            None,
            None,
            Some(bad),
        );
        let err = RepositoryUpstreamMapping::new(args).expect_err("non-hex pin must be rejected");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn constructor_accepts_full_tls_combination() {
        // mTLS + custom CA + pinning all set together — this is the
        // most-locked-down operator posture and must compose cleanly.
        let args = make_args_with_tls(
            "https://registry.internal.example.com",
            false,
            Some(secret("HORT_MTLS_CERT")),
            Some(secret("HORT_MTLS_KEY")),
            Some(secret("HORT_CA_BUNDLE")),
            Some(valid_pin()),
        );
        let m = RepositoryUpstreamMapping::new(args)
            .expect("full TLS combination on https must accept");
        assert!(m.mtls_cert_ref.is_some());
        assert!(m.mtls_key_ref.is_some());
        assert!(m.ca_bundle_ref.is_some());
        assert!(m.pinned_cert_sha256.is_some());
    }

    // -- `upstream_name_prefix` validation ----------------------------------
    //
    // Outbound OCI path-prefix injection. The field is optional; when
    // present it gets spliced between `/v2/` and `<name>` in the
    // outbound URL by the proxy adapter. Validation rules:
    //
    //   * Regex: `^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`
    //   * Reject `..` substring anywhere (path traversal — defence in
    //     depth on top of the segment-of-dots guard, which catches
    //     standalone `..` segments but not embedded `foo..bar`).
    //   * Reject any segment that is one-or-more dots (`.`, `..`,
    //     `...`) — standalone or between slashes.
    //   * Reject `Some("")` — operators use `None`, not an empty string.
    //
    // CHECK constraint in `007_upstream_mappings.sql` mirrors the
    // constructor 1:1 so raw SQL cannot bypass the guard.

    fn args_with_prefix(prefix: Option<&str>) -> RepositoryUpstreamMappingArgs {
        let mut args = make_args("https://registry.example.com", false);
        args.upstream_name_prefix = prefix.map(str::to_string);
        args
    }

    fn assert_prefix_rejected_with_field_named(prefix: &str) {
        let args = args_with_prefix(Some(prefix));
        let err = RepositoryUpstreamMapping::new(args)
            .expect_err(&format!("prefix `{prefix}` must be rejected"));
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        let msg = format!("{err}");
        assert!(
            msg.contains("upstream_name_prefix"),
            "error message must name the field; got `{msg}` for input `{prefix}`"
        );
    }

    #[test]
    fn constructor_rejects_empty_upstream_name_prefix() {
        // Some("") is operator confusion — they should use None.
        assert_prefix_rejected_with_field_named("");
    }

    #[test]
    fn constructor_rejects_upstream_name_prefix_with_leading_slash() {
        assert_prefix_rejected_with_field_named("/foo");
    }

    #[test]
    fn constructor_rejects_upstream_name_prefix_with_trailing_slash() {
        assert_prefix_rejected_with_field_named("foo/");
    }

    #[test]
    fn constructor_rejects_upstream_name_prefix_with_consecutive_slashes() {
        // Empty segment between slashes — defence against accidental
        // double-slash in operator config.
        assert_prefix_rejected_with_field_named("foo//bar");
    }

    #[test]
    fn constructor_rejects_upstream_name_prefix_with_dotdot_substring() {
        // Path-traversal defence. Every other `..`-bearing shape
        // (`foo/../bar`, `..`, `foo/..`) hits the same `contains("..")`
        // guard first, so one input pins this branch.
        assert_prefix_rejected_with_field_named("foo..bar");
    }

    #[test]
    fn constructor_rejects_upstream_name_prefix_standalone_single_dot() {
        // Segment-of-dots guard, single-segment case. The `..`-substring
        // guard above fires first on `..` / `foo/..` / `foo/../bar`, so
        // `.` is the input that actually pins this branch.
        assert_prefix_rejected_with_field_named(".");
    }

    #[test]
    fn constructor_rejects_upstream_name_prefix_with_middle_dot_segment() {
        // Segment-of-dots guard, mid-loop case — verifies the
        // `for segment in prefix.split('/')` iteration reaches
        // non-first segments.
        assert_prefix_rejected_with_field_named("foo/./bar");
    }

    #[test]
    fn constructor_rejects_upstream_name_prefix_with_disallowed_character() {
        // Char-class guard. Every disallowed char (`?`, `#`, whitespace,
        // ASCII control, …) lands in the same single branch — one
        // input pins it. Whitespace is the most common operator typo.
        assert_prefix_rejected_with_field_named("foo bar");
    }

    // -- Accept paths -----------------------------------------------------

    #[test]
    fn constructor_accepts_upstream_name_prefix_none() {
        let m = RepositoryUpstreamMapping::new(args_with_prefix(None))
            .expect("None must be accepted (default)");
        assert!(m.upstream_name_prefix.is_none());
    }

    #[test]
    fn constructor_accepts_upstream_name_prefix_single_segment() {
        let m = RepositoryUpstreamMapping::new(args_with_prefix(Some("dockerhub")))
            .expect("single segment must be accepted");
        assert_eq!(m.upstream_name_prefix.as_deref(), Some("dockerhub"));
    }

    #[test]
    fn constructor_accepts_upstream_name_prefix_dots_inside_segment() {
        // `docker.io` is the canonical Zot-rewriter case — dots inside
        // a segment must NOT be confused with the segment-of-dots reject.
        let m = RepositoryUpstreamMapping::new(args_with_prefix(Some("docker.io")))
            .expect("dots inside a segment must be accepted");
        assert_eq!(m.upstream_name_prefix.as_deref(), Some("docker.io"));
    }

    #[test]
    fn constructor_accepts_upstream_name_prefix_multi_segment() {
        let m = RepositoryUpstreamMapping::new(args_with_prefix(Some("acme/internal/proxy")))
            .expect("multi-segment prefix must be accepted");
        assert_eq!(
            m.upstream_name_prefix.as_deref(),
            Some("acme/internal/proxy")
        );
    }

    #[test]
    fn constructor_accepts_upstream_name_prefix_with_hyphens_and_underscores() {
        // Allowed character class includes `_`, `.`, `-` and ASCII
        // alphanumerics.
        let m = RepositoryUpstreamMapping::new(args_with_prefix(Some("acme-internal_v2.0")))
            .expect("hyphens and underscores must be accepted");
        assert_eq!(
            m.upstream_name_prefix.as_deref(),
            Some("acme-internal_v2.0")
        );
    }

    // -- `allowed_realm_hosts` ---------------------------------------------
    //
    // The field names the hosts that may receive this mapping's
    // credential as the realm of a bearer-challenge exchange. Two
    // constructor invariants, both mirrored by the gitops validator
    // (which calls `allowed_realm_host_reason` directly) and by the
    // schema CHECK constraints in
    // `031_upstream_mappings_allowed_realm_hosts.sql`.

    fn args_with_realm_hosts(auth: UpstreamAuth, hosts: &[&str]) -> RepositoryUpstreamMappingArgs {
        RepositoryUpstreamMappingArgs {
            upstream_auth: auth,
            allowed_realm_hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            not_found_cache_seconds: None,
            ..make_args("https://registry.example.com", false)
        }
    }

    #[test]
    fn constructor_accepts_bare_hostnames_on_a_bearer_challenge_mapping() {
        let m = RepositoryUpstreamMapping::new(args_with_realm_hosts(
            UpstreamAuth::BearerChallenge,
            &[
                "auth.docker.io",
                "gitlab.example.com",
                "registry-2",
                "10.0.0.7",
            ],
        ))
        .expect("bare hostnames must be accepted");
        assert_eq!(
            m.allowed_realm_hosts,
            vec![
                "auth.docker.io".to_string(),
                "gitlab.example.com".to_string(),
                "registry-2".to_string(),
                "10.0.0.7".to_string(),
            ],
            "entries are stored as written — the consumer compares \
             case-insensitively rather than normalising here"
        );
    }

    #[test]
    fn constructor_accepts_an_empty_list_on_every_auth_variant() {
        // The default must never be a rejection: an empty list is what
        // every mapping in the world has until an operator writes one.
        for auth in [
            UpstreamAuth::Anonymous,
            UpstreamAuth::BearerChallenge,
            UpstreamAuth::Basic {
                username: "alice".into(),
            },
        ] {
            RepositoryUpstreamMapping::new(args_with_realm_hosts(auth, &[]))
                .expect("an empty allowed_realm_hosts is valid everywhere");
        }
    }

    #[test]
    fn constructor_accepts_realm_hosts_on_a_bearer_challenge_mapping_without_a_secret() {
        // Deliberately NOT a rejection. The consumer — the credentialed
        // realm exchange — comes into being the moment a secret is added
        // to this same mapping, so the field is conditional rather than
        // inert. Rejecting it here would force the operator to land the
        // credential and the allowance in two separate applies, the
        // first of which fails closed at fetch time.
        let args = args_with_realm_hosts(UpstreamAuth::BearerChallenge, &["auth.docker.io"]);
        assert!(args.secret_ref.is_none(), "the point of this test");
        RepositoryUpstreamMapping::new(args)
            .expect("an allowance may be declared before the credential it guards");
    }

    #[test]
    fn constructor_rejects_realm_hosts_on_a_non_bearer_challenge_mapping() {
        // ADR 0015: a field whose consumer cannot exist on this variant
        // is rejected, not accepted-and-ignored.
        for auth in [
            UpstreamAuth::Anonymous,
            UpstreamAuth::Basic {
                username: "alice".into(),
            },
        ] {
            let err = RepositoryUpstreamMapping::new(args_with_realm_hosts(
                auth.clone(),
                &["auth.docker.io"],
            ))
            .expect_err("only bearer_challenge has a realm");
            match err {
                DomainError::Validation(msg) => {
                    assert!(
                        msg.contains("allowed_realm_hosts") && msg.contains("bearer_challenge"),
                        "the message must name the field and the variant \
                         that reads it; got `{msg}`"
                    );
                }
                other => panic!("expected Validation, got {other:?}"),
            }
        }
    }

    #[test]
    fn constructor_rejects_a_scheme_a_port_a_path_or_an_empty_entry() {
        // Every shape an operator reaches for by habit. Each is an
        // allowance that could never match the host the consumer
        // compares against, so accepting it would hand them a control
        // they wrote and did not get.
        for bad in [
            "https://auth.docker.io",
            "auth.docker.io:443",
            "auth.docker.io/token",
            "",
            "auth..docker.io",
            ".auth.docker.io",
            "auth.docker.io.",
            "-auth.docker.io",
            "auth docker io",
            "[::1]",
            "user@auth.docker.io",
        ] {
            let err = RepositoryUpstreamMapping::new(args_with_realm_hosts(
                UpstreamAuth::BearerChallenge,
                &[bad],
            ))
            .err()
            .unwrap_or_else(|| panic!("`{bad}` must be rejected, got Ok"));
            assert!(
                err.to_string().contains("allowed_realm_hosts"),
                "the message must name the field; got {err}"
            );
        }
    }

    #[test]
    fn rejection_message_shows_the_accepted_form() {
        let err = RepositoryUpstreamMapping::new(args_with_realm_hosts(
            UpstreamAuth::BearerChallenge,
            &["https://auth.docker.io:443/token"],
        ))
        .expect_err("a URL is not a hostname");
        let msg = err.to_string();
        assert!(
            msg.contains("bare hostnames")
                && msg.contains("no scheme")
                && msg.contains("no port")
                && msg.contains("no path")
                && msg.contains("auth.docker.io"),
            "the message has to be the remedy — it must state the \
             accepted form and show an example; got `{msg}`"
        );
    }

    #[test]
    fn allowed_realm_host_reason_accepts_and_rejects_exactly_the_documented_set() {
        for good in [
            "auth.docker.io",
            "AUTH.Docker.IO",
            "registry",
            "a",
            "10.0.0.7",
            "my-registry.internal",
        ] {
            assert_eq!(
                allowed_realm_host_reason(good),
                None,
                "`{good}` is a bare hostname"
            );
        }
        for bad in [
            "",
            "https://x",
            "x:443",
            "x/y",
            "x..y",
            ".x",
            "x.",
            "-x",
            "x-",
            "x y",
            "x_y",
            "[::1]",
            "ünicode.example",
        ] {
            assert!(
                allowed_realm_host_reason(bad).is_some(),
                "`{bad}` is not a bare hostname"
            );
        }
    }

    // -- `not_found_cache_seconds` -----------------------------------------
    //
    // The per-upstream negative-cache TTL for a `404`. One rule, three
    // places: `not_found_cache_seconds_reason` below, the gitops
    // validator (which calls the same function), and the schema CHECK
    // `chk_repository_upstream_mappings_not_found_cache_seconds` in
    // `035_upstream_mappings_not_found_cache_seconds.sql`.

    fn args_with_not_found_ttl(seconds: Option<u32>) -> RepositoryUpstreamMappingArgs {
        RepositoryUpstreamMappingArgs {
            not_found_cache_seconds: seconds,
            ..make_args("https://registry.example.com", false)
        }
    }

    #[test]
    fn constructor_defaults_not_found_cache_seconds_to_none() {
        let m = RepositoryUpstreamMapping::new(args_with_not_found_ttl(None))
            .expect("an absent override is the default everywhere");
        assert_eq!(
            m.not_found_cache_seconds, None,
            "absent means the deployment-wide knob, carried as None"
        );
    }

    #[test]
    fn constructor_accepts_a_positive_not_found_cache_seconds() {
        for seconds in [1u32, 30, 3600, 86_400, i32::MAX as u32] {
            let m = RepositoryUpstreamMapping::new(args_with_not_found_ttl(Some(seconds)))
                .unwrap_or_else(|e| panic!("{seconds}s must be accepted, got {e:?}"));
            assert_eq!(m.not_found_cache_seconds, Some(seconds));
        }
    }

    #[test]
    fn constructor_rejects_a_zero_not_found_cache_seconds() {
        let err = RepositoryUpstreamMapping::new(args_with_not_found_ttl(Some(0)))
            .expect_err("zero defeats the coalescing window rather than disabling it");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        let msg = format!("{err}");
        assert!(
            msg.contains("not_found_cache_seconds") && msg.contains("positive"),
            "the message must name the field and the rule, got `{msg}`"
        );
        assert!(
            msg.contains("deployment default"),
            "the message must name the remedy — omit the field, got `{msg}`"
        );
    }

    #[test]
    fn constructor_rejects_a_not_found_cache_seconds_the_column_cannot_hold() {
        let too_big = i32::MAX as u32 + 1;
        let err = RepositoryUpstreamMapping::new(args_with_not_found_ttl(Some(too_big)))
            .expect_err("a value the integer column cannot hold must not be accepted");
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        let msg = format!("{err}");
        assert!(
            msg.contains("not_found_cache_seconds") && msg.contains("integer"),
            "the message must name the field and why the bound exists, got `{msg}`"
        );
    }

    /// The override the pull-through legs hand to `PullDedup` is the
    /// declared value in seconds, and an undeclared one stays `None` —
    /// the deployment default — rather than any concrete duration.
    #[test]
    fn not_found_ttl_is_the_declared_seconds_and_none_when_undeclared() {
        let undeclared = RepositoryUpstreamMapping::new(args_with_not_found_ttl(None)).unwrap();
        assert_eq!(undeclared.not_found_ttl(), None);

        for seconds in [1u32, 3600, i32::MAX as u32] {
            let declared =
                RepositoryUpstreamMapping::new(args_with_not_found_ttl(Some(seconds))).unwrap();
            assert_eq!(
                declared.not_found_ttl(),
                Some(std::time::Duration::from_secs(u64::from(seconds))),
                "{seconds}s must reach PullDedup unchanged"
            );
        }
    }

    /// The shared rule, asserted on its own so the gitops validator's
    /// verdict — which is this function and nothing else — is pinned at
    /// the definition rather than only through the constructor.
    #[test]
    fn not_found_cache_seconds_reason_accepts_and_rejects_exactly_the_documented_set() {
        for good in [1u32, 2, 30, 3600, 86_400, 2_147_483_647] {
            assert_eq!(
                not_found_cache_seconds_reason(good),
                None,
                "{good}s is a positive TTL the column can hold"
            );
        }
        for bad in [0u32, 2_147_483_648, u32::MAX] {
            assert!(
                not_found_cache_seconds_reason(bad).is_some(),
                "{bad} is not an acceptable TTL"
            );
        }
    }
}
