//! `kind: UpstreamMapping` schema and parser.
//!
//! The `repository_upstream_mappings` table's admin REST writers were
//! removed; this kind is the gitops surface that replaced them. See
//! `docs/architecture/how-to/declare-gitops-config.md`.
//!
//! YAML shape:
//!
//! ```yaml
//! apiVersion: project-hort.de/v1
//! kind: UpstreamMapping
//! metadata:
//!   name: oci-mirror-dockerhub        # operator-cosmetic handle
//! spec:
//!   repository: oci-mirror-e2e        # → resolves to repository_id
//!   pathPrefix: dockerhub/            # "" for single-upstream formats
//!   upstreamUrl: https://registry-1.docker.io
//!   auth:
//!     type: bearer_challenge          # anonymous | bearer_challenge | basic
//!     # username: foo                 # required for type=basic
//!   # secretRef:                      # required for type=basic; optional otherwise
//!   #   source: env_var
//!   #   location: DOCKERHUB_TOKEN
//!   # insecureUpstreamUrl: true       # opt-in to a plaintext (http://)
//!                                     # upstream; default false. Set per
//!                                     # mapping so a single internal
//!                                     # plaintext mirror does not silently
//!                                     # widen posture for other upstreams.
//!   # allowedRealmHosts:              # hosts that may be named as the
//!   #   - auth.docker.io              # WWW-Authenticate realm of a
//!                                     # CREDENTIALED bearer_challenge
//!                                     # exchange. Bare hostnames; the
//!                                     # mapping's own origin is always
//!                                     # allowed and is never listed.
//!   # notFoundCacheSeconds: 3600      # how long a 404 from THIS
//!                                     # upstream stays negative-cached.
//!                                     # Omitted = the deployment's
//!                                     # HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS.
//! ```
//!
//! # Identity
//!
//! The DB diff identity is composite `(repository_id, path_prefix)` —
//! same as the schema-level UNIQUE constraint. `metadata.name` is
//! operator-cosmetic; two envelopes carrying different `metadata.name`
//! but the same `(repository, pathPrefix)` collide. The cross-spec
//! validator in `desired::validate` enforces this.

use std::path::Path;

use hort_domain::ports::repository_upstream_mapping_repository::{
    allowed_realm_host_reason, not_found_cache_seconds_reason,
};
use hort_domain::ports::secret_port::SecretRef;
use serde::{Deserialize, Serialize};

use crate::envelope::{Envelope, Kind};
use crate::error::{ParseError, ValidationError};
use crate::repository::validate_secret_ref;

/// Shape of a `kind: UpstreamMapping` YAML body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamMappingSpec {
    /// Local repository name. Resolves to `repository_id` at apply
    /// time — must reference a declared `ArtifactRepository` envelope
    /// (cross-spec rule in `desired::validate`).
    pub repository: String,
    /// Empty string for single-upstream formats; non-empty (e.g.
    /// `dockerhub/`, `ghcr/`) for multi-upstream OCI mirrors.
    #[serde(default)]
    pub path_prefix: String,
    /// Base URL the proxy adapter reaches when this mapping matches.
    pub upstream_url: String,
    /// Optional outbound OCI path segment(s) spliced between `/v2/`
    /// and `<name>` in upstream requests (e.g. `docker.io` for a Zot
    /// multi-storage path; `library/proxy` for a GitLab Container
    /// Registry per-project URL). Format-effective for OCI only: the
    /// cross-spec validator in `desired::validate` rejects this field
    /// on non-OCI repositories. Validation regex mirrors the domain
    /// constructor's `validate_upstream_name_prefix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_name_prefix: Option<String>,
    /// How the proxy adapter authenticates outbound requests.
    pub auth: UpstreamAuthSpec,
    /// Reference to a secret used to authenticate the upstream pull.
    /// `Some(_)` is required when `auth.type = basic`; `None` is the
    /// default for the anonymous and bearer-challenge variants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SecretRef>,
    /// Operator-explicit opt-in to a plaintext (`http://`) upstream
    /// URL. Default `false`. When `false`, a non-`https://`
    /// `upstreamUrl` is rejected at apply time by the value-object
    /// constructor; when `true`, an `http://` upstream is accepted.
    ///
    /// It is also the only consent for any plaintext request a fetch
    /// through this mapping makes — to an `http://` download URL the
    /// upstream's metadata names, or on a redirect hop. Without it such a
    /// request is refused; with it, the proxy adapter emits a `WARN` log
    /// line plus `hort_upstream_insecure_total{format,reason}` once per
    /// fetch that let one through.
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure_upstream_url: bool,
    /// Per-upstream opt-in that admits this upstream's asserted publish
    /// time as an **optional second source** for the quarantine-window
    /// anchor. Default `false`.
    ///
    /// The anchor is the *earliest defensible evidence of the content's
    /// age*, computed as the minimum over the applicable sources (ADR
    /// 0054). The primary source needs no opt-in and is always in play:
    /// the earliest moment hort itself observed these bytes in any of its
    /// own repositories. That is an observation hort generates, so it
    /// cannot be backdated — the most an attacker achieves by influencing
    /// it is making hort see the content earlier, which requires the
    /// content to genuinely have existed that much earlier.
    ///
    /// This flag adds `upstream_published_at` — an *assertion by the
    /// upstream* — to that minimum, so it can move the anchor **earlier**
    /// and never later. It is opt-in precisely because it is
    /// attacker-influenceable: the clamp is future-skew only
    /// (`min(upstream_ts, ingested_at)`), so a claimed *ancient* publish
    /// time is bounded nowhere and collapses the window immediately.
    /// Freshly uploaded malware carrying forged old metadata is the case
    /// this opt-in exists to bound; enable it only for upstreams whose
    /// metadata you are willing to treat as true. It is useful for
    /// high-latency mirrors of already-aged content, where hort's own
    /// first observation is far later than real publication.
    ///
    /// **Per-mapping, and it does not transit repositories.** Mirrors
    /// `insecureUpstreamUrl`'s per-mapping shape: the value a repository
    /// observes through *its* mapping never shortens another
    /// repository's window, so a repository proxying an untrusted mirror
    /// cannot weaken one proxying the genuine upstream. The primary
    /// source carries no such restriction, because it introduces no
    /// attacker-asserted input — that asymmetry is the point of keeping
    /// the two sources separate.
    ///
    /// **Cross-opt-in constraint.** Combining this with an empty
    /// `scanBackends` is rejected at apply time
    /// (`trust_upstream_publish_time_requires_scan_backends`): together
    /// they collapse the observation window to sweep-tick latency with no
    /// scan behind it (ADR 0016). The window is a timer, never an
    /// authority — release still requires this artifact's own
    /// `ScanSucceeded` / `ScanWaived` (ADR 0007).
    #[serde(default, skip_serializing_if = "is_false")]
    pub trust_upstream_publish_time: bool,
    /// Reference to a SecretPort-resolved PEM-encoded mTLS client
    /// certificate the proxy adapter presents on the outbound TLS
    /// handshake. Pairs with [`Self::mtls_key_ref`]: both must be set
    /// together or neither, and either requires an `https://`
    /// [`Self::upstream_url`] — see [`validate_upstream_mapping`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_cert_ref: Option<SecretRef>,
    /// Reference to a SecretPort-resolved PEM-encoded mTLS client
    /// private key. Pairs with [`Self::mtls_cert_ref`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_key_ref: Option<SecretRef>,
    /// Reference to a SecretPort-resolved PEM-encoded CA bundle that
    /// augments (does not replace) the system trust roots when reaching
    /// this mapping's upstream. Independent of mTLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle_ref: Option<SecretRef>,
    /// Pinned SHA-256 thumbprint of the upstream's leaf certificate
    /// (DER bytes), as a 64-character lowercase hex string. Checked by
    /// [`validate_upstream_mapping`] (pre-write, so the apply refuses the
    /// bundle before writing anything) and again at value-object
    /// construction time; the schema CHECK mirrors the same regex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_cert_sha256: Option<String>,
    /// Hosts that may be named as the `WWW-Authenticate` realm of a
    /// **credentialed** bearer-challenge exchange, in addition to this
    /// mapping's own origin (always allowed, never listed here).
    /// Default empty.
    ///
    /// Bare hostnames only — no scheme, no port, no path. Each entry is
    /// checked by the domain's `allowed_realm_host_reason`, the same
    /// function the value-object constructor calls, so this validator
    /// and the constructor cannot drift.
    ///
    /// The realm arrives verbatim in the upstream's response header, so
    /// it is upstream-controlled data, and the exchange is the request
    /// that carries `Authorization: Basic base64("oauth2:<secret>")`.
    /// The adapter's gate applies this list **iff** [`Self::secret_ref`]
    /// is set: an anonymous exchange has no credential to leak and keeps
    /// the scheme + routability gates alone, which is why an empty list
    /// is a safe default for every public-registry proxy.
    ///
    /// Rejected at apply time on a mapping whose `auth.type` is not
    /// `bearer_challenge` — nothing there can ever read it
    /// ([ADR 0015](../../docs/adr/0015-apply-time-linter-inert-fields-and-naming.md)).
    /// **Accepted** on a `bearer_challenge` mapping with no
    /// `secretRef`: that consumer exists and reads the list the moment
    /// a secret is added, so the field is conditional, not inert.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_realm_hosts: Vec<String>,
    /// How long a `404` from this upstream stays negative-cached, in
    /// seconds. Omitted — the default — means the deployment-wide
    /// `HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS`.
    ///
    /// Absence is a property of the upstream rather than of the
    /// deployment: a release upstream never gains a coordinate it
    /// refused, so a long TTL is free there, while a snapshot upstream
    /// gains coordinates constantly and the same long TTL would answer
    /// `404` for a snapshot that has since been published. One
    /// deployment-wide number cannot be right for both, and a virtual
    /// repository routinely mixes them.
    ///
    /// Zero is **rejected at apply time** by
    /// [`validate_not_found_cache_seconds`] rather than accepted: a
    /// zero TTL re-fetches on every retry within the negative-cache
    /// window, defeating the coalescing benefit on 404 storms. The
    /// rule is the domain's own `not_found_cache_seconds_reason`, which
    /// the value-object constructor calls too, so the apply-time
    /// rejection and the invariant cannot drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_found_cache_seconds: Option<u32>,
}

impl UpstreamMappingSpec {
    /// The TLS material this mapping declares, by its YAML field names,
    /// in declaration order — empty when it declares none.
    ///
    /// TLS material requires an `https` upstream, and no opt-in lifts
    /// that: a pinned certificate is never presented and a CA bundle or
    /// client certificate is never used on a connection with no TLS
    /// handshake. It is asked of two URLs, so it is stated once here —
    /// of the mapping's own `upstreamUrl` by [`validate_tls_material`],
    /// and of a repository's `proxy.indexUpstreamUrl`, which is fetched
    /// through the catch-all mapping re-pointed at it, by
    /// `desired::validate_index_upstream_url_plaintext_requires_opt_in`.
    pub fn tls_material_fields(&self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.mtls_cert_ref.is_some() {
            fields.push("mtlsCertRef");
        }
        if self.mtls_key_ref.is_some() {
            fields.push("mtlsKeyRef");
        }
        if self.ca_bundle_ref.is_some() {
            fields.push("caBundleRef");
        }
        if self.pinned_cert_sha256.is_some() {
            fields.push("pinnedCertSha256");
        }
        fields
    }
}

/// `serde(skip_serializing_if)` predicate for the default-`false`
/// `insecure_upstream_url` flag — keeps gitops round-trips of safe
/// (https-only) mappings byte-for-byte identical to the pre-Item-6
/// shape so the canonicalised-spec digest does not flip.
fn is_false(b: &bool) -> bool {
    !*b
}

/// YAML-side encoding of `UpstreamAuth`.
///
/// Mirrors the domain enum but with the strings the YAML surface uses
/// (lowercase, snake_case via serde `rename_all`). `username` is required
/// when `r#type = basic`, ignored otherwise — validation enforces both
/// halves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamAuthSpec {
    /// `anonymous` | `bearer_challenge` | `basic`. Closed enum; unknown
    /// values surface as `ValidationError::UnknownEnumValue`.
    pub r#type: String,
    /// Plaintext username for HTTP Basic auth. Required iff `r#type
    /// = basic`. Ignored on the wire for the other variants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

const AUTH_ANONYMOUS: &str = "anonymous";
const AUTH_BEARER_CHALLENGE: &str = "bearer_challenge";
const AUTH_BASIC: &str = "basic";

const AUTH_VARIANTS: &[&str] = &[AUTH_ANONYMOUS, AUTH_BEARER_CHALLENGE, AUTH_BASIC];

/// Parse one `UpstreamMapping` envelope.
pub fn parse_upstream_mapping(
    _path: &Path,
    bytes: &[u8],
) -> Result<Envelope<UpstreamMappingSpec>, ParseError> {
    let env: Envelope<UpstreamMappingSpec> = crate::yaml::from_slice(bytes)?;
    if env.kind != Kind::UpstreamMapping {
        return Err(ParseError::UnknownKind {
            got: env.kind.to_string(),
            valid: &["UpstreamMapping"],
        });
    }
    if env.metadata.name.is_empty() {
        return Err(ParseError::EmptyMetadataName);
    }
    // Same shape rules as repository.rs: validate the SecretRef
    // location format if one was supplied, regardless of auth type.
    // Cross-field rules (auth=basic ⇒ secret_ref required, etc.) live
    // in `validate_upstream_mapping`.
    if let Some(secret) = env.spec.secret_ref.as_ref() {
        validate_secret_ref(secret)?;
    }
    Ok(env)
}

/// Gitops-side mirror of the domain constructor's
/// `validate_upstream_name_prefix`. Returns `None` on accept,
/// `Some(detail)` on reject. The two implementations must stay in sync
/// (same regex, same extra guards) — a divergence shows up as a YAML
/// that parses cleanly but blows up at apply-time inside the
/// constructor. Verified by the round-trip tests below.
fn validate_upstream_name_prefix(prefix: &str) -> Option<String> {
    if prefix.is_empty() {
        return Some(
            "spec.upstreamNamePrefix must not be empty; omit the field instead of setting it to \"\""
                .into(),
        );
    }
    if prefix.starts_with('/') || prefix.ends_with('/') {
        return Some(format!(
            "spec.upstreamNamePrefix must not start or end with `/`; got `{prefix}`"
        ));
    }
    if prefix.contains("..") {
        return Some(format!(
            "spec.upstreamNamePrefix must not contain `..` (path traversal); got `{prefix}`"
        ));
    }
    for segment in prefix.split('/') {
        if segment.is_empty() {
            return Some(format!(
                "spec.upstreamNamePrefix must not contain empty segments (consecutive `/`); got `{prefix}`"
            ));
        }
        if segment.chars().all(|c| c == '.') {
            return Some(format!(
                "spec.upstreamNamePrefix must not contain a segment of only dots; got `{prefix}`"
            ));
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        {
            return Some(format!(
                "spec.upstreamNamePrefix segments must match [A-Za-z0-9_.-]; got `{prefix}`"
            ));
        }
    }
    None
}

/// Gitops-side mirror of the TLS-field invariants enforced by
/// `RepositoryUpstreamMapping::new`
/// (`crates/hort-domain/src/ports/repository_upstream_mapping_repository.rs`).
/// Returns one error per violated invariant (collect-all, like the rest of
/// this validator).
///
/// The rejection set is exactly the constructor's: half an mTLS pair, any
/// TLS field on a non-`https://` upstream, and a `pinnedCertSha256` that is
/// not 64 lowercase hex characters. A custom CA alone, a pin alone and the
/// full https combination stay **accepted** — the constructor accepts them,
/// and a mirror that rejected more would refuse configurations the apply
/// would have taken. The constructor keeps enforcing all three at the
/// value-object boundary; this row only makes the same verdict reachable
/// before the first write.
///
/// `https`-ness is decided by the same `https://` prefix test the
/// `upstreamUrl` rule uses, not by a URL parse: on the set of URLs this
/// validator admits (one of the two prefixes — checked above) the prefix
/// and the parsed scheme agree, and `hort-config` deliberately carries no
/// `url` dependency.
///
/// Like [`validate_upstream_name_prefix`], this is a hand-maintained
/// mirror, so the drift it can suffer is a YAML that validates clean and
/// then fails inside the constructor — the very failure mode the mirror
/// exists to remove. What holds the two in sync is a corpus that drives
/// both ends from one case list:
/// `preflight_rejects_every_tls_combination_the_constructor_rejects` and
/// `preflight_accepts_every_tls_combination_the_constructor_accepts` in
/// `hort-app`'s `apply_config_use_case::upstream_mappings` tests assert
/// agreement in both directions, so a rule changed on one side alone
/// fails them.
fn validate_tls_material(spec: &UpstreamMappingSpec, name: &str) -> Vec<ValidationError> {
    let kind = Kind::UpstreamMapping;
    let mut errors = Vec::new();

    // 1. The mTLS pair is all-or-nothing: no usable rustls client config
    //    can be built from half of it.
    if spec.mtls_cert_ref.is_some() != spec.mtls_key_ref.is_some() {
        errors.push(ValidationError::Invalid {
            kind,
            name: name.to_string(),
            detail: "spec.mtlsCertRef and spec.mtlsKeyRef must be set together: supply \
                     both PEM references for outbound mTLS, or neither."
                .into(),
        });
    }

    // 2. TLS material on a plaintext upstream is incoherent — a pinned
    //    certificate is never presented and a private CA is never consulted
    //    on a connection that performs no TLS handshake, so the operator
    //    believes a control is in force that cannot be.
    if !spec.tls_material_fields().is_empty() && !spec.upstream_url.starts_with("https://") {
        errors.push(ValidationError::Invalid {
            kind,
            name: name.to_string(),
            detail: format!(
                "spec carries mTLS / CA-bundle / cert-pinning material but \
                 spec.upstreamUrl `{}` is not https — these fields require https. \
                 Switch the upstream to https:// or drop the TLS fields.",
                spec.upstream_url
            ),
        });
    }

    // 3. A pin is the raw SHA-256 of the leaf certificate's DER bytes:
    //    exactly 64 lowercase hex characters. The schema CHECK mirrors the
    //    same shape as defence-in-depth.
    if let Some(pin) = spec.pinned_cert_sha256.as_deref() {
        if pin.len() != 64 || !pin.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
            errors.push(ValidationError::Invalid {
                kind,
                name: name.to_string(),
                detail: format!(
                    "spec.pinnedCertSha256 must be exactly 64 lowercase hex characters \
                     (SHA-256 of the leaf certificate's DER bytes); got `{pin}` ({} chars)",
                    pin.len()
                ),
            });
        }
    }

    errors
}

/// Gitops-side realm-allowlist validation. Two rules, both mirrors of
/// `RepositoryUpstreamMapping::new`:
///
///  1. the list is only readable on a `bearer_challenge` mapping, so a
///     non-empty list on any other `auth.type` is rejected rather than
///     accepted-and-ignored (ADR 0015);
///  2. every entry is a bare hostname.
///
/// Rule 2 calls the domain's own [`allowed_realm_host_reason`] rather
/// than restating it. The sibling mirrors on this type
/// (`validate_upstream_name_prefix`, [`validate_tls_material`]) are
/// hand-maintained copies kept honest by an agreement corpus; the
/// failure they exist to prevent is a YAML that validates clean and then
/// fails inside the constructor, and sharing the function removes that
/// surface rather than testing for it.
///
/// A mapping with no `secretRef` is **not** rejected. The field's
/// consumer is the credentialed realm exchange, which comes into being
/// the moment a secret is added to the same mapping; refusing the
/// allowance until then would force the operator to land the credential
/// and the allowance in two applies, with the first of them being the
/// one that fails closed at fetch time.
fn validate_allowed_realm_hosts(spec: &UpstreamMappingSpec, name: &str) -> Vec<ValidationError> {
    let kind = Kind::UpstreamMapping;
    let mut errors = Vec::new();
    if spec.allowed_realm_hosts.is_empty() {
        return errors;
    }
    if spec.auth.r#type != AUTH_BEARER_CHALLENGE {
        errors.push(ValidationError::Invalid {
            kind,
            name: name.to_string(),
            detail: format!(
                "spec.allowedRealmHosts is only read on an `auth.type: \
                 {AUTH_BEARER_CHALLENGE}` mapping — the realm it names exists \
                 only in that flow. Drop the field, or switch auth.type to \
                 {AUTH_BEARER_CHALLENGE}."
            ),
        });
    }
    for host in &spec.allowed_realm_hosts {
        if let Some(reason) = allowed_realm_host_reason(host) {
            errors.push(ValidationError::Invalid {
                kind,
                name: name.to_string(),
                detail: format!("spec.allowedRealmHosts: {reason}"),
            });
        }
    }
    errors
}

/// Gitops-side validation of
/// [`UpstreamMappingSpec::not_found_cache_seconds`] — the per-upstream
/// negative-cache TTL for a `404`.
///
/// Unlike the sibling mirrors beside it ([`validate_tls_material`],
/// [`validate_upstream_name_prefix`]) this is **not** a hand-maintained
/// copy: it calls the domain's own `not_found_cache_seconds_reason`,
/// the same function `RepositoryUpstreamMapping::new` calls, exactly as
/// [`validate_allowed_realm_hosts`] shares
/// `allowed_realm_host_reason`. There is therefore no drift surface to
/// hold closed with an agreement corpus.
///
/// The rejection this row exists for is `0`. An accepted zero would be
/// *enforced* — a zero-second negative-cache window — and what the
/// operator would get is a re-fetch on every retry inside the window,
/// i.e. the coalescing loss the window exists to prevent, not the
/// "disable negative caching" they asked for. The deployment knob
/// refuses `0` for that reason and this field inherits it rather than
/// inventing a second answer.
///
/// Pre-write by construction, the same argument
/// [`validate_tls_material`] makes beside it: the value is decidable
/// from this one envelope, so per-spec validation is the earliest place
/// the verdict exists and the only one provably before the bundle's
/// first write. A rejection reachable only in the value-object
/// constructor lands in the apply's third stage, after the repository
/// and policy rows of the same bundle have committed.
fn validate_not_found_cache_seconds(
    spec: &UpstreamMappingSpec,
    name: &str,
) -> Vec<ValidationError> {
    let Some(seconds) = spec.not_found_cache_seconds else {
        return Vec::new();
    };
    match not_found_cache_seconds_reason(seconds) {
        None => Vec::new(),
        Some(reason) => vec![ValidationError::Invalid {
            kind: Kind::UpstreamMapping,
            name: name.to_string(),
            detail: format!("spec.notFoundCacheSeconds {reason}"),
        }],
    }
}

/// Per-spec validation. Returns every violation rather than first-wins.
pub fn validate_upstream_mapping(env: &Envelope<UpstreamMappingSpec>) -> Vec<ValidationError> {
    let mut errors = Vec::new();
    let name = env.metadata.name.clone();

    if env.metadata.name.trim().is_empty() {
        errors.push(ValidationError::Invalid {
            kind: Kind::UpstreamMapping,
            name: name.clone(),
            detail: "metadata.name must not be blank".into(),
        });
    }

    if env.spec.repository.trim().is_empty() {
        errors.push(ValidationError::Invalid {
            kind: Kind::UpstreamMapping,
            name: name.clone(),
            detail: "spec.repository must not be blank".into(),
        });
    }

    // Empty path_prefix is intentional (single-upstream catch-all);
    // only reject explicit whitespace-only values, which would compare
    // unequal to "" and confuse longest-prefix-match.
    if !env.spec.path_prefix.is_empty() && env.spec.path_prefix.trim().is_empty() {
        errors.push(ValidationError::Invalid {
            kind: Kind::UpstreamMapping,
            name: name.clone(),
            detail: "spec.pathPrefix must be either empty or a non-whitespace value".into(),
        });
    }

    if env.spec.upstream_url.trim().is_empty() {
        errors.push(ValidationError::Invalid {
            kind: Kind::UpstreamMapping,
            name: name.clone(),
            detail: "spec.upstreamUrl must not be blank".into(),
        });
    } else if env.spec.upstream_url.starts_with("https://") {
        // Allowed unconditionally.
    } else if env.spec.upstream_url.starts_with("http://") {
        // Plaintext upstream is a credential-leak surface. Operator
        // must opt in per-mapping via `insecureUpstreamUrl: true`.
        // The value-object constructor (`RepositoryUpstreamMapping::new`)
        // re-checks the same invariant — this validator-side message is
        // the operator-facing surface where it's caught at apply time
        // before the diff layer rolls anything forward.
        if !env.spec.insecure_upstream_url {
            errors.push(ValidationError::Invalid {
                kind: Kind::UpstreamMapping,
                name: name.clone(),
                detail: "spec.upstreamUrl is plaintext (http://) without the \
                         spec.insecureUpstreamUrl opt-in. Set insecureUpstreamUrl: true \
                         on this mapping to acknowledge the credential-leak \
                         surface, or switch to https://."
                    .into(),
            });
        }
    } else {
        errors.push(ValidationError::Invalid {
            kind: Kind::UpstreamMapping,
            name: name.clone(),
            detail: "spec.upstreamUrl must start with http:// or https://".into(),
        });
    }

    // `upstreamNamePrefix` per-spec validation. Mirrors the domain
    // constructor's `validate_upstream_name_prefix`
    // (`crates/hort-domain/src/ports/repository_upstream_mapping_repository.rs`)
    // 1:1, so YAML typos surface at apply-config parse time rather than
    // at fetch time. The cross-format reject (this field set on a
    // non-OCI repository) lives in `desired::validate` because it
    // needs the parent repository's `format` in scope.
    if let Some(prefix) = env.spec.upstream_name_prefix.as_deref() {
        if let Some(detail) = validate_upstream_name_prefix(prefix) {
            errors.push(ValidationError::Invalid {
                kind: Kind::UpstreamMapping,
                name: name.clone(),
                detail,
            });
        }
    }

    // TLS-material coherence — mirrors the three TLS invariants in the
    // domain constructor `RepositoryUpstreamMapping::new`, for the same
    // reason `validate_upstream_name_prefix` is mirrored above: the
    // constructor runs in the apply's third stage, *after* the repository
    // and policy rows of the same bundle have been written, so a rejection
    // reachable only there leaves a partial apply behind — a refused
    // tightening next to a committed loosening. All three rules are
    // decidable from one envelope, so per-spec validation is the earliest
    // place the verdict exists and the only one that is provably pre-write.
    errors.extend(validate_tls_material(&env.spec, &name));

    // Realm allowlist — same pre-write reasoning as the TLS mirror
    // above: both rules are decidable from this one envelope, so this is
    // the earliest place the verdict exists and the only one that is
    // provably before the first write of the bundle.
    errors.extend(validate_allowed_realm_hosts(&env.spec, &name));

    // Per-upstream negative-cache TTL — same pre-write reasoning
    // again, and the rule itself is the domain's, called rather than
    // restated.
    errors.extend(validate_not_found_cache_seconds(&env.spec, &name));

    let auth_type = env.spec.auth.r#type.as_str();
    if !AUTH_VARIANTS.contains(&auth_type) {
        errors.push(ValidationError::UnknownEnumValue {
            field: "spec.auth.type",
            got: env.spec.auth.r#type.clone(),
            expected: AUTH_VARIANTS.to_vec(),
        });
    } else {
        // Cross-field rules — only meaningful once we know the variant
        // is one of the closed set.
        match auth_type {
            AUTH_BASIC => {
                if env
                    .spec
                    .auth
                    .username
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errors.push(ValidationError::Invalid {
                        kind: Kind::UpstreamMapping,
                        name: name.clone(),
                        detail: "spec.auth.username is required when spec.auth.type = basic".into(),
                    });
                }
                if env.spec.secret_ref.is_none() {
                    errors.push(ValidationError::Invalid {
                        kind: Kind::UpstreamMapping,
                        name: name.clone(),
                        detail: "spec.secretRef is required when spec.auth.type = basic".into(),
                    });
                }
            }
            AUTH_ANONYMOUS => {
                if env.spec.secret_ref.is_some() {
                    errors.push(ValidationError::Invalid {
                        kind: Kind::UpstreamMapping,
                        name: name.clone(),
                        detail: "spec.secretRef must not be set when spec.auth.type = anonymous"
                            .into(),
                    });
                }
                if env.spec.auth.username.is_some() {
                    errors.push(ValidationError::Invalid {
                        kind: Kind::UpstreamMapping,
                        name: name.clone(),
                        detail: "spec.auth.username is only valid when spec.auth.type = basic"
                            .into(),
                    });
                }
            }
            AUTH_BEARER_CHALLENGE => {
                // bearer_challenge accepts `secret_ref` (carries a
                // long-lived API token used in the realm-token
                // exchange's Basic auth) but not `username` — the
                // realm-token exchange does not surface a username.
                if env.spec.auth.username.is_some() {
                    errors.push(ValidationError::Invalid {
                        kind: Kind::UpstreamMapping,
                        name: name.clone(),
                        detail: "spec.auth.username is only valid when spec.auth.type = basic"
                            .into(),
                    });
                }
            }
            _ => unreachable!("auth_type validated against AUTH_VARIANTS above"),
        }
    }

    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn p() -> PathBuf {
        PathBuf::from("test.yaml")
    }

    fn yaml(name: &str, body: &str) -> String {
        format!(
            "apiVersion: project-hort.de/v1\nkind: UpstreamMapping\nmetadata:\n  name: {name}\nspec:{body}"
        )
    }

    #[test]
    fn parse_anonymous_round_trip() {
        let body = "
  repository: oci-mirror-e2e
  pathPrefix: dockerhub/
  upstreamUrl: https://registry-1.docker.io
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("dockerhub", body).as_bytes()).unwrap();
        assert_eq!(env.spec.repository, "oci-mirror-e2e");
        assert_eq!(env.spec.path_prefix, "dockerhub/");
        assert_eq!(env.spec.upstream_url, "https://registry-1.docker.io");
        assert_eq!(env.spec.auth.r#type, "anonymous");
        assert!(validate_upstream_mapping(&env).is_empty());
    }

    #[test]
    fn parse_bearer_challenge_round_trip() {
        let body = "
  repository: oci-mirror-e2e
  pathPrefix: ghcr/
  upstreamUrl: https://ghcr.io
  auth:
    type: bearer_challenge
";
        let env = parse_upstream_mapping(&p(), yaml("ghcr", body).as_bytes()).unwrap();
        assert!(validate_upstream_mapping(&env).is_empty());
    }

    #[test]
    fn parse_basic_with_secret_ref_round_trip() {
        let body = "
  repository: oci-mirror-e2e
  pathPrefix: priv/
  upstreamUrl: https://private.example.com
  auth:
    type: basic
    username: alice
  secretRef:
    source: env_var
    location: PRIV_TOKEN
";
        let env = parse_upstream_mapping(&p(), yaml("priv", body).as_bytes()).unwrap();
        assert_eq!(env.spec.auth.username.as_deref(), Some("alice"));
        assert!(env.spec.secret_ref.is_some());
        assert!(validate_upstream_mapping(&env).is_empty());
    }

    #[test]
    fn empty_path_prefix_is_accepted_as_single_upstream_catch_all() {
        // path_prefix `""` is the schema-level single-upstream
        // catch-all — must validate successfully.
        let body = "
  repository: pypi-proxy
  pathPrefix: ''
  upstreamUrl: https://pypi.org
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("pypi", body).as_bytes()).unwrap();
        assert_eq!(env.spec.path_prefix, "");
        assert!(validate_upstream_mapping(&env).is_empty());
    }

    #[test]
    fn missing_path_prefix_defaults_to_empty() {
        // `path_prefix` carries `#[serde(default)]`. Operators omitting
        // the field for single-upstream formats must succeed.
        let body = "
  repository: pypi-proxy
  upstreamUrl: https://pypi.org
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("pypi", body).as_bytes()).unwrap();
        assert_eq!(env.spec.path_prefix, "");
        assert!(validate_upstream_mapping(&env).is_empty());
    }

    #[test]
    fn validate_rejects_unknown_auth_type() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: oauth2
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| matches!(
            e,
            ValidationError::UnknownEnumValue { field, got, .. }
                if *field == "spec.auth.type" && got == "oauth2"
        )));
    }

    #[test]
    fn validate_rejects_basic_without_username() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: basic
  secretRef:
    source: env_var
    location: TOKEN
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("username")));
    }

    #[test]
    fn validate_rejects_basic_without_secret_ref() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: basic
    username: alice
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("secretRef")));
    }

    #[test]
    fn validate_rejects_anonymous_with_secret_ref() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  secretRef:
    source: env_var
    location: TOKEN
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("secretRef")));
    }

    #[test]
    fn validate_rejects_anonymous_with_username() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
    username: alice
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("username")));
    }

    #[test]
    fn validate_rejects_bearer_challenge_with_username() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: bearer_challenge
    username: alice
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("username")));
    }

    #[test]
    fn validate_rejects_blank_repository() {
        let body = "
  repository: ''
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("repository")));
    }

    #[test]
    fn validate_rejects_unschemed_upstream_url() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: example.com
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs
            .iter()
            .any(|e| e.to_string().contains("http:// or https://")));
    }

    // -- `insecureUpstreamUrl` opt-in ----------------------------------------
    // The `insecureUpstreamUrl` opt-in is the operator surface for the
    // value-object scheme invariant. Without it, http:// is rejected at
    // apply time; with it, http:// is accepted and a downstream WARN +
    // metric fires on every fetch (covered by the proxy-adapter tests).

    #[test]
    fn validate_rejects_http_upstream_without_insecure_opt_in() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: http://internal-mirror.example.com
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(
            errs.iter()
                .any(|e| e.to_string().contains("insecureUpstreamUrl")),
            "expected an error mentioning the insecureUpstreamUrl opt-in; got {errs:?}"
        );
    }

    #[test]
    fn parse_and_validate_accept_http_upstream_with_insecure_opt_in() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: http://internal-mirror.example.com
  auth:
    type: anonymous
  insecureUpstreamUrl: true
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        assert!(env.spec.insecure_upstream_url);
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "http:// upstream with insecureUpstreamUrl: true must validate clean"
        );
    }

    #[test]
    fn insecure_upstream_url_defaults_to_false_when_field_omitted() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        assert!(!env.spec.insecure_upstream_url);
    }

    // -- `trustUpstreamPublishTime` opt-in --------------------------------
    // The `trustUpstreamPublishTime` opt-in is the gitops surface for
    // the per-upstream publish-time-anchor opt-in flag. It mirrors the
    // `insecureUpstreamUrl` shape (camelCase, default `false`,
    // skip-serialize when default so the canonical-spec digest does
    // not flip for unaffected envelopes). The validator does NOT need
    // a dedicated check — a plain bool with no cross-field rules.

    #[test]
    fn trust_upstream_publish_time_defaults_to_false_when_field_omitted() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        assert!(
            !env.spec.trust_upstream_publish_time,
            "missing field must default to false"
        );
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "omitting the field must validate clean"
        );
    }

    #[test]
    fn trust_upstream_publish_time_parses_and_validates_when_set() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  trustUpstreamPublishTime: true
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        assert!(env.spec.trust_upstream_publish_time);
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "trustUpstreamPublishTime: true must validate clean (plain bool, no cross-field rules)"
        );
    }

    #[test]
    fn trust_upstream_publish_time_skip_serialize_when_default() {
        // Mirrors the `insecureUpstreamUrl` digest-stability invariant:
        // round-tripping a default-`false` envelope must not emit the
        // field so existing operator YAML keeps producing the same
        // canonicalised-spec digest.
        let spec = UpstreamMappingSpec {
            repository: "r".into(),
            path_prefix: "x/".into(),
            upstream_url: "https://x.example.com".into(),
            upstream_name_prefix: None,
            auth: UpstreamAuthSpec {
                r#type: "anonymous".into(),
                username: None,
            },
            secret_ref: None,
            insecure_upstream_url: false,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
        };
        let yaml_out = serde_saphyr::to_string(&spec).expect("default spec must serialise to YAML");
        assert!(
            !yaml_out.contains("trustUpstreamPublishTime"),
            "default `false` must skip-serialize; got:\n{yaml_out}"
        );

        // And the `true` variant DOES round-trip through the serialiser.
        let spec_true = UpstreamMappingSpec {
            trust_upstream_publish_time: true,
            ..spec
        };
        let yaml_out_true =
            serde_saphyr::to_string(&spec_true).expect("opted-in spec must serialise to YAML");
        assert!(
            yaml_out_true.contains("trustUpstreamPublishTime"),
            "opt-in `true` must serialise; got:\n{yaml_out_true}"
        );
    }

    #[test]
    fn validate_rejects_blank_upstream_url() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: ''
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("upstreamUrl")));
    }

    #[test]
    fn validate_rejects_whitespace_only_path_prefix() {
        let body = "
  repository: r
  pathPrefix: '   '
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(errs.iter().any(|e| e.to_string().contains("pathPrefix")));
    }

    #[test]
    fn parse_rejects_unknown_field() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  bogus: 1
";
        let err = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap_err();
        assert!(matches!(err, ParseError::Yaml(_)));
        assert!(err.to_string().contains("bogus"));
    }

    #[test]
    fn parse_rejects_empty_metadata_name() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
";
        let yaml_doc = format!(
            "apiVersion: project-hort.de/v1\nkind: UpstreamMapping\nmetadata:\n  name: ''\nspec:{body}"
        );
        let err = parse_upstream_mapping(&p(), yaml_doc.as_bytes()).unwrap_err();
        assert!(matches!(err, ParseError::EmptyMetadataName));
    }

    #[test]
    fn parse_rejects_invalid_secret_ref_location() {
        // `source: file` with a non-absolute path must fail at parse
        // time (same secret-ref rule applied to repositories).
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: basic
    username: alice
  secretRef:
    source: file
    location: relative/path
";
        let err = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap_err();
        assert!(matches!(err, ParseError::SecretRefLocationInvalid { .. }));
    }

    // -- `upstreamNamePrefix` ------------------------------------------
    //
    // Optional outbound OCI path-prefix injection. The field is
    // OCI-effective only; cross-format rejection (a repository whose
    // format no fetch splices the prefix into) is the apply-time linter
    // `desired::validate_upstream_name_prefix_requires_consumer`, because
    // it needs the parent repository's `format` and the proxy adapter's
    // declaration in scope.

    #[test]
    fn parse_round_trips_upstream_name_prefix_some() {
        let body = "
  repository: oci-mirror-e2e
  pathPrefix: ''
  upstreamUrl: https://zot.example.com
  upstreamNamePrefix: docker.io
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("zot", body).as_bytes()).unwrap();
        assert_eq!(env.spec.upstream_name_prefix.as_deref(), Some("docker.io"));
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "valid prefix must pass per-spec validation"
        );
    }

    #[test]
    fn parse_round_trips_upstream_name_prefix_absent_defaults_to_none() {
        let body = "
  repository: oci-mirror-e2e
  pathPrefix: ''
  upstreamUrl: https://registry-1.docker.io
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("dh", body).as_bytes()).unwrap();
        assert!(env.spec.upstream_name_prefix.is_none());
    }

    #[test]
    fn validate_rejects_upstream_name_prefix_with_path_traversal() {
        let body = "
  repository: r
  pathPrefix: ''
  upstreamUrl: https://zot.example.com
  upstreamNamePrefix: foo/../bar
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(
            errs.iter()
                .any(|e| e.to_string().contains("upstreamNamePrefix")),
            "expected an error naming upstreamNamePrefix; got {errs:?}"
        );
    }

    #[test]
    fn validate_rejects_upstream_name_prefix_with_leading_slash() {
        let body = "
  repository: r
  pathPrefix: ''
  upstreamUrl: https://zot.example.com
  upstreamNamePrefix: /foo
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(
            errs.iter()
                .any(|e| e.to_string().contains("upstreamNamePrefix")),
            "expected an error naming upstreamNamePrefix; got {errs:?}"
        );
    }

    #[test]
    fn validate_rejects_empty_upstream_name_prefix_string() {
        // YAML `upstreamNamePrefix: ''` deserialises to `Some("")` —
        // the validator rejects it the same way the domain constructor
        // does (operators use field-absent / None, not empty string).
        let body = "
  repository: r
  pathPrefix: ''
  upstreamUrl: https://zot.example.com
  upstreamNamePrefix: ''
  auth:
    type: anonymous
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(
            errs.iter()
                .any(|e| e.to_string().contains("upstreamNamePrefix")),
            "expected an error naming upstreamNamePrefix; got {errs:?}"
        );
    }

    #[test]
    fn parse_rejects_wrong_kind_envelope() {
        // The dispatch in DesiredState::parse_files routes by kind, but
        // a single-file caller handing the wrong envelope here must
        // surface a typed error rather than silently coercing.
        let yaml_doc = "apiVersion: project-hort.de/v1
kind: GroupMapping
metadata:
  name: u
spec:
  group: g
  role: r
";
        let err = parse_upstream_mapping(&p(), yaml_doc.as_bytes()).unwrap_err();
        // Wrong kind fails at deserialize because the spec shape doesn't
        // fit. The exact variant is not pinned; what matters is rejection.
        assert!(matches!(err, ParseError::Yaml(_)));
    }

    // -- TLS material (mirror of `RepositoryUpstreamMapping::new`) ------
    //
    // The three invariants the domain constructor enforces, mirrored at
    // per-spec validation so the verdict is reachable before the apply's
    // first write. The accept cases are as load-bearing as the rejects: a
    // mirror that rejected more than the constructor would refuse
    // configurations the apply would have taken.

    /// Half an mTLS pair (cert without key) is rejected.
    #[test]
    fn validate_rejects_mtls_cert_without_key() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  mtlsCertRef:
    source: env_var
    location: CLIENT_CERT
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(
            errs.iter()
                .any(|e| e.to_string().contains("mtlsCertRef and spec.mtlsKeyRef")),
            "got: {errs:?}"
        );
    }

    /// The other half of the pair (key without cert) is rejected too.
    #[test]
    fn validate_rejects_mtls_key_without_cert() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  mtlsKeyRef:
    source: env_var
    location: CLIENT_KEY
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert!(
            errs.iter()
                .any(|e| e.to_string().contains("mtlsCertRef and spec.mtlsKeyRef")),
            "got: {errs:?}"
        );
    }

    /// The complete pair on an https upstream validates clean.
    #[test]
    fn validate_accepts_complete_mtls_pair_on_https() {
        let body = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  mtlsCertRef:
    source: env_var
    location: CLIENT_CERT
  mtlsKeyRef:
    source: env_var
    location: CLIENT_KEY
";
        let env = parse_upstream_mapping(&p(), yaml("u", body).as_bytes()).unwrap();
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "a complete mTLS pair on https is exactly what the field is for"
        );
    }

    /// Every TLS field is rejected on an opted-in plaintext upstream —
    /// one case per field, because "any TLS field" is the rule and a
    /// single-field test would not pin the others.
    #[test]
    fn validate_rejects_every_tls_field_on_plaintext_upstream() {
        let pin = "a".repeat(64);
        let tls_blocks = [
            "  mtlsCertRef:\n    source: env_var\n    location: CLIENT_CERT\n  \
             mtlsKeyRef:\n    source: env_var\n    location: CLIENT_KEY\n"
                .to_string(),
            "  caBundleRef:\n    source: env_var\n    location: CA_PEM\n".to_string(),
            format!("  pinnedCertSha256: {pin}\n"),
        ];
        for tls in tls_blocks {
            let body = format!(
                "
  repository: r
  pathPrefix: x/
  upstreamUrl: http://x.example.com
  insecureUpstreamUrl: true
  auth:
    type: anonymous
{tls}"
            );
            let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
            let errs = validate_upstream_mapping(&env);
            assert!(
                errs.iter().any(|e| e.to_string().contains("require https")),
                "TLS material on a plaintext upstream must be rejected; block:\n{tls}\ngot: {errs:?}"
            );
        }
    }

    /// `tls_material_fields` names each TLS field the YAML set, by the key
    /// the operator wrote — the names a refusal quotes back — and nothing
    /// for a mapping that declares none.
    #[test]
    fn tls_material_fields_names_each_field_by_its_yaml_key() {
        let cases: [(&str, &[&str]); 5] = [
            ("", &[]),
            (
                "  mtlsCertRef:\n    source: env_var\n    location: CLIENT_CERT\n",
                &["mtlsCertRef"],
            ),
            (
                "  mtlsKeyRef:\n    source: env_var\n    location: CLIENT_KEY\n",
                &["mtlsKeyRef"],
            ),
            (
                "  caBundleRef:\n    source: env_var\n    location: CA_PEM\n",
                &["caBundleRef"],
            ),
            (
                "  pinnedCertSha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  \
                 caBundleRef:\n    source: env_var\n    location: CA_PEM\n",
                &["caBundleRef", "pinnedCertSha256"],
            ),
        ];
        for (tls, expected) in cases {
            let body = format!(
                "
  repository: r
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
{tls}"
            );
            let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
            assert_eq!(env.spec.tls_material_fields(), expected, "block:\n{tls}");
        }
    }

    /// A CA bundle alone, and a pin alone, are both legitimate on an
    /// https upstream: neither needs mTLS.
    #[test]
    fn validate_accepts_ca_bundle_alone_and_pin_alone_on_https() {
        let body_ca = "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  caBundleRef:
    source: env_var
    location: CA_PEM
";
        let env = parse_upstream_mapping(&p(), yaml("u", body_ca).as_bytes()).unwrap();
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "a private CA without a client cert is the common operator shape"
        );

        let pin = "0123456789abcdef".repeat(4);
        let body_pin = format!(
            "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  pinnedCertSha256: {pin}
"
        );
        let env = parse_upstream_mapping(&p(), yaml("u", &body_pin).as_bytes()).unwrap();
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "pinning without mTLS is defence-in-depth on CA trust, not an error"
        );
    }

    /// A pin that is not exactly 64 lowercase hex characters is rejected:
    /// too short, too long, uppercase, and a non-hex character.
    #[test]
    fn validate_rejects_malformed_pin() {
        let cases = [
            "deadbeef",
            &"a".repeat(65),
            &"A".repeat(64),
            &format!("{}z", "a".repeat(63)),
        ];
        for pin in cases {
            let body = format!(
                "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  pinnedCertSha256: {pin}
"
            );
            let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
            let errs = validate_upstream_mapping(&env);
            assert!(
                errs.iter()
                    .any(|e| e.to_string().contains("pinnedCertSha256")),
                "pin `{pin}` must be rejected; got: {errs:?}"
            );
        }
    }

    /// The full https combination — mTLS pair + custom CA + pin — is the
    /// documented maximal shape and must validate clean.
    #[test]
    fn validate_accepts_full_https_tls_combination() {
        let pin = "0123456789abcdef".repeat(4);
        let body = format!(
            "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous
  mtlsCertRef:
    source: env_var
    location: CLIENT_CERT
  mtlsKeyRef:
    source: env_var
    location: CLIENT_KEY
  caBundleRef:
    source: env_var
    location: CA_PEM
  pinnedCertSha256: {pin}
"
        );
        let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "the maximal https TLS combination must stay accepted"
        );
    }

    // -- `allowedRealmHosts` -------------------------------------------
    //
    // The hosts that may be named as the `WWW-Authenticate` realm of a
    // credentialed bearer-challenge exchange. Rejected on an auth type
    // that has no realm (ADR 0015 — the consumer cannot exist there),
    // accepted without a `secretRef` (the consumer comes into being the
    // moment one is added), and entry-by-entry a bare hostname.

    fn realm_hosts_yaml(auth_type: &str, hosts: &[&str], secret: bool) -> String {
        let list = if hosts.is_empty() {
            String::new()
        } else {
            let entries: String = hosts
                .iter()
                .map(|h| format!("\n    - \"{h}\""))
                .collect::<Vec<_>>()
                .join("");
            format!("\n  allowedRealmHosts:{entries}")
        };
        let secret_ref = if secret {
            "\n  secretRef:\n    source: env_var\n    location: UPSTREAM_PAT"
        } else {
            ""
        };
        format!(
            "
  repository: r
  pathPrefix: x/
  upstreamUrl: https://x.example.com
  auth:
    type: {auth_type}{secret_ref}{list}
"
        )
    }

    #[test]
    fn validate_accepts_realm_hosts_on_a_credentialed_bearer_challenge_mapping() {
        let body = realm_hosts_yaml("bearer_challenge", &["auth.docker.io"], true);
        let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes())
            .expect("the envelope must parse");
        assert_eq!(
            env.spec.allowed_realm_hosts,
            vec!["auth.docker.io".to_string()]
        );
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "the canonical authenticated-Docker-Hub shape must validate clean"
        );
    }

    #[test]
    fn validate_accepts_realm_hosts_without_a_secret_ref() {
        // Deliberately accepted: the field's consumer is the
        // credentialed exchange, which exists the moment a secret is
        // added to this same mapping. Rejecting it here would force the
        // operator to land the credential and the allowance in two
        // applies, the first of which fails closed at fetch time.
        let body = realm_hosts_yaml("bearer_challenge", &["auth.docker.io"], false);
        let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
        assert!(env.spec.secret_ref.is_none(), "the point of this test");
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "an allowance may be declared before the credential it \
             guards; got {:?}",
            validate_upstream_mapping(&env)
        );
    }

    #[test]
    fn validate_rejects_realm_hosts_on_an_auth_type_with_no_realm() {
        for (auth, secret) in [("anonymous", false), ("basic", true)] {
            let mut body = realm_hosts_yaml(auth, &["auth.docker.io"], secret);
            if auth == "basic" {
                body = body.replace("    type: basic", "    type: basic\n    username: alice");
            }
            let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
            let errs = validate_upstream_mapping(&env);
            assert!(
                errs.iter()
                    .any(|e| e.to_string().contains("allowedRealmHosts")
                        && e.to_string().contains("bearer_challenge")),
                "`{auth}` has no realm, so the field has no reachable \
                 consumer and must be rejected rather than ignored; got \
                 {errs:?}"
            );
        }
    }

    #[test]
    fn validate_rejects_a_scheme_a_port_a_path_or_an_empty_realm_host() {
        for bad in [
            "https://auth.docker.io",
            "auth.docker.io:443",
            "auth.docker.io/token",
            "",
        ] {
            let body = realm_hosts_yaml("bearer_challenge", &[bad], true);
            let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
            let errs = validate_upstream_mapping(&env);
            let joined = errs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" | ");
            assert!(
                joined.contains("allowedRealmHosts"),
                "`{bad}` must be rejected and the message must name the \
                 field; got {joined}"
            );
            assert!(
                joined.contains("bare hostnames")
                    && joined.contains("no scheme")
                    && joined.contains("no port")
                    && joined.contains("no path")
                    && joined.contains("auth.docker.io"),
                "the message must show the accepted form, so the \
                 rejection is the remedy; got {joined}"
            );
        }
    }

    #[test]
    fn validate_collects_every_bad_realm_host_rather_than_first_wins() {
        let body = realm_hosts_yaml(
            "bearer_challenge",
            &["https://a.example", "b.example:443", "good.example"],
            true,
        );
        let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
        let errs = validate_upstream_mapping(&env);
        assert_eq!(
            errs.iter()
                .filter(|e| e.to_string().contains("allowedRealmHosts"))
                .count(),
            2,
            "collect-all, like the rest of this validator; got {errs:?}"
        );
    }

    #[test]
    fn realm_hosts_skip_serialize_when_empty() {
        // Digest stability: an operator's existing YAML must keep
        // producing the same canonicalised-spec digest, so the empty
        // default must not appear on the wire. Same invariant as
        // `insecureUpstreamUrl` / `trustUpstreamPublishTime`.
        let body = realm_hosts_yaml("bearer_challenge", &[], false);
        let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
        assert!(env.spec.allowed_realm_hosts.is_empty());
        let out = serde_saphyr::to_string(&env.spec).expect("spec serialises");
        assert!(
            !out.contains("allowedRealmHosts"),
            "the empty default must skip-serialize; got:\n{out}"
        );

        // …and a non-empty list does round-trip.
        let body = realm_hosts_yaml("bearer_challenge", &["auth.docker.io"], false);
        let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
        let out = serde_saphyr::to_string(&env.spec).expect("spec serialises");
        assert!(out.contains("allowedRealmHosts"), "got:\n{out}");
        assert!(out.contains("auth.docker.io"), "got:\n{out}");
    }

    /// The gitops validator and the value-object constructor reach the
    /// same verdict on every case, because they call the same function.
    /// The sibling mirrors on this type are hand-maintained copies held
    /// together by a corpus; this asserts the stronger property that
    /// there is only one rule to agree with.
    #[test]
    fn the_validator_and_the_constructor_share_one_realm_host_rule() {
        for host in [
            "auth.docker.io",
            "https://auth.docker.io",
            "auth.docker.io:443",
            "auth.docker.io/token",
            "",
            "a..b",
        ] {
            let body = realm_hosts_yaml("bearer_challenge", &[host], true);
            let env = parse_upstream_mapping(&p(), yaml("u", &body).as_bytes()).unwrap();
            let validator_rejects = validate_upstream_mapping(&env)
                .iter()
                .any(|e| e.to_string().contains("allowedRealmHosts"));
            let domain_rejects = allowed_realm_host_reason(host).is_some();
            assert_eq!(
                validator_rejects, domain_rejects,
                "the two must agree on `{host}`"
            );
        }
    }

    // -- `notFoundCacheSeconds` ----------------------------------------
    //
    // The per-upstream negative-cache TTL for a `404`. Omitted is the
    // default and means the deployment-wide
    // `HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS`; a present value must be a
    // positive number of seconds the `integer` column can hold. The
    // rule is the domain's `not_found_cache_seconds_reason`, called
    // rather than restated.

    fn not_found_ttl_yaml(value: Option<&str>) -> String {
        let field = match value {
            None => String::new(),
            Some(v) => format!("\n  notFoundCacheSeconds: {v}"),
        };
        format!(
            "
  repository: r
  upstreamUrl: https://x.example.com
  auth:
    type: anonymous{field}
"
        )
    }

    #[test]
    fn not_found_cache_seconds_defaults_to_none_and_skips_serialisation() {
        let env = parse_upstream_mapping(&p(), yaml("u", &not_found_ttl_yaml(None)).as_bytes())
            .expect("the envelope must parse without the field");
        assert_eq!(
            env.spec.not_found_cache_seconds, None,
            "omitted means the deployment default"
        );
        assert!(
            validate_upstream_mapping(&env).is_empty(),
            "a mapping without the field must validate clean"
        );
        let out = serde_saphyr::to_string(&env.spec).expect("spec serialises");
        assert!(
            !out.contains("notFoundCacheSeconds"),
            "the absent default must skip-serialize so an existing \
             mapping's canonicalised digest does not flip; got:\n{out}"
        );
    }

    #[test]
    fn validate_accepts_a_positive_not_found_cache_seconds() {
        for v in ["1", "30", "3600", "86400", "2147483647"] {
            let env =
                parse_upstream_mapping(&p(), yaml("u", &not_found_ttl_yaml(Some(v))).as_bytes())
                    .unwrap_or_else(|e| panic!("`{v}` must parse, got {e:?}"));
            assert_eq!(
                env.spec.not_found_cache_seconds,
                Some(v.parse::<u32>().unwrap())
            );
            assert!(
                validate_upstream_mapping(&env).is_empty(),
                "`{v}` must validate clean"
            );
            let out = serde_saphyr::to_string(&env.spec).expect("spec serialises");
            assert!(out.contains("notFoundCacheSeconds"), "got:\n{out}");
        }
    }

    /// The rejection the field exists to make. An accepted zero would be
    /// *enforced* — and what the operator would get is a re-fetch on
    /// every retry inside the window, not the "no negative caching" they
    /// asked for.
    #[test]
    fn validate_rejects_a_zero_not_found_cache_seconds() {
        let env =
            parse_upstream_mapping(&p(), yaml("u", &not_found_ttl_yaml(Some("0"))).as_bytes())
                .expect("zero parses — the rejection is a validation verdict, not a parse error");
        let errors = validate_upstream_mapping(&env);
        let joined = errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" | ");
        assert_eq!(
            errors.len(),
            1,
            "exactly one rejection, naming the field; got: {joined}"
        );
        assert!(
            joined.contains("spec.notFoundCacheSeconds") && joined.contains("positive"),
            "the message must name the field and the rule; got: {joined}"
        );
        assert!(
            joined.contains("coalescing"),
            "the message must say why zero is refused; got: {joined}"
        );
    }

    #[test]
    fn validate_rejects_a_not_found_cache_seconds_the_column_cannot_hold() {
        let env = parse_upstream_mapping(
            &p(),
            yaml("u", &not_found_ttl_yaml(Some("2147483648"))).as_bytes(),
        )
        .expect("the value is within u32, so it parses");
        let joined = validate_upstream_mapping(&env)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            joined.contains("spec.notFoundCacheSeconds") && joined.contains("integer"),
            "got: {joined}"
        );
    }

    /// Same property as the realm-host rule beside it: there is one
    /// rule, so the validator and the value-object constructor cannot
    /// disagree. Asserted over the boundary values rather than taken on
    /// trust from the shared call.
    #[test]
    fn the_validator_and_the_constructor_share_one_not_found_ttl_rule() {
        for v in ["0", "1", "30", "2147483647", "2147483648", "4294967295"] {
            let env =
                parse_upstream_mapping(&p(), yaml("u", &not_found_ttl_yaml(Some(v))).as_bytes())
                    .unwrap_or_else(|e| panic!("`{v}` must parse, got {e:?}"));
            let validator_rejects = validate_upstream_mapping(&env)
                .iter()
                .any(|e| e.to_string().contains("notFoundCacheSeconds"));
            let domain_rejects = not_found_cache_seconds_reason(v.parse().unwrap()).is_some();
            assert_eq!(
                validator_rejects, domain_rejects,
                "the two must agree on `{v}`"
            );
        }
    }
}
