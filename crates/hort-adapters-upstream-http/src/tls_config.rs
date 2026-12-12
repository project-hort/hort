//! Outbound TLS configuration (ADR 0010).
//!
//! Wires four `RepositoryUpstreamMapping` fields through `reqwest`'s
//! TLS path:
//!
//! - `ca_bundle_ref` — PEM-encoded extra trust anchors loaded into the
//!   `rustls::RootCertStore` *in addition to* the system CA bundle. The
//!   handshake fails as `UpstreamErrorKind::CaUnknown` when the upstream
//!   chain does not chain to any trusted anchor.
//! - `mtls_cert_ref` + `mtls_key_ref` — paired PEM-encoded client cert
//!   chain + private key. Both must be set together (the value-object
//!   constructor enforces this in lockstep with the schema CHECK). A
//!   server demanding a client cert from a mapping without these
//!   surfaces as `UpstreamErrorKind::Unauthorized` (mTLS-required-but-
//!   missing is classified as a 401-shape, not a TLS-shape).
//! - `pinned_cert_sha256` — operator-pinned SHA-256 thumbprint of the
//!   leaf certificate's DER bytes. Adds a [`PinningVerifier`] that
//!   delegates to a [`rustls::client::WebPkiServerVerifier`] for chain
//!   trust + name validation; mismatch surfaces as
//!   `UpstreamErrorKind::PinMismatch`.
//!
//! ## Pinning operates *above* WebPKI
//!
//! The `PinningVerifier` does not skip name validation or chain-trust
//! checking. The leaf cert must still be a valid X.509 (so an arbitrary
//! self-signed cert without proper subject alt names fails name
//! validation as today; pinning is *additive* defence). A pin without
//! chain trust would be a TOFU model, which is explicitly not required.
//!
//! ## Cache lifetime
//!
//! Per-mapping `reqwest::Client` instances are cached in
//! [`super::HttpUpstreamProxy`] keyed by `mapping.id`. The cache is
//! never invalidated within a process lifetime: secret rotation
//! requires a redeploy / rolling restart. Operators rotate by bumping
//! the mapping's `secret_ref` (which produces a new `(source,
//! location)` cache-key in `SecretPort`'s discipline) AND by triggering
//! a server restart so this client cache forgets the old config. This
//! trade-off is documented inline at the cache definition site.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ConfigBuilder, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    SignatureScheme, SupportedProtocolVersion, WantsVerifier,
};

/// Explicit TLS version pin for the outbound rustls client configuration.
///
/// Passed to `with_protocol_versions` in place of
/// `with_safe_default_protocol_versions()`, which folds in
/// `versions::DEFAULT_VERSIONS` from rustls — currently TLS 1.3 +
/// TLS 1.2, but a future rustls release could broaden that set without
/// our involvement. The explicit pin is BSI TR-02102-2 §3 Recommendation
/// 1: only TLS 1.3 (preferred) and TLS 1.2 (still required for
/// enterprise registries that have not retired 1.2). TLS 1.0 / 1.1 / SSL
/// are categorically forbidden — neither rustls nor any policy here
/// would permit them, but the pin makes the constraint load-bearing
/// rather than incidental.
///
/// Ordering: TLS 1.3 first so the pin reads as "prefer 1.3, accept 1.2".
/// rustls itself negotiates highest-mutually-supported, so the array
/// order is documentation; but a reader of this list sees the policy
/// without cross-referencing the spec.
pub(crate) const OUTBOUND_TLS_PROTOCOL_VERSIONS: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];
use sha2::{Digest, Sha256};

use hort_app::metrics::UpstreamErrorKind;
use hort_config::ExtraTrustAnchors;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping;
use hort_domain::ports::secret_port::{SecretPort, SecretValue};

/// Sentinel emitted in the [`rustls::Error::General`] message when the
/// pinning verifier rejects a leaf cert. Parsed by
/// [`super::classify_tls_handshake_error`] to map back to
/// `UpstreamErrorKind::PinMismatch`.
pub(crate) const PIN_MISMATCH_SENTINEL: &str = "hort: pin mismatch";

/// Resolved bundle of TLS material for one mapping. Constructed by
/// [`resolve_tls_material`] from the mapping's `*_ref` fields and
/// consumed by [`build_rustls_client_config`].
///
/// `pin_sha256_lower_hex` is preserved as-is from the mapping (the
/// value-object constructor enforces its 64-char lowercase-hex shape);
/// the pinning verifier converts to raw bytes lazily.
pub(crate) struct ResolvedTlsMaterial {
    /// Extra root certificates (DER) from the operator-supplied PEM CA
    /// bundle. Empty when `ca_bundle_ref` was unset.
    pub ca_certs_der: Vec<CertificateDer<'static>>,
    /// Concatenated PEM bytes of the client cert chain + private key.
    /// `Some(_)` only when both `mtls_cert_ref` and `mtls_key_ref` are
    /// set; the mapping value-object enforces the pairing invariant.
    /// Wrapped in `SecretValue` so `Drop` zeroizes the buffer.
    pub mtls_cert_chain_der: Vec<CertificateDer<'static>>,
    pub mtls_key_der: Option<PrivateKeyDer<'static>>,
    /// 64-character lowercase-hex SHA-256 of the upstream's pinned leaf
    /// certificate (DER bytes), or `None` when pinning is not configured.
    pub pin_sha256_lower_hex: Option<String>,
}

impl ResolvedTlsMaterial {
    /// True iff at least one of the four mapping TLS fields produced
    /// material. When false the caller skips the per-mapping client
    /// build entirely and reuses the proxy's default client.
    pub(crate) fn any_present(&self) -> bool {
        !self.ca_certs_der.is_empty()
            || !self.mtls_cert_chain_der.is_empty()
            || self.mtls_key_der.is_some()
            || self.pin_sha256_lower_hex.is_some()
    }
}

/// Resolve every `*_ref` on the mapping via the supplied [`SecretPort`].
/// Per-mapping resolution happens at most once (cached client lives for
/// the process lifetime). On any resolution failure we map to a
/// classified [`DomainError`] so the caller can fire the matching
/// `hort_upstream_tls_handshake_total{result=network_error}` and bubble
/// the error up.
pub(crate) async fn resolve_tls_material(
    mapping: &RepositoryUpstreamMapping,
    secret_port: &dyn SecretPort,
) -> DomainResult<ResolvedTlsMaterial> {
    let ca_certs_der = match mapping.ca_bundle_ref.as_ref() {
        None => Vec::new(),
        Some(ca_ref) => {
            let value: SecretValue = secret_port.resolve(ca_ref).await.map_err(|e| {
                tls_classified_error(
                    UpstreamErrorKind::NetworkError,
                    &format!("ca_bundle_ref resolve failed: {e}"),
                )
            })?;
            parse_ca_pem(value.as_bytes())?
        }
    };

    // mTLS: paired by the value-object constructor; treat (Some, Some)
    // as the only "present" case. (None, None) is the no-mTLS case;
    // any other combination is rejected at construction so a defensive
    // refusal here is belt-and-braces, not a behavioural difference.
    let (mtls_cert_chain_der, mtls_key_der) = match (
        mapping.mtls_cert_ref.as_ref(),
        mapping.mtls_key_ref.as_ref(),
    ) {
        (None, None) => (Vec::new(), None),
        (Some(cert_ref), Some(key_ref)) => {
            let cert_value: SecretValue = secret_port.resolve(cert_ref).await.map_err(|e| {
                tls_classified_error(
                    UpstreamErrorKind::NetworkError,
                    &format!("mtls_cert_ref resolve failed: {e}"),
                )
            })?;
            let key_value: SecretValue = secret_port.resolve(key_ref).await.map_err(|e| {
                tls_classified_error(
                    UpstreamErrorKind::NetworkError,
                    &format!("mtls_key_ref resolve failed: {e}"),
                )
            })?;
            let chain = parse_cert_pem(cert_value.as_bytes())?;
            let key = parse_private_key_pem(key_value.as_bytes())?;
            (chain, Some(key))
        }
        _ => {
            // Unreachable in practice — value-object constructor
            // enforces the pair. Fail closed if we ever see it.
            return Err(tls_classified_error(
                UpstreamErrorKind::NetworkError,
                "mapping carries mtls_cert_ref XOR mtls_key_ref; \
                     value-object invariant violated",
            ));
        }
    };

    Ok(ResolvedTlsMaterial {
        ca_certs_der,
        mtls_cert_chain_der,
        mtls_key_der,
        pin_sha256_lower_hex: mapping.pinned_cert_sha256.clone(),
    })
}

/// Parse a PEM-encoded CA bundle into a list of DER certificates.
/// Empty PEM is a configuration error (the operator pointed at a CA
/// bundle that contained zero certs); refuse rather than silently
/// degrade to "system CA only".
///
/// Uses [`rustls_pki_types::pem::PemObject::pem_slice_iter`] — the
/// successor API after `rustls-pemfile` was deprecated
/// (RUSTSEC-2025-... — the maintainers' migration note recommends
/// the `PemObject` trait).
fn parse_ca_pem(pem_bytes: &[u8]) -> DomainResult<Vec<CertificateDer<'static>>> {
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for entry in CertificateDer::pem_slice_iter(pem_bytes) {
        let der = entry.map_err(|e| {
            tls_classified_error(
                UpstreamErrorKind::NetworkError,
                &format!("ca_bundle_ref PEM parse failed: {e}"),
            )
        })?;
        certs.push(der);
    }
    if certs.is_empty() {
        return Err(tls_classified_error(
            UpstreamErrorKind::NetworkError,
            "ca_bundle_ref resolved to zero certificates",
        ));
    }
    Ok(certs)
}

/// Parse a PEM-encoded cert chain (mTLS client cert).
fn parse_cert_pem(pem_bytes: &[u8]) -> DomainResult<Vec<CertificateDer<'static>>> {
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for entry in CertificateDer::pem_slice_iter(pem_bytes) {
        let der = entry.map_err(|e| {
            tls_classified_error(
                UpstreamErrorKind::NetworkError,
                &format!("mtls_cert_ref PEM parse failed: {e}"),
            )
        })?;
        certs.push(der);
    }
    if certs.is_empty() {
        return Err(tls_classified_error(
            UpstreamErrorKind::NetworkError,
            "mtls_cert_ref resolved to zero certificates",
        ));
    }
    Ok(certs)
}

/// Parse a PEM-encoded private key. Accepts PKCS#8, PKCS#1, and SEC1 —
/// [`PrivateKeyDer::from_pem_slice`] returns the first matching section.
fn parse_private_key_pem(pem_bytes: &[u8]) -> DomainResult<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem_bytes).map_err(|e| {
        tls_classified_error(
            UpstreamErrorKind::NetworkError,
            &format!("mtls_key_ref PEM parse failed: {e}"),
        )
    })
}

/// Build a `rustls::ClientConfig` carrying:
///
/// 1. The OS native root CA store (via `rustls_native_certs::load_native_certs()`)
///    plus any process-wide extra CA anchors (ADR 0010) and any
///    per-mapping operator-supplied CA certs.
/// 2. A custom [`PinningVerifier`] when `pin_sha256_lower_hex` is set,
///    delegating to a [`WebPkiServerVerifier`] for chain + name
///    validation. Without pinning we still install the WebPKI verifier
///    explicitly so the augmented root set is honoured.
/// 3. mTLS client cert / key when both are present.
///
/// The augmented root store is: OS roots → extra CA bundle → per-mapping
/// `ca_bundle_ref`. This order means later additions are additive on top
/// of the OS set, not replacing it.
///
/// The crypto provider is aws-lc-rs, named at the call site through
/// [`outbound_crypto_provider`] for both the WebPKI verifier and the
/// config, so neither resolves the process-wide default. The function
/// also installs aws-lc-rs as that default for the consumers that do read
/// it — see [`install_default_crypto_provider`]; the config built here
/// does not depend on that install having succeeded.
pub(crate) fn build_rustls_client_config(
    material: &ResolvedTlsMaterial,
    extra_anchors: Option<&ExtraTrustAnchors>,
) -> DomainResult<ClientConfig> {
    install_default_crypto_provider();

    // Augmented root store: OS native roots + extra CA bundle + per-mapping CA.
    let mut roots = RootCertStore::empty();

    // Load OS trust store. On partial load (some certs failed to parse),
    // warn and proceed with the parseable subset. An empty result (no OS
    // trust store at all) is a hard error.
    let native_result = rustls_native_certs::load_native_certs();
    if !native_result.errors.is_empty() && native_result.certs.is_empty() {
        return Err(tls_classified_error(
            UpstreamErrorKind::NetworkError,
            &format!(
                "OS native trust store returned no certificates ({} errors)",
                native_result.errors.len()
            ),
        ));
    }
    if !native_result.errors.is_empty() {
        tracing::warn!(
            error_count = native_result.errors.len(),
            parsed_count = native_result.certs.len(),
            "partial native trust store load"
        );
    }
    if native_result.certs.is_empty() {
        return Err(tls_classified_error(
            UpstreamErrorKind::NetworkError,
            "OS native trust store is empty (no CA certificates found)",
        ));
    }
    for cert in native_result.certs {
        // Ignore individual certs that can't be parsed as trust anchors
        // (already checked by native_certs loader; second-pass is defence).
        let _ = roots.add(cert);
    }

    // Fold in process-wide extra CA bundle (ADR 0010).
    let extra_ca_count = match extra_anchors {
        None => 0,
        Some(anchors) => {
            let count = anchors.cert_count();
            for der_bytes in anchors.certs_der() {
                let cert = CertificateDer::from(der_bytes.as_slice().to_vec());
                roots.add(cert).map_err(|e| {
                    tls_classified_error(
                        UpstreamErrorKind::CaUnknown,
                        &format!("extra CA bundle entry rejected by rustls: {e}"),
                    )
                })?;
            }
            count
        }
    };

    // Per-mapping CA certs (ca_bundle_ref). Added last so per-mapping
    // certs can extend the process-wide set for a specific upstream.
    let mapping_ca_count = material.ca_certs_der.len();
    for cert in &material.ca_certs_der {
        // `add` validates the cert is a parsable trust anchor. Same
        // classification as the extra-CA-bundle path above — both are
        // operator-supplied trust anchors and a rejection is a CA-trust
        // misconfiguration, not a network condition.
        roots.add(cert.clone()).map_err(|e| {
            tls_classified_error(
                UpstreamErrorKind::CaUnknown,
                &format!("ca_bundle_ref entry rejected by rustls: {e}"),
            )
        })?;
    }

    tracing::debug!(
        extra_ca_count,
        mapping_ca_count,
        "augmented root store built"
    );

    // One provider for both halves: the verifier's signature algorithms
    // and the config's cipher suites and key-exchange groups come from
    // the same backend.
    let provider = outbound_crypto_provider();

    // WebPKI verifier — chain trust + name validation. The custom
    // `PinningVerifier` (when configured) wraps this and adds the
    // thumbprint check; without pinning we expose this verifier
    // directly so the augmented `roots` are honoured.
    let roots = Arc::new(roots);
    let webpki = WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
        .build()
        .map_err(|e| {
            tls_classified_error(
                UpstreamErrorKind::NetworkError,
                &format!("WebPKI verifier build failed: {e}"),
            )
        })?;

    let verifier: Arc<dyn ServerCertVerifier> = match &material.pin_sha256_lower_hex {
        None => webpki,
        Some(pin_hex) => Arc::new(PinningVerifier::new(webpki, pin_hex)?),
    };

    let builder = outbound_config_builder(provider)?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let config = if let Some(key_der) = material.mtls_key_der.clone_optional()? {
        builder
            .with_client_auth_cert(material.mtls_cert_chain_der.clone(), key_der)
            .map_err(|e| {
                tls_classified_error(
                    UpstreamErrorKind::NetworkError,
                    &format!("rustls client-auth cert rejected: {e}"),
                )
            })?
    } else {
        builder.with_no_client_auth()
    };

    Ok(config)
}

/// `PrivateKeyDer<'static>` is not `Clone` in rustls 0.23. The cache
/// path resolves once and reuses the resulting `Client` for the
/// process lifetime, but `with_client_auth_cert` consumes the key by
/// value. The helper trait below lets us hand out `Some(key)` exactly
/// once per cache-fill — a defensive shape that turns "key already
/// consumed" into a domain error rather than a panic.
trait CloneOptional<T> {
    fn clone_optional(&self) -> DomainResult<Option<T>>;
}

impl CloneOptional<PrivateKeyDer<'static>> for Option<PrivateKeyDer<'static>> {
    fn clone_optional(&self) -> DomainResult<Option<PrivateKeyDer<'static>>> {
        match self {
            None => Ok(None),
            Some(PrivateKeyDer::Pkcs8(pkcs8)) => Ok(Some(PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.secret_pkcs8_der().to_vec()),
            ))),
            Some(PrivateKeyDer::Pkcs1(pkcs1)) => Ok(Some(PrivateKeyDer::Pkcs1(
                rustls::pki_types::PrivatePkcs1KeyDer::from(pkcs1.secret_pkcs1_der().to_vec()),
            ))),
            Some(PrivateKeyDer::Sec1(sec1)) => Ok(Some(PrivateKeyDer::Sec1(
                rustls::pki_types::PrivateSec1KeyDer::from(sec1.secret_sec1_der().to_vec()),
            ))),
            Some(_) => Err(tls_classified_error(
                UpstreamErrorKind::NetworkError,
                "mtls_key_ref produced an unsupported PrivateKeyDer variant",
            )),
        }
    }
}

/// The crypto provider every outbound rustls object on this path is built
/// with: aws-lc-rs, the workspace's single rustls backend, named here
/// rather than resolved from the process-wide default.
///
/// The claim this makes is bounded. In this dependency graph rustls' only
/// enabled provider feature is `aws_lc_rs` (`ring` reaches the lockfile
/// through test-only `rcgen` and does not enable rustls' `ring` feature),
/// so a constructor that resolves the process default would also arrive
/// at aws-lc-rs — provided aws-lc-rs is what got installed.
/// [`install_default_crypto_provider`] discards its result, so had another
/// crate installed a different provider first, a default-resolving
/// constructor would use that one without saying so. Naming the provider
/// removes the dependence on installation order and on which crate
/// installed first; it is not a fix for a fault observable today.
fn outbound_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Start the outbound `ClientConfig` from `provider`, pinned to
/// [`OUTBOUND_TLS_PROTOCOL_VERSIONS`] — never
/// `with_safe_default_protocol_versions()`, which would hand the version
/// policy back to rustls' `DEFAULT_VERSIONS` (see the constant).
///
/// `with_protocol_versions` is fallible: rustls refuses a provider whose
/// cipher suites or key-exchange groups cannot serve the pinned versions.
/// aws-lc-rs's defaults with the TLS 1.3 + 1.2 pin never hit that, but it
/// is a local configuration incompatibility, so it is classified like this
/// file's other build failures rather than unwrapped.
fn outbound_config_builder(
    provider: Arc<CryptoProvider>,
) -> DomainResult<ConfigBuilder<ClientConfig, WantsVerifier>> {
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(OUTBOUND_TLS_PROTOCOL_VERSIONS)
        .map_err(|e| {
            tls_classified_error(
                UpstreamErrorKind::NetworkError,
                &format!("rustls provider rejected the outbound protocol versions: {e}"),
            )
        })
}

/// Install aws-lc-rs as the rustls process-default crypto provider.
///
/// Nothing built in this file needs it: [`build_rustls_client_config`]
/// names its provider through [`outbound_crypto_provider`]. Nor does any
/// consumer in this dependency graph demonstrably need it: reqwest falls
/// back to aws-lc-rs itself when no default is installed, async-nats'
/// TLS path without an extra CA bundle resolves from rustls' crate
/// features, and axum-server is a dev-dependency whose own test installs
/// a default for itself. The placement cannot serve the shared reqwest
/// client either — that one is built at construction, while this call
/// runs on the first per-mapping cache miss.
///
/// It stays because removing it is a census of every present and future
/// process-default consumer rather than a one-line deletion, and because
/// a consumer that does resolve the default should get this backend
/// rather than whichever crate installed first.
///
/// `install_default` succeeds once per process; every later call returns
/// `Err` handing back the provider it **refused** — not the one already
/// in place, which only `CryptoProvider::get_default()` shows — and that
/// result is discarded. So this guarantees that *a* default exists, not
/// that it is aws-lc-rs, which is why nothing above relies on it.
/// Concurrent first calls are resolved inside rustls (an atomic
/// `OnceLock`).
fn install_default_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Hash a leaf cert's DER bytes to a 64-char lowercase-hex SHA-256
/// thumbprint. `pub(crate)` so the test module in `lib.rs` can
/// construct the expected pin from a test server's generated cert.
/// Behind `cfg(test)` because production code does not hash certs —
/// the [`PinningVerifier`] uses raw 32-byte SHA-256 for its inner
/// memcmp.
#[cfg(test)]
pub(crate) fn sha256_lower_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Custom [`ServerCertVerifier`] that compares the upstream's leaf cert
/// thumbprint against an operator-pinned SHA-256 *before* delegating to
/// the WebPKI verifier for chain trust + name validation.
///
/// **Order of operations:**
///
/// 1. Hash `end_entity` DER bytes with SHA-256.
/// 2. Compare lowercase-hex against `expected_pin_lower_hex`. Mismatch →
///    return [`rustls::Error::General`] carrying [`PIN_MISMATCH_SENTINEL`]
///    so the outer error-chain walker can map back to
///    `UpstreamErrorKind::PinMismatch`.
/// 3. Match → delegate to the inner WebPKI verifier so name + chain
///    validation still run.
///
/// The signature-verification methods (`verify_tls12_signature`,
/// `verify_tls13_signature`, `supported_verify_schemes`) delegate
/// unconditionally — they're called *after* `verify_server_cert`
/// succeeds, so by the time they run the pin has already matched.
#[derive(Debug)]
pub(crate) struct PinningVerifier {
    inner: Arc<WebPkiServerVerifier>,
    /// 32-byte raw SHA-256 thumbprint. Stored as bytes, not hex, so
    /// each handshake performs one fixed-time-ish memcmp instead of a
    /// per-byte hex parse.
    expected_pin_bytes: [u8; 32],
}

impl PinningVerifier {
    /// Construct a [`PinningVerifier`]. `expected_pin_lower_hex` must
    /// be a 64-character lowercase-hex SHA-256 (the value-object
    /// constructor on the mapping enforces this; we re-check defensively).
    pub(crate) fn new(
        inner: Arc<WebPkiServerVerifier>,
        expected_pin_lower_hex: &str,
    ) -> DomainResult<Self> {
        if expected_pin_lower_hex.len() != 64
            || !expected_pin_lower_hex
                .chars()
                .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
        {
            return Err(tls_classified_error(
                UpstreamErrorKind::NetworkError,
                "pinned_cert_sha256 must be 64 lowercase hex chars",
            ));
        }
        let mut bytes = [0u8; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            let hex_pair = &expected_pin_lower_hex[i * 2..i * 2 + 2];
            *byte = u8::from_str_radix(hex_pair, 16).map_err(|e| {
                tls_classified_error(
                    UpstreamErrorKind::NetworkError,
                    &format!("pinned_cert_sha256 hex decode failed: {e}"),
                )
            })?;
        }
        Ok(Self {
            inner,
            expected_pin_bytes: bytes,
        })
    }
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // 1. Pin check — fast path before any X.509 parsing.
        let mut hasher = Sha256::new();
        hasher.update(end_entity.as_ref());
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != self.expected_pin_bytes {
            // Sentinel string parsed by `super::classify_tls_handshake_error`.
            return Err(RustlsError::General(PIN_MISMATCH_SENTINEL.to_string()));
        }

        // 2. Delegate to WebPKI for chain + name validation. Pinning is
        //    additive defence; we do NOT skip these checks.
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Build a [`DomainError::Invariant`] with the `upstream:<kind>:<detail>`
/// sentinel format `super::classify_error` parses. Mirrors the helper in
/// `lib.rs`; duplicated here so this module stays self-contained.
fn tls_classified_error(kind: UpstreamErrorKind, detail: &str) -> DomainError {
    DomainError::Invariant(format!("upstream:{}:{}", kind.as_str(), detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_lower_hex_round_trips_known_vector() {
        // Empty-input vector from RFC 6234 / NIST CSRC: SHA-256("") =
        // e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.
        let h = sha256_lower_hex(b"");
        assert_eq!(
            h,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(h.len(), 64);
    }

    #[test]
    fn sha256_lower_hex_emits_only_lowercase_hex() {
        let h = sha256_lower_hex(b"the quick brown fox");
        for c in h.chars() {
            assert!(matches!(c, '0'..='9' | 'a'..='f'), "non-hex char: {c}");
        }
    }

    fn build_test_native_roots_verifier() -> Arc<WebPkiServerVerifier> {
        // A real WebPkiServerVerifier built against the OS native trust
        // store. The pinning-verifier unit tests only exercise the
        // constructor's hex-validation path, so a "real but never invoked"
        // inner verifier is fine. Using the same OS roots source as
        // production keeps the test trust posture consistent (ADR 0010),
        // and so does building it with the production provider.
        let mut roots = RootCertStore::empty();
        let native_result = rustls_native_certs::load_native_certs();
        for cert in native_result.certs {
            let _ = roots.add(cert);
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), outbound_crypto_provider())
            .build()
            .expect("WebPKI verifier with OS native roots builds")
    }

    #[test]
    fn pinning_verifier_rejects_wrong_pin_length() {
        let inner = build_test_native_roots_verifier();
        let result = PinningVerifier::new(inner, "abc");
        match result {
            Err(DomainError::Invariant(msg)) => {
                assert!(
                    msg.contains("pinned_cert_sha256"),
                    "error must reference field, got: {msg}"
                );
            }
            other => panic!("expected invariant error for wrong-length pin; got {other:?}"),
        }
    }

    #[test]
    fn pinning_verifier_rejects_uppercase_hex() {
        let inner = build_test_native_roots_verifier();
        let pin = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        let result = PinningVerifier::new(inner, pin);
        assert!(
            matches!(result, Err(DomainError::Invariant(_))),
            "uppercase pin must be rejected"
        );
    }

    #[test]
    fn pinning_verifier_accepts_valid_lowercase_pin() {
        let inner = build_test_native_roots_verifier();
        let pin = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let v = PinningVerifier::new(inner, pin).expect("valid pin must construct");
        assert_eq!(
            v.expected_pin_bytes[0], 0xab,
            "first byte parsed from `ab` prefix"
        );
        assert_eq!(
            v.expected_pin_bytes[31], 0x89,
            "last byte parsed from `89` suffix"
        );
    }

    #[test]
    fn parse_ca_pem_rejects_empty_pem() {
        let err = parse_ca_pem(b"").expect_err("empty PEM must be rejected");
        assert!(
            matches!(err, DomainError::Invariant(_)),
            "expected classified error, got {err:?}"
        );
    }

    #[test]
    fn parse_cert_pem_rejects_empty_pem() {
        let err = parse_cert_pem(b"").expect_err("empty PEM must be rejected");
        assert!(matches!(err, DomainError::Invariant(_)));
    }

    #[test]
    fn parse_private_key_pem_rejects_empty_pem() {
        let err = parse_private_key_pem(b"").expect_err("empty key PEM must be rejected");
        assert!(matches!(err, DomainError::Invariant(_)));
    }

    #[test]
    fn resolved_tls_material_any_present_is_false_for_default_posture() {
        let m = ResolvedTlsMaterial {
            ca_certs_der: Vec::new(),
            mtls_cert_chain_der: Vec::new(),
            mtls_key_der: None,
            pin_sha256_lower_hex: None,
        };
        assert!(!m.any_present());
    }

    #[test]
    fn resolved_tls_material_any_present_is_true_when_pin_set() {
        let m = ResolvedTlsMaterial {
            ca_certs_der: Vec::new(),
            mtls_cert_chain_der: Vec::new(),
            mtls_key_der: None,
            pin_sha256_lower_hex: Some(
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string(),
            ),
        };
        assert!(m.any_present());
    }

    // ---- TLS version pin ---------------------
    //
    // Two assertions on the policy constant `OUTBOUND_TLS_PROTOCOL_VERSIONS`:
    //
    //   (1) the pin contains exactly TLS 1.3 + TLS 1.2 (no broader set,
    //       no narrower set — the second is what BSI TR-02102-2 §3
    //       "still-acceptable" floor requires; the first is what some
    //       enterprise registries still terminate),
    //   (2) TLS 1.3 is listed first (documentation-of-intent ordering;
    //       rustls itself negotiates highest-mutually-supported but a
    //       reader of the const must see the preference up front).
    //
    // We assert against the public `version` field of
    // `SupportedProtocolVersion` (rustls 0.23) so the test is robust to
    // pointer-equality drift across rustls patch releases.

    #[test]
    fn outbound_tls_protocol_versions_contains_tls13_and_tls12_only() {
        let versions: Vec<rustls::ProtocolVersion> = OUTBOUND_TLS_PROTOCOL_VERSIONS
            .iter()
            .map(|v| v.version)
            .collect();
        assert_eq!(
            versions.len(),
            2,
            "OUTBOUND_TLS_PROTOCOL_VERSIONS must list exactly TLS 1.3 + TLS 1.2; got {versions:?}",
        );
        assert!(
            versions.contains(&rustls::ProtocolVersion::TLSv1_3),
            "TLS 1.3 must be in the pin; got {versions:?}",
        );
        assert!(
            versions.contains(&rustls::ProtocolVersion::TLSv1_2),
            "TLS 1.2 must be in the pin; got {versions:?}",
        );
    }

    #[test]
    fn outbound_tls_protocol_versions_lists_tls13_first() {
        // Documentation-of-intent ordering. rustls negotiates by mutual
        // capability rather than slice order, but BSI TR-02102-2 §3
        // recommends 1.3 as the preferred floor with 1.2 as the
        // backward-compat fallback. The slice order makes that
        // preference legible to the next reader without cross-referring
        // the spec.
        assert_eq!(
            OUTBOUND_TLS_PROTOCOL_VERSIONS[0].version,
            rustls::ProtocolVersion::TLSv1_3,
            "TLS 1.3 must be the first entry in the pin",
        );
        assert_eq!(
            OUTBOUND_TLS_PROTOCOL_VERSIONS[1].version,
            rustls::ProtocolVersion::TLSv1_2,
            "TLS 1.2 must be the second entry in the pin",
        );
    }

    /// The config [`build_rustls_client_config`] returns when handed no
    /// TLS material, built against the OS trust store.
    ///
    /// **Production never builds this shape.** A mapping without TLS
    /// fields takes the reqwest-built client and never reaches that
    /// function. Neither the provider nor the version step reads the
    /// material, so the witnesses below are about the same code the
    /// per-mapping path runs — but the default pull-through client is a
    /// *different* client, built by reqwest, and nothing here says
    /// anything about it.
    fn build_default_posture_config() -> ClientConfig {
        let material = ResolvedTlsMaterial {
            ca_certs_der: Vec::new(),
            mtls_cert_chain_der: Vec::new(),
            mtls_key_der: None,
            pin_sha256_lower_hex: None,
        };
        build_rustls_client_config(&material, None)
            .expect("the production config builds against the OS trust store")
    }

    // ---- Crypto provider ---------------------
    //
    // The provider is witnessed through its key-exchange groups, never its
    // cipher suites: aws-lc-rs and ring list the same TLS 1.3 / 1.2 suite
    // IDs, and `SupportedCipherSuite` equality compares those IDs, so a
    // cipher-suite comparison passes with the wrong provider. aws-lc-rs's
    // default groups carry the X25519MLKEM768 hybrid; ring's do not.
    //
    // What this pins: the config the production path builds carries
    // aws-lc-rs's default key-exchange groups, in aws-lc-rs's preference
    // order. What it cannot see: whether the provider was named at the call
    // site or resolved from a process default that happens to be aws-lc-rs
    // too — the two agree in this test binary. The deprecation lint closes
    // the six default-resolving *constructors*; it does not hold this
    // property, because `CryptoProvider::get_default()` is public and not
    // deprecated, so a body resolving through it would pass `-D warnings`
    // unchanged. Reviewing the call site is what holds it.

    #[test]
    fn outbound_client_config_carries_the_aws_lc_rs_key_exchange_groups() {
        let config = build_default_posture_config();
        let configured: Vec<rustls::NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        let aws_lc_rs: Vec<rustls::NamedGroup> = rustls::crypto::aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();

        // Counter-assertion: the reference holds a group ring's default
        // provider lacks, so a config built with ring could not match it.
        assert!(
            aws_lc_rs.contains(&rustls::NamedGroup::X25519MLKEM768),
            "the reference must hold the post-quantum hybrid that tells the \
             providers apart; got {aws_lc_rs:?}",
        );
        assert_eq!(
            configured, aws_lc_rs,
            "the outbound config must carry aws-lc-rs's default key-exchange groups",
        );
    }

    #[test]
    fn outbound_config_builder_classifies_a_provider_that_cannot_serve_the_pin() {
        // No cipher suite at all, so none for TLS 1.3 or TLS 1.2: rustls
        // refuses the version step. The refusal must come back as this
        // file's classified error, not a panic.
        let provider = CryptoProvider {
            cipher_suites: Vec::new(),
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let err = outbound_config_builder(Arc::new(provider))
            .expect_err("a provider with no cipher suites cannot serve the version pin");
        let DomainError::Invariant(msg) = err else {
            panic!("expected a classified invariant error, got {err:?}");
        };
        let expected_prefix = format!("upstream:{}:", UpstreamErrorKind::NetworkError.as_str());
        assert!(
            msg.starts_with(&expected_prefix),
            "the error must carry the {expected_prefix} sentinel; got {msg}",
        );
        assert!(
            msg.contains("outbound protocol versions"),
            "the error must name the step that failed; got {msg}",
        );
    }

    // ---- TLS version pin, on the wire ---------
    //
    // `ClientConfig` exposes no version list, but a connection shows it:
    // the first ClientHello a `ClientConnection` writes carries the
    // `supported_versions` extension (RFC 8446 §4.2.1), and that list is
    // what an upstream is offered. No server and no network — `write_tls`
    // into a buffer.
    //
    // The limit of this test: rustls' `DEFAULT_VERSIONS` are today the
    // same TLS 1.3 + TLS 1.2, so it also passes if the pin is replaced by
    // `with_safe_default_protocol_versions()`. It cannot tell the pin from
    // the default now; it fails the day a rustls release widens its
    // defaults while the outbound path follows them, which is the risk the
    // pin exists for. Reviewing the call site remains the check on the
    // pin itself.

    /// Reads TLS's length-prefixed fields off the front of a byte slice.
    struct WireReader<'a>(&'a [u8]);

    impl<'a> WireReader<'a> {
        fn take(&mut self, n: usize) -> &'a [u8] {
            let (head, tail) = self
                .0
                .split_at_checked(n)
                .expect("ClientHello ends before a field it declares");
            self.0 = tail;
            head
        }

        fn u16(&mut self) -> u16 {
            let bytes = self.take(2);
            u16::from_be_bytes([bytes[0], bytes[1]])
        }

        /// A field whose length is a leading `u8`.
        fn u8_prefixed(&mut self) -> &'a [u8] {
            let len = usize::from(self.take(1)[0]);
            self.take(len)
        }

        /// A field whose length is a leading `u16`.
        fn u16_prefixed(&mut self) -> &'a [u8] {
            let len = usize::from(self.u16());
            self.take(len)
        }
    }

    /// The versions the first ClientHello written with `config` offers in
    /// its `supported_versions` extension.
    fn client_hello_supported_versions(config: ClientConfig) -> Vec<rustls::ProtocolVersion> {
        let server_name =
            ServerName::try_from("upstream.example").expect("a static DNS name parses");
        let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .expect("the client connection starts");
        let mut wire = Vec::new();
        conn.write_tls(&mut wire)
            .expect("the first flight is written to the buffer");

        // TLS record: content type, legacy record version, u16-prefixed body.
        let mut record = WireReader(&wire);
        assert_eq!(
            record.take(1),
            [0x16],
            "the first record must be a handshake"
        );
        record.take(2);
        // Handshake: message type, u24 length, body.
        let mut handshake = WireReader(record.u16_prefixed());
        assert_eq!(
            handshake.take(1),
            [0x01],
            "the first message must be a ClientHello"
        );
        let len = handshake.take(3);
        let len = usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]);
        // ClientHello: legacy_version, random, session id, cipher suites,
        // compression methods, then the extensions.
        let mut hello = WireReader(handshake.take(len));
        hello.take(2 + 32);
        hello.u8_prefixed();
        hello.u16_prefixed();
        hello.u8_prefixed();
        let mut extensions = WireReader(hello.u16_prefixed());

        const SUPPORTED_VERSIONS: u16 = 0x002b;
        while !extensions.0.is_empty() {
            let extension_type = extensions.u16();
            let mut data = WireReader(extensions.u16_prefixed());
            if extension_type == SUPPORTED_VERSIONS {
                // ClientHello form: a u8-prefixed list of u16 versions.
                let mut list = WireReader(data.u8_prefixed());
                let mut versions = Vec::new();
                while !list.0.is_empty() {
                    versions.push(rustls::ProtocolVersion::from(list.u16()));
                }
                return versions;
            }
        }
        panic!("the ClientHello carries no supported_versions extension");
    }

    #[test]
    fn outbound_client_hello_offers_exactly_tls13_and_tls12() {
        let offered = client_hello_supported_versions(build_default_posture_config());
        assert_eq!(
            offered.len(),
            2,
            "the ClientHello must offer exactly TLS 1.3 + TLS 1.2; got {offered:?}",
        );
        assert!(
            offered.contains(&rustls::ProtocolVersion::TLSv1_3),
            "the ClientHello must offer TLS 1.3; got {offered:?}",
        );
        assert!(
            offered.contains(&rustls::ProtocolVersion::TLSv1_2),
            "the ClientHello must offer TLS 1.2; got {offered:?}",
        );
    }
}
