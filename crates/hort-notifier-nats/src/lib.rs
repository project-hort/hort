//! NATS JetStream `EventNotifier` adapter.
//!
//! Implements [`EventNotifier`] for [`SubscriptionTarget::NatsJetStream`].
//! Single JetStream connection per process — the composition root prepares
//! a [`NatsTransport`] from `HORT_NATS_URL` at boot, from configuration
//! alone, and passes a long-lived `Arc<NatsNotifier>` to the dispatcher;
//! the connection itself opens on the first delivery that needs it.
//!
//! See `docs/architecture/explanation/event-notifications.md` §7 NATS
//! semantics, §8 wire shape, §11 invariant 1 (best-effort, no retry, no
//! buffering).
//!
//! # Wire shape
//!
//! Published payload is the same JSON body the webhook adapter sends.
//! Header propagation is intentionally not used — receivers parse one
//! wire shape regardless of transport.
//!
//! # Delivery semantics
//!
//! - `Context::publish(subject, payload).await?` returns a
//!   [`async_nats::jetstream::context::PublishAckFuture`]; we wrap that
//!   inner future with `tokio::time::timeout(2s)` so this adapter's
//!   ack-timeout discipline is the 2s value, not the
//!   `async-nats` default (which has shifted between releases).
//! - On ack within 2s → [`NotifyOutcome::Delivered`].
//! - On timeout → [`NotifyOutcome::Failed`] with
//!   [`NotifyFailureReason::AckTimeout`].
//! - On broker-side rejection — `PublishErrorKind::StreamNotFound`,
//!   `WrongLastMessageId`, `WrongLastSequence`, `MaxAckPending`, a
//!   CLIENT-SIDE `MaxPayloadExceeded` pre-flight check (`async-nats`
//!   0.49+), or an `Other` whose `to_string()` matches the broker "no
//!   responders / no stream" wording → [`NotifyOutcome::Failed`] with
//!   [`NotifyFailureReason::NatsNak`]. These are operator-visible
//!   stream-configuration / message-size issues, not transport
//!   outages — the distinction matters for dashboards.
//! - On transport-level failure (broker unreachable, broken pipe,
//!   client `Other`) → [`NotifyOutcome::Failed`] with
//!   [`NotifyFailureReason::ConnectionLost`].
//! - **No retry.** Single attempt per `notify` call.
//!
//! # Connection lifecycle
//!
//! Nothing is opened at boot. The first `notify` for a NATS target opens
//! the client (one attempt, bounded by [`CONNECT_TIMEOUT`]); a failed
//! attempt is that delivery's failure — `Failed { ConnectTimeout }` or
//! `Failed { Other("nats_connect:…") }` — and the dispatcher's next pass
//! attempts it again, so a broker that is down at boot costs deliveries,
//! not the notifier. Concurrent first deliveries share a *successful*
//! attempt; after a failed one, each delivery that was waiting makes its
//! own attempt in turn, so a delivery's own wait is not bounded by
//! [`CONNECT_TIMEOUT`] — only each attempt is.
//!
//! Once open, the `async-nats` client owns its own reconnect loop
//! internally — when a connection drops it transparently reconnects. This
//! adapter does NOT add a wrapper reconnect loop and never rebuilds the
//! client. If a `publish` call hits a disconnected state the client may
//! return immediately with an error; that surfaces as
//! `Failed { ConnectionLost }` and the dispatcher's failure budget handles
//! the rest.

use std::fmt;
use std::time::Duration;

use async_nats::jetstream;
use async_nats::jetstream::context::{PublishError, PublishErrorKind};
use async_nats::ServerAddr;
use bytes::Bytes;
use hort_config::ExtraTrustAnchors;
use hort_domain::entities::subscription::{SubscriptionId, SubscriptionTarget};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::PersistedEvent;
use hort_domain::ports::event_notifier::{EventNotifier, NotifyFailureReason, NotifyOutcome};
use hort_domain::ports::BoxFuture;
use serde::Serialize;
use tokio::sync::OnceCell;
use uuid::Uuid;

mod server_url;
pub use server_url::{parse_nats_url, CredentialForm, NatsCredentials, NatsUrl, NatsUrlError};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// JetStream ack timeout ("Publish-with-ack: 2s
/// timeout → `Failed { AckTimeout }`"). The inner publish-ack future is
/// awaited with this deadline regardless of any default that
/// `async-nats` ships with.
const ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound on one connect attempt — the attempt the first delivery
/// makes through [`NatsTransport::connect`].
///
/// 10 s, comfortably above async-nats' own per-attempt
/// `connection_timeout` (5 s by default, applied to each socket attempt
/// inside the library), so it only fires on something the library does not
/// bound — a name resolution that hangs. It bounds the one attempt, and
/// that has to be bounded because the attempt runs inside the notifier's
/// `OnceCell` initialiser, which holds the cell's permit for as long as it
/// runs: a hanging attempt would hold the delivery that made it, and every
/// other NATS subscription's first delivery waiting on the cell, for as
/// long as it hung. When it fires, that delivery fails with
/// [`NotifyFailureReason::ConnectTimeout`] and the next one attempts a
/// fresh connect. It does not bound a waiting delivery's total wait: after
/// a failed attempt each waiter runs its own, one after another.
///
/// That [`NatsTransport::connect`] passes this constant, and not some other
/// bound, is pinned by reading its one-line body, not by a test.
///
/// A constant, not a knob — and not `ConnectOptions::retry_on_initial_connect()`
/// either: `retry_on_initial_connect()` would move the retry inside a future
/// that never returns, hold that permit indefinitely, and replace the
/// dispatcher's named, budgeted, operator-visible failure with a task that
/// merely looks busy.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Wire-format `schema_version`, matching `hort-notifier-webhook`'s
/// constant. Bumped only on breaking changes to the wire shape;
/// receivers across both transports parse the same value (invariant 7).
const SCHEMA_VERSION: u32 = 1;

/// Maximum tracing-subject prefix length. The tracing discipline specifies
/// "subject prefix only (truncated)" to avoid leakage of operator
/// subject hierarchies in audit logs. 32 chars is enough to identify a
/// namespace without exposing the leaf.
const TRACING_SUBJECT_MAX: usize = 32;

// ---------------------------------------------------------------------------
// Wire body
// ---------------------------------------------------------------------------

/// Wire-shape of the payload published to the JetStream subject.
/// Matches the webhook adapter's `WebhookBody` so receivers parse one
/// shape regardless of transport.
///
/// No `Deserialize` — adapters never reconstitute domain types from
/// external input (the no-deserialisation rule).
#[derive(Serialize)]
struct NatsPayload<'a> {
    schema_version: u32,
    delivery_id: String,
    subscription_id: String,
    delivered_at: String,
    events: &'a [PersistedEvent],
}

// ---------------------------------------------------------------------------
// NatsTransport — configuration at boot, one connect attempt on demand
// ---------------------------------------------------------------------------

/// Everything a NATS connection is built from, prepared from configuration
/// alone: the server address with its userinfo cleared, and the one
/// [`async_nats::ConnectOptions`] chain carrying trust, TLS optionality and
/// credentials. Holding one opens nothing; [`Self::connect`] makes one
/// attempt from a clone of the prepared options, so the same chain serves
/// every attempt.
pub struct NatsTransport {
    server: ServerAddr,
    options: async_nats::ConnectOptions,
}

impl NatsTransport {
    /// Prepare the connection `url` describes, without opening it.
    ///
    /// This is everything that can fail from configuration alone —
    /// [`parse_nats_url`] plus the [`async_nats::ConnectOptions`] chain —
    /// and nothing that depends on the broker, so the composition root can
    /// register a notifier whether or not the broker is up at boot.
    ///
    /// Synchronous on purpose, and called at boot on purpose: with a
    /// non-empty bundle this loads the OS native trust store
    /// (`rustls_native_certs`), which is blocking file I/O. Done here it
    /// runs once, on the start-up path; deferred into the first
    /// [`Self::connect`] it would block a tokio worker on the dispatcher's
    /// task in the middle of a delivery.
    ///
    /// `extra_ca` threads the process-wide `HORT_EXTRA_CA_BUNDLE`
    /// (`ExtraTrustAnchors`) into the NATS TLS leg. Without this, a
    /// `tls://` broker fronted by an internal CA could not be verified
    /// and the operator had no documented way to extend trust for the
    /// NATS leg — exactly the out-of-band-insecure-workaround pressure
    /// ADR 0010 exists to prevent. Every other TLS surface
    /// (upstream-http / webhook / S3 / OIDC) already receives
    /// `extra_trust_anchors`; this makes the bundle genuinely
    /// process-wide across *all* TLS surfaces.
    ///
    /// # Behaviour
    ///
    /// `url` is parsed by [`parse_nats_url`]: the client connects to the
    /// URL with its userinfo cleared, and the userinfo's credentials go
    /// only into the auth fields of the one [`async_nats::ConnectOptions`]
    /// chain built here (async-nats parses a URL's userinfo but never
    /// sends it). That chain sets three things:
    ///
    /// - **`tls_optional()`, always** — whether a connection is TLS is the
    ///   URL's and the server's to say: `tls://` demands it, and so does a
    ///   server whose `INFO` requires it; `nats://` to a server that does
    ///   not offer it stays cleartext. Without it, any TLS setting —
    ///   including the trust anchors below — makes async-nats *demand* TLS
    ///   of every server, so a bundle meant to add trust would change the
    ///   transport requirement.
    /// - **the trust anchors**, when a non-empty bundle is configured: a
    ///   [`rustls::ClientConfig`] whose root store is **the OS native trust
    ///   store PLUS** the extra anchors (system roots are NOT dropped —
    ///   mirrors `build_rustls_client_config` in
    ///   `hort-adapters-upstream-http`). Without a bundle async-nats loads
    ///   the same native roots itself, when a connection actually uses
    ///   TLS — so the two cases differ in trust and nothing else.
    /// - **the credentials** — `user_and_password` for `user:pass@`,
    ///   `token` for `token@`, nothing without userinfo.
    ///
    /// ## Why `tls_client_config`, not `add_root_certificates`
    ///
    /// `ConnectOptions::add_root_certificates` is **path-based** (`fn
    /// add_root_certificates(self, path: PathBuf)`) — it reads a PEM file
    /// off the filesystem. Our trust anchors are already in memory as DER
    /// bytes (`ExtraTrustAnchors::certs_der()`); routing them through a
    /// temp-file would be an anti-pattern. So the anchors travel as
    /// `ConnectOptions::tls_client_config(rustls::ClientConfig)`, built
    /// the same way `hort-adapters-upstream-http::tls_config` builds its
    /// augmented root store. (async-nats consumes a caller-supplied
    /// `tls_client_config` verbatim, so we own the
    /// system-roots-plus-extras merge, exactly as upstream-http does.)
    ///
    /// # Errors
    ///
    /// [`DomainError::Invariant`] with sentinel prefix `nats_connect:` on a
    /// URL [`parse_nats_url`] refuses and on extra-CA root-store
    /// construction failure — matching the upstream-http / advisory-osv
    /// error-classification convention (ADR 0010). Both are a
    /// configuration that cannot produce a client at all, which no retry
    /// fixes: that is the `Invariant` class. No message carries the URL's
    /// credentials.
    pub fn prepare(url: &str, extra_ca: Option<&ExtraTrustAnchors>) -> DomainResult<Self> {
        let url =
            parse_nats_url(url).map_err(|e| DomainError::Invariant(format!("nats_connect:{e}")))?;
        let options = connect_options(url.credentials(), extra_ca)?;
        Ok(Self {
            server: url.server().clone(),
            options,
        })
    }

    /// One connect attempt from the prepared configuration, bounded by
    /// [`CONNECT_TIMEOUT`]. This is the code the notifier's first delivery
    /// runs; nothing else opens a connection.
    ///
    /// # What a failure reports
    ///
    /// The error is a [`NotifyFailureReason`] from the existing closed set,
    /// not a [`DomainError`], because the only production caller is the
    /// delivery path and what it needs is a reason to record:
    ///
    /// - the attempt outran hort's own bound →
    ///   [`NotifyFailureReason::ConnectTimeout`];
    /// - anything else — refused, reset, a TLS or authorization failure, the
    ///   library's own per-attempt timeout — →
    ///   [`NotifyFailureReason::Other`]`("nats_connect:<cause>")`.
    ///
    /// Why not the alternatives:
    ///
    /// - **No new variant.** `NotifyFailureReason` is the label set of
    ///   `hort_notify_delivery_total{result=…}` *and* the JSONB shape of
    ///   `subscriptions.last_failure`; during a rolling upgrade an older
    ///   replica reads rows a newer one wrote, so a variant it does not know
    ///   is a row it cannot read. `Other` is the set's own escape hatch for
    ///   exactly this.
    /// - **Not [`NotifyFailureReason::ConnectionLost`].** That says a
    ///   connection dropped mid-send. Nothing was lost here; no connection
    ///   ever existed.
    /// - **Not [`DomainError::Invariant`].** That class is a breach
    ///   re-running cannot fix. A broker that is down is precisely what
    ///   re-running fixes, and the re-run is the dispatcher's: the event is
    ///   held, the failure counts against the subscription's budget, and the
    ///   next pass tries again.
    ///
    /// The cause text reaches `last_failure.reason`, where an operator reads
    /// it. It cannot carry the URL's credentials: the address async-nats was
    /// handed has its userinfo cleared, and the secret lives only in the
    /// auth fields of the options.
    pub async fn connect(&self) -> Result<async_nats::Client, NotifyFailureReason> {
        self.connect_within(CONNECT_TIMEOUT).await
    }

    /// [`Self::connect`] with the bound as a parameter, so a unit test can
    /// drive the timeout arm without the bound becoming a knob.
    async fn connect_within(
        &self,
        bound: Duration,
    ) -> Result<async_nats::Client, NotifyFailureReason> {
        let attempt = self.options.clone().connect(self.server.clone());
        match tokio::time::timeout(bound, attempt).await {
            Ok(Ok(client)) => Ok(client),
            Ok(Err(e)) => Err(NotifyFailureReason::Other(format!("nats_connect:{e}"))),
            Err(_elapsed) => Err(NotifyFailureReason::ConnectTimeout),
        }
    }
}

impl fmt::Debug for NatsTransport {
    /// The sanitized address only. The options hold the credentials, so
    /// they are not printed at all — whatever a future async-nats `Debug`
    /// for them would show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NatsTransport")
            .field("server", &self.server.as_url_str())
            .finish_non_exhaustive()
    }
}

/// The one [`async_nats::ConnectOptions`] chain every connection is built
/// from. See [`NatsTransport::prepare`] for what each setting is for.
fn connect_options(
    credentials: &NatsCredentials,
    extra_ca: Option<&ExtraTrustAnchors>,
) -> DomainResult<async_nats::ConnectOptions> {
    let options = async_nats::ConnectOptions::new().tls_optional();
    // Conditional on purpose — do not make this unconditional. With no
    // bundle, async-nats loads the native roots itself and only when a
    // connection actually uses TLS; handing it our config regardless would
    // load a root store for a plaintext `nats://` deployment that never
    // needs one, and `build_nats_root_store` hard-fails a host without an
    // OS trust store, where that deployment connects today. Trust is the
    // only thing a bundle is allowed to change.
    let options = match extra_ca {
        Some(anchors) if !anchors.is_empty() => {
            options.tls_client_config(build_nats_rustls_config(anchors)?)
        }
        _ => options,
    };
    Ok(credentials.apply(options))
}

// ---------------------------------------------------------------------------
// NatsNotifier — the transport plus the one client, opened on first use
// ---------------------------------------------------------------------------

/// NATS JetStream adapter implementing [`EventNotifier`].
///
/// Composition wires `Arc<NatsNotifier>` once and registers it in the
/// dispatcher's `Vec<Arc<dyn EventNotifier>>`. The dispatcher selects
/// this adapter for any subscription whose target is
/// [`SubscriptionTarget::NatsJetStream`] via [`Self::supports`].
///
/// Constructing one opens nothing. The process's one NATS client is opened
/// by the first delivery that needs it and cached for every later one; the
/// cell's initialiser runs one attempt at a time, so concurrent first
/// deliveries from several subscriptions share one client rather than
/// opening one each. A failed attempt leaves the cell empty and the next
/// delivery tries again — including each one already waiting on the cell,
/// which then attempts in turn. Once a client exists it is never rebuilt:
/// async-nats reconnects it on its own, and a delivery failure on it is the
/// dispatcher's to retry.
pub struct NatsNotifier {
    transport: NatsTransport,
    jetstream: OnceCell<jetstream::Context>,
}

impl NatsNotifier {
    /// A notifier for the connection `transport` describes. Production
    /// prepares it from `HORT_NATS_URL` — the one NATS setting; credentials
    /// ride in that URL's userinfo.
    pub fn new(transport: NatsTransport) -> Self {
        Self {
            transport,
            jetstream: OnceCell::new(),
        }
    }

    /// The JetStream context over the process's one client, opening the
    /// client if no attempt has succeeded yet.
    async fn jetstream(&self) -> Result<&jetstream::Context, NotifyFailureReason> {
        self.jetstream
            .get_or_try_init(|| async { self.transport.connect().await.map(jetstream::new) })
            .await
    }
}

// ---------------------------------------------------------------------------
// Extra-CA trust threading for the NATS TLS leg (ADR 0010)
// ---------------------------------------------------------------------------

// `rustls` is reached through async-nats' re-export (`async_nats::rustls`
// == `tokio_rustls::rustls`) so the `ClientConfig` we hand to
// `ConnectOptions::tls_client_config` is *the exact same type* async-nats
// compiled against, regardless of how Cargo unifies versions. Declaring a
// separate `rustls` dependency here could resolve to a distinct crate
// instance and fail to type-check at the `tls_client_config` call.
use async_nats::rustls;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};

/// Build the augmented `RootCertStore`: OS native trust store **PLUS**
/// the extra anchors. Mirrors `build_rustls_client_config` in
/// `hort-adapters-upstream-http::tls_config` — system roots are loaded
/// first and the extra anchors are *added on top*, never replacing the
/// OS set. Factored out so a unit test can assert the resulting root
/// count is `system_count + anchors.cert_count()` without a broker.
///
/// # Errors
///
/// [`DomainError::Invariant`] with the `nats_connect:` sentinel when the
/// OS trust store cannot be loaded or an extra anchor is rejected by
/// rustls — the configuration class [`NatsTransport::prepare`] reports,
/// with the same sentinel convention (ADR 0010).
fn build_nats_root_store(anchors: &ExtraTrustAnchors) -> DomainResult<RootCertStore> {
    let mut roots = RootCertStore::empty();

    // OS native roots first. Mirror upstream-http's partial-load
    // handling: a partial load warns and proceeds with the parseable
    // subset; an empty result (no OS trust store at all) is a hard
    // error — without it, a `tls://` handshake would only trust the
    // extra anchor, silently narrowing trust.
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() && native.certs.is_empty() {
        return Err(DomainError::Invariant(format!(
            "nats_connect:OS native trust store returned no certificates ({} errors)",
            native.errors.len()
        )));
    }
    if !native.errors.is_empty() {
        tracing::warn!(
            error_count = native.errors.len(),
            parsed_count = native.certs.len(),
            "partial native trust store load (nats tls)"
        );
    }
    if native.certs.is_empty() {
        return Err(DomainError::Invariant(
            "nats_connect:OS native trust store is empty (no CA certificates found)".to_string(),
        ));
    }
    for cert in native.certs {
        // Defence-in-depth second pass; native_certs already filtered.
        let _ = roots.add(cert);
    }

    // Fold in the process-wide extra CA bundle on top of the OS set.
    for der_bytes in anchors.certs_der() {
        let cert = CertificateDer::from(der_bytes.as_slice().to_vec());
        roots.add(cert).map_err(|e| {
            DomainError::Invariant(format!("nats_connect:extra CA bundle entry rejected: {e}"))
        })?;
    }

    Ok(roots)
}

/// Build the augmented `rustls::ClientConfig` for the extra-CA NATS path.
///
/// The crypto provider is **`aws_lc_rs`** — the workspace-standard
/// rustls backend (`hort-adapters-upstream-http`, `-oidc`,
/// `-provenance-sigstore`, and sqlx via `tls-rustls-aws-lc-rs` all
/// select it, and the first of those installs it as the process-global
/// default) — and it is passed explicitly via `builder_with_provider`
/// rather than taken from the version-implicit `builder()`.
///
/// Both halves are load-bearing. Naming the same provider as the rest of
/// the workspace keeps one process to one crypto backend, so the cipher
/// suites and key exchange on the NATS leg are the ones every other TLS
/// surface negotiates. Passing it explicitly keeps the negotiated
/// backend independent of *which* global default was installed first:
/// `ClientConfig::builder()` resolves against whatever is installed at
/// the time of the call, which makes it an ordering question between
/// crates. The provider named here is also the one async-nats itself
/// compiled with (`aws-lc-rs` feature in this crate's manifest), so the
/// explicit config and the client's own handshake machinery agree.
fn build_nats_rustls_config(anchors: &ExtraTrustAnchors) -> DomainResult<ClientConfig> {
    let roots = build_nats_root_store(anchors)?;
    let config = ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| DomainError::Invariant(format!("nats_connect:rustls provider/versions: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(config)
}

// ---------------------------------------------------------------------------
// EventNotifier impl
// ---------------------------------------------------------------------------

impl EventNotifier for NatsNotifier {
    fn notify<'a>(
        &'a self,
        target: &'a SubscriptionTarget,
        subscription_id: SubscriptionId,
        events: &'a [PersistedEvent],
    ) -> BoxFuture<'a, NotifyOutcome> {
        Box::pin(async move {
            // The target is matched BEFORE the client is resolved, and the
            // order is load-bearing: a target this adapter cannot serve must
            // not open the process's NATS connection.
            let subject = match target {
                SubscriptionTarget::NatsJetStream { subject } => subject.clone(),
                SubscriptionTarget::Webhook { .. } => {
                    // The dispatcher consults `supports()` first; if a
                    // misrouted target reaches us, defensively report a
                    // closed-enum failure rather than panicking.
                    return NotifyOutcome::Failed {
                        reason: NotifyFailureReason::Other("unsupported_target".into()),
                    };
                }
            };

            let js = match self.jetstream().await {
                Ok(js) => js,
                Err(reason) => {
                    tracing::warn!(
                        classified_reason = ?reason,
                        "nats connect failed; this delivery fails and the next one attempts \
                         the connect again"
                    );
                    return NotifyOutcome::Failed { reason };
                }
            };

            deliver(js, subject, subscription_id, events).await
        })
    }

    fn supports(&self, target: &SubscriptionTarget) -> bool {
        matches!(target, SubscriptionTarget::NatsJetStream { .. })
    }
}

// ---------------------------------------------------------------------------
// Delivery — serialise + publish + ack with 2s deadline
// ---------------------------------------------------------------------------

/// Build the canonical JSON payload bytes that the JetStream publish
/// call sends as `Bytes`. Extracted from [`deliver`] so a unit test can
/// verify the wire shape (especially the `schema_version` literal —
/// invariant 7) without standing up a live broker.
///
/// `pub(crate)` rather than private so the inner `tests` module can call
/// it; the function has no behavioural effect of its own — it serialises
/// the payload to bytes and returns the result alongside the freshly
/// generated `delivery_id` so callers can use one consistent UUID for
/// both the payload and any future logging.
fn build_payload_bytes(
    subscription_id: SubscriptionId,
    events: &[PersistedEvent],
) -> Result<Vec<u8>, serde_json::Error> {
    let payload = NatsPayload {
        schema_version: SCHEMA_VERSION,
        delivery_id: Uuid::new_v4().to_string(),
        subscription_id: subscription_id.0.to_string(),
        delivered_at: chrono::Utc::now().to_rfc3339(),
        events,
    };
    serde_json::to_vec(&payload)
}

/// Single-shot JetStream delivery. Builds the canonical JSON body,
/// publishes to `subject`, and awaits the inner `PublishAck` with the
/// 2s deadline.
async fn deliver(
    js: &jetstream::Context,
    subject: String,
    subscription_id: SubscriptionId,
    events: &[PersistedEvent],
) -> NotifyOutcome {
    let payload_bytes = match build_payload_bytes(subscription_id, events) {
        Ok(b) => b,
        Err(e) => {
            // Serialisation failure is non-transient; surface as a
            // closed-enum `Other` reason. Should never happen with our
            // domain types (`PersistedEvent` derives Serialize without
            // fallible paths).
            tracing::warn!(error = %e, "nats payload serialise failed");
            return NotifyOutcome::Failed {
                reason: NotifyFailureReason::Other(format!("serialize:{e}")),
            };
        }
    };

    // `Context::publish` returns a future that resolves to a
    // `PublishAckFuture`. The outer future completes when the publish
    // request has been accepted by the client; the inner future
    // completes on broker ack. We wrap the inner with
    // `tokio::time::timeout` so the 2s deadline applies
    // regardless of any default `async-nats` ships with.
    let ack_future = match js
        .publish(subject.clone(), Bytes::from(payload_bytes))
        .await
    {
        Ok(f) => f,
        Err(e) => {
            let reason = classify_publish_error(&e);
            tracing::warn!(
                subject = %truncated_subject(&subject),
                error = %e,
                error_kind = ?e.kind(),
                classified_reason = ?reason,
                "nats publish call failed"
            );
            return NotifyOutcome::Failed { reason };
        }
    };

    match tokio::time::timeout(ACK_TIMEOUT, ack_future).await {
        Ok(Ok(_ack)) => NotifyOutcome::Delivered,
        Ok(Err(e)) => {
            let reason = classify_publish_error(&e);
            tracing::warn!(
                subject = %truncated_subject(&subject),
                error = %e,
                error_kind = ?e.kind(),
                classified_reason = ?reason,
                "nats publish ack returned error"
            );
            NotifyOutcome::Failed { reason }
        }
        Err(_elapsed) => {
            tracing::warn!(
                subject = %truncated_subject(&subject),
                "nats publish ack timeout"
            );
            NotifyOutcome::Failed {
                reason: NotifyFailureReason::AckTimeout,
            }
        }
    }
}

/// Classify an [`async_nats::jetstream::context::PublishError`] into
/// the closed [`NotifyFailureReason`] enum.
///
/// Earlier implementations mapped everything-not-timeout to
/// `ConnectionLost`, hiding the difference between a misconfigured
/// subject and a broker outage. The mapping below is the API surface
/// of `async-nats` 0.53 (`PublishErrorKind` is the exported enum;
/// `PublishError::kind()` returns it by value — see
/// `async-nats-0.53.0/src/jetstream/context.rs:1898` and
/// `async-nats-0.53.0/src/error.rs:45`).
///
/// **NAK family.** Either the broker accepted the wire and rejected
/// the publish at the JetStream layer, or (for `MaxPayloadExceeded`
/// only) the client itself refused to send — both are permanent,
/// operator-visible outcomes for THIS message/config, never a
/// transport blip a bare retry would fix:
/// - `StreamNotFound` — the configured subject does not match any
///   stream (the "no responders" condition).
/// - `WrongLastMessageId` / `WrongLastSequence` — broker rejected the
///   expected-id / expected-seq preconditions; operator-visible
///   configuration mismatch.
/// - `MaxAckPending` — stream's `MaxAckPending` reached; operator
///   needs to widen the limit or consumers need to ack faster.
/// - `MaxPayloadExceeded` (added in `async-nats` 0.49, "add max
///   payload validation where it was missing") — a CLIENT-SIDE
///   pre-flight check: `Context::send_publish` rejects the message
///   before taking an ack permit or touching the network, "else the
///   publish is sent and we wait for an ack that never arrives" (the
///   upstream's own comment at `jetstream/context.rs:547-548` in 0.53.0). The
///   connection is fine; this specific payload (plus headers) exceeds
///   the server's negotiated `max_payload` — retrying the identical
///   payload will deterministically fail again, so it belongs in the
///   permanent NAK bucket, not `ConnectionLost`.
/// - `Other` whose `to_string()` matches the literal "no responders"
///   wording surfaced by the NATS server when the JetStream API
///   route has no listening server (defensive fallback for future
///   `async-nats` releases that may shift the variant).
///
/// **Transport family.** Everything else — broken pipe, generic
/// `Other` — stays at `ConnectionLost` as before.
fn classify_publish_error(e: &PublishError) -> NotifyFailureReason {
    match e.kind() {
        PublishErrorKind::StreamNotFound
        | PublishErrorKind::WrongLastMessageId
        | PublishErrorKind::WrongLastSequence
        | PublishErrorKind::MaxAckPending
        | PublishErrorKind::MaxPayloadExceeded => NotifyFailureReason::NatsNak,
        PublishErrorKind::TimedOut | PublishErrorKind::BrokenPipe => {
            NotifyFailureReason::ConnectionLost
        }
        PublishErrorKind::Other => {
            // Defensive: `Other` is the catch-all the upstream uses
            // for unmodelled broker conditions. If the error string
            // surfaces a recognisable NAK shape, prefer the NAK
            // bucket; otherwise stay with the transport bucket.
            let msg = e.to_string().to_lowercase();
            if msg.contains("no responders")
                || msg.contains("no stream")
                || msg.contains("no responders available")
            {
                NotifyFailureReason::NatsNak
            } else {
                NotifyFailureReason::ConnectionLost
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tracing helpers
// ---------------------------------------------------------------------------

/// Truncate `subject` for tracing. The tracing discipline specifies
/// "subject prefix only (truncated)" to avoid log-injection / leakage
/// of operator subject hierarchies. The 32-byte budget is enough to
/// identify the namespace without exposing the leaf.
///
/// The truncation respects UTF-8 boundaries — multi-byte chars that
/// straddle byte 32 are dropped wholesale rather than producing
/// invalid UTF-8.
fn truncated_subject(subject: &str) -> String {
    if subject.len() <= TRACING_SUBJECT_MAX {
        return subject.to_string();
    }
    let mut cut = TRACING_SUBJECT_MAX;
    while cut > 0 && !subject.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &subject[..cut])
}

// ---------------------------------------------------------------------------
// Tests — unit. The JetStream protocol path lives in `tests/`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- supports() --------------------------------------------------------

    #[test]
    fn supports_returns_true_for_nats_target() {
        let n = unreachable_notifier();
        let target = SubscriptionTarget::NatsJetStream {
            subject: "events.artifact.ingested".into(),
        };
        assert!(n.supports(&target));
    }

    #[test]
    fn supports_returns_false_for_webhook_target() {
        let n = unreachable_notifier();
        let target = SubscriptionTarget::Webhook {
            url: url::Url::parse("https://example.com/hook").unwrap(),
            secret_ref: hort_domain::ports::secret_port::SecretRef {
                source: hort_domain::ports::secret_port::SecretSource::EnvVar,
                location: "HORT_WEBHOOK_SECRET".into(),
            },
        };
        assert!(!n.supports(&target));
    }

    // -- truncated_subject() -----------------------------------------------

    #[test]
    fn truncated_subject_short_passes_through() {
        assert_eq!(truncated_subject("events.artifact"), "events.artifact");
    }

    #[test]
    fn truncated_subject_exactly_at_limit_passes_through() {
        // 32 ASCII chars — at the boundary, no ellipsis appended.
        let s = "a".repeat(TRACING_SUBJECT_MAX);
        assert_eq!(truncated_subject(&s), s);
    }

    #[test]
    fn truncated_subject_long_truncates_at_32_chars_with_ellipsis() {
        let s = "a".repeat(64);
        let t = truncated_subject(&s);
        // 32 'a' + ellipsis (3 UTF-8 bytes, 1 char).
        assert_eq!(t, format!("{}…", "a".repeat(TRACING_SUBJECT_MAX)));
        // Sanity: the truncated form fits 33 chars (32 + the ellipsis
        // glyph), NOT 33+ bytes — assertion is on char count.
        assert_eq!(t.chars().count(), TRACING_SUBJECT_MAX + 1);
    }

    #[test]
    fn truncated_subject_respects_utf8_boundary() {
        // Build a string whose 32nd byte falls inside a 3-byte char
        // (`€` = U+20AC = 0xE2 0x82 0xAC). 30 ASCII bytes + `€` (3
        // bytes) puts the 31st byte at the start of `€`. We want the
        // cut to back up to byte 30 so the resulting prefix is valid
        // UTF-8.
        let mut s = "a".repeat(30);
        s.push('€');
        s.push('€');
        s.push('€');
        // Total len is 30 + 9 = 39 bytes. Naïve cut at 32 lands inside
        // the second `€`.
        let t = truncated_subject(&s);
        // The prefix must be valid UTF-8 by construction (Rust would
        // otherwise panic on slicing); assert the visible char count.
        // 30 ASCII 'a' + ellipsis is the expected shape — the second
        // `€` is dropped wholesale.
        assert!(
            t.ends_with('…'),
            "truncated form must end with the ellipsis"
        );
        assert!(
            t.starts_with(&"a".repeat(30)),
            "truncated form must preserve the ASCII prefix"
        );
    }

    // -- classify_publish_error --------------------------------------------

    #[test]
    fn classify_stream_not_found_is_nats_nak() {
        let e = PublishError::new(PublishErrorKind::StreamNotFound);
        assert_eq!(classify_publish_error(&e), NotifyFailureReason::NatsNak);
    }

    #[test]
    fn classify_wrong_last_message_id_is_nats_nak() {
        let e = PublishError::new(PublishErrorKind::WrongLastMessageId);
        assert_eq!(classify_publish_error(&e), NotifyFailureReason::NatsNak);
    }

    #[test]
    fn classify_wrong_last_sequence_is_nats_nak() {
        let e = PublishError::new(PublishErrorKind::WrongLastSequence);
        assert_eq!(classify_publish_error(&e), NotifyFailureReason::NatsNak);
    }

    #[test]
    fn classify_max_ack_pending_is_nats_nak() {
        let e = PublishError::new(PublishErrorKind::MaxAckPending);
        assert_eq!(classify_publish_error(&e), NotifyFailureReason::NatsNak);
    }

    /// Issue #89 (`async-nats` 0.48 → 0.50): `MaxPayloadExceeded` is a
    /// new variant (added in 0.49, "add max payload validation where
    /// it was missing"). It is a CLIENT-SIDE pre-flight rejection
    /// (`Context::send_publish` checks payload size before taking an
    /// ack permit or touching the network), not a broker round-trip —
    /// but it is permanent for this message (retrying the identical
    /// payload always fails again) and operator-visible (fix the
    /// payload size or the server's `max_payload` config), so it
    /// belongs in the same NAK bucket as the broker-rejection variants,
    /// not `ConnectionLost`.
    #[test]
    fn classify_max_payload_exceeded_is_nats_nak() {
        let e = PublishError::new(PublishErrorKind::MaxPayloadExceeded);
        assert_eq!(classify_publish_error(&e), NotifyFailureReason::NatsNak);
    }

    #[test]
    fn classify_timed_out_is_connection_lost() {
        // `TimedOut` here is the publish-call-level timeout (not the
        // ack-future timeout, which is mapped to `AckTimeout` at the
        // caller site). Stays in the transport bucket.
        let e = PublishError::new(PublishErrorKind::TimedOut);
        assert_eq!(
            classify_publish_error(&e),
            NotifyFailureReason::ConnectionLost
        );
    }

    #[test]
    fn classify_broken_pipe_is_connection_lost() {
        let e = PublishError::new(PublishErrorKind::BrokenPipe);
        assert_eq!(
            classify_publish_error(&e),
            NotifyFailureReason::ConnectionLost
        );
    }

    #[test]
    fn classify_other_without_nak_wording_is_connection_lost() {
        let e = PublishError::new(PublishErrorKind::Other);
        // Default `Other` Display is "publish failed" — does not match
        // any NAK-wording substring, so the transport bucket is the
        // right default.
        assert_eq!(
            classify_publish_error(&e),
            NotifyFailureReason::ConnectionLost
        );
    }

    // -- NATS target safety net --------------------------------------------

    /// Also pins the order inside `notify`: the target is matched before the
    /// client is resolved. The notifier's address has nothing listening, so
    /// a `notify` that resolved the client first would answer with the
    /// connect failure (`nats_connect:…`) instead of `unsupported_target`.
    #[tokio::test]
    async fn notify_with_webhook_target_returns_failed_not_panic() {
        // `supports()` is the dispatcher's filter, but defensively the
        // adapter must not panic if it receives a misrouted target.
        let n = unreachable_notifier();
        let target = SubscriptionTarget::Webhook {
            url: url::Url::parse("https://example.com/hook").unwrap(),
            secret_ref: hort_domain::ports::secret_port::SecretRef {
                source: hort_domain::ports::secret_port::SecretSource::EnvVar,
                location: "HORT_WEBHOOK_SECRET".into(),
            },
        };
        let sub_id = SubscriptionId(Uuid::new_v4());
        let outcome = n.notify(&target, sub_id, &[]).await;
        match outcome {
            NotifyOutcome::Failed {
                reason: NotifyFailureReason::Other(s),
            } => assert_eq!(s, "unsupported_target"),
            other => panic!("expected Failed{{Other}}, got {other:?}"),
        }
    }

    // -- build_payload_bytes (schema_version round-trip) -------------------

    /// Wire-shape pin for invariant 7: `schema_version`
    /// is a public-API commitment. The NATS integration tests are gated
    /// on `HORT_TEST_NATS=1` so dev environments without Docker still need
    /// a pure unit assertion that the wire body carries `schema_version
    /// == 1`. A refactor that quietly dropped or renamed the field would
    /// trip this test without needing a broker.
    #[test]
    fn build_payload_bytes_emits_schema_version_one() {
        let sub_id = SubscriptionId(Uuid::new_v4());
        let bytes = build_payload_bytes(sub_id, &[]).expect("serialise");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("body parses as JSON");

        let schema_version = body
            .as_object()
            .expect("body is a JSON object")
            .get("schema_version")
            .expect("schema_version field is present on the wire");
        assert_eq!(
            schema_version,
            &serde_json::json!(1),
            "schema_version is the public-API commitment (invariant 7)"
        );
        assert_eq!(
            schema_version.as_u64(),
            Some(1),
            "schema_version must serialise as an unsigned integer"
        );
    }

    /// Companion check — the wire shape carries the documented sibling
    /// fields (`delivery_id`, `subscription_id`, `delivered_at`,
    /// `events`). Mirrors the webhook adapter's
    /// `body_is_json_with_required_fields` so a refactor that broke the
    /// cross-transport contract trips on both sides.
    #[test]
    fn build_payload_bytes_carries_all_documented_fields() {
        let sub_id = SubscriptionId(Uuid::new_v4());
        let bytes = build_payload_bytes(sub_id, &[]).expect("serialise");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("body parses as JSON");
        assert_eq!(
            body["subscription_id"],
            serde_json::json!(sub_id.0.to_string())
        );
        let delivery_id = body["delivery_id"]
            .as_str()
            .expect("delivery_id is a string");
        Uuid::parse_str(delivery_id).expect("delivery_id parses as uuid");
        let delivered_at = body["delivered_at"]
            .as_str()
            .expect("delivered_at is a string");
        chrono::DateTime::parse_from_rfc3339(delivered_at).expect("delivered_at is rfc3339");
        assert!(body["events"].is_array());
        assert_eq!(body["events"].as_array().unwrap().len(), 0);
    }

    // -- Extra-CA trust threading (ADR 0010) --------------------------------

    use hort_config::ExtraTrustAnchors;

    /// Generate a fully-valid self-signed X.509 CA via `rcgen` — the
    /// same generator + helper shape `hort-notifier-webhook` /
    /// `hort-adapters-upstream-http` use. Unlike the static truncated PEM
    /// in `hort-config`'s `extra_ca.rs` tests (which only needs to *parse*
    /// as PEM), the extra-CA root-store assertions push the cert into a real
    /// `rustls::RootCertStore`, which performs full trust-anchor
    /// validation and rejects a truncated cert. A real rcgen CA is the
    /// established workspace pattern for that path.
    fn make_ca_pem() -> String {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "notifier-nats extra-ca-test root CA".to_string(),
        );
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("generate CA keypair");
        params.self_signed(&key).expect("self-sign CA").pem()
    }

    fn one_anchor() -> ExtraTrustAnchors {
        ExtraTrustAnchors::parse_pem(make_ca_pem().as_bytes()).expect("rcgen CA PEM parses")
    }

    /// `Some(non-empty)` builds a `rustls::ClientConfig` containing the
    /// **system root store PLUS** the parsed extra anchor — system roots
    /// are NOT dropped (mirrors `build_rustls_client_config` in
    /// upstream-http). Asserted via the factored pure helper.
    #[test]
    fn build_nats_rustls_config_includes_system_roots_plus_extra() {
        // Baseline: how many roots the helper builds with an empty extra
        // set is the system count; with one extra cert it must be
        // system_count + 1. We can't call the helper with zero extras
        // (the connect path applies no config there), so assert the absolute
        // invariant: the resulting store contains strictly more roots
        // than the OS store alone, and exactly +cert_count more.
        let native = rustls_native_certs::load_native_certs();
        let system_count = native.certs.len();
        assert!(
            system_count > 0,
            "test host must have an OS trust store for this assertion"
        );

        let anchors = one_anchor();
        let roots = build_nats_root_store(&anchors).expect("root store builds");
        assert_eq!(
            roots.len(),
            system_count + anchors.cert_count(),
            "augmented store = system roots + extra anchors (system roots not dropped)"
        );

        // And the full ClientConfig builds without panicking.
        let cfg = build_nats_rustls_config(&anchors).expect("client config builds");
        // A `ClientConfig` built for client-auth-none always has an
        // empty client-auth cert resolver; the meaningful assertion is
        // that construction succeeded with the explicitly-passed
        // `aws_lc_rs` provider (no global-default-provider dependency /
        // panic). `tests/tls_handshake.rs` takes the same config through
        // a real handshake.
        let _ = cfg;
    }

    // -- NatsTransport::prepare ----------------------------------------------

    /// An address with nothing listening. Port 1 on loopback needs a
    /// privileged listener, so a connect there is refused at once.
    const UNREACHABLE: &str = "nats://127.0.0.1:1";

    /// A notifier whose broker does not exist. Building it opens nothing,
    /// so the tests that never reach a publish need no broker at all.
    fn unreachable_notifier() -> NatsNotifier {
        NatsNotifier::new(NatsTransport::prepare(UNREACHABLE, None).expect("prepare"))
    }

    /// The verdict a broker-less boot depends on: a configuration that can
    /// build a client is accepted although nothing answers at its address,
    /// because `prepare` never dials. Credentials are taken off the address
    /// the library will be handed.
    #[test]
    fn prepare_accepts_a_buildable_configuration_without_a_broker() {
        let t = NatsTransport::prepare("nats://hort:s3cret@127.0.0.1:1", None)
            .expect("a well-formed URL prepares with no broker behind it");
        assert_eq!(t.server.as_url_str(), "nats://127.0.0.1:1");
        assert_eq!(t.server.username(), None);
        assert_eq!(t.server.password(), None);

        // Same verdict with a bundle: the trust half is built here too.
        let anchors = one_anchor();
        NatsTransport::prepare("tls://127.0.0.1:1", Some(&anchors))
            .expect("a bundle that builds a root store prepares");
    }

    /// `Debug` names the sanitized address and nothing from the options,
    /// which hold the credentials.
    #[test]
    fn prepared_transport_debug_carries_no_secret() {
        let t = NatsTransport::prepare("nats://hort:s3cret@127.0.0.1:1", None).expect("prepare");
        let shown = format!("{t:?}");
        assert!(shown.contains("nats://127.0.0.1:1"), "got: {shown}");
        assert!(!shown.contains("s3cret"), "got: {shown}");
    }

    /// A URL hort cannot honour is refused by `prepare` — the
    /// configuration class — with the sentinel and the rule, never the value.
    #[test]
    fn prepare_refuses_an_unhonourable_url() {
        let err = NatsTransport::prepare("nats://topsecretuser:@127.0.0.1:1", None)
            .expect_err("a user with an empty password must be refused");
        assert!(matches!(err, DomainError::Invariant(_)), "got: {err:?}");
        let text = err.to_string();
        assert!(text.starts_with("nats_connect:"), "got: {text}");
        assert!(text.contains("empty password"), "got: {text}");
        assert!(!text.contains("topsecretuser"), "got: {text}");
    }

    /// A bundle whose entry rustls will not take as a trust anchor cannot
    /// produce a client either: refused by `prepare`, not at the first
    /// delivery.
    #[test]
    fn prepare_refuses_a_bundle_that_cannot_build_a_root_store() {
        // Three DER bytes in a well-formed PEM block: parses as PEM, is no
        // certificate.
        let garbage = ExtraTrustAnchors::parse_pem(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .expect("well-formed PEM parses");
        let err = NatsTransport::prepare("nats://127.0.0.1:1", Some(&garbage))
            .expect_err("an unusable trust anchor must be refused");
        let text = err.to_string();
        assert!(
            text.starts_with("nats_connect:extra CA bundle entry rejected"),
            "got: {text}"
        );
    }

    // -- NatsTransport::connect — what a failed attempt reports ------------

    /// Refused: the library's error, under the sentinel, as `Other`.
    #[tokio::test]
    async fn a_refused_connect_is_other_with_the_sentinel() {
        let t = NatsTransport::prepare(UNREACHABLE, None).expect("prepare");
        match t.connect().await {
            Err(NotifyFailureReason::Other(s)) => {
                assert!(s.starts_with("nats_connect:"), "got: {s}");
            }
            other => panic!("expected Other(nats_connect:…), got {other:?}"),
        }
    }

    /// hort's own bound firing is `ConnectTimeout`. The library's
    /// per-attempt timeout is raised past the bound so the bound is what
    /// fires; the listener is bound and never accepts, so the TCP connect
    /// completes from the kernel backlog and `INFO` never arrives.
    #[tokio::test]
    async fn outrunning_the_bound_is_connect_timeout() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("nats://{}", silent.local_addr().expect("addr"));
        let mut t = NatsTransport::prepare(&url, None).expect("prepare");
        t.options = t.options.connection_timeout(Duration::from_secs(60));
        let outcome = t.connect_within(Duration::from_millis(300)).await;
        assert_eq!(outcome.err(), Some(NotifyFailureReason::ConnectTimeout));
    }

    /// The bound sits above the library's own per-attempt timeout, so what
    /// the library bounds is reported as the library reports it, and
    /// `ConnectTimeout` is kept for what it does not. Against the same
    /// silent listener with the production bound, the library's 5 s fires
    /// first: the outcome is `Other` and arrives before `CONNECT_TIMEOUT`.
    /// A bound at or below the library's would turn this into
    /// `ConnectTimeout`.
    #[tokio::test]
    async fn the_library_timeout_fires_before_the_bound() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("nats://{}", silent.local_addr().expect("addr"));
        let t = NatsTransport::prepare(&url, None).expect("prepare");
        let started = std::time::Instant::now();
        match t.connect().await {
            Err(NotifyFailureReason::Other(s)) => {
                assert!(s.starts_with("nats_connect:"), "got: {s}");
                assert!(s.contains("timed out"), "got: {s}");
            }
            other => panic!("expected the library's own timeout, got {other:?}"),
        }
        assert!(started.elapsed() < CONNECT_TIMEOUT);
    }
}
