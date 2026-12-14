//! Real TLS handshake over the production connect path, for a `tls://`
//! URL and for a `nats://` URL whose server requires TLS.
//!
//! Every other test in this crate stops short of a handshake: the inline
//! suite asserts that trust anchors *parse* into a `RootCertStore`, and
//! `tests/jetstream_publish.rs` needs an operator-provided broker on a
//! plain `nats://` URL. So nothing in the tree executed the code path an
//! operator with a `tls://` broker runs, and the crypto provider that
//! path negotiates with was unobserved.
//!
//! This suite closes that: it stands up a loopback listener that speaks
//! just enough of the NATS protocol to reach the TLS upgrade (cleartext
//! `INFO` with `tls_required`, then the handshake, then `PONG` for the
//! client's `CONNECT`/`PING`), hands `NatsTransport::prepare` an rcgen CA
//! through `ExtraTrustAnchors`, and asserts `NatsTransport::connect` — the
//! attempt the notifier's first delivery makes — succeeds: our
//! `rustls::ClientConfig`, async-nats' plumbing, a verified certificate
//! chain, in-process and with no env-var opt-in.
//!
//! The counter-assertion is what makes the positive case mean anything:
//! the same handshake against a server whose CA is *not* in the bundle
//! must fail certificate verification (`UnknownIssuer`), not time out and
//! not fail to connect. Without it the test could not tell a verified
//! handshake from a listener that accepted anything.
//!
//! Both tests run over **both** schemes. A `tls://` URL demands TLS by
//! itself; a `nats://` URL gets it because the server's `INFO` says
//! `tls_required`, and the bundle's trust has to reach that connection
//! too — the deployment "internal CA, `nats://` URL, broker that requires
//! TLS". A build that attached the bundle's `ClientConfig` to `tls://`
//! URLs only would pass the `tls://` half and fail the `nats://` one.
//!
//! The last test is the wire evidence for "a server whose `INFO` requires
//! TLS still gets it" on a `nats://` URL: a plaintext listener that claims
//! `tls_required` must receive a TLS ClientHello and nothing else — no
//! cleartext `CONNECT`, and so no credential.
//!
//! Scope, stated honestly: this covers a non-empty bundle, the case in
//! which the one `ConnectOptions` chain carries hort's own
//! `rustls::ClientConfig` (OS roots plus the bundle, with the crypto
//! provider named explicitly). Without a bundle the same chain carries no
//! `ClientConfig` at all, and async-nats builds its own from the OS roots
//! when a connection uses TLS; a self-signed CA cannot be made trusted
//! there, so that case gets no handshake test here.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use async_nats::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use async_nats::rustls::ServerConfig;
use hort_config::ExtraTrustAnchors;
use hort_domain::ports::event_notifier::NotifyFailureReason;
use hort_notifier_nats::NatsTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

/// How long the client gets to complete (or fail) the handshake. Loopback
/// only — a deadline this generous can only be hit by a hang, and a hang
/// is a failure the suite must report rather than wait out.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(20);

/// A self-signed CA plus a server leaf it signed.
struct TestPki {
    /// PEM of the CA, for `ExtraTrustAnchors::parse_pem`.
    ca_pem: String,
    /// The leaf chain the listener presents.
    leaf_chain: Vec<CertificateDer<'static>>,
    /// The leaf's private key.
    leaf_key: PrivateKeyDer<'static>,
}

/// Generate a CA and a `127.0.0.1` server leaf signed by it. `label`
/// distinguishes one PKI from another in the subject DNs, so a leaf signed
/// by one CA is reported `UnknownIssuer` against the other rather than
/// `BadSignature` — two CAs sharing a DN look to webpki like one issuer
/// with a bad signature, which would make the counter-assertion's error
/// depend on the test's naming rather than on trust.
///
/// The leaf carries an **IP** SAN rather than a DNS name because
/// async-nats verifies the certificate against the host as written in the
/// URL (`Connector::tls_name`): a `tls://127.0.0.1:<port>` URL produces an
/// `IpAddress` server name, so a DNS-only leaf would fail the name check
/// for a reason unrelated to trust. An IP SAN also keeps the test off the
/// resolver — `localhost` can resolve to `::1` while the listener is bound
/// to `127.0.0.1`.
fn test_pki(label: &str) -> TestPki {
    let ca_key = rcgen::KeyPair::generate().expect("generate CA keypair");
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("notifier-nats tls-handshake-test {label} root CA"),
    );
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_pem = ca_params.self_signed(&ca_key).expect("self-sign CA").pem();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let leaf_key = rcgen::KeyPair::generate().expect("generate leaf keypair");
    let mut leaf_params = rcgen::CertificateParams::default();
    leaf_params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("notifier-nats tls-handshake-test {label} server"),
    );
    leaf_params.subject_alt_names =
        vec![rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf with CA");

    TestPki {
        ca_pem,
        leaf_chain: vec![leaf.der().clone()],
        leaf_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

/// Server-side rustls config presenting `pki`'s leaf.
///
/// The listener names aws-lc-rs explicitly, as `build_nats_rustls_config`
/// does on the client side: both halves use the workspace's single rustls
/// provider, so a completed handshake is not evidence that two different
/// backends interoperate. What it proves is that the production client
/// config works against a CA-signed leaf whose CA arrives through the
/// extra trust anchors.
///
/// Naming the provider also keeps the listener independent of the process
/// default, which nothing on this test's path installs before the config
/// is built: a default-resolving constructor would fall back to rustls'
/// crate features, and with more than one provider feature enabled it
/// panics rather than pick one.
fn server_config(pki: &TestPki) -> ServerConfig {
    ServerConfig::builder_with_provider(Arc::new(
        async_nats::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs serves rustls' default protocol versions")
    .with_no_client_auth()
    .with_single_cert(pki.leaf_chain.clone(), pki.leaf_key.clone_key())
    .expect("server config accepts the rcgen leaf + key")
}

/// What the fake broker observed on its single connection.
type ListenerOutcome = Result<(), String>;

/// The two schemes a bundle's trust must reach: one that demands TLS, and
/// one that gets it because the server requires it.
const SCHEMES: [&str; 2] = ["tls", "nats"];

/// Bind a loopback listener that speaks enough NATS to reach the TLS
/// upgrade, and report what the handshake did.
///
/// Sequence (the real one): cleartext `INFO` advertising `tls_required`,
/// the client's TLS upgrade, then `PONG` once the client's `CONNECT`/`PING`
/// arrives. `version` is held below 2.12.0 because async-nats waits for a
/// second `INFO` after the first `PONG` from servers at or above that
/// release.
///
/// Port 0 — the assigned port is read back from the bound socket.
async fn spawn_fake_tls_broker(config: ServerConfig) -> (u16, oneshot::Receiver<ListenerOutcome>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind ephemeral loopback port");
    let port = listener.local_addr().expect("read assigned port").port();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let (tx, rx) = oneshot::channel();

    tokio::spawn(async move {
        let outcome = serve_one(&listener, &acceptor, port).await;
        // The listener stays bound until the task returns, so a client
        // retry sees a refused port rather than a silent hang.
        let _ = tx.send(outcome);
    });

    (port, rx)
}

async fn serve_one(listener: &TcpListener, acceptor: &TlsAcceptor, port: u16) -> ListenerOutcome {
    let (mut sock, _peer) = listener
        .accept()
        .await
        .map_err(|e| format!("accept: {e}"))?;

    // NATS upgrades *after* the first INFO unless the client sets
    // handshake-first, so this line is cleartext.
    let info = format!(
        "INFO {{\"server_id\":\"HORT-TEST\",\"server_name\":\"hort-test\",\
         \"version\":\"2.10.9\",\"proto\":1,\"host\":\"127.0.0.1\",\"port\":{port},\
         \"headers\":true,\"tls_required\":true,\"tls_available\":true,\
         \"max_payload\":1048576,\"jetstream\":true}}\r\n"
    );
    sock.write_all(info.as_bytes())
        .await
        .map_err(|e| format!("write INFO: {e}"))?;
    sock.flush().await.map_err(|e| format!("flush INFO: {e}"))?;

    let mut tls = acceptor
        .accept(sock)
        .await
        .map_err(|e| format!("tls accept: {e}"))?;

    // Inside TLS: the client sends CONNECT then PING and waits for PONG.
    let mut buf = [0u8; 1024];
    loop {
        let read = tls
            .read(&mut buf)
            .await
            .map_err(|e| format!("read CONNECT/PING: {e}"))?;
        if read == 0 {
            return Err("client closed before PING".to_string());
        }
        if buf[..read]
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"PING"))
        {
            break;
        }
    }
    tls.write_all(b"PONG\r\n")
        .await
        .map_err(|e| format!("write PONG: {e}"))?;
    tls.flush().await.map_err(|e| format!("flush PONG: {e}"))?;
    Ok(())
}

/// `prepare` at boot, then the one `connect` attempt the first delivery
/// makes; a failure comes back as the reason text an operator reads.
async fn connect(url: &str, anchors: &ExtraTrustAnchors) -> Result<async_nats::Client, String> {
    let transport = NatsTransport::prepare(url, Some(anchors)).expect("the bundle prepares");
    transport.connect().await.map_err(|reason| match reason {
        NotifyFailureReason::Other(text) => text,
        other => format!("{other:?}"),
    })
}

/// One anchor bundle from a PEM CA.
fn anchors_from(ca_pem: &str) -> ExtraTrustAnchors {
    ExtraTrustAnchors::parse_pem(ca_pem.as_bytes()).expect("rcgen CA PEM parses")
}

/// The operator's path, end to end: `HORT_EXTRA_CA_BUNDLE`-shaped trust
/// anchors reach the connect path over `tls://` and the TLS
/// handshake completes against a server presenting a leaf signed by that
/// CA.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_ca_anchors_complete_a_tls_handshake_on_the_connect_path() {
    for scheme in SCHEMES {
        handshake_with_the_signing_ca(scheme).await;
    }
}

async fn handshake_with_the_signing_ca(scheme: &str) {
    let pki = test_pki("broker");
    let anchors = anchors_from(&pki.ca_pem);
    let (port, listener_outcome) = spawn_fake_tls_broker(server_config(&pki)).await;

    let connected = tokio::time::timeout(
        HANDSHAKE_DEADLINE,
        connect(&format!("{scheme}://127.0.0.1:{port}"), &anchors),
    )
    .await
    .expect("connect resolves within the deadline");

    let server_said = tokio::time::timeout(HANDSHAKE_DEADLINE, listener_outcome)
        .await
        .expect("listener reports within the deadline")
        .expect("listener task does not drop its reporting channel");

    assert_eq!(
        server_said,
        Ok(()),
        "{scheme}://: the listener must have completed the TLS handshake and answered PING"
    );
    assert!(
        connected.is_ok(),
        "connect over {scheme}:// with the signing CA in the bundle must succeed, got {:?}",
        connected.err()
    );
}

/// Counter-assertion: withhold the signing CA (the bundle carries an
/// unrelated CA instead, so the custom-rustls branch is still the one
/// under test) and the handshake must fail **certificate verification** —
/// not connect, not time out. Without this, the positive test could not
/// distinguish a verified chain from a client that trusts anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withholding_the_signing_ca_fails_certificate_verification() {
    for scheme in SCHEMES {
        handshake_without_the_signing_ca(scheme).await;
    }
}

async fn handshake_without_the_signing_ca(scheme: &str) {
    let pki = test_pki("broker");
    let unrelated = test_pki("unrelated");
    let anchors = anchors_from(&unrelated.ca_pem);
    let (port, listener_outcome) = spawn_fake_tls_broker(server_config(&pki)).await;

    let connected = tokio::time::timeout(
        HANDSHAKE_DEADLINE,
        connect(&format!("{scheme}://127.0.0.1:{port}"), &anchors),
    )
    .await
    .expect("connect resolves within the deadline");

    let Err(err) = connected else {
        panic!("{scheme}://: connect must not succeed without the signing CA in the bundle")
    };
    assert!(
        err.contains("UnknownIssuer"),
        "{scheme}://: expected a certificate-verification failure naming UnknownIssuer, \
         got: {err}"
    );
    assert!(
        err.starts_with("nats_connect:"),
        "connect errors keep the nats_connect: sentinel (ADR 0010), got: {err}"
    );

    // The server side must have seen the handshake rejected, which is what
    // rules out "the client never got that far".
    let server_said = tokio::time::timeout(HANDSHAKE_DEADLINE, listener_outcome)
        .await
        .expect("listener reports within the deadline")
        .expect("listener task does not drop its reporting channel");
    let server_err = server_said.expect_err("listener must not report a completed handshake");
    assert!(
        server_err.starts_with("tls accept:"),
        "{scheme}://: the failure must occur in the TLS handshake, got: {server_err}"
    );
}

/// A `nats://` URL whose server's `INFO` requires TLS gets TLS: against a
/// plaintext listener that claims `tls_required` and never answers the
/// handshake, the first and only thing the client writes is a TLS
/// ClientHello — no cleartext `CONNECT`, so not the password the URL
/// carries. With a bundle, the case where hort's own `ClientConfig` is in
/// the chain; and without, where async-nats builds its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_requiring_tls_gets_a_client_hello_and_no_cleartext_connect() {
    let pki = test_pki("broker");
    let anchors = anchors_from(&pki.ca_pem);
    for bundle in [Some(&anchors), None] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind ephemeral loopback port");
        let port = listener.local_addr().expect("read assigned port").port();
        let first_record = tokio::spawn(async move { read_first_record(&listener, port).await });

        let transport = NatsTransport::prepare(
            &format!("nats://hort:topsecretpass@127.0.0.1:{port}"),
            bundle,
        )
        .expect("the URL and bundle prepare");
        let connected = tokio::time::timeout(HANDSHAKE_DEADLINE, transport.connect())
            .await
            .expect("connect resolves within the deadline");

        let received = tokio::time::timeout(HANDSHAKE_DEADLINE, first_record)
            .await
            .expect("listener reports within the deadline")
            .expect("listener task does not panic")
            .unwrap_or_else(|e| panic!("bundle {}: {e}", bundle.is_some()));
        assert_eq!(
            &received[..1],
            &[0x16],
            "bundle {}: the first byte must open a TLS handshake record, got {:?}",
            bundle.is_some(),
            String::from_utf8_lossy(&received)
        );
        assert_eq!(
            received[5],
            0x01,
            "bundle {}: the record must carry a ClientHello",
            bundle.is_some()
        );
        for needle in [&b"CONNECT"[..], &b"topsecretpass"[..]] {
            assert!(
                !received.windows(needle.len()).any(|w| w == needle),
                "bundle {}: nothing in cleartext may reach a server that requires TLS",
                bundle.is_some()
            );
        }
        let reason = connected.expect_err("a listener that never completes TLS is not a client");
        let text = format!("{reason:?}");
        assert!(text.contains("nats_connect:"), "got: {text}");
        assert!(!text.contains("topsecretpass"), "got: {text}");
    }
}

/// Accept one connection, send a plaintext `INFO` claiming `tls_required`,
/// and return the client's first TLS record — header plus body, exactly as
/// many bytes as the header declares — then hang up. Whatever the client
/// wrote first is in it, which is the point: a cleartext `CONNECT` would
/// arrive here instead.
async fn read_first_record(listener: &TcpListener, port: u16) -> Result<Vec<u8>, String> {
    let (mut sock, _peer) = listener
        .accept()
        .await
        .map_err(|e| format!("accept: {e}"))?;
    let info = format!(
        "INFO {{\"server_id\":\"HORT-TEST\",\"server_name\":\"hort-test\",\
         \"version\":\"2.10.9\",\"proto\":1,\"host\":\"127.0.0.1\",\"port\":{port},\
         \"headers\":true,\"tls_required\":true,\"max_payload\":1048576}}\r\n"
    );
    sock.write_all(info.as_bytes())
        .await
        .map_err(|e| format!("write INFO: {e}"))?;
    let mut header = [0u8; 5];
    sock.read_exact(&mut header)
        .await
        .map_err(|e| format!("read record header: {e}"))?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut record = header.to_vec();
    record.resize(5 + len, 0);
    sock.read_exact(&mut record[5..])
        .await
        .map_err(|e| format!("read record body: {e}"))?;
    Ok(record)
}
