//! What the NATS connect path puts on the wire against a broker that does
//! **not** offer TLS, and when the notifier opens that connection.
//!
//! `tests/tls_handshake.rs` covers the `tls://` leg. This suite covers the
//! other one: a cleartext `nats://` broker, reached with and without the
//! process-wide extra-CA bundle, and with each form of URL userinfo hort
//! accepts. Its loopback listener speaks just enough NATS to get the
//! client's `CONNECT` — cleartext `INFO` without `tls_required` or
//! `tls_available`, then `PONG` once `CONNECT`/`PING` arrive — and hands the
//! parsed `CONNECT` JSON back to the test.
//!
//! The claim "the credentials arrive" is a claim about that `CONNECT`
//! message, so every credential assertion here is made on the JSON the
//! client wrote to the socket: the `user`, `pass` and `auth_token` fields,
//! as values. No test double stands between the client and the assertion.
//!
//! The connect path is the production one: `NatsTransport::prepare` (what
//! the composition root runs at boot) and `NatsTransport::connect` (what
//! the notifier's first delivery runs).
//!
//! The second half of the suite is about *when* the notifier connects, and
//! its instrument is a count of the connections a loopback listener
//! accepted (`CountingBroker`). That listener also answers a JetStream
//! publish with a `PubAck` when told to, so a `Delivered` there means the
//! adapter's own publish-and-ack path completed over the connection it
//! opened lazily — against a listener, not a broker: nothing is stored.
//!
//! Scope, stated honestly: a listener cannot say whether a real broker
//! would *accept* those credentials, nor what it answers when they are
//! wrong. That half is in the `HORT_TEST_NATS`-gated
//! `tests/jetstream_publish.rs`.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hort_config::ExtraTrustAnchors;
use hort_domain::entities::subscription::{SubscriptionId, SubscriptionTarget};
use hort_domain::ports::event_notifier::{EventNotifier, NotifyFailureReason, NotifyOutcome};
use hort_notifier_nats::{NatsNotifier, NatsTransport};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Loopback only — a deadline this generous can only be hit by a hang.
const DEADLINE: Duration = Duration::from_secs(20);

/// What the listener saw: the `CONNECT` JSON, or why it never got one.
type ListenerOutcome = Result<Value, NoConnect>;

/// Why the listener has no `CONNECT` to report — and every byte the client
/// wrote before then, so a test can tell "nothing was written" from "a
/// `CONNECT` was written and the client then hung up", which both end here.
#[derive(Debug)]
struct NoConnect {
    why: String,
    received: Vec<u8>,
}

/// Bind a cleartext loopback listener, serve one connection, and report the
/// client's `CONNECT` payload.
///
/// `version` is held below 2.12.0 because async-nats waits for a second
/// `INFO` after the first `PONG` from servers at or above that release.
async fn spawn_plaintext_broker() -> (u16, oneshot::Receiver<ListenerOutcome>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind ephemeral loopback port");
    let port = listener.local_addr().expect("read assigned port").port();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let outcome = serve_one(&listener, port).await;
        let _ = tx.send(outcome);
    });
    (port, rx)
}

/// The cleartext `INFO` line: no `tls_required`, no `tls_available` — a
/// broker that does not offer TLS at all, which is the deployment the
/// incident ran.
fn info_line(port: u16) -> String {
    format!(
        "INFO {{\"server_id\":\"HORT-TEST\",\"server_name\":\"hort-test\",\
         \"version\":\"2.10.9\",\"proto\":1,\"host\":\"127.0.0.1\",\"port\":{port},\
         \"headers\":true,\"max_payload\":1048576,\"jetstream\":true}}\r\n"
    )
}

async fn serve_one(listener: &TcpListener, port: u16) -> ListenerOutcome {
    let mut received = Vec::new();
    let outcome = read_connect(listener, port, &mut received).await;
    outcome.map_err(|why| NoConnect { why, received })
}

/// Serve one connection up to `PONG`, collecting what the client wrote
/// into `received`, and parse its `CONNECT`.
async fn read_connect(
    listener: &TcpListener,
    port: u16,
    received: &mut Vec<u8>,
) -> Result<Value, String> {
    let (mut sock, _peer) = listener
        .accept()
        .await
        .map_err(|e| format!("accept: {e}"))?;

    let info = info_line(port);
    sock.write_all(info.as_bytes())
        .await
        .map_err(|e| format!("write INFO: {e}"))?;

    let mut buf = [0u8; 4096];
    while !received.windows(6).any(|w| w == b"PING\r\n") {
        let read = sock
            .read(&mut buf)
            .await
            .map_err(|e| format!("read CONNECT/PING: {e}"))?;
        if read == 0 {
            return Err(format!(
                "client closed before PING; received {:?}",
                String::from_utf8_lossy(received)
            ));
        }
        received.extend_from_slice(&buf[..read]);
    }
    sock.write_all(b"PONG\r\n")
        .await
        .map_err(|e| format!("write PONG: {e}"))?;

    let text = std::str::from_utf8(received).map_err(|e| format!("non-UTF-8 CONNECT: {e}"))?;
    let json = text
        .lines()
        .find_map(|line| line.strip_prefix("CONNECT "))
        .ok_or_else(|| format!("no CONNECT line in {text:?}"))?;
    serde_json::from_str(json).map_err(|e| format!("CONNECT is not JSON ({e}): {json}"))
}

/// A failed connect's reason as the text an operator reads in
/// `last_failure.reason`.
fn reason_text(reason: NotifyFailureReason) -> String {
    match reason {
        NotifyFailureReason::Other(text) => text,
        other => format!("{other:?}"),
    }
}

/// Connect `url` (with `{port}` substituted) through the production path —
/// `prepare` at boot, `connect` at the first delivery — and return the
/// listener's view of the connection plus the connect result rendered as
/// text.
async fn connect_and_capture(
    url_template: &str,
    anchors: Option<&ExtraTrustAnchors>,
) -> (ListenerOutcome, Result<(), String>) {
    let (port, outcome) = spawn_plaintext_broker().await;
    let url = url_template.replace("{port}", &port.to_string());
    let transport = NatsTransport::prepare(&url, anchors)
        .unwrap_or_else(|e| panic!("prepare must accept {url_template}: {e}"));
    let connected = tokio::time::timeout(DEADLINE, transport.connect())
        .await
        .expect("connect resolves within the deadline")
        .map(|_| ())
        .map_err(reason_text);
    let seen = tokio::time::timeout(DEADLINE, outcome)
        .await
        .expect("listener reports within the deadline")
        .expect("listener task does not drop its reporting channel");
    (seen, connected)
}

/// The `CONNECT` JSON, asserting the connect itself succeeded.
async fn connect_json(url_template: &str, anchors: Option<&ExtraTrustAnchors>) -> Value {
    let (seen, connected) = connect_and_capture(url_template, anchors).await;
    assert_eq!(
        connected,
        Ok(()),
        "connect to a cleartext broker must succeed"
    );
    let json = seen.expect("the listener must have read the client's CONNECT");
    eprintln!("CONNECT {json}");
    json
}

/// One rcgen CA as an `HORT_EXTRA_CA_BUNDLE`-shaped bundle.
fn one_anchor() -> ExtraTrustAnchors {
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "notifier-nats connect-wire-test root CA".to_string(),
    );
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().expect("generate CA keypair");
    let pem = params.self_signed(&key).expect("self-sign CA").pem();
    ExtraTrustAnchors::parse_pem(pem.as_bytes()).expect("rcgen CA PEM parses")
}

fn field<'a>(json: &'a Value, name: &str) -> &'a Value {
    json.get(name)
        .unwrap_or_else(|| panic!("CONNECT carries no {name:?} field: {json}"))
}

/// The incident's combination: an extra-CA bundle is configured for the
/// process, and the NATS URL is `nats://` against a broker that does not
/// offer TLS. The bundle adds trust; it must not turn the connection into
/// one that demands TLS. The connect succeeds and the client's `CONNECT`
/// reaches the broker in cleartext.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bundle_with_a_nats_url_connects_to_a_broker_without_tls() {
    let anchors = one_anchor();
    let json = connect_json("nats://127.0.0.1:{port}", Some(&anchors)).await;
    assert_eq!(
        field(&json, "tls_required"),
        &Value::Bool(false),
        "nothing asked for TLS on a nats:// URL, so CONNECT must say so"
    );
}

/// The same broker without a bundle — the configuration that already
/// worked — still connects, so the two cases differ only in trust.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_bundle_with_a_nats_url_connects_to_a_broker_without_tls() {
    let json = connect_json("nats://127.0.0.1:{port}", None).await;
    assert_eq!(field(&json, "tls_required"), &Value::Bool(false));
}

/// No userinfo: all three credential fields are null on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_userinfo_sends_no_credentials() {
    let json = connect_json("nats://127.0.0.1:{port}", None).await;
    assert_eq!(field(&json, "user"), &Value::Null);
    assert_eq!(field(&json, "pass"), &Value::Null);
    assert_eq!(field(&json, "auth_token"), &Value::Null);
}

/// `user:password@` reaches `CONNECT` as `user` + `pass`, and no token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_and_password_reach_connect() {
    let json = connect_json("nats://hort:s3cret@127.0.0.1:{port}", None).await;
    assert_eq!(field(&json, "user"), &Value::from("hort"));
    assert_eq!(field(&json, "pass"), &Value::from("s3cret"));
    assert_eq!(field(&json, "auth_token"), &Value::Null);
}

/// `token@` reaches `CONNECT` as `auth_token`, and `user` / `pass` stay
/// null — the userinfo's username slot is the token, not a user name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_reaches_connect_as_auth_token() {
    let json = connect_json("nats://t0ken-value@127.0.0.1:{port}", None).await;
    assert_eq!(field(&json, "auth_token"), &Value::from("t0ken-value"));
    assert_eq!(field(&json, "user"), &Value::Null);
    assert_eq!(field(&json, "pass"), &Value::Null);
}

/// Credentials and a bundle together on `nats://`: both effects hold at
/// once — cleartext connect, credentials on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_and_a_bundle_together_on_a_nats_url() {
    let anchors = one_anchor();
    let json = connect_json("nats://hort:s3cret@127.0.0.1:{port}", Some(&anchors)).await;
    assert_eq!(field(&json, "user"), &Value::from("hort"));
    assert_eq!(field(&json, "pass"), &Value::from("s3cret"));
    assert_eq!(field(&json, "tls_required"), &Value::Bool(false));
}

/// Each reserved character, percent-encoded in the URL, reaches `CONNECT`
/// decoded exactly once: `%40` → `@`, `%3A` → `:`, `%25` → `%`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn percent_encoded_userinfo_is_decoded_once_on_the_wire() {
    let json = connect_json("nats://us%40er%3Ax:p%25w%3Ad%40@127.0.0.1:{port}", None).await;
    assert_eq!(field(&json, "user"), &Value::from("us@er:x"));
    assert_eq!(field(&json, "pass"), &Value::from("p%w:d@"));

    let json = connect_json("nats://t%40k%3An%25@127.0.0.1:{port}", None).await;
    assert_eq!(field(&json, "auth_token"), &Value::from("t@k:n%"));
}

/// The pair that tells one decode from two: `pw%2540x` is `pw%40x` after
/// one decode and `pw@x` after two. The wire must carry `pw%40x`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_double_encoded_secret_reaches_connect_decoded_once() {
    let json = connect_json("nats://hort:pw%2540x@127.0.0.1:{port}", None).await;
    assert_eq!(field(&json, "pass"), &Value::from("pw%40x"));
    assert_ne!(field(&json, "pass"), &Value::from("pw@x"));
}

/// A URL hort cannot honour is refused by `prepare`, before any connection
/// can be attempted, with the connect sentinel and without the secret in
/// the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unhonourable_url_is_refused_before_connecting() {
    let err = match NatsTransport::prepare("nats://topsecretuser:@127.0.0.1:1", None) {
        Ok(_) => panic!("a user with an empty password must be refused"),
        Err(e) => e.to_string(),
    };
    assert!(err.starts_with("nats_connect:"), "got: {err}");
    assert!(
        err.contains("empty password"),
        "the rule is named, got: {err}"
    );
    assert!(
        !err.contains("topsecretuser"),
        "the value is not, got: {err}"
    );
}

/// Counter-assertion for the transport half: `tls_optional()` leaves TLS
/// to the URL and the server, it does not switch it off. A `tls://` URL —
/// the instrument for demanding TLS — against the same cleartext broker
/// must still refuse to proceed without TLS, bundle or not.
///
/// The refusal must name the URL as what asked for TLS — an option asking
/// for it (`require_tls`, `tls_first`) is named by the option instead — and
/// the listener must have read **nothing**: not a `CONNECT`, and so not the
/// password, which "the client hung up before `PING`" alone would not
/// rule out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tls_url_still_demands_tls_from_a_broker_without_it() {
    let anchors = one_anchor();
    for bundle in [Some(&anchors), None] {
        let (seen, connected) =
            connect_and_capture("tls://hort:s3cret@127.0.0.1:{port}", bundle).await;
        let err = connected.expect_err("tls:// must not connect to a broker without TLS");
        assert!(err.starts_with("nats_connect:"), "got: {err}");
        assert!(
            err.contains("asks for TLS") && err.contains("does not offer it"),
            "the refusal must be the TLS requirement, got: {err}"
        );
        assert!(
            err.contains("the URL \"tls://127.0.0.1:") && err.contains("\" asks for TLS"),
            "the URL, quoted without its userinfo, is what asked for TLS, got: {err}"
        );
        assert!(!err.contains("s3cret"), "got: {err}");
        let no_connect = seen.expect_err("no CONNECT may reach a broker that a tls:// URL refused");
        assert!(
            no_connect.received.is_empty(),
            "nothing may be written to a broker that a tls:// URL refused, got {:?} ({})",
            String::from_utf8_lossy(&no_connect.received),
            no_connect.why
        );
    }
}

// ---------------------------------------------------------------------------
// When the notifier connects: one client, opened on the first delivery.
// ---------------------------------------------------------------------------

/// What one accepted connection does.
#[derive(Clone, Copy, Debug)]
enum Conn {
    /// Close the socket before sending `INFO`: the client's connect attempt
    /// fails, as it does against a broker that is not up yet.
    DropBeforeInfo,
    /// Handshake, then answer the first `acks` publishes on this connection
    /// with a JetStream `PubAck` and leave every later one unanswered — the
    /// client's ack wait then runs out, a delivery failure on a connection
    /// that is still open.
    Serve { acks: usize },
}

/// A cleartext loopback listener that counts the connections it accepts
/// and records every publish it reads, by connection.
///
/// The `n`th accepted connection (from 0) behaves as `script[n]`; one past
/// the script behaves as its last entry, so a test that opens more
/// connections than it should reports the surplus in the count rather than
/// as an unrelated failure.
struct CountingBroker {
    port: u16,
    accepted: Arc<AtomicUsize>,
    /// `(connection index, subject)` per publish, in arrival order.
    published: Arc<Mutex<Vec<(usize, String)>>>,
}

impl CountingBroker {
    async fn spawn(script: Vec<Conn>) -> Self {
        assert!(!script.is_empty());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind ephemeral loopback port");
        let port = listener.local_addr().expect("read assigned port").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let published = Arc::new(Mutex::new(Vec::new()));
        let (count, log) = (accepted.clone(), published.clone());
        tokio::spawn(async move {
            loop {
                let Ok((sock, _peer)) = listener.accept().await else {
                    return;
                };
                let index = count.fetch_add(1, Ordering::SeqCst);
                let behaviour = script[index.min(script.len() - 1)];
                let log = log.clone();
                tokio::spawn(async move {
                    if let Conn::Serve { acks } = behaviour {
                        // Errors end this connection only; the count and the
                        // publish log are what the tests read.
                        let _ = serve_counted(sock, port, index, acks, log).await;
                    }
                    // `DropBeforeInfo`: `sock` drops here, unwritten.
                });
            }
        });
        Self {
            port,
            accepted,
            published,
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn published(&self) -> Vec<(usize, String)> {
        self.published.lock().expect("publish log").clone()
    }

    /// The notifier production builds: a transport prepared at "boot", no
    /// connection opened.
    fn notifier(&self) -> NatsNotifier {
        let url = format!("nats://127.0.0.1:{}", self.port);
        NatsNotifier::new(NatsTransport::prepare(&url, None).expect("prepare"))
    }
}

/// Serve one handshaken connection until the client closes it: answer
/// `PING`, learn the inbox subscription's `sid`, record each publish and
/// `PubAck` the first `acks` of them.
async fn serve_counted(
    mut sock: tokio::net::TcpStream,
    port: u16,
    index: usize,
    acks: usize,
    log: Arc<Mutex<Vec<(usize, String)>>>,
) -> Result<(), String> {
    sock.write_all(info_line(port).as_bytes())
        .await
        .map_err(|e| format!("write INFO: {e}"))?;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut sid = String::from("0");
    let mut acked = 0usize;
    loop {
        // Consume every complete protocol op in `buf`.
        while let Some(eol) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..eol]).into_owned();
            let words: Vec<&str> = line.split_whitespace().collect();
            let op = words.first().map(|w| w.to_ascii_uppercase());
            // `PUB <subject> [reply] <len>` / `HPUB <subject> [reply] <hlen> <len>`
            // carry a payload of `<len>` bytes plus CRLF after the line.
            let (payload_len, reply) = match op.as_deref() {
                Some("PUB") => (
                    words.last().and_then(|n| n.parse::<usize>().ok()),
                    (words.len() == 4).then(|| words[2].to_string()),
                ),
                Some("HPUB") => (
                    words.last().and_then(|n| n.parse::<usize>().ok()),
                    (words.len() == 5).then(|| words[2].to_string()),
                ),
                _ => (None, None),
            };
            let consumed = match payload_len {
                Some(len) if buf.len() < eol + 2 + len + 2 => break, // payload incomplete
                Some(len) => eol + 2 + len + 2,
                None => eol + 2,
            };
            match op.as_deref() {
                Some("PING") => sock
                    .write_all(b"PONG\r\n")
                    .await
                    .map_err(|e| format!("write PONG: {e}"))?,
                Some("SUB") => sid = words.last().copied().unwrap_or("0").to_string(),
                Some("PUB") | Some("HPUB") => {
                    log.lock()
                        .expect("publish log")
                        .push((index, words[1].to_string()));
                    if let Some(reply) = reply.filter(|_| acked < acks) {
                        acked += 1;
                        let ack = format!("{{\"stream\":\"HORT_TEST\",\"seq\":{acked}}}");
                        let msg = format!("MSG {reply} {sid} {}\r\n{ack}\r\n", ack.len());
                        sock.write_all(msg.as_bytes())
                            .await
                            .map_err(|e| format!("write PubAck: {e}"))?;
                    }
                }
                _ => {} // CONNECT, PONG, UNSUB: nothing to answer.
            }
            buf.drain(..consumed);
        }
        let read = sock
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if read == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

fn nats_target(subject: &str) -> SubscriptionTarget {
    SubscriptionTarget::NatsJetStream {
        subject: subject.to_string(),
    }
}

fn a_subscription() -> SubscriptionId {
    SubscriptionId(uuid::Uuid::new_v4())
}

/// One client per process: two first deliveries running at the same time
/// share one connect. Asserted on the listener's accept count (a
/// *connection* claim) and on both outcomes plus the publish log (a
/// *delivery* claim: both publishes travelled over connection 0 and were
/// acknowledged).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_first_deliveries_open_one_connection() {
    let broker = CountingBroker::spawn(vec![Conn::Serve { acks: 2 }]).await;
    let notifier = broker.notifier();
    let target = nats_target("hort.events.concurrent-first");

    let (first, second) = tokio::time::timeout(DEADLINE, async {
        tokio::join!(
            notifier.notify(&target, a_subscription(), &[]),
            notifier.notify(&target, a_subscription(), &[]),
        )
    })
    .await
    .expect("both deliveries resolve within the deadline");

    assert_eq!(first, NotifyOutcome::Delivered);
    assert_eq!(second, NotifyOutcome::Delivered);
    assert_eq!(
        broker.accepted(),
        1,
        "two concurrent first deliveries must share one connection"
    );
    assert_eq!(
        broker.published(),
        vec![
            (0, "hort.events.concurrent-first".to_string()),
            (0, "hort.events.concurrent-first".to_string())
        ]
    );
}

/// A failed first connect does not poison the notifier: the first delivery
/// fails with the connect's own reason, and a later delivery connects anew
/// and is acknowledged — no restart in between.
///
/// The first outcome is a *connection* claim (the reason is the connect
/// sentinel, and the listener saw no publish); the second is a *delivery*
/// claim against a listener (`Delivered` after a `PubAck` on connection 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_first_connect_is_retried_by_the_next_delivery() {
    let broker = CountingBroker::spawn(vec![Conn::DropBeforeInfo, Conn::Serve { acks: 1 }]).await;
    let notifier = broker.notifier();
    let target = nats_target("hort.events.after-a-failed-first");

    let first = tokio::time::timeout(DEADLINE, notifier.notify(&target, a_subscription(), &[]))
        .await
        .expect("first delivery resolves within the deadline");
    eprintln!("first delivery: {first:?}");
    match &first {
        NotifyOutcome::Failed {
            reason: NotifyFailureReason::Other(text),
        } => assert!(text.starts_with("nats_connect:"), "got: {text}"),
        other => panic!("the first delivery must fail on the connect, got {other:?}"),
    }
    assert_eq!(broker.accepted(), 1, "one attempt per delivery");
    assert_eq!(broker.published(), vec![], "nothing was published");

    let second = tokio::time::timeout(DEADLINE, notifier.notify(&target, a_subscription(), &[]))
        .await
        .expect("second delivery resolves within the deadline");
    assert_eq!(second, NotifyOutcome::Delivered);
    assert_eq!(broker.accepted(), 2);
    assert_eq!(
        broker.published(),
        vec![(1, "hort.events.after-a-failed-first".to_string())]
    );
}

/// A delivery failure on an open connection does not rebuild the client.
/// The first delivery connects and is acknowledged; the listener then
/// leaves publishes unanswered, so the next two fail with the existing
/// `AckTimeout` (after the adapter's 2 s ack wait each). The accept count
/// stays at 1 across both — a *connection* claim — and the publish log
/// shows both failed deliveries did reach the wire over connection 0, so
/// the count is not low because they failed before the socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivery_failure_does_not_reopen_the_connection() {
    let broker = CountingBroker::spawn(vec![Conn::Serve { acks: 1 }]).await;
    let notifier = broker.notifier();
    let target = nats_target("hort.events.unacked");

    let delivered = notifier.notify(&target, a_subscription(), &[]).await;
    assert_eq!(delivered, NotifyOutcome::Delivered);
    assert_eq!(broker.accepted(), 1);

    for _ in 0..2 {
        let failed =
            tokio::time::timeout(DEADLINE, notifier.notify(&target, a_subscription(), &[]))
                .await
                .expect("delivery resolves within the deadline");
        assert_eq!(
            failed,
            NotifyOutcome::Failed {
                reason: NotifyFailureReason::AckTimeout
            }
        );
        assert_eq!(
            broker.accepted(),
            1,
            "a delivery failure must not open a second connection"
        );
    }
    assert_eq!(
        broker.published(),
        vec![(0, "hort.events.unacked".to_string()); 3]
    );
}

/// A target this adapter cannot serve opens no connection: `notify` matches
/// the target before it resolves the client. The zero is only worth
/// something because the same instrument then counts one — the follow-up
/// NATS delivery on the same notifier opens the connection the misrouted
/// call did not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsupported_target_opens_no_connection() {
    let broker = CountingBroker::spawn(vec![Conn::Serve { acks: 1 }]).await;
    let notifier = broker.notifier();
    let webhook = SubscriptionTarget::Webhook {
        url: url::Url::parse("https://example.com/hook").expect("url"),
        secret_ref: hort_domain::ports::secret_port::SecretRef {
            source: hort_domain::ports::secret_port::SecretSource::EnvVar,
            location: "HORT_WEBHOOK_SECRET".into(),
        },
    };

    let misrouted = notifier.notify(&webhook, a_subscription(), &[]).await;
    assert_eq!(
        misrouted,
        NotifyOutcome::Failed {
            reason: NotifyFailureReason::Other("unsupported_target".into())
        }
    );
    assert_eq!(broker.accepted(), 0, "a misrouted target opens nothing");

    let delivered = notifier
        .notify(&nats_target("hort.events.after"), a_subscription(), &[])
        .await;
    assert_eq!(delivered, NotifyOutcome::Delivered);
    assert_eq!(broker.accepted(), 1);
}
