# hort-notifier-nats — NATS JetStream Event Notifier

## Layer

Outbound adapter — structured as an event-delivery adapter (wraps a
message-broker client) rather than a repository/CRUD-style port. No
`hort-app` dependency at all — a pure leaf adapter over `hort-domain` +
`hort-config`. Requires >= 85% coverage.

## Responsibility

Implements `EventNotifier` for `SubscriptionTarget::NatsJetStream` —
best-effort, single-attempt JetStream publish with an explicit 2-second
ack-timeout wrapper and closed-enum failure classification (NAK family vs.
transport/connection-lost family).

## Ports

- **Implements:** `EventNotifier` (`NatsNotifier` — `notify`, `supports`).
- **Consumes:** none — no `hort-app` dependency at all.

## Key types

- `NatsTransport` — what a connection is built from, prepared from
  configuration alone. `prepare(url: &str, extra_ca:
  Option<&ExtraTrustAnchors>) -> DomainResult<Self>` is synchronous and
  opens nothing: it parses `HORT_NATS_URL` (credentials out of the
  userinfo, sanitized address in) and builds the one `ConnectOptions`
  chain (TLS left to the scheme, OS roots plus the extra-CA bundle,
  credentials). It fails, with the `nats_connect:` sentinel, only on a
  configuration that cannot produce a client. `connect(&self) ->
  Result<async_nats::Client, NotifyFailureReason>` makes one attempt,
  bounded by `CONNECT_TIMEOUT` (10 s); a failure is `ConnectTimeout` or
  `Other("nats_connect:<cause>")`.
- `NatsNotifier` — `new(transport: NatsTransport)`, the one constructor.
  The client opens on the first `notify` for a NATS target and is cached
  for the life of the process; concurrent first deliveries share a
  successful attempt, while after a failed one each waiting delivery
  makes its own attempt in turn (so `CONNECT_TIMEOUT` bounds an attempt,
  not a delivery's wait). A failed attempt is that delivery's failure and
  the next one retries, and an open client is never rebuilt (async-nats
  reconnects it).
- `parse_nats_url` / `NatsUrl` / `NatsCredentials` — the `HORT_NATS_URL`
  parser `prepare` and `hort-server`'s config validation share.

## Rules

- Extra-CA / no-insecure-TLS-knob discipline (ADR 0010) applied to the NATS
  TLS leg: `build_nats_rustls_config` builds the OS native trust store
  **plus** any extra anchors — system roots are never dropped — mirroring
  `hort-adapters-upstream-http`'s pattern. This crate never uses `reqwest`
  (it drives `rustls::ClientConfig` directly through `async-nats`), so the
  `Client::builder()` rule doesn't apply verbatim, but the same
  no-insecure-bypass principle does.
