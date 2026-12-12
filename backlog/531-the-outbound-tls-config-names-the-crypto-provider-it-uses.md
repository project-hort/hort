# 531 — The outbound TLS config names the crypto provider it uses

**Issue:** #500 (one item)

**Status.** This item has been through one full-scope codex spec review, and that
review changed it in three places: the release is **not** operator-unobservable,
the proposed provider test would have **passed with the wrong provider**, and the
version pin is **not** as untestable as the first draft claimed. Every correction
below was re-verified at the source (rustls' own 0.23.49 release notes, the
crate's public API, and the four call sites). Where an earlier draft asserted
something and was wrong, this item says so.

**Governing decisions.** ADR 0010 (TLS builders, no insecure knobs) — the trust
path is untouched and `HORT_EXTRA_CA_BUNDLE` stays the only way to trust an
internal CA. ADR 0049 (regenerate attribution on any dependency-graph change) —
why both attribution artifacts ride in this change. ADR 0053 (dependency ranges
resolve and pin). No other standing decision governs this.

## Why this is a source change and not a lockfile merge

rustls 0.23.49 deprecates every constructor that resolves the process-wide
default `CryptoProvider` implicitly. The workspace builds with `-D warnings`, so
a deprecation is a hard failure: the lockfile bump alone cannot merge (!1183's
red `test:lint`). rustls 0.24 removes the constructors, so the migration is due
either way.

The deprecated set is **six** constructors, from the release notes verbatim:
`ClientConfig::builder()`, `ServerConfig::builder()`,
`ClientConfig::builder_with_protocol_versions()`,
`ServerConfig::builder_with_protocol_versions()`,
`WebPkiServerVerifier::builder()`, `WebPkiClientVerifier::builder()`. The
replacement is "the `builder_with_provider()` equivalents".

## What else 0.23.49 changes — and it is observable

There is **no advisory** in this release. But two wire-visible changes come with
it, and the first draft of this item wrongly concluded that an operator observes
nothing:

- **The TLS 1.3 client's second key share changes.** The notes: *"A TLS 1.3
  client now sends key shares for its most preferred post-quantum group and its
  most preferred classical group … With the aws-lc-rs provider's defaults that is
  `X25519MLKEM768` and `SECP384R1`, instead of `X25519MLKEM768` and `X25519`
  previously."* The stated motive is avoiding a round trip with servers that
  prefer P-384 without sending a `HelloRetryRequest`, and the notes say plainly:
  *"It will cost some handshake performance."* The new knob is
  `ClientConfig::kx_selector` with a `PostQuantumAndClassical` default.
- **A rustls TLS 1.3 server's group preference changes**: *"a TLS 1.3 server now
  chooses the most secure group the client supports, rather than the first one
  the client listed."* This workspace builds no production rustls server, so the
  reach is the in-tree NATS test server.
- `SECP384R1MLKEM1024` is added but *"is in `ALL_KX_GROUPS` but not enabled by
  default"*, so it changes nothing here.
- One over-strict check is backed out: since 0.23.45 a TLS 1.3 server rejected a
  second `ClientHello` that dropped `pre_shared_key`; that check is gone. More
  permissive, not a security fix.

Every outbound pull-through fetch goes through reqwest/rustls on this path, to
arbitrary upstream registries. A different ClientHello (a 97-byte P-384 share in
place of a 32-byte X25519 one, beside the ML-KEM share) and a stated handshake
cost are things an operator can observe. The hybrid-intolerant-middlebox risk is
**not** new — the ML-KEM share was already being sent before this release.

## Census — the four sites, verified on develop at 7a5b618d8

| Site | Constructor | Kind |
|---|---|---|
| `crates/hort-adapters-upstream-http/src/tls_config.rs:351` | `WebPkiServerVerifier::builder` | production |
| `crates/hort-adapters-upstream-http/src/tls_config.rs:369` | `ClientConfig::builder_with_protocol_versions` | production |
| `crates/hort-adapters-upstream-http/src/tls_config.rs:599` | `WebPkiServerVerifier::builder` | test helper |
| `crates/hort-notifier-nats/tests/tls_handshake.rs:134` | `ServerConfig::builder` | test |

The other two deprecated forms (`WebPkiClientVerifier::builder`,
`ServerConfig::builder_with_protocol_versions`) have **no** call site in
`crates/`, independently confirmed by the spec review. Dependency source is out
of scope and not ours to migrate: reqwest already builds through an explicit
provider, async-nats still uses an implicit `ClientConfig::builder` internally.

Re-measure rather than trusting this table:

```bash
grep -rnE '(ClientConfig|ServerConfig|WebPkiServerVerifier|WebPkiClientVerifier)::builder|builder_with_protocol_versions' \
    crates/ --include='*.rs'
```

## The target form already exists in the tree

`crates/hort-notifier-nats/src/lib.rs:469-479` is the model, and its doc block
states the reason: the negotiated backend must not depend on which crate
installed the global default first.

```rust
let config = ClientConfig::builder_with_provider(std::sync::Arc::new(
    rustls::crypto::aws_lc_rs::default_provider(),
))
.with_safe_default_protocol_versions()
.map_err(|e| DomainError::Invariant(format!("nats_connect:rustls provider/versions: {e}")))?
.with_root_certificates(roots)
.with_no_client_auth();
```

Signatures, verified against rustls 0.23.49:

- `WebPkiServerVerifier::builder_with_provider(roots: Arc<RootCertStore>, provider: Arc<CryptoProvider>) -> ServerCertVerifierBuilder`
- `ClientConfig::builder_with_provider(provider: Arc<CryptoProvider>) -> ConfigBuilder<Self, WantsVersions>`
- `ConfigBuilder::with_protocol_versions(versions) -> Result<ConfigBuilder<S, WantsVerifier>, Error>`
  — **fallible**, where the constructor it replaces was not. The builder order
  provider → versions → verifier is the one 0.23.49 requires, and
  `.dangerous().with_custom_certificate_verifier(...)` remains the verifier leg.

## Invariants the migration must carry

1. **The explicit version pin stays.** `OUTBOUND_TLS_PROTOCOL_VERSIONS` moves
   onto `with_protocol_versions(...)`. Never
   `with_safe_default_protocol_versions()` on the outbound path: the pin exists
   so the version policy does not follow rustls' shifting `DEFAULT_VERSIONS`
   (BSI TR-02102-2 §3 Recommendation 1), and the deprecated constructor is what
   carries it today. The NATS **test** server is not that path and may keep safe
   defaults.
2. **The new error edge is classified, not unwrapped.** The `Result` from
   `with_protocol_versions` goes through the file's own `tls_classified_error`
   (`tls_config.rs:559`) with `UpstreamErrorKind::NetworkError` — the same arm
   its WebPKI, mTLS-key, native-roots and reqwest-build neighbours use. No
   `unwrap`, no `expect` in production code. The `network_error` metric label is
   coarse for what is really a local config incompatibility; that is consistent
   with the existing taxonomy and does not justify a new error kind for a
   presently unreachable mismatch.
3. **The provider stays `aws_lc_rs`, and the equivalence claim is bounded.**
   For the dependency graph as it stands the migration is semantics-preserving:
   rustls' only enabled provider feature is `aws-lc-rs` (`ring` is in the
   lockfile through test-only `rcgen` and does not enable rustls' `ring`
   feature), so the implicit builders already resolve to aws-lc-rs. The first
   draft justified this with "`install_default_crypto_provider()` runs in the
   same path", and **that argument does not hold for all four sites**:
   `install_default`'s result is discarded (`tls_config.rs:425-426`), so if a
   *different* provider had already been installed, the old implicit builders
   would have used that one while the explicit builders use aws-lc-rs; and the
   NATS test builds its server config before anything on its path installs
   anything. State that limit in the code comment instead of the stronger claim:
   what the migration removes is the dependency on installation order and on
   which crate installed first — not an observable fault today.
4. **`install_default_crypto_provider()` stays**, and its rationale names the
   right consumers: **reqwest** and **axum-server** inspect the process default,
   and async-nats' no-extra-CA TLS path uses an implicit builder inside the
   dependency. `tokio-rustls` does **not** belong in that list — it wraps a
   config it is handed. Removing the installer is its own census and is not in
   this item.
5. **The NATS test site names the provider too, and its comment is corrected.**
   `tls_handshake.rs:128-132` says `ServerConfig::builder()` deliberately takes
   "the provider this crate's async-nats feature selection compiled rustls
   with", and frames a completed handshake as proof that two different provider
   choices interoperated. That drift cannot occur in this graph. So the server
   side names `aws_lc_rs` explicitly like the client, and the comment says what
   is then true: both halves name the workspace's single provider, and the
   handshake proves the production client config works against a CA-signed leaf
   whose CA arrives through the extra trust anchors. Note while you are there:
   with both provider features enabled and no default installed, today's
   implicit `builder()` would **panic** rather than pick one — a second reason
   the explicit form is the right end state.
6. **One more comment is false today and is fixed in the same edit.**
   `build_rustls_client_config`'s doc block claims the function needs the `ring`
   crate feature and "we install the `ring` provider lazily on first call"
   (`tls_config.rs:262-265`); it installs **aws-lc-rs** (`:425-426`). A doc block
   naming the wrong crypto backend is worth correcting wherever it is found, and
   this one sits directly above the function being migrated.
7. **The lockfile bump rides along.** `cargo update -p rustls --precise 0.23.49`
   — verify the delta is rustls alone — plus a regeneration of
   `THIRD-PARTY-LICENSES.md` **and** `THIRD-PARTY-LICENSES.json` in the same
   commit (three sites name rustls 0.23.48 today: the md table row at `:142`, the
   md section heading at `:7102`, the json entry). `scripts/regenerate-attribution.sh`
   writes the Markdown first and the JSON about half a minute later — check both
   files, not the first one to appear.

## Acceptance

- `cargo clippy --workspace --all-targets -- -D warnings` green with rustls
  0.23.49 in the lockfile, plus the project's full local gate.
- The census command above returns no deprecated constructor call in `crates/`.
  Put its output in the report.
- The existing tests stay green, including the two assertions on
  `OUTBOUND_TLS_PROTOCOL_VERSIONS` (`tls_config.rs:706-743`).
- **A provider witness that can actually fail.** `ClientConfig::crypto_provider()`
  is public — and was already public in 0.23.48, so a provider test is not "newly
  possible"; what the migration adds is that the provider is chosen at the call
  site. More importantly, **comparing cipher-suite sets does not witness the
  provider**: aws-lc-rs and ring list the same non-FIPS TLS 1.3 / 1.2 suite IDs
  and `SupportedCipherSuite` equality compares those IDs, so such a test passes
  with the wrong provider. Witness a provider-distinguishing component instead —
  the config provider's **key-exchange groups** against
  `rustls::crypto::aws_lc_rs::default_provider()`'s, which carry the ML-KEM
  hybrid that ring's defaults do not. Say in the test what property it pins.
- **A wire witness for the version pin.** The first draft called the pin
  untestable because `ClientConfig` exposes neither a `versions` field nor
  `supports_version`. The *config* exposes nothing, but the *connection* does: a
  test can build the real config (the path already exercised by
  `lib.rs:9236`), create a `ClientConnection`, call `write_tls` into a buffer and
  assert the first ClientHello's `supported_versions` extension offers exactly
  TLS 1.3 and TLS 1.2 — no server and no network needed.
  `hort-notifier-nats/tests/tls_handshake.rs:345-372` is the in-tree precedent
  for capturing a first ClientHello. **State the limit honestly in the test:**
  rustls' current defaults are those same two versions, so this cannot
  distinguish the pin from the default *today* — it is regression coverage
  against a future widening of `DEFAULT_VERSIONS`, which is the exact risk the
  pin exists for. The call-site review stays either way. If the ClientHello
  parse turns out disproportionate, the declared fallback is a source guard
  pinning the single call site, with its reason stated at the guard.
- Both attribution artifacts regenerated in the same commit.
- **`CHANGELOG.md` gets an entry** under `### Changed` — one or two lines naming
  the outbound TLS 1.3 handshake change (a P-384 share now accompanies the
  post-quantum share, with a small handshake cost). This reverses the first
  draft's "no entry": the earlier reasoning that nothing observable changes was
  wrong.
- **A staging check after the merge**, dispatched by the architect: a
  pull-through fetch from a representative external TLS 1.3 upstream through both
  the ordinary and a per-mapping client path, confirming the handshake still
  completes. This is a compatibility check, not evidence that a compliant server
  would fail.
