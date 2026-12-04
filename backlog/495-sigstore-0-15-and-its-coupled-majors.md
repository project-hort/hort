# 495 — sigstore 0.15 and its coupled majors

Issue: #20 (dependency dashboard; no routine collector is open). Scheduled
for the 0.19.0 cycle.

## Why

`crates/hort-adapters-provenance-sigstore/Cargo.toml` pins `sigstore 0.14.0`,
`x509-cert 0.2` and `const-oid 0.9`, and its comment states the unblock
condition in as many words: the majors "are NOT independently bumpable …
Only a sigstore release that itself moves to 0.3 unblocks this".

**That release exists.** From the two releases' own crates.io metadata:

| crate | sigstore 0.14.0 | sigstore 0.15.0 | our pin |
|---|---|---|---|
| `x509-cert` | `^0.2` | **`^0.3`** | `0.2` |
| `const-oid` | `^0.9` | **`^0.10`** | `0.9` |
| `p256` | `^0.13` | **`^0.14`** | `0.14` (cosign-key) |
| `ecdsa` | `^0.16` | `^0.17` | — |
| `sigstore_protobuf_specs` | `^0.5` | `^0.5` | `0.5` |

Renovate's own MR (!1057) bumps `sigstore` alone and therefore **cannot**
work: it leaves our `x509-cert` on `0.2` while sigstore's
`VerificationPolicy` trait moves to `0.3`, which is the same duplicate-type
mismatch the pin comment describes, arriving from the other direction
(E0053/E0308). Do not merge !1057; this item replaces it.

### Why this is a small unit, measured

1. **`x509-cert 0.2.5` has exactly two dependents in the locked graph** —
   `hort-adapters-provenance-sigstore` and `sigstore 0.14.0`. Nothing else
   in the workspace pulls it. Move both and `0.2.5` leaves the graph
   entirely, so there is no second `x509-cert` for an impl to mismatch
   against.
2. **Much of that generation is already in the lock**, as second versions
   beside the old ones: `const-oid` 0.9.6 **and** 0.10.2, `der` 0.7.10 **and**
   0.8.1, `ecdsa` 0.16.9 **and** 0.17.0, `elliptic-curve` 0.13.8 **and**
   0.14.1, `p256` 0.13.2 **and** 0.14.0. `const-oid 0.9.6` stays for
   `der 0.7.10`, `digest 0.10.7` and `rsa 0.9.10`, which is the pre-existing
   dual state.

   **Measured afterwards, this item's claim that the bump "introduces no new
   crate generation" was wrong**, and the real delta is recorded here so the
   next reader does not re-derive it: 720 → 722 packages, eleven crates
   re-versioned (`aes` 0.8→0.9, `block-padding` 0.3→0.4, `cbc` 0.1→0.2,
   `der_derive` 0.7→0.8, `oci-client` 0.17→0.18, `oci-spec` 0.9→0.10,
   `pkcs5` 0.7→0.8, `serde_json_canonicalizer` 0.3→0.4, `sigstore`
   0.14→0.15.1, `tough` 0.22→0.24, `x509-cert` 0.2.5→0.3.1), four genuinely
   new (`aes-gcm`, `ctr`, `ghash`, `polyval`), and `aead` / `universal-hash`
   gaining a 0.6 beside their 0.5. The direction is nevertheless favourable:
   five crates **lose** a duplicate version — `jsonwebtoken` 10.4.0,
   `pbkdf2` 0.12.2, `scrypt` 0.11.0, `sha1` 0.10.6 and `x509-cert` 0.2.5 —
   so the graph ends less duplicated than it started.
3. **`sigstore_protobuf_specs` does not move** (`^0.5` both sides), so the
   `0.5` pin holds and the `Bundle` type still unifies across the boundary.
4. **The feature names are identical** across the two releases. The single
   delta is that 0.15's `rustls-tls` now carries `dep:aws-lc-rs` and
   `rustls-webpki/aws-lc-rs` where 0.14's was provider-agnostic — and
   `aws_lc_rs` is the **workspace-standard** provider (root `Cargo.toml`,
   the `tls-rustls-aws-lc-rs` rationale), which both this adapter and
   `sigstore 0.14` already declare directly in the lock today. That is an
   alignment, not a new provider.
5. **The `hybrid-array`/`alloc` hazard the pin comment describes does not
   apply.** It is about `sigstore::bundle::sign`, and this adapter does not
   enable `sign` — `default-features = false` with `verify` +
   `sigstore-trust-root` + `rustls-tls`, unchanged by this bump.

### The API surface to adapt

Five items, two files:

- `src/identity.rs` — `const_oid::ObjectIdentifier` (two
  `ObjectIdentifier::new_unwrap` consts), `x509_cert::Certificate`,
  `x509_cert::ext::pkix::{name::GeneralName, SubjectAltName}`, and
  `x509_cert::der::Decode` in its test module.
- `src/verifier.rs` — `x509_cert::der::Decode`, `x509_cert::Certificate`,
  and `AllowAllPolicy`'s `fn verify(&self, _cert: &Certificate)`, whose
  signature must match sigstore's trait exactly.

## What to do

1. In `crates/hort-adapters-provenance-sigstore/Cargo.toml`, move the coupled
   pins together: `sigstore` → `0.15.0`, `x509-cert` → `0.3`, `const-oid` →
   `0.10`. Keep the feature list exactly as it is.

   **The coupled set is five pins, not the four this item first named.**
   `sha2` belongs to it: `Verifier::verify_digest` takes a `sha2` hasher *by
   value*, so this crate must construct the very same `sha2` major `sigstore`
   compiles against. sigstore 0.14 required `^0.10` — hence the explicit
   `sha2 = "0.10"` pin and its "NOT the workspace `sha2`" comment — and
   **0.15 requires `^0.11`**, which is exactly the workspace pin, so the
   explicit pin becomes `{ workspace = true }`. Verified against both
   releases' crates.io metadata. `sigstore_protobuf_specs` stays `0.5`
   because 0.15 still requires `^0.5`.
2. Adapt `identity.rs` and `verifier.rs` to the `x509-cert 0.3` / `der 0.8`
   / `const-oid 0.10` APIs. Nothing about *what* is extracted or *which*
   branch is fail-closed may change — only how the types are named and
   decoded.
3. **Rewrite the pin comments.** Three statements in that file describe the
   old world as live: the "Only a sigstore release that itself moves to 0.3
   unblocks this" unblock condition, and the two "pinned to the same majors
   `sigstore` 0.14 uses" rationales. A comment that still argues for a pin
   the change just moved is worse than none. State the coupling itself —
   these majors move with sigstore's, because the trait signatures and the
   `Bundle` type cross the boundary — not the version numbers of the day.
4. **Regenerate attribution in the same change**:
   `scripts/regenerate-attribution.sh`, committing
   `THIRD-PARTY-LICENSES.{md,json}`. This is a dependency-graph change, so
   the release-scoped `security:attribution-sync` gate will fail the next
   release pipeline without it.
5. **Re-check every `# AUDIT-ONLY` marker** in `.cargo/audit.toml` with
   `cargo tree -i <crate> -e normal`. A pin move can pull a
   previously-inactive crate into the active build graph, which is exactly
   how an audit-only ignore became a `cargo deny` failure once before; if
   one is now reachable, drop the marker and mirror the id into
   `deny.toml`.

## Stop-and-report conditions

Report rather than widening the change if either happens:

- the resolution cascades — a third crate has to move to make the three
  resolve, or a *second* `x509-cert` / `sigstore_protobuf_specs` appears in
  the lock anyway;
- adapting `identity.rs` would change which SAN forms or which issuer
  extension are consulted. That is a provenance-semantics change (ADR 0027)
  and needs a decision, not a port.

## What is NOT in scope

- Enabling `sign`, `cosign`, `bundle` or `native-tls`, or moving off
  `rustls-tls`. Each is a deliberate standing choice recorded in that
  file's comments.
- The Fulcio issuer-V2 extension (`…1.1.8`). The file records why V1 only,
  deliberately; this is a dependency move, not a policy change.
- `p256` in `hort-adapters-provenance-cosign-key` — already `0.14`.
- Any other dashboard entry.

## Acceptance

- The lock carries exactly **one** `x509-cert` (a `0.3.x`) and no `0.2.5`.
  (The second half of this criterion as first written — "no crate generation
  is present after the change that was absent before" — did not hold; see the
  measured delta above. It was a prediction, not a requirement.)
- `sigstore` resolves to `0.15.0` with the feature list unchanged.
- The verifier's fail-closed branches and the identity extraction behave
  identically — the existing adapter tests pass without their expectations
  being edited. An expectation that has to change is a stop-and-report.
- `cargo deny check` and `cargo audit --deny warnings` are green, and
  `bash scripts/check-attribution.sh` reports the graph matching the
  committed attribution.
- The change adds no uncovered lines.
