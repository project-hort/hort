# 496 — Nothing drives the keyless verifier to `Verified`

Issue: #20 (where the finding is recorded; no dedicated ticket under MVP mode).
Requested by the maintainer, 2026-11-28.

## Why

Hort has **two** provenance adapters, and they are different backends:

- `hort-adapters-provenance-sigstore` — `const BACKEND_NAME = "cosign"`, the
  **keyless** path: a Sigstore v0.3 bundle, Fulcio chain, SCT, Rekor inclusion
  (ADR 0027).
- `hort-adapters-provenance-cosign-key` — `"cosign-key"`, the **keyed** path, a
  pinned P-256 public key (ADR 0039).

**Only the keyed one is exercised end to end.** Both `provenanceMode: required`
policies in this repository are `provenanceBackends: [cosign-key]`
(`deploy/compose/example-config/policies/oci-provenance-e2e-required.yaml`,
`…-proxy-e2e-required.yaml`), driving
`scripts/native-tests/scenarios/quarantine/provenance-push-then-sign.sh` and
`proxy-required-multilayer.sh`. A grep over every `provenanceBackends:` in this
repository that is **not** `cosign-key` returns nothing. (This is a statement
about *this repository* and the compose E2E only — what the staging instance
arms lives in the `hort-server-test` HelmRelease's `.spec.values.gitopsConfig`
and can only be answered by a verifier probe.)

So the keyless adapter's whole gate is its own 77 inline tests — and **none of
them reaches a `Verified` verdict.** `verifier.rs`'s real-bundle test is
`real_bundle_against_unusable_trust_root_holds_not_verified`, which deliberately
passes an **empty** trust root (`empty_root_factory`, built from
`minimal_trusted_root_json`), a **dummy** content hash (`[7u8; 32]`) and
`no_rekor_keys()`, and asserts the hold. The other real-bundle tests parse the
certificate (`identity.rs`) or verify hort's own Rekor Merkle proof
(`inclusion.rs`). Nothing anywhere drives sigstore's `verify_digest` to success
on real material, so the single most important thing this adapter does has no
positive assertion.

## Why this is small, measured

Three measurements, all taken 2026-11-28 against `sigstore 0.15.1`:

1. **A committed bundle does not rot.** Certificate expiry is **not** checked
   against the wall clock. `sigstore-0.15.1/src/crypto/certificate.rs` says so
   in capitals — `// THE CERTIFICATE IS TREATED AS TRUSTED FOREVER` /
   `// WE CHECK THAT THE SIGNATURES WERE CREATED DURING THIS WINDOW` — and the
   only wall-clock comparison rejects a certificate issued in the *future*
   (`now < not_before`). Expiry is judged against the Rekor
   **integrated time** (`CertificateExpiredBeforeSignaturesSubmittedToRekor`,
   `CertificateIssuedAfterSignaturesSubmittedToRekor`). A fixture therefore
   stays verifiable indefinitely.
2. **The committed bundle is self-contained.** It is a **DSSE envelope** with
   the payload **embedded** (288 bytes, `application/vnd.in-toto+json`), not a
   bare `messageSignature`, so the signed material is already in the tree.
3. **The signed bytes are in the tree now.** The in-toto statement names
   exactly one subject,
   `sha256:c811d58de79c92f03214e63aa339484e488d694ae8a6283b5f3f17a9faf50172`.
   That is the kubewarden OCI manifest: **1609 bytes**, committed as
   `tests/fixtures/kubewarden_signed_manifest.json`, whose sha256 equals the
   subject exactly. No network is needed at test time.

The trust root fixture is the genuine public-good root, not a trimmed one:
`sigstore_trusted_root_public_good.json` carries 2 `tlogs`, 2
`certificateAuthorities` (one chain of 2, valid from 2022 with no end), 2
`ctlogs` and 1 `timestampAuthorities`.

## What to do

Add the positive assertion the suite has never had: a test that verifies the
committed bundle against the **real** committed trust root and the **real**
subject bytes, and asserts `Verified`.

- Build the verifier from `sigstore_trusted_root_public_good.json` via
  `SigstoreTrustRoot::from_trusted_root_json_unchecked`, the same loader
  production uses — not `minimal_trusted_root_json`.
- Feed the real content hash. `verify_one` takes the artifact's content hash;
  it must be the sha256 of the new manifest fixture, which is the in-toto
  subject. Do not hand it a literal — derive it from the fixture bytes so the
  test cannot drift from the fixture.
- Thread the trust root's **Rekor keys** through, since hort's own inclusion
  verification needs them; `no_rekor_keys()` is what makes the existing test
  hold.
- The identity pattern must be one the observed identity actually satisfies.
  The existing identity tests state what that certificate carries
  (`https://github.com/kubewarden/…`). A lone-star `*`/`*` pattern is
  acceptable **only** if the test's purpose is the crypto gate; prefer the
  real issuer/SAN so the test also pins the identity leg.
- **Keep the existing negative test exactly as it is.** It guards a different
  thing — that a verifier which could not be built never mints a rejection —
  and its comment says so.
- No network at test time. The test must pass with no outbound access.

## Stop-and-report conditions

- The verdict is not `Verified`. **Report the actual verdict and the reason
  verbatim; do not weaken the assertion to match it.** That outcome is itself
  the finding — it would mean the adapter cannot verify real public-good
  material, which is far more important than this test.
- Reaching `Verified` would require relaxing a gate (skipping SCT, accepting an
  unusable Rekor key, widening the identity pattern beyond the certificate's
  real values). Stop and say which gate and why.

## What is NOT in scope

- The keyed `cosign-key` adapter, and its two E2E scenarios.
- An E2E or staging leg arming `provenanceBackends: [cosign]`. That is the
  second, larger half and needs a signing identity; it is a separate unit.
- Changing any production code. This unit adds a fixture and a test.

## Acceptance

- A test asserts `BundleVerify::Verified` for the committed bundle against the
  real trust root and the real subject bytes, offline.
- The content hash is derived from the fixture, not hard-coded.
- `real_bundle_against_unusable_trust_root_holds_not_verified` is unchanged and
  still passes.
- The change adds no uncovered lines.
