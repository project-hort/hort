# 497 — hort verifies its own chart keylessly

Issue: #20 (where the provenance findings are recorded). Maintainer-approved,
2026-11-28: *"Ja, mach das wie vorgeschlagen"*.

## Why

We already have a keyless producer signing into our own registry, and a
verifier that cannot read what it writes. The gap is a **shape** mismatch, not
absent signing.

Measured 2026-11-28 against the public registry and the signing certificate:

- `.github/workflows/docker-publish.yml` contains **no `--key`**; the chart
  signing step is keyless (`id-token: write`, "keyless cosign chart signing
  (Fulcio OIDC)"). It pushes the chart to `registry.hort.rs/hort-charts` and
  signs it **by digest**.
- It is live: `hort-charts/hort-server` carries **108 tags — 54 chart versions
  and 54 matching `.sig` tags**, one per version, back to `0.9.13-beta.1`.
- But it signs with `--registry-referrers-mode=legacy
  --new-bundle-format=false`, i.e. a **legacy `.sig` tag**, deliberately,
  because **Flux discovers a chart signature only that way** (#47).
- hort's own provenance discovery reads the **OCI referrers** surface
  (`fetch_and_land_upstream_referrers`, `commit_referrer_manifest`). The
  registry *serves* that surface — `GET /v2/hort-charts/hort-server/referrers/
  sha256:0871f42…` answers `200` with a well-formed index — and the index is
  **empty**. So nothing hort can read is attached to the chart.

Consequently `provenanceBackends: [cosign]` on `hort-charts` today would find
no material at all.

**The signer identity, read off a real certificate** rather than guessed
(the `.sig` layer's `dev.sigstore.cosign/certificate` annotation):

```
SAN  (URI)  https://github.com/project-hort/hort/.github/workflows/docker-publish.yml@refs/tags/v0.10.0-beta.4
issuer OID 1.3.6.1.4.1.57264.1.1   https://token.actions.githubusercontent.com
validity    notBefore Aug  9 18:24:21 2026 — notAfter Aug  9 18:34:21 2026
```

That issuer extension is the **V1** OID `identity.rs` reads, so hort can
extract this identity as-is. The ten-minute validity window is also why a
committed or historical signature can only verify at all because sigstore
anchors expiry at the Rekor **integrated time** rather than the wall clock
(`sigstore-0.15.1/src/crypto/certificate.rs`: "THE CERTIFICATE IS TREATED AS
TRUSTED FOREVER / WE CHECK THAT THE SIGNATURES WERE CREATED DURING THIS
WINDOW").

## What to do — Part A, the second signature (this unit)

In `docker-publish.yml`, in the job that pushes and signs the chart to
`registry.hort.rs/hort-charts`, **add a second signing step after the existing
one** that writes a referrer-shaped v0.3 bundle:

```yaml
      - name: Sign chart with cosign (keyless, v0.3 bundle referrer for hort)
        env:
          DIGEST: ${{ steps.chart.outputs.digest }}
        run: |
          set -euo pipefail
          cosign sign --yes \
            --registry-referrers-mode=oci-1-1 \
            "registry.hort.rs/hort-charts/hort-server@${DIGEST}"
```

- **Leave the existing legacy step exactly as it is.** Flux depends on the
  `.sig` tag (#47); removing or changing it breaks chart verification for
  every adopter using Flux. The two signatures coexist — one is a tag, the
  other a referrer.
- The two steps sign the **same digest**, so no second `helm push` is
  involved.
- While there: the comment above the installer step says *"Pin cosign to
  v2.x"*, and **there is no version pin** — `sigstore/cosign-installer` is
  called with no `with:` block, so it installs the action's default. What
  actually produces the legacy shape is the explicit flags on the command.
  Correct the comment to say that; a comment asserting a pin that does not
  exist is worse than none.

## Part B — the policy, and the precondition that gates it (NOT this unit)

Arming `hort-charts` is **not** a policy-only change, and the order matters:

1. **The referrer must exist first.** It appears only on the next release tag,
   so Part A has to ship and a release has to run before arming is meaningful.
2. **The worker must have the keyless verifier enabled.**
   `HORT_PROVENANCE_COSIGN_ENABLED` defaults to **false**
   (`crates/hort-worker/src/config.rs`), and when true
   `HORT_PROVENANCE_TRUSTED_ROOT_FILE` is **required** — the Helm chart marks
   it `required` and the worker calls `ensure_builds_verifier()` plus
   `health_check()` at boot and **refuses to start** if the pinned
   `trusted_root.json` is missing, unusable or stale. So enabling this without
   provisioning a current trusted root takes the worker down. That is an
   operator step, not a repo change.
3. **Only then** set the policy
   (`deploy/ansible/files/gitops/policies/hort-charts-scan.yaml`):

   ```yaml
   provenanceMode: verify_if_present
   provenanceBackends: [cosign]
   provenanceIdentities:
     - issuer: https://token.actions.githubusercontent.com
       san: https://github.com/project-hort/hort/.github/workflows/docker-publish.yml@refs/tags/*
   ```

**`verify_if_present`, not `required`** — and this is the load-bearing choice.
That policy's own comment explains why `quarantineDuration: 0` is mandatory
there: the publish job signs immediately after push and **resolves the
just-pushed manifest back**, so "a quarantine 503 there would fail the
publish". `required` adds an AND-precondition on the timer release arm, and
the 54 already-published chart versions carry no referrer. `verify_if_present`
never gates release (ADR 0027) while still turning a forged signature into a
rejection — the whole value, none of the publish-path risk.

**Arming before step 2 is actively untidy**: with the adapter unregistered,
`provenance-verify` jobs sit unclaimed (`hort-worker/src/composition.rs`).

## What is NOT in scope

- The ghcr chart signing and the ghcr image signing. hort verifies what is in
  **its own** registry; adding referrers at ghcr buys nothing here.
- The keyed `cosign-key` adapter.
- Removing, reordering or re-flagging the existing legacy `.sig` step.
- Enabling `HORT_PROVENANCE_COSIGN_ENABLED` or provisioning a trusted root.

## Acceptance

- The chart job performs **two** keyless signings of the same digest: the
  existing legacy `.sig` one, byte-for-byte unchanged, and a new
  referrer-shaped one.
- The stale "Pin cosign to v2.x" comment is corrected to describe what the
  flags actually do.
- No other workflow job is touched.
- Verification is deferred by construction: the referrer can only be observed
  after the next release tag runs. Say so in the report rather than claiming
  it was verified.
