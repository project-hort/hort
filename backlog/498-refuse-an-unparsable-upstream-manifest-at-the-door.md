# 498 — Refuse an unparsable upstream manifest at the door

Issue: #383 (register position F12b-1). Scheduled for the 0.19.0 cycle.

## The decision this implements

**"Kein shit in — gar nicht erst speichern"** (maintainer, 2026-11-28). A
pull-through manifest whose body hort cannot parse is not mirrored: the pull is
refused before the mint, no artifact row is created and no tag is written.

This is the half ADR 0062 named and left open — *"Closing that is a separate
decision, not settled here"* — and it is now closed in that direction.

## Why — what the artefact is for, and what the refusal buys

A manifest is the document a container runtime reads to learn which blobs make
up an image. Hort's job for a proxied one is to mirror it, hold it for the
observation window, scan what it binds, and then serve it. Every one of those
steps needs the manifest's **constituents**, which exist nowhere but in the
manifest's own bytes: no relational row records what a manifest references.

Today a body that does not parse is minted anyway, with its own
`primary_content` edge and **no membership edges**. Three consequences, all
measured against `develop` on 2026-11-28:

1. **It can never be served.** ADR 0062's deliverability resolution derives the
   closure from the manifest's own bytes and fails closed at depth 0
   (`crates/hort-app/src/use_cases/manifest_deliverability.rs:386`), which the
   OCI read path maps to `OciError::Internal`
   (`crates/hort-http-oci/src/manifests.rs:662`). So the row answers `500` on
   every `GET` and `HEAD`, for as long as it exists.
2. **The tag-mode pull writes the tag onto it** anyway
   (`crates/hort-http-oci/src/manifests.rs:1786-1791`,
   `RefTarget::ContentHash`). Storing the manifest therefore *creates* a tag
   that resolves and then permanently fails — the thing ADR 0062 is named
   after.
3. **Its constituents lose a claim against the storage GC.** The refcount
   reconcile derives `primary_content` / `metadata_blob` from the artifact row
   and nothing re-derives a manifest's references, so the bytes the manifest
   needs may be reclaimed and nothing repairs the edge afterwards. The
   operator-invoked `oci-membership-edge-backfill` exists for exactly this
   state.

The spec says the same thing independently: `config` is REQUIRED on an OCI
image manifest and `manifests` on an index, so a body hort's admission parse
rejects is not a valid manifest to begin with (ADR 0011 — the spec outranks the
implementation).

## The rule already exists in this codebase; the proxy path is the deviator

- **The hosted PUT path refuses pre-mint.** `parse_referenced_blobs`
  (`crates/hort-http-oci/src/manifests_write.rs:965-987`) parses before
  anything is minted and answers `MANIFEST_INVALID`, logging *"manifest parse
  failed pre-ingest; nothing minted"*.
- **The pull-through path already has an admission gate of the right shape.**
  `refuse_past_assessment_budget` (`manifests_write.rs:280`) runs immediately
  before the mint at both request-path legs (`manifests.rs:1420-1434` for a
  digest reference, `:1735-1746` for a tag) and refuses with
  `UpstreamManifestPullOutcome::UnassessableComposition` (`manifests.rs:1192`,
  sentinel at `:1208`). This unit adds the parse to that gate; it does not
  invent a mechanism.

## What is wrong, per site

1. **`crates/hort-http-oci/src/manifests_write.rs:3103-3223`,
   `pull_membership_claims`** — returns `Vec::new()` on each of its three parse
   failures (index children, non-JSON body, manifest blob descriptors) and the
   caller mints regardless. Its doc comment justifies this with *"the bytes
   match the digest the upstream declared and the manifest is legitimately
   servable"*, which predates ADR 0062's read rule and is false for a body that
   does not parse. **Correct that comment as part of this unit** — it is the
   reason the behaviour reads as intentional.
2. **`crates/hort-http-oci/src/manifests.rs:1443` and `:1751`** — the two
   request-path legs call the function and ignore the possibility of failure.
3. **`crates/hort-http-oci/src/manifests.rs:2095-2110`** — the single-flight
   **follower** leg: it reads the leader's bytes out of CAS, derives claims with
   `.unwrap_or_default()`, and calls `register_existing_cas_blob` regardless. A
   follower must not register a row the leader's own admission would have
   refused. (Bytes that are *absent* stay what they are today: no claims, and
   the register's own `storage.exists` gate decides.)
4. **`crates/hort-app/src/task_handlers/oci_index_child_ingest.rs:1125-1200`,
   `derive_claims`** — the worker's eager per-child fetch has the same
   warn-and-continue arms and mints the child anyway. No client is waiting here,
   so the refusal is a **terminal** child outcome: the same bytes will never
   parse, so a retry is waste, and the parent index's own read answers for the
   missing child (`manifest_deliverability` treats an absent constituent as "not
   local yet", and the client's own `GET` of that child then meets the
   request-path refusal). Add the outcome to `ChildOutcome` (`:596-623`) in the
   non-error, reported family — and **grep for an enumeration of those label
   values before assuming there is none** (`docs/metrics-catalog.md`, ADR 0017).

## Shape of the fix

**One parse, two uses.** The admission gate parses the body; its success value
*is* the claim set that rides the ingest transition, and its failure refuses the
pull. Today the budget check and the derivation parse the same bytes twice and
disagree about what is acceptable — the mint requires `config.digest`
(`manifests_write.rs:2284`) while the read path skips a missing descriptor
(`hort_domain::oci::manifest_blob_refs`, `crates/hort-domain/src/oci.rs:646`).
After this unit the stored population always parses, so that divergence stops
mattering at admission.

**The refusal is the existing one, not a new one.** Route the parse failure into
`UnassessableComposition`. The response mapping's own comment
(`manifests.rs:2334-2346`) has already decided this question and is worth
reading before touching it: `UNSUPPORTED` and *"deliberately neither
`MANIFEST_INVALID` nor `502`: the client did not send this manifest and the
upstream answered correctly — hort is the one refusing"*, with *"one message for
all three admission refusals"*. This unit makes it four, keeps the one message,
and puts the specifics in the leader's `warn!` as that comment prescribes. Do
not add a status code or an error variant for this case.

## What this unit does NOT touch

- **`hort_domain::oci::manifest_blob_refs` stays lenient.** Its skip-a-bad-
  descriptor posture is deliberate and documented (`crates/hort-domain/src/oci.rs:587-609`):
  it feeds the provenance-clearance cascade, where an unresolved constituent is
  simply one that does not get cleared. Tightening it here would change ADR
  0039's walk, which is not this decision.
- **The deliverability depth-0 fail-closed arm stays.** It is the backstop for
  rows minted *before* this change and for at-rest corruption.
- **Removing `oci-membership-edge-backfill` is a separate unit.** This unit
  stops **one of three** ongoing sources of an edgeless manifest row — the
  parse failure, which is the only one with no way back. The hosted `PUT`
  path's `ResolvedReferences::Absent` (a manifest naming blobs not yet pushed
  commits anyway, by documented contract, and the publisher's re-push writes
  the edges) and `::Terminal` (the mint precedes the refusal) remain, and they
  are what ADR 0062's own "Consequence left open" names. So this unit does not
  free the retrofit: that needs those two assessed on top of the historical
  population, and is release-sequenced and decided on its own.
- **ADR 0062's amendment is the architect's**, landed separately once the
  maintainer has approved the wording. Do not edit `docs/adr/`.

## Acceptance

- A pull-through manifest whose body is not JSON, whose index children do not
  parse, or whose manifest blob descriptors do not parse is **not minted**: no
  `artifacts` row, no `content_references` row, no tag write, and the client
  receives the existing `UNSUPPORTED` admission refusal.
- The same holds on the single-flight follower leg and in the
  `oci-index-child-ingest` task, where the child outcome is terminal and
  reported rather than retried.
- A manifest that parses is unaffected: same claims, same ingest, same
  response, and the existing membership-edge tests still pass unchanged.
- The stale "legitimately servable" rationale no longer appears in the tree.
- `cargo test --workspace` green; new unit tests cover each refused arm at each
  of the four sites, including a positive control per site so a refusal cannot
  pass vacuously.

## Notes for the implementer

- No issue, MR or backlog reference in any code comment (including tests and
  YAML) — state the invariant instead.
- `CHANGELOG.md` gets one entry under `[Unreleased] / ### Changed`: the proxy no
  longer mirrors an upstream manifest it cannot parse, and what an operator sees
  instead. One or two lines, `(#383)`.
- The OCI pull-through is heavily exercised by the native E2E, which cannot run
  on the architect's host. Expect the branch to wait for a maintainer E2E run
  before the merge request is opened.
