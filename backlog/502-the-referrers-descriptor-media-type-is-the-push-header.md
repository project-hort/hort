# 502 — The Referrers descriptor's mediaType is still the push header's

Issue: **#464** (unit 3 of 3). 0.19.0 cycle.

## Why — what the descriptor is for, who consumes it

`GET /v2/<name>/referrers/<digest>` answers with an image index whose
`manifests[]` entries are **descriptors of the referrers**, and a consumer
dispatches on a descriptor's `mediaType` and `artifactType` to decide what a
referrer *is* before fetching it: a cosign signature, an SBOM, an in-toto
attestation. That is the whole purpose of the Referrers API — it lets a client
find the signature without downloading every referrer to look inside.

So a wrong `mediaType` here is not a cosmetic field. It tells verification
tooling to parse bytes one way when the bytes say another, and it does so on
the one surface whose job is to be trusted before the content is read.

Unit 1 of this issue established the rule for the manifest-serving path: **the
served media type is the document's own `mediaType`, not the transport
header's**, because the document's declaration is part of the bytes that were
hashed, digest-verified and stored, while a header is one hop's statement. The
Referrers descriptor was left on the old behaviour.

## What is wrong, exactly

The chain is short and entirely verifiable:

- `crates/hort-http-oci/src/manifests_write.rs:1908` binds `media_type` from
  `validate_manifest_media_type(&headers)` — the `PUT` request's
  `Content-Type`.
- `:1927` hands that value to `subject_content_reference_claim` (`:1705`),
  which writes it into the `oci_subject` content-reference row as
  `metadata.media_type`.
- `crates/hort-http-oci/src/referrers.rs:396-401` reads `metadata.media_type`
  back out (falling back to `DEFAULT_DESCRIPTOR_MEDIA_TYPE` when absent) and
  `:487` emits it as the descriptor's `"mediaType"`.
- `:449` also derives `is_index` from it via `is_index_media_type`, which gates
  whether `config_media_type` appears on the descriptor — so the header decides
  a second field too.

The push-time shape check (`check_declared_media_type_matches_shape`) bounds how
wrong the stored header can be: it cannot flip index-vs-single-image. It bounds
nothing else. A Docker `application/vnd.docker.distribution.manifest.v2+json`
header over a body declaring the OCI type, or any unrecognised type the client
sent, is stored and re-published verbatim as the referrer's identity.

## Shape of the fix

- The claim's `media_type` comes from the **body**, through the same call unit 1
  uses — `hort_domain::oci::stored_manifest_media_type(&body_bytes)` — not from
  the request header.
- Absence is already answered, and reusing that answer is the point of the call.
  `stored_manifest_media_type` (`oci.rs:2418`) returns the document's own
  declaration when it has one — **including an unrecognised one, verbatim** —
  and otherwise the type its structure implies: the OCI index type for an
  index-shaped body, the OCI single-image type for everything else. That is
  unit 1's rule, not a new one.
- It also closes a narrower mislabel that is already live on this surface:
  `referrers.rs:119`'s `DEFAULT_DESCRIPTOR_MEDIA_TYPE` is the single-image type
  **unconditionally**, so a referrer that is an index with no `mediaType` is
  listed today as an image manifest. Deriving the claim from the bytes answers
  that case correctly and the read-side default then only ever covers a row
  written before this change.
- `:449`'s `is_index` then keys on the document's own declaration, which is the
  same move as unit 1's.

## Rows already written

Every existing `oci_subject` row holds a header-derived value. Decide and record
which of these the unit does:

- leave them (a referrer pushed before this change keeps its old descriptor), or
- repair them from the stored bytes in a later, separately-scheduled sweep.

A migration is out of scope either way (ADR 0030, expand/contract). What is in
scope is saying which rows are affected and that the read path treats an old row
and a new one identically.

## Acceptance

- A referrer pushed with a `Content-Type` that differs from its body's own
  `mediaType` (in a way the shape check admits) appears in the Referrers list
  with the **body's** type.
- A referrer whose body declares no `mediaType` is listed with the type its
  structure implies — index for an index-shaped body, single-image otherwise —
  and one whose declaration is unrecognised is listed with that declaration
  verbatim.
- The `config_media_type` gating follows the body's declaration.
- An existing header-derived row still lists, unchanged in every other field.
- `cargo test --workspace` green, with a positive control per assertion.

## Not in this unit

- **A length cap on a propagated declaration.** Hort re-publishes an
  unrecognised `mediaType` verbatim; whether a declaration gets a length bound
  is an open question for the maintainer, not a decision this unit may take.
- **Units 1 and 2 of #464.**
- **Rewriting stored rows** (above).
