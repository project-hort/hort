# 499 — The served media type is the document's, and a self-contradicting document is refused

Issue: **#464** (unit 1 of 2). Scheduled for the 0.19.0 cycle.

> **Numbering note for readers:** `backlog/464-contract-the-legacy-identity-paths.md`
> is a different thing — a unit of issue #459. Backlog numbers and issue iids are
> separate sequences and they have collided here. This item belongs to issue #464.

## Why

A manifest's media type tells a client how to parse the bytes it just received.
Hort currently takes that statement from the **upstream's HTTP header**, stores
it as its own (`crates/hort-http-oci/src/manifests.rs:1476` for a digest-ref
pull, `:1787` for a tag pull; `manifests_write.rs:860` for a hosted `PUT`), and
serves it back out of `artifact_metadata.metadata.oci_media_type`
(`resolve_media_type`, `manifests.rs:917-974`) — where it decides both the
response `Content-Type` and the `Accept` negotiation (`:538`, `406` on no
match).

The admission gate already notices when that header disagrees with the body's
shape and **logs it and continues**. So hort detects a mislabelling and then
re-declares it under its own name: a client that negotiated
`Accept: …image.manifest…` can receive `200` carrying that `Content-Type` and
an index body. A client that dispatches on the header then parses the wrong
shape — the attack surface the maintainer named when deciding this.

The header is **transport**. The document's own `mediaType` is part of the bytes
that were hashed, digest-verified and stored. That is the statement to keep.

## The decision (maintainer, Matrix 2026-11-28 — the issue carries it in full)

1. A document whose **own `mediaType` contradicts its own structure** is
   refused at admission.
2. A bare **header** disagreement is not refused and not propagated: store and
   serve what the **document** declares, else what its **structure** implies.

Accepted consequence: a client whose `Accept` names only the upstream's wrong
type gets `406` rather than a mislabelled `200`.

## Spec, fetched rather than recalled

`mediaType` is **SHOULD**, not MUST, in both `manifest.md` and `image-index.md`
— *"This property SHOULD be used … When used, this field MUST contain the media
type `application/vnd.oci.image.index.v1+json`"* — and the spec says **nothing**
about a `mediaType` that contradicts the contents. So:

- absent `mediaType` is **conformant** and must not be refused; the structure
  decides what gets stored;
- a `mediaType` hort does not recognise (a future type) is **not a contradiction
  hort can assert** — it is not refused, and it **is** stored verbatim: substituting
  hort's structural guess for a digest-verified statement it cannot evaluate would be
  the same mislabelling this unit removes, one source further on;
- refusing a recognised-but-contradicting declaration is hort's own decision
  (ADR 0011 gives the direction; the spec does not mandate the refusal).

## What to build

**One predicate, in `hort_domain::oci`, beside `is_image_index` and
`is_childless_image_index`** — the same reasoning that placed the last one
there: pure bytes, zero I/O, and its correctness is coupled to those two
criteria, so it is read next to them. It answers the document's own
self-consistency: a recognised index type (`OCI_IMAGE_INDEX_MEDIA_TYPE`,
`DOCKER_MANIFEST_LIST_MEDIA_TYPE`) against an index-shaped body
(`is_image_index` **or** `is_childless_image_index`), a recognised image type
against an image-shaped body. Unrecognised or absent → no verdict.

**The refusal, at both admission paths**, in the answer each already uses — the
pull-through's existing admission refusal, and the hosted `PUT`'s
`MANIFEST_INVALID`. No new status code and no new outcome variant; read the
response mapping's comment in `manifests.rs` before touching it, it has already
decided that question.

**The stored `oci_media_type` becomes a derivation, not a copy:** the document's
own `mediaType` when present, else structure-derived — the index type for an
index-shaped or childless-index body, otherwise `DEFAULT_MEDIA_TYPE`
(`manifests.rs:98`, the OCI image-manifest type). Structure alone cannot tell
OCI from Docker, so the OCI type is the only honest fallback, and it is the one
the serve path already defaults to.

Apply it at **all five** write sites, and say in the report what each one now
stores: the two request legs, the hosted `PUT`, the coalesced follower
(`manifests.rs:2163` via `follower_media_type_for_hash`, `:2035`, which reads
the **leader's stored** type — it should follow the leader rather than grow its
own rule, but verify that rather than assuming it), and the eager
`oci-index-child-ingest` handler
(`crates/hort-app/src/task_handlers/oci_index_child_ingest.rs`), which mints the
children of every multi-arch index and copied the upstream header exactly as the
request legs did.

**Keep the header-disagreement `warn!`.** It is a real observation about an
upstream; it just stops deciding anything.

## Acceptance

- A document whose own `mediaType` contradicts its structure is refused at both
  admission paths, nothing is minted, and the refusal uses the existing answer.
- A document with no `mediaType` (or a blank / non-string one) is **admitted** and
  stored with the structure-derived type; one hort does not recognise is admitted and
  stored **as declared**.
- A document whose header disagrees with its own `mediaType` is admitted, stored
  and served as the **document** declares, and the disagreement is still logged.
- `resolve_media_type` is unchanged — it keeps reading one field; what changed is
  what that field holds. It is **not** the only reader: two SQL predicates
  discriminate index rows on the same field
  (`hort-adapters-postgres/src/artifact_repo.rs::find_oci_image_manifests_without_kind`
  and `rescan_candidates.rs`), so say in the report which rows move across them.
- A client's `Accept` is matched against the document's type, so a request naming
  only a contradicting type gets `406`.
- Existing rows are untouched; no migration.
- `cargo test --workspace` green, with per-site tests in both directions and a
  positive control per site, so a refusal cannot pass vacuously.

## Not in this unit

- **Rewriting rows stored with the upstream header.** A migration is a separate
  decision (ADR 0030, expand/contract).
- **`hort_domain::oci::manifest_blob_refs`'s skipping posture** — it feeds ADR
  0039's provenance cascade and stays.
- **Unit 2 of #464**, the hosted `PUT`'s false refusal of `"manifests": []`
  under an index `Content-Type`. Same comparison, its own item.
- **`docs/adr/`** — ADR 0043's media-type paragraph then carries a new decision
  rather than today's justification. That amendment is the architect's and needs
  the maintainer's approval of the wording first.
