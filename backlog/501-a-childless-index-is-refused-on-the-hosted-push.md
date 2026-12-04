# 501 — A childless index is refused on the hosted push, and the refusal misstates the shape

Issue: **#464** (unit 2 of 3). 0.19.0 cycle.

## Why — what the document is, who pushes it, what the fix buys

An image index with a zero-length `manifests` array is an index document that
binds nothing. The OCI image-index specification makes `manifests` REQUIRED
and says in the same breath that *"the size of the array MAY be zero"*, so
such a document is well-formed and a registry that refuses it refuses a
conforming push.

Hort has already decided how to classify these bytes. The pull-through
admission accepts them — `hort_domain::oci::is_childless_image_index`
(`crates/hort-domain/src/oci.rs:2251`) is "an empty `manifests` array and no
`config` and no `layers`", i.e. an index document and nothing else, and the
proxy mints it with no membership claims because there are no children to
claim.

The **hosted `PUT` does not**, and the consequence is the thing this unit
closes: hort's answer to *"is this document acceptable?"* depends on which
door the bytes arrived through. Identical bytes are admitted from an upstream
and refused from a client, and the refusal the client reads states something
untrue about them.

## What is wrong, exactly

Two checks in the same handler ask the same shape question with different
predicates, 56 lines apart:

- `check_declared_media_type_matches_shape`
  (`crates/hort-http-oci/src/manifests_write.rs:491`, called at `:1910`)
  compares `is_index_media_type(header)` against the bare
  `hort_domain::oci::is_image_index` — which requires `manifests[]` to be
  **non-empty** (`oci.rs:2174`).
- `refuse_self_contradicting_media_type` (`:547`, called at `:1914`) computes
  the same question as `is_image_index(..) || is_childless_image_index(..)`,
  and `hort_domain::oci::is_index_shaped` (`oci.rs:2333`) is the named
  predicate for exactly that pair.

So a `PUT` of `{"manifests": []}` under
`Content-Type: application/vnd.oci.image.index.v1+json` takes the first check's
error arm: `400 MANIFEST_INVALID`, detail
`{"reason": "declared media type does not match manifest shape",
"media_type": …, "declared_index": true, "shape_is_index": false}`. The body is
index-shaped, so `shape_is_index: false` is **false** — and the second check, which would have reported `true` for the
same bytes, is never reached because the first short-circuits.

`is_index_shaped`'s own doc comment already names the hazard this is an
instance of: the pair is "the shape question every admission gate and the
serve path's constituent walk already ask", and re-deriving the criterion is
what makes "admission disagree with the read about the same bytes".

## Shape of the fix

- `is_index_shaped` becomes `pub` and `check_declared_media_type_matches_shape`
  asks it instead of `is_image_index`. The function's **return value** stays
  `media_type_is_index` (the header's answer), so the blob/child parse dispatch
  is unchanged.
- The membership-claim dispatch keeps the **narrow** predicate and must not
  move. Note where it lives: `body_binds_children = is_image_index(body)` is
  inside `pull_admission_claims`, the **pull-through's** gate, not the hosted
  push — the push derives its claims by mapping over a reference list that is
  empty for a childless index, so no predicate choice there could mint an edge.
  The reason to keep it narrow is that it selects
  `parse_index_children_for_membership` over the childless arm's `Vec::new()`,
  and routing a childless index into the former would refuse it for a `config`
  it need not carry.
- A header that genuinely disagrees with the shape — a single-image body under
  an index `Content-Type`, or an index body under a single-image one — is still
  refused, and its `shape_is_index` is then true of the bytes.

## Acceptance

- A hosted `PUT` of a childless index under an index `Content-Type` is
  admitted, stores the document's own `mediaType`, and serves back byte-identical
  content with that type.
- The two genuine mislabel directions still refuse, each with a `shape_is_index`
  that matches the bytes. A positive control per direction, so a refusal cannot
  pass vacuously.
- A childless index carrying `config` or `layers` is still refused — that body
  is not index-shaped under either predicate.
- The same bytes pushed and proxied reach the same classification; assert it as
  one test over one body rather than two tests that happen to agree.
- `cargo test --workspace` green.

## Not in this unit

- **A deliberately stricter hosted posture.** If hort should refuse a childless
  index from a client while accepting it from an upstream, that is a product
  decision for the maintainer and a separate item — but the message must be
  true of the bytes either way, which is this unit regardless of that decision.
- **Unit 3 of #464**, the Referrers descriptor's media type.
- **Rewriting rows** stored under the old classification; no migration here.
