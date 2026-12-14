//! `oci-index-child-ingest` [`TaskHandler`] — the executor that performs the
//! verified upstream ingest of ONE child manifest declared by an OCI image
//! index.
//!
//! # Why the kind exists
//!
//! A pull-through ingest of an image index mints the index artifact and
//! registers one `content_references` row of kind `oci_index_member` per
//! declared child — and then stops. The child manifests are ingested only when
//! a client later asks for one, so a fresh multi-arch base image runs its index
//! quarantine window and its children's windows back to back rather than
//! concurrently, and a base-image bump costs two full observation windows
//! instead of one. A durable `jobs` row per declared child closes that gap: this
//! handler performs, up front, exactly the ingest a later lazy client pull would
//! have performed.
//!
//! # This shortens no quarantine window
//!
//! ADR 0054 derives the quarantine anchor from
//! `ArtifactRepository::first_seen_for_checksum`, inside `IngestUseCase`. A
//! child ingested through this handler therefore receives exactly the anchor a
//! later lazy pull would have given it: a window that would have started
//! tomorrow starts today, and none is made shorter. **Nothing in this handler
//! computes, passes or overrides an anchor**, and nothing may start to — the
//! `VerifiedIngestRequest` it builds carries no
//! `quarantine_anchor_override`-shaped field, and the release predicate
//! (ADR 0007) is untouched: every child still needs its own window AND its own
//! scan verdict. ADR 0043 D4 likewise stands — releasing an index does not
//! release a held child.
//!
//! The same holds for the config and layer blobs the handler warms (step 8).
//! Their anchor is whatever `IngestUseCase` derives, and the point is that the
//! warm does not influence it: the edge that makes the blob a constituent is
//! written by the child's own ingest one step earlier, so a blob a client
//! pulled lazily a day later lands on exactly the same anchor. Which anchor
//! that is depends on the referencing manifest's own state, because the
//! descendant carve-out waives the window only where at least one referencing
//! parent is already `Released` (ADR 0007, *The carve-out is conditional on
//! inherited trust*). On this path the child manifest is minted seconds
//! earlier and is still held, so a warmed blob takes the **full** window —
//! and either way the blob needs its own clean scan verdict before a byte of
//! it is served, and is minted `Quarantined` like any other.
//!
//! # Params
//!
//! | field | type | meaning |
//! |---|---|---|
//! | `repository_id` | uuid | the proxy repository the child belongs in |
//! | `requested_name` | string | the **client-facing** name the parent index was requested under, unstripped |
//! | `child_digest` | string | `sha256:…`, from the index's `manifests[].digest` |
//! | `depth` | u32, optional | how deep in a nested-index chain this row sits; absent means [`CHILD_INGEST_ROOT_DEPTH`] |
//!
//! `requested_name` is deliberately the unstripped name and not the upstream
//! one. Re-resolving it through [`UpstreamResolver`] reproduces exactly what a
//! lazy client pull of the same child would do — which is the semantics this
//! whole kind is defined by: *do now what a lazy pull would do later*. A
//! stripped name has no prefix left to longest-prefix-match against, so it
//! could only be resolved through a catch-all mapping: on a multi-upstream
//! proxy whose mappings are all prefix-scoped (`dockerhub/`, `ghcr/`, …) there
//! is none and every child would silently fall back to the lazy path, and where
//! a catch-all coexists with prefixed mappings the child would be fetched
//! through the catch-all even though the parent index came from a prefixed
//! upstream. It is also what keeps the minted child's `Artifact.name` identical
//! to the one the lazy pull path records, so an eagerly ingested child and a
//! lazily ingested one are indistinguishable. Carrying a mapping id or a prefix
//! instead would freeze a resolution that can legitimately change between
//! enqueue and execution.
//!
//! The child's media type is deliberately **not** a param: it is read from the
//! fetch response, so a stale or hand-crafted job row cannot disagree with what
//! upstream actually serves. The response's media type is additionally
//! cross-checked against the fetched body's own shape ([`is_image_index`], plus
//! [`is_childless_image_index`] for the index that declares an empty
//! `manifests[]` and nothing else), and the **body wins** — those are the
//! bytes that were hashed and stored.
//!
//! # Behaviour, in order
//!
//! 1. Resolve the repository. A repository that no longer exists is a
//!    `Completed` no-op — the index that enqueued this row may be days old.
//! 2. Resolve the upstream mapping by [`UpstreamResolver::resolve`] on the
//!    client-facing `requested_name` — the pull path's own resolution,
//!    longest matching prefix wins, and the stripped upstream name comes back
//!    with the mapping. No matching mapping is likewise a `Completed` no-op.
//! 3. Short-circuit on local presence, scoped to the **target repository**
//!    (`find_by_repo_and_checksum`): ADR 0054 keeps the anchor per row, so a row
//!    in another repository is not this repository's row. A hit returns
//!    `Completed` without fetching the manifest again — never re-mint, never
//!    re-anchor. It reads the stored manifest to restore missing constituent
//!    claims, and then warms the child's config/layer blobs exactly as step 8
//!    does, because a child minted before that step existed has its edges and
//!    none of its bytes. So this branch is a no-op for the **manifest** and not
//!    for the tree below it: it can issue blob fetches.
//! 4. Fetch by digest through [`UpstreamProxy::fetch_manifest`], with an
//!    `accept` list covering both the OCI and the Docker manifest and index
//!    media types.
//! 5. Verify. The response's `declared_digest`, when present, must equal the
//!    requested `child_digest`; the ingest itself is keyed on the requested
//!    digest, so a body whose bytes hash to something else is rejected inside
//!    `ingest_verified` before anything reaches CAS (mint-after-verify).
//! 6. Derive the child's own membership edges from the body, **before** the
//!    ingest. A child image manifest needs its `oci_config` and `oci_layer`
//!    rows or its blobs have no GC keepalive — the exact defect
//!    [`super::oci_membership_edge_backfill`] exists to repair; an index
//!    needs one `oci_index_member` row per child. They come out of
//!    [`FormatHandler::extract_oci_manifest_blob_refs`] /
//!    [`index_child_descriptors`], as that handler does. The cached body is read
//!    into memory ONCE and both this derivation and the ingest consume those
//!    bytes — bounded work, not an unbounded buffer: the upstream adapter
//!    already refused anything over its manifest body cap when it wrote the
//!    tempfile, and the body has to be parsed here regardless. Same reasoning
//!    the backfill handler records for the same artifact class.
//! 7. Ingest via [`IngestUseCase::ingest_verified`], **carrying** those edges
//!    as its `claimed_edges`. They therefore commit in the child's own
//!    transaction: a `content_references` row is the claim that keeps a
//!    constituent's bytes alive under the storage GC, and nothing re-derives
//!    a tree edge afterwards — `artifacts` records a manifest's own hash, not
//!    what it references. A failed edge fails this unit; the job row is
//!    retried, where a committed manifest with a missing claim was only
//!    repairable by re-reading manifest bodies out of CAS.
//!    By design, this handler holds no content-reference port: existing-row
//!    repair also goes through [`IngestUseCase::reconcile_claimed_edges`].
//! 8. Warm the child's own config and layer blobs: fetch each through
//!    [`UpstreamProxy::fetch_blob`] and ingest it, in this same run. The edges
//!    step 6 derived already name every one of them, so the digests are in
//!    hand, and for a **quarantined** parent nobody else can learn them — a
//!    503 carries no body, and the body is the only place those digests are
//!    published, so without this the whole tree below a held index stays cold
//!    until the window closes. The set comes from the claims rather than a
//!    second parse ([`blob_targets`]), which is also why an index warms
//!    nothing: its `oci_index_member` edges name child manifests, and those
//!    get their own rows at step 9.
//!
//!    **Ungated.** Not conditional on `prefetch_policy.enabled`: this is
//!    finishing the ingest of a tree a client named, which is the same
//!    justification the grandchild enqueue below already runs on ungated, and
//!    not hort deciding by itself to fetch something nobody asked for. The
//!    switch governs the latter.
//!
//!    **Per blob, best-effort, and never fatal to the child.** A blob already
//!    held at its blob coords path is skipped without an upstream request; an
//!    upstream 404 is counted and not escalated (an index may name a child
//!    whose layers the upstream has since dropped); any other failure is
//!    counted, logged and skipped. The child row stays `Completed` either way
//!    — its own ingest has already committed, and failing the row would re-do
//!    that work to retry a blob the lazy pull path still covers, which is
//!    exactly where it sat before this step existed.
//!
//!    **No anchor, and no window shortened.** Nothing here computes, passes or
//!    overrides an anchor: `IngestUseCase` derives each blob's exactly as it
//!    would for a lazily pulled blob of the same manifest — see
//!    *This shortens no quarantine window* above, which covers the blobs for
//!    the same reason it covers the child.
//! 9. Recurse when the child is itself an index: enqueue
//!    one `oci-index-child-ingest` row per grandchild — the whole level in one
//!    [`JobsRepository::enqueue_idempotent_batch`] statement, never a row at a
//!    time, because it is a cohort of up to the per-index child cap and each
//!    row's conflict is the unique index's business rather than this handler's.
//!    Recursion falls out of
//!    the handler enqueueing its own kind, and it is bounded in both directions:
//!    the domain's per-index child cap bounds each level
//!    ([`index_child_descriptors`] rejects an over-cap index outright rather
//!    than truncating it), and
//!    [`MAX_CHILD_INGEST_DEPTH`] bounds the chain of nested indexes. Neither is
//!    operator-visible — both are constants, because a safety bound is not a
//!    trade-off to tune. At the depth cap the member edges are still claimed and
//!    only the grandchild rows are refused; those grandchildren stay reachable
//!    through the lazy pull path. A cycle (an index naming itself, directly or
//!    transitively) terminates on step 3 well before the cap: the artifact is
//!    already held in the target repository by the time its own row is claimed.
//!
//! # Outcome shape — a child failure never fails the index
//!
//! Every terminal state below is `TaskOutcome::Completed` except the two
//! non-retryable rejections, and the operator-facing signal is the
//! `result_summary` `outcome` field plus the severity of the completion log
//! line. This mirrors
//! [`super::prefetch_ingest::PrefetchIngestHandler`]'s `completion_is_error`
//! rule: a fully-failed unit escalates to ERROR only when its failure was a
//! genuine hard failure rather than an upstream 404.
//!
//! - `repository_missing` / `upstream_mapping_missing` / `already_present` /
//!   `upstream_not_found` — `Completed`, normal severity. An index may
//!   legitimately declare a manifest the upstream no longer serves.
//! - `ingested_depth_capped` — `Completed`, normal severity, with a `warn!`:
//!   the child was minted and its member edges written, but it sat at
//!   [`MAX_CHILD_INGEST_DEPTH`] so its own children were not enqueued.
//!   Refusing to recurse is a bound being enforced, never a failure.
//! - `unparseable_manifest` — `Completed`, normal severity, with a `warn!`:
//!   the body verified against the digest the index bound and hort will not
//!   stand behind it — either it cannot parse it, or the document's own
//!   `mediaType` contradicts its own structure — so nothing is minted.
//!   Terminal rather than retrying, because
//!   the retry fetches the same digest and so the same bytes; and nothing is
//!   lost by stopping, because a manifest with no derivable closure is one the
//!   serve path refuses for as long as a row exists. The parent index reads an
//!   absent constituent as "not local yet", and a client asking for this child
//!   directly meets the request path's identical admission refusal.
//! - `hard_failure` (network, 5xx, storage, a body that does not verify against
//!   the requested digest) — `Completed`, ERROR severity. Deliberately not a
//!   retrying `Failed`: the child is still reachable through the lazy pull path,
//!   so the only cost of giving up is the ergonomics win, never correctness.
//! - Malformed params, a `child_digest` that is not a `sha256:<64-hex>` OCI
//!   digest, and an upstream-declared digest that disagrees with the requested
//!   one are `Failed { retry: false }` — none can succeed on retry, and the last
//!   is an upstream serving content that does not match a digest the index bound
//!   to it, which is worth a failed row rather than a quiet completion. Nothing
//!   is stored in any of the three.
//!
//! Infrastructure reads that must not be guessed at — the repository load and
//! the local-presence lookup — are `Failed { retry: true }`.
//!
//! **The blob warm never moves the outcome label.** Step 8 runs after the
//! child's own ingest has committed, so none of its per-blob states is a
//! terminal state of this unit: an `ingested` child with every layer warmed and
//! an `ingested` child whose layers all 404'd carry the same label. The five
//! `blobs_*` counters in `result_summary` are where that difference is
//! legible — `blobs_attempted` closes exactly as
//! `already_present + ingested + not_found + failed`, so an operator can tell a
//! warm tree from a cold one, and a cold one from a tree whose upstream has
//! dropped the layers, without reading logs. A non-zero `blobs_failed` also
//! raises a `warn!` of its own, the same way a failed grandchild enqueue does:
//! both mean the eager path degraded to the lazy one for part of the tree.
//!
//! # Idempotency
//!
//! The row's dedupe key is the pair (`repository_id`, `child_digest`), composed
//! by [`child_ingest_idempotency_key`] and carried on the `jobs.idempotency_key`
//! partial unique index. The requested name is deliberately not part of the
//! identity: the same content in the same repository is one unit of work
//! however it was reached. Producers compose their params with
//! [`child_ingest_params`] — the pull-through legs through
//! [`crate::use_cases::oci_index_child_enqueue::OciIndexChildEnqueueUseCase`],
//! this handler directly for a grandchild — so the producer→consumer shape has
//! one definition. Step 3 makes a re-run of an already-ingested child avoid
//! re-fetching the **manifest** while reconciling any missing claims and
//! warming any blob that is still absent; a blob already held at its coords
//! path is likewise not re-fetched, so a repeat run over a fully warm child
//! issues no upstream request at all.
//!
//! **The jobs row is the second dedupe layer, not the only one**, which is what
//! makes a terminal row of this kind safe to delete: `jobs.idempotency_key`
//! suppresses a re-enqueue only for as long as the row exists, but step 3's
//! target-repository presence check suppresses a repeat manifest fetch and the
//! per-blob presence check suppresses a repeat blob fetch. A swept
//! row that is later re-enqueued therefore re-mints nothing and re-fetches only
//! what is genuinely missing, rechecking the stored manifest's claims without
//! re-anchoring. Terminal
//! rows of this kind are consequently swept by `prefetch-row-retention-sweep`
//! along with the rest of the pull-through ingest cascade; nothing durable is
//! kept in them.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::StreamReader;
use uuid::Uuid;

use hort_domain::entities::repository::{Repository, RepositoryFormat};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::ApiActor;
use hort_domain::oci::{
    declared_media_type, declared_media_type_contradicts_shape, index_child_descriptors,
    is_childless_image_index, is_image_index, oci_artifact_path, ManifestBlobRole, OciArtifactRole,
    DOCKER_MANIFEST_LIST_MEDIA_TYPE, OCI_IMAGE_INDEX_MEDIA_TYPE,
};
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::content_reference_index::ContentReferenceClaim;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::jobs_repository::{IdempotentEnqueueRow, JobsRepository, TriggerSource};
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping;
use hort_domain::ports::storage::StoragePort;
use hort_domain::ports::task_handler::{TaskContext, TaskHandler, TaskOutcome};
use hort_domain::ports::upstream_proxy::UpstreamProxy;
use hort_domain::ports::upstream_resolver::UpstreamResolver;
use hort_domain::ports::BoxFuture;
use hort_domain::types::task_tier::queue_priority;
use hort_domain::types::{ArtifactCoords, ContentHash, IdempotencyKey};

use crate::use_cases::ingest_use_case::{IngestUseCase, VerifiedIngestRequest};

use super::oci_membership_edge_backfill::{OCI_CONFIG_KIND, OCI_LAYER_KIND};
use super::prefetch_ingest::is_upstream_not_found;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// The `jobs.kind` literal this handler claims. Producers enqueue under the
/// same constant so the producer→consumer kind has one definition.
pub const OCI_INDEX_CHILD_INGEST_KIND: &str = "oci-index-child-ingest";

/// `content_references.kind` written per declared child of an image index —
/// the same literal the manifest-PUT and pull-through register paths write
/// (`hort-http-oci::manifests_write`), which `hort-app` cannot call directly
/// (ADR 0008: format-crate internals are not reachable from the application
/// layer).
const OCI_INDEX_MEMBER_KIND: &str = "oci_index_member";

/// The OCI single-image manifest media type, and the Docker-schema analogue
/// beside it.
///
/// Aliases of the domain's constants rather than literals of their own: the
/// four manifest media types hort recognises are one set, and
/// `hort_domain::oci::declared_media_type_contradicts_shape` refuses a
/// document on the strength of membership in it, so a re-typed copy here
/// would be a second answer to the same question.
const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE;

/// The Docker-schema analogue of [`OCI_IMAGE_MANIFEST_MEDIA_TYPE`].
const DOCKER_MANIFEST_V2_MEDIA_TYPE: &str = hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE;

/// Content type recorded when the upstream response declares none. Mirrors the
/// fallback the OCI manifest pull-through applies to the same `Option<String>`.
const FALLBACK_MEDIA_TYPE: &str = "application/octet-stream";

/// `content_type` recorded on a warmed config/layer blob row.
///
/// A blob response's own `Content-Type` is not a statement about the blob —
/// registries serve layers under whatever generic type they like — so the
/// client-path blob pull-through records this literal unconditionally rather
/// than the response header, and a warmed blob records the same thing so the
/// two rows are indistinguishable. Deliberately a separate constant from
/// [`FALLBACK_MEDIA_TYPE`] even though the string is the same today: that one
/// is "the upstream declared no media type for this manifest", which is a
/// fact about one response, and this one is "a blob has no media type",
/// which is a fact about the artifact class.
const BLOB_CONTENT_TYPE: &str = "application/octet-stream";

/// `jobs.trigger_source` bound on every `oci-index-child-ingest` row. The row
/// exists because an ingest observed an index declaring the child — an
/// unexpectedly high rate here is a runaway index nesting, not a runaway
/// operator. Shared with the pull-through producer
/// ([`crate::use_cases::oci_index_child_enqueue`]) so a row minted by the
/// handler's own recursion is indistinguishable from one minted at a pull leg.
pub(crate) const CHILD_INGEST_TRIGGER_SOURCE: &str = TriggerSource::Ingest.as_str();

/// The recursion depth a row minted at a pull-through leg carries: the index
/// the client pulled is the root, so the children it declares are level zero.
/// A row whose params omit `depth` is a root-level row — which is what keeps
/// rows minted before the field existed working unchanged.
pub(crate) const CHILD_INGEST_ROOT_DEPTH: u32 = 0;

/// Hard cap on the depth this kind recurses to. A row already at the cap
/// writes its index's member edges and then mints no grandchild rows.
///
/// The domain's per-index child cap bounds ONE level of the fan-out. Without a
/// depth bound, a chain of distinct nested indexes fans out as
/// (per-index cap)ⁿ, so a single client pull of a hostile or merely
/// pathological upstream tree could enqueue an arbitrarily large job tree —
/// priority and worker concurrency bound the rate at which that tree drains,
/// never its size. Real OCI trees nest one level (an index whose children are
/// image manifests), so four costs nothing legitimate and makes the fan-out
/// finite.
///
/// This is a constant and must stay one: it is a safety bound, not a
/// trade-off an operator is equipped to make, so there is deliberately no
/// policy field, no gitops envelope key and no environment variable behind it.
/// Nothing is lost at the cap either — a child that is not eagerly ingested
/// still reaches the repository through the lazy pull path with its own full
/// quarantine window.
///
/// `pub(crate)` because the read path bounds the **same** tree with it:
/// [`ManifestDeliverabilityUseCase`](crate::use_cases::manifest_deliverability::ManifestDeliverabilityUseCase)
/// walks a manifest's closure to answer whether every artifact in it is
/// still deliverable, and a walk that reached deeper than the ingest ever
/// does would be asking about children this registry declines to fetch.
/// One bound, two walkers.
pub(crate) const MAX_CHILD_INGEST_DEPTH: u32 = 4;

/// The `Accept` list sent on the child-manifest fetch: both OCI and Docker
/// single-image manifest and index media types, so an upstream that content-
/// negotiates serves whichever shape the child actually is.
fn manifest_accept() -> Vec<String> {
    vec![
        OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
        OCI_IMAGE_INDEX_MEDIA_TYPE.to_string(),
        DOCKER_MANIFEST_V2_MEDIA_TYPE.to_string(),
        DOCKER_MANIFEST_LIST_MEDIA_TYPE.to_string(),
    ]
}

/// `true` when `media_type` is an image-index / manifest-list media type — the
/// shape that carries `manifests[]` instead of `config` + `layers[]`. Used only
/// to cross-check the upstream's declared type against the body's own shape;
/// the body is authoritative.
///
/// Delegates to the domain, which is also where the document's own
/// declaration is classified — one definition, because a second spelling that
/// drifted would have this cross-check and that refusal disagree about the
/// same string.
fn is_index_media_type(media_type: &str) -> bool {
    hort_domain::oci::is_index_media_type(media_type)
}

// ---------------------------------------------------------------------------
// Producer→consumer contract
// ---------------------------------------------------------------------------

/// Parsed shape of the `params` JSONB column for an `oci-index-child-ingest`
/// row.
///
/// `pub(crate)` so the producers that enqueue this kind can pin the
/// producer→consumer params contract in their own unit tests — a producer
/// emitting a shape this consumer cannot deserialize would leave every child
/// row failing to parse while the index ingest itself looked healthy.
#[derive(Debug, Deserialize)]
pub(crate) struct OciIndexChildIngestParams {
    /// Proxy repository the child belongs in.
    repository_id: Uuid,
    /// The **client-facing**, unstripped name the parent index was requested
    /// under. Re-resolved here through [`UpstreamResolver`]; see the module
    /// doc for why the stripped upstream name would be the wrong thing to
    /// carry.
    requested_name: String,
    /// `sha256:<64-hex>`, taken verbatim from the parent index's
    /// `manifests[].digest`.
    child_digest: String,
    /// How deep in a nested-index chain this row sits: a row minted at a
    /// pull-through leg is [`CHILD_INGEST_ROOT_DEPTH`], and each recursion
    /// step adds one. Absent means the root, so a row already queued when
    /// the field was introduced parses and behaves exactly as before.
    #[serde(default = "root_depth")]
    depth: u32,
}

/// `serde` default for [`OciIndexChildIngestParams::depth`]: a row that does
/// not carry the field is a root-level row.
fn root_depth() -> u32 {
    CHILD_INGEST_ROOT_DEPTH
}

/// Render a CAS [`ContentHash`] back as the OCI `sha256:<64-hex>` digest
/// reference the protocol (and this kind's `child_digest` param) speaks.
pub(crate) fn oci_digest_ref(hash: &ContentHash) -> String {
    format!("sha256:{}", hash.as_ref())
}

/// Compose the `params` JSON for one `oci-index-child-ingest` row. The single
/// definition of the producer→consumer shape [`OciIndexChildIngestParams`]
/// reads back.
///
/// Takes the child as a [`ContentHash`] rather than a string so a producer
/// cannot mint a row whose `child_digest` the consumer will reject: every
/// producer holds the child as a hash already (the domain's index-child
/// derivation yields hashes, not raw descriptor strings).
pub(crate) fn child_ingest_params(
    repository_id: Uuid,
    requested_name: &str,
    child_digest: &ContentHash,
) -> serde_json::Value {
    child_ingest_params_at_depth(
        repository_id,
        requested_name,
        child_digest,
        CHILD_INGEST_ROOT_DEPTH,
    )
}

/// [`child_ingest_params`] for a row minted by this handler's own recursion,
/// which sits one level deeper than the row that minted it. Private because
/// the recursion is the only producer that is not at the root: a pull-through
/// leg observes the index a client asked for, which is the root by definition.
fn child_ingest_params_at_depth(
    repository_id: Uuid,
    requested_name: &str,
    child_digest: &ContentHash,
    depth: u32,
) -> serde_json::Value {
    json!({
        "repository_id": repository_id,
        "requested_name": requested_name,
        "child_digest": oci_digest_ref(child_digest),
        "depth": depth,
    })
}

/// Compose the `jobs.idempotency_key` for one `oci-index-child-ingest` row:
/// the kind, the target repository and the child digest.
///
/// The key deliberately carries no timestamp and no parent identity. The unit
/// of work is "hold this content in this repository", and a second index
/// declaring the same child asks for work that is either already done or
/// already queued — the `jobs_idempotency_key_uq` partial unique index absorbs
/// it rather than re-fetching the same bytes.
///
/// Infallible by construction: the kind is a lowercase-hyphen literal, a
/// `Uuid`'s `Display` is hex-and-hyphens, and a [`ContentHash`] is 64 lowercase
/// hex characters — every byte is inside the key charset `[A-Za-z0-9-_/:.]`,
/// and the composed length is far under the 256-byte cap. Taking the digest as
/// a hash rather than a string is what makes that true, so there is no
/// unreachable error arm for callers to carry.
pub(crate) fn child_ingest_idempotency_key(
    repository_id: Uuid,
    child_digest: &ContentHash,
) -> IdempotencyKey {
    let raw = format!(
        "{OCI_INDEX_CHILD_INGEST_KIND}:{repository_id}:{}",
        oci_digest_ref(child_digest)
    );
    IdempotencyKey::try_from(raw).expect(
        "kind + Uuid + sha256:<64-hex> is inside the idempotency-key charset and under \
         the length cap — see this function's doc",
    )
}

/// Parse an OCI `sha256:<64-hex>` digest reference into a CAS [`ContentHash`].
/// `None` for any other algorithm or malformed hex — the domain's uniform
/// sha256-only digest handling.
fn parse_child_digest(raw: &str) -> Option<ContentHash> {
    raw.strip_prefix("sha256:")?.parse().ok()
}

/// The `content_type` to record for the ingested child: the upstream's
/// declared media type when it sent one, else the generic fallback the OCI
/// manifest pull-through applies to the same `Option<String>`.
fn resolve_media_type(declared: Option<&str>) -> String {
    declared.map_or_else(|| FALLBACK_MEDIA_TYPE.to_string(), str::to_string)
}

/// Build the `ArtifactCoords` for a child manifest addressed by
/// `(name, digest)`, where `name` is the **client-facing requested name** —
/// the same value `hort-http-oci`'s lazy pull path passes, so an eagerly
/// ingested child and a lazily ingested one carry an identical `Artifact.name`.
///
/// The domain path builder gives eager ingest and client GET the same
/// `manifests/<name>/sha256:<hex>` identity without depending on the HTTP layer.
///
/// `format` is the format of the repository the child is ingested into, not
/// the OCI key: ingest refuses coordinates that do not describe the
/// repository they are submitted for, so a stamp of the protocol's own key
/// would be refused there for any repository the OCI handler comes to serve
/// under another name.
fn child_manifest_coords(
    format: &RepositoryFormat,
    name: &str,
    digest: &ContentHash,
) -> ArtifactCoords {
    ArtifactCoords {
        name: name.to_string(),
        name_as_published: name.to_string(),
        version: None,
        path: oci_artifact_path(OciArtifactRole::Manifest, name, digest),
        format: format.clone(),
        metadata: serde_json::Value::Null,
    }
}

/// Build the `ArtifactCoords` for one config or layer **blob** of a child
/// manifest, where `name` is the same **client-facing requested name** the
/// child itself is minted under — so a blob warmed here and the same blob
/// pulled lazily by a client carry an identical `Artifact.name`.
///
/// The domain path builder gives eager ingest and client GET the same
/// `blobs/<name>/sha256:<hex>` identity without depending on the HTTP layer.
///
/// The exactness is load-bearing in two directions. A client blob `GET`
/// resolves `blobs/<name>/sha256:<hex>` by path, so a divergence would leave the
/// warmed row unreachable from the read path and the next client `GET` would
/// mint a second row for the same bytes. And
/// `OciFormatHandler::is_provenance_constituent` parses the same grammar to
/// decide that a row can never carry its own attestation, so a warmed blob
/// that did not match it would be asked for a signature it cannot have.
///
/// `format` is the repository's format, for the reason on
/// [`child_manifest_coords`].
fn child_blob_coords(
    format: &RepositoryFormat,
    name: &str,
    digest: &ContentHash,
) -> ArtifactCoords {
    ArtifactCoords {
        name: name.to_string(),
        name_as_published: name.to_string(),
        version: None,
        path: oci_artifact_path(OciArtifactRole::Blob, name, digest),
        format: format.clone(),
        metadata: serde_json::Value::Null,
    }
}

/// Find this digest held under the requested name and role. A row holding the
/// same bytes at another path is not this artifact — not another name's row,
/// and not a row from before the name moved into the identity path.
async fn find_oci_artifact(
    artifacts: &dyn ArtifactRepository,
    repo_id: Uuid,
    role: OciArtifactRole,
    name: &str,
    digest: &ContentHash,
) -> DomainResult<Option<hort_domain::entities::artifact::Artifact>> {
    artifacts
        .find_by_path(repo_id, &oci_artifact_path(role, name, digest))
        .await
}

/// The config and layer blob digests among `edges` — the set the blob warm
/// fetches.
///
/// Taken from the claims the child was just minted with rather than from a
/// second parse of the body, so the warmed set and the claimed set cannot
/// diverge. A `content_references` row is the GC keepalive on exactly these
/// bytes, which makes the two sets the same question asked twice: a blob with
/// an edge and no bytes is the cold-tree state the warm exists to close, and
/// a blob with bytes and no edge would be a row nothing claims.
///
/// An **index** therefore yields the empty set and warms nothing: its edges
/// are `oci_index_member`, which name child *manifests*, and those are fetched
/// by their own `oci-index-child-ingest` rows rather than as blobs. That is
/// also why the client path's own warm is a no-op for an index.
fn blob_targets(edges: &[ContentReferenceClaim]) -> Vec<ContentHash> {
    edges
        .iter()
        .filter(|edge| edge.kind == OCI_CONFIG_KIND || edge.kind == OCI_LAYER_KIND)
        .map(|edge| edge.target_content_hash.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// Per-call outcome + counters
// ---------------------------------------------------------------------------

/// The terminal state of one child-ingest attempt. Surfaces as the
/// `result_summary` `outcome` field and decides the completion line's severity
/// — see the module doc's "Outcome shape" section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildOutcome {
    /// The child was fetched, verified and minted.
    Ingested,
    /// As [`Self::Ingested`], and the child was itself an index sitting at
    /// [`MAX_CHILD_INGEST_DEPTH`]: its `oci_index_member` edges were written
    /// but no grandchild rows were enqueued. Its children stay on the lazy
    /// pull path.
    IngestedDepthCapped,
    /// The target repository already held the content hash, so the
    /// **manifest** was not fetched again and no row was minted or
    /// re-anchored.
    ///
    /// This is not a no-op for the tree below it. The branch reads the stored
    /// manifest back to reassert any missing constituent claims, and it warms
    /// the child's config/layer blobs on the same terms as the ingest path —
    /// a child minted before the warm existed has its edges and none of its
    /// bytes, and this is where it gets them. So an `already_present` run can
    /// issue blob fetches, and its `blobs_*` counters say how many.
    AlreadyPresent,
    /// The repository the row names no longer exists.
    RepositoryMissing,
    /// No upstream mapping of the repository prefixes the requested name, so
    /// there is nothing to fetch through.
    UpstreamMappingMissing,
    /// The upstream no longer serves a manifest the index declared.
    UpstreamNotFound,
    /// The child's body was fetched and verified against the digest the index
    /// bound, and hort will not stand behind it — so it is **not** minted.
    ///
    /// Two causes, one outcome: hort cannot parse the body at all, or the
    /// document's own `mediaType` contradicts its own structure. The second
    /// parses perfectly well and is refused because it does not say what it
    /// claims to say — a type is how a client knows what to parse, and
    /// minting it would make hort re-declare the mislabelling as its own.
    ///
    /// Terminal and never retried: the retry would fetch the same digest, so
    /// the same bytes, so the same refusal. Nothing is lost by stopping here —
    /// a manifest whose body does not parse has no derivable closure, so the
    /// serve path refuses it for as long as a row exists, and the parent
    /// index's own read treats an absent constituent as "not local yet". A
    /// client that asks for this child directly meets the request path's
    /// identical refusal, which is where the answer belongs.
    UnparseableManifest,
    /// Network, 5xx, storage, or a body that did not verify against the
    /// requested digest.
    HardFailure,
}

impl ChildOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ingested => "ingested",
            Self::IngestedDepthCapped => "ingested_depth_capped",
            Self::AlreadyPresent => "already_present",
            Self::RepositoryMissing => "repository_missing",
            Self::UpstreamMappingMissing => "upstream_mapping_missing",
            Self::UpstreamNotFound => "upstream_not_found",
            Self::UnparseableManifest => "unparseable_manifest",
            Self::HardFailure => "hard_failure",
        }
    }

    /// Whether the completion line is logged at ERROR. Only a genuine hard
    /// failure escalates; an upstream 404 and every no-op stay at INFO —
    /// mirrors `PrefetchIngestHandler`'s `completion_is_error`.
    fn is_error(self) -> bool {
        matches!(self, Self::HardFailure)
    }
}

/// Per-call counters threaded through the edge derivation and the recursion
/// work, so an operator reading `result_summary` can tell "nothing to do" from
/// "could not do it".
///
/// The grandchild counters are best-effort follow-up to an ingest that has
/// already committed and cannot fail the call. `membership_edges_written`
/// counts claims inserted by a mint or a repeat repair; an already-present
/// row with every claim intact reports zero.
#[derive(Debug, Default)]
struct ChildSummary {
    /// `true` when the ingested child was itself an image index.
    is_index: bool,
    /// `content_references` rows inserted for this child (`oci_index_member`
    /// for an index, `oci_config` + `oci_layer` for an image manifest).
    membership_edges_written: u64,
    /// Grandchild rows that inserted.
    grandchildren_enqueued: u64,
    /// Grandchild rows absorbed by the `jobs.idempotency_key` unique index —
    /// the work is already queued or already done.
    grandchildren_deduped: u64,
    /// Grandchild rows that could not be enqueued at all.
    grandchildren_failed: u64,
    /// `true` when the child was an index at [`MAX_CHILD_INGEST_DEPTH`], so
    /// its declared children were deliberately not enqueued.
    depth_capped: bool,
    /// Config/layer blobs the child's own edges named — the whole set the warm
    /// considered. Zero for an index, whose members are manifests.
    ///
    /// The four counters below partition it exactly
    /// (`attempted == already_present + ingested + not_found + failed`), which
    /// is what lets an operator read a cold tree, a warm one and an upstream
    /// that has dropped the layers apart from each other in `result_summary`
    /// alone.
    blobs_attempted: u64,
    /// Blobs this run fetched from the upstream and ingested.
    blobs_ingested: u64,
    /// Blobs the target repository already held at their blob coords path, so
    /// no upstream request was made for them. The whole set on a repeat run
    /// over an already-warm child.
    blobs_already_present: u64,
    /// Blobs the upstream no longer serves. Deliberately **not** counted as a
    /// failure: an index may name a child whose layers upstream has since
    /// dropped, there is nothing to retry, and the child's own ingest stands.
    blobs_not_found: u64,
    /// Blobs whose presence probe, fetch or ingest failed for any other
    /// reason. Best-effort per blob — each one stays reachable through the
    /// lazy pull path, which is where every one of them was before the warm
    /// existed — but a non-zero count raises a `warn!`, because that
    /// fallback means a layer's quarantine window does not start until a
    /// client asks for it.
    blobs_failed: u64,
}

/// What the child's body says it claims, derived **before** the ingest.
///
/// Both halves come out of one parse, and they have opposite failure
/// postures, which is why they travel together:
///
/// - `edges` are claims on bytes. They ride the child's own minting
///   transition ([`IngestUseCase::ingest_verified`]'s `claimed_edges`),
///   so the manifest and the rows that keep its constituents alive
///   commit together or not at all. Written afterwards they would be a
///   window in which a live child manifest references blobs the storage
///   GC is free to collect, and no sweep re-derives them — `artifacts`
///   records a manifest's own hash, never what it points at.
/// - `grandchildren` are future work. They become `jobs` rows after the
///   commit, best-effort: a lost one leaves that grandchild on the lazy
///   pull path it was on before this kind existed.
#[derive(Debug, Default)]
struct ChildClaims {
    edges: Vec<ContentReferenceClaim>,
    grandchildren: Vec<ContentHash>,
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// [`TaskHandler`] for the eager ingest of one index child.
///
/// Constructed at worker composition time with the ports the verified
/// pull-through needs, mirroring
/// [`super::prefetch_ingest::PrefetchIngestHandler`]'s wiring shape and adding
/// what an OCI child additionally requires: the artifact projection (the
/// target-repository presence short-circuit) and the jobs repository (the
/// grandchild enqueue when the child is itself an index).
///
/// It holds **no** content-reference port. A new child's membership claims
/// travel into the ingest transition as [`ContentReferenceClaim`]s. When the
/// child already exists, [`IngestUseCase::reconcile_claimed_edges`] inserts
/// only claims recovered from its stored manifest that are still missing.
pub struct OciIndexChildIngestHandler {
    repositories: Arc<dyn RepositoryRepository>,
    artifacts: Arc<dyn ArtifactRepository>,
    upstream_proxy: Arc<dyn UpstreamProxy>,
    /// The same resolver the rest of the worker uses, so a child resolves
    /// through exactly the mapping a client pull of that child would.
    upstream_resolver: Arc<dyn UpstreamResolver>,
    jobs: Arc<dyn JobsRepository>,
    storage: Arc<dyn StoragePort>,
    /// OCI handler. This kind is OCI-only by design; the composition root wires
    /// the OCI handler in directly rather than threading the full per-format
    /// registry, mirroring
    /// [`super::oci_membership_edge_backfill::OciMembershipEdgeBackfillHandler`].
    oci_handler: Arc<dyn FormatHandler>,
    ingest: Arc<IngestUseCase>,
}

impl OciIndexChildIngestHandler {
    /// Every parameter is a distinct `Arc<dyn Port>` (plus the one use case),
    /// so a mis-ordered call site is a type error rather than a silent
    /// mis-wiring — the positional shape the sibling task-handler constructors
    /// all use.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        repositories: Arc<dyn RepositoryRepository>,
        artifacts: Arc<dyn ArtifactRepository>,
        upstream_proxy: Arc<dyn UpstreamProxy>,
        upstream_resolver: Arc<dyn UpstreamResolver>,
        jobs: Arc<dyn JobsRepository>,
        storage: Arc<dyn StoragePort>,
        oci_handler: Arc<dyn FormatHandler>,
        ingest: Arc<IngestUseCase>,
    ) -> Self {
        Self {
            repositories,
            artifacts,
            upstream_proxy,
            upstream_resolver,
            jobs,
            storage,
            oci_handler,
            ingest,
        }
    }

    /// The whole child-ingest sequence. `Ok(outcome)` is a `Completed` state
    /// (the severity of the completion line follows
    /// [`ChildOutcome::is_error`]); `Err(outcome)` is a terminal
    /// `TaskOutcome::Failed` the caller returns verbatim.
    async fn ingest_child(
        &self,
        parsed: &OciIndexChildIngestParams,
        child_hash: &ContentHash,
        summary: &mut ChildSummary,
    ) -> Result<ChildOutcome, TaskOutcome> {
        let repo = match self.repositories.find_by_id(parsed.repository_id).await {
            Ok(r) => r,
            Err(DomainError::NotFound { .. }) => {
                tracing::info!(
                    repository_id = %parsed.repository_id,
                    child_digest = %parsed.child_digest,
                    "oci-index-child-ingest: repository no longer exists; nothing to ingest",
                );
                return Ok(ChildOutcome::RepositoryMissing);
            }
            Err(err) => {
                return Err(TaskOutcome::fail(
                    format!(
                        "oci-index-child-ingest: repository {} not loadable: {err}",
                        parsed.repository_id
                    ),
                    true,
                ));
            }
        };

        // The pull path's own resolution: longest matching prefix over the
        // repository's mappings, applied to the CLIENT-FACING requested name,
        // yielding the mapping AND the stripped upstream name. Resolving here
        // rather than freezing a mapping id at enqueue time is what makes an
        // eager child ingest do exactly what a lazy client pull of the same
        // child would do at this instant.
        let Some((mapping, upstream_name)) = self
            .upstream_resolver
            .resolve(repo.id, &parsed.requested_name)
        else {
            tracing::info!(
                repository = %repo.key,
                requested_name = %parsed.requested_name,
                child_digest = %parsed.child_digest,
                "oci-index-child-ingest: no upstream mapping prefixes the requested name; \
                 the child stays on the lazy pull path",
            );
            return Ok(ChildOutcome::UpstreamMappingMissing);
        };

        // Scoped to the TARGET repository: ADR 0054 keeps the anchor per row,
        // so the same content held in another repository is not this
        // repository's row and must not suppress the mint here.
        match find_oci_artifact(
            self.artifacts.as_ref(),
            repo.id,
            OciArtifactRole::Manifest,
            &parsed.requested_name,
            child_hash,
        )
        .await
        {
            Ok(Some(existing)) => {
                // The original transition cannot be replayed. The stored
                // manifest can still reassert any missing foreign-byte claims.
                match self.storage.get(&existing.sha256_checksum).await {
                    Ok(mut stream) => {
                        let mut body = Vec::new();
                        if let Err(err) = stream.read_to_end(&mut body).await {
                            return Err(TaskOutcome::fail(
                                format!("oci-index-child-ingest: stored child unreadable: {err}"),
                                true,
                            ));
                        }
                        // A parse failure here is not an admission
                        // decision: this row already exists, so there is no
                        // mint to refuse and nothing this handler can do about
                        // it. What it can do is not pretend to have repaired
                        // anything — a stored manifest whose body does not
                        // parse has no constituents to claim and the serve
                        // path refuses it anyway, so the repair and the warm
                        // are both skipped and the outcome stays
                        // `already_present`.
                        match self.derive_claims(
                            &repo,
                            parsed,
                            child_hash,
                            &existing.content_type,
                            &body,
                            summary,
                        ) {
                            Ok(claims) => {
                                summary.membership_edges_written = self
                                    .ingest
                                    .reconcile_claimed_edges(&existing, &claims.edges)
                                    .await
                                    .map_err(|err| {
                                        TaskOutcome::fail(
                                            format!(
                                                "oci-index-child-ingest: claim repair failed: \
                                                 {err}"
                                            ),
                                            true,
                                        )
                                    })?;
                                // The second warm call site. A child minted
                                // before the warm existed has its edges and
                                // none of its bytes — the same cold state this
                                // branch's claim repair was built for, one
                                // level down — and both of the warm's inputs
                                // are already in hand here: the digests out of
                                // the `derive_claims` the repair just ran, and
                                // the fetch route out of the mapping resolved
                                // above.
                                self.warm_child_blobs(
                                    &repo,
                                    parsed,
                                    &mapping,
                                    &upstream_name,
                                    &claims.edges,
                                    summary,
                                )
                                .await;
                            }
                            Err(reason) => {
                                tracing::warn!(
                                    repository = %repo.key,
                                    artifact_id = %existing.id,
                                    child_digest = %parsed.child_digest,
                                    refusal = %reason,
                                    "oci-index-child-ingest: the stored child's body does not \
                                     parse, so it has no claims to repair and no blobs to \
                                     warm; the row predates the admission gate that would \
                                     have refused it",
                                );
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            repository = %repo.key,
                            artifact_id = %existing.id,
                            error = %err,
                            "oci-index-child-ingest: stored child unavailable for claim repair",
                        );
                    }
                }
                tracing::debug!(
                    repository = %repo.key,
                    artifact_id = %existing.id,
                    child_digest = %parsed.child_digest,
                    blobs_attempted = summary.blobs_attempted,
                    blobs_ingested = summary.blobs_ingested,
                    "oci-index-child-ingest: child already held in the target repository; \
                     no manifest fetch, no re-mint, no re-anchor — its blobs may still \
                     have been warmed",
                );
                return Ok(ChildOutcome::AlreadyPresent);
            }
            Ok(None) => {}
            Err(err) => {
                return Err(TaskOutcome::fail(
                    format!(
                        "oci-index-child-ingest: local-presence lookup for {} failed: {err}",
                        parsed.child_digest
                    ),
                    true,
                ));
            }
        }

        let fetch = match self
            .upstream_proxy
            .fetch_manifest(
                mapping.clone(),
                upstream_name.clone(),
                parsed.child_digest.clone(),
                manifest_accept(),
            )
            .await
        {
            Ok(f) => f,
            Err(err) => {
                if is_upstream_not_found(&err.to_string()) {
                    tracing::info!(
                        repository = %repo.key,
                        upstream_name = %upstream_name,
                        child_digest = %parsed.child_digest,
                        "oci-index-child-ingest: upstream no longer serves this declared child",
                    );
                    return Ok(ChildOutcome::UpstreamNotFound);
                }
                tracing::warn!(
                    error = %err,
                    repository = %repo.key,
                    upstream_name = %upstream_name,
                    child_digest = %parsed.child_digest,
                    "oci-index-child-ingest: fetch_manifest failed",
                );
                return Ok(ChildOutcome::HardFailure);
            }
        };

        let Some(cache_handle) = fetch.cache_handle.as_ref() else {
            tracing::warn!(
                repository = %repo.key,
                child_digest = %parsed.child_digest,
                "oci-index-child-ingest: manifest fetch produced no cached body",
            );
            return Ok(ChildOutcome::HardFailure);
        };

        // The upstream-declared digest must name the child the index bound. A
        // disagreement means the upstream served content under a digest it does
        // not match; refuse before a single byte reaches CAS.
        if let Some(declared) = fetch.declared_digest.as_deref() {
            if !declared
                .trim()
                .eq_ignore_ascii_case(parsed.child_digest.trim())
            {
                crate::project::remove_cached_body(cache_handle).await;
                tracing::error!(
                    repository = %repo.key,
                    upstream_name = %upstream_name,
                    requested_digest = %parsed.child_digest,
                    declared_digest = %declared,
                    "oci-index-child-ingest: upstream-declared digest does not match the \
                     requested child digest; nothing stored",
                );
                return Err(TaskOutcome::fail(
                    format!(
                        "oci-index-child-ingest: upstream declared digest {declared} does not \
                         match the requested child digest {}; nothing stored",
                        parsed.child_digest
                    ),
                    false,
                ));
            }
        }

        let media_type = resolve_media_type(fetch.media_type.as_deref());

        // Read the cached body ONCE, into memory, and let both the ingest and
        // the membership-edge derivation consume those bytes. Bounded work,
        // not an unbounded buffer: the upstream adapter already refused
        // anything over `manifest_cache_max_bytes` when it wrote this
        // tempfile, and the body has to be parsed here regardless — the same
        // reasoning `oci_membership_edge_backfill::read_manifest_bytes`
        // records for the same artifact class. The tempfile's lifecycle ends
        // here; nothing downstream reaches for it again.
        let body = match tokio::fs::read(&cache_handle.path).await {
            Ok(b) => bytes::Bytes::from(b),
            Err(err) => {
                crate::project::remove_cached_body(cache_handle).await;
                tracing::warn!(
                    error = %err,
                    repository = %repo.key,
                    child_digest = %parsed.child_digest,
                    "oci-index-child-ingest: cached manifest body could not be read",
                );
                return Ok(ChildOutcome::HardFailure);
            }
        };
        crate::project::remove_cached_body(cache_handle).await;

        // `upstream_digest` is the requested child digest and NOTHING here
        // supplies a quarantine anchor — `ingest_verified` derives it from
        // `first_seen_for_checksum` (ADR 0054), so this child gets exactly the
        // anchor a later lazy pull would have given it.
        let request = VerifiedIngestRequest::ProtocolNative {
            repository_id: repo.id,
            // The client-facing name, exactly as the lazy pull path's
            // `oci_manifest_coords(name, …)` builds it.
            coords: child_manifest_coords(&repo.format, &parsed.requested_name, child_hash),
            content_type: media_type.clone(),
            actor: ApiActor {
                user_id: Uuid::nil(),
            },
            payload_metadata: json!({
                "oci_source": "upstream",
                "oci_upstream_url": mapping.upstream_url,
                "oci_upstream_name": upstream_name,
                // The DOCUMENT's media type, derived from the bytes the ingest
                // verifies — not `media_type`, which is what the upstream's
                // response header said. An eagerly-ingested child is served by
                // the same read path as a lazily-pulled one, out of this one
                // field, so a header stored here is an upstream's mislabelling
                // re-declared under hort's own name. `content_type` above
                // keeps the transport record.
                "oci_media_type": hort_domain::oci::stored_manifest_media_type(&body),
                "source": "oci_index_child_ingest",
            }),
            upstream_digest: child_hash.clone(),
            upstream_published_at: fetch.last_modified,
            trust_upstream_publish_time: mapping.trust_upstream_publish_time,
        };
        // The child's membership edges, derived from the body BEFORE the
        // ingest so they ride its transition. Everything the derivation
        // needs is in hand: the body, its media type, and the digest the
        // artifact's `sha256_checksum` will carry (the ingest is keyed on
        // `child_hash` and mint-after-verify, so the two cannot differ).
        // The edge is the claim that keeps a constituent's bytes alive under
        // the storage GC, and nothing re-derives one for a manifest that
        // committed without it — `artifacts` records a manifest's own hash,
        // not what it references, which is exactly why
        // `oci_membership_edge_backfill` has to re-read manifest bodies to
        // repair this.
        let claims =
            match self.derive_claims(&repo, parsed, child_hash, &media_type, &body, summary) {
                Ok(claims) => claims,
                Err(reason) => {
                    tracing::warn!(
                        repository = %repo.key,
                        child_digest = %parsed.child_digest,
                        refusal = %reason,
                        "oci-index-child-ingest: the child's body is refused at admission; \
                         nothing minted, no membership edge, no retry",
                    );
                    return Ok(ChildOutcome::UnparseableManifest);
                }
            };

        let ingested = match self
            .ingest
            .ingest_verified(
                request,
                &claims.edges,
                Box::new(std::io::Cursor::new(body)),
                self.oci_handler.as_ref(),
            )
            .await
        {
            Ok(o) => o,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    repository = %repo.key,
                    child_digest = %parsed.child_digest,
                    "oci-index-child-ingest: ingest_verified failed; nothing minted, \
                     no membership edge",
                );
                return Ok(ChildOutcome::HardFailure);
            }
        };

        summary.membership_edges_written = ingested.claimed_edges_written;
        tracing::debug!(
            repository = %repo.key,
            artifact_id = %ingested.artifact.id,
            child_digest = %parsed.child_digest,
            membership_edges = summary.membership_edges_written,
            "oci-index-child-ingest: child minted with its membership edges",
        );

        // The first warm call site: the child and its edges have committed,
        // so every blob digest this run must warm is both known and claimed.
        // `warm_child_blobs` is a no-op for an index, whose members are
        // manifests and get their own rows below.
        self.warm_child_blobs(
            &repo,
            parsed,
            &mapping,
            &upstream_name,
            &claims.edges,
            summary,
        )
        .await;

        // The grandchild rows stay post-commit and best-effort. They are
        // `jobs` rows, not claims on bytes: a lost one leaves its
        // grandchild on the lazy pull path, which is where it was before
        // this kind existed. `enqueue_grandchildren` is a no-op on the
        // empty set the non-index and depth-capped paths leave behind.
        self.enqueue_grandchildren(
            &repo,
            parsed,
            &claims.grandchildren,
            parsed.depth.saturating_add(1),
            summary,
        )
        .await;

        Ok(if summary.depth_capped {
            ChildOutcome::IngestedDepthCapped
        } else {
            ChildOutcome::Ingested
        })
    }

    /// Derive [`ChildClaims`] from the fetched body.
    ///
    /// The body's own shape decides which edges the child claims. The
    /// upstream's declared media type is cross-checked against it and a
    /// disagreement is reported, but the body wins: these are the bytes that
    /// were hashed and stored, and a mis-declared `Content-Type` must not
    /// misfile the edges.
    ///
    /// # A body this cannot parse is refused, not minted
    ///
    /// `Err` is the reason, and the mint path answers it with
    /// [`ChildOutcome::UnparseableManifest`] — the child is not minted at all.
    /// It used to yield no claims and mint the child anyway, on the strength
    /// of the bytes matching the digest the index bound; but a manifest's
    /// constituents exist nowhere but in its own bytes, so a body that does
    /// not parse has no derivable closure and the serve path refuses it for as
    /// long as the row exists. Storing it bought a row that answers nothing,
    /// a constituent set with no claim against the storage GC, and work for
    /// [`super::oci_membership_edge_backfill`]; refusing before the mint
    /// leaves none of that behind, and the request path's admission gate makes
    /// the same decision over the same bytes.
    ///
    /// The other refusal is not about the shape parsing: a child whose **own
    /// `mediaType` contradicts its own structure**
    /// ([`declared_media_type_contradicts_shape`]) is refused too, through
    /// the same `Err` and so the same terminal outcome. A manifest's media
    /// type tells a client how to parse the bytes, and this handler's row is
    /// served by the same read path a lazy pull's is — so minting one would
    /// have hort re-declare the mislabelling as its own. The request path's
    /// admission gate (`hort-http-oci`'s `pull_admission_claims`) makes the
    /// same decision over the same bytes through the same predicate, so a
    /// child reached eagerly and one reached by a client GET get one answer.
    /// An absent or unrecognised declaration is **not** a contradiction and
    /// is admitted: `mediaType` is SHOULD in both spec documents, and a type
    /// hort does not recognise is not one it can call wrong.
    ///
    /// What is still skipped rather than refused is an individual *grandchild*
    /// descriptor that names no addressable content — see the arm below: the
    /// nested index's shape parsed, and refusing it would cost its readable
    /// siblings their edges over one child hort could never fetch.
    ///
    /// Nor is an **index that binds no children** — `manifests: []` — refused.
    /// The image spec makes `manifests` REQUIRED and says "the size of the
    /// array MAY be zero" (ADR 0011), so it is a valid document hort reads:
    /// it claims no member edge because it binds nothing, and the serve path
    /// answers `Deliverable` over its empty closure. [`is_image_index`] keys
    /// on a non-empty array and so does not hit it, which is why the other
    /// half is [`is_childless_image_index`] — the same call the pull-through
    /// request legs' gate (`hort_http_oci`'s `pull_admission_claims`) makes
    /// over the same question, so the two admission sites cannot come to
    /// disagree about it. A body declaring `config` or `layers` beside an
    /// empty `manifests[]` is neither predicate's hit and falls to the
    /// single-image parse below, which derives the same config and layer
    /// claims the serve path derives over those bytes.
    ///
    /// No `&self` port is touched here and nothing is awaited: this is a
    /// pure read of the body plus the format handler's parse, which is what
    /// makes it safe to run ahead of the mint.
    fn derive_claims(
        &self,
        repo: &Repository,
        parsed: &OciIndexChildIngestParams,
        child_hash: &ContentHash,
        media_type: &str,
        body: &[u8],
        summary: &mut ChildSummary,
    ) -> Result<ChildClaims, String> {
        // Two predicates, because `is_image_index` keys on a NON-EMPTY
        // `manifests[]` and an index may legitimately declare an empty one.
        // The first is "has grandchildren to enumerate"; the two together are
        // "this body is an index document and nothing else", which is what the
        // media-type cross-check and the summary mean. `||` short-circuits, so
        // a body with children is not parsed a second time to learn it.
        let body_binds_children = is_image_index(body);
        let body_is_index = body_binds_children || is_childless_image_index(body);
        // The document against ITSELF, ahead of the header observation below
        // because an observation about a child nothing will mint is noise. A
        // body whose own `mediaType` names the other shape does not say what
        // it claims to say, and minting it would have hort serve that
        // declaration back as its own — the request path's admission gate
        // refuses the same bytes through the same predicate, so a child
        // reached eagerly and one reached by a client GET get one answer. An
        // absent or unrecognised declaration is not a contradiction.
        if declared_media_type_contradicts_shape(body) {
            return Err(format!(
                "the manifest's own mediaType {} contradicts its structure (the body is \
                 {}index-shaped)",
                declared_media_type(body).unwrap_or_default(),
                if body_is_index { "" } else { "not " }
            ));
        }
        if is_index_media_type(media_type) != body_is_index {
            tracing::warn!(
                repository = %repo.key,
                child_digest = %parsed.child_digest,
                %media_type,
                body_is_index,
                "oci-index-child-ingest: upstream media type disagrees with the manifest \
                 body's shape; membership edges follow the body",
            );
        }
        summary.is_index = body_is_index;

        if body_binds_children {
            let declared = index_child_descriptors(body)
                .map_err(|err| format!("nested index children did not parse: {err}"))?;
            // A grandchild descriptor that names no addressable content is
            // skipped per child, reported, and costs its siblings nothing.
            // Refusing the whole nested index instead would give it NO member
            // edges — the un-keepalived state the membership-edge backfill
            // exists to repair — over one grandchild hort could never fetch;
            // and these bytes are already stored and digest-verified, so this
            // is a reader of a document that was admitted, not an admission.
            let children = declared.into_resolvable(|fault| {
                tracing::warn!(
                    repository = %repo.key,
                    child_digest = %parsed.child_digest,
                    grandchild = %fault,
                    "oci-index-child-ingest: a nested index child declares no addressable \
                     content; no member edge and no row for it (its siblings are unaffected)",
                );
            });
            // The member edges are membership facts about the manifest being
            // minted, so they are claimed at every depth. Only the
            // grandchild ROWS are bounded — they are what makes the fan-out
            // a tree that can grow without limit.
            summary.depth_capped = parsed.depth.saturating_add(1) > MAX_CHILD_INGEST_DEPTH;
            if summary.depth_capped {
                tracing::warn!(
                    repository = %repo.key,
                    child_digest = %parsed.child_digest,
                    depth = parsed.depth,
                    max_depth = MAX_CHILD_INGEST_DEPTH,
                    addressable_children = children.len(),
                    "oci-index-child-ingest: nested index at the recursion depth cap; \
                     member edges claimed but no grandchild rows enqueued — those \
                     children stay on the lazy pull path",
                );
            }
            let edges = children
                .iter()
                .map(|grandchild| ContentReferenceClaim {
                    target_content_hash: grandchild.hash.clone(),
                    kind: OCI_INDEX_MEMBER_KIND.to_string(),
                    metadata: json!({
                        "child_digest": oci_digest_ref(&grandchild.hash),
                        "media_type": media_type,
                    }),
                })
                .collect();
            return Ok(ChildClaims {
                edges,
                grandchildren: if summary.depth_capped {
                    Vec::new()
                } else {
                    children.into_iter().map(|c| c.hash).collect()
                },
            });
        }

        if body_is_index {
            // An index that binds no children, admitted with no claims.
            // Reaching here means its `manifests[]` is empty — a non-empty
            // one took the arm above — and that it declares no `config` and
            // no `layers`, so the serve path's single-image arm derives an
            // empty closure over the same bytes. The image spec permits
            // exactly that: `manifests` MUST be present and "the size of the
            // array MAY be zero" (ADR 0011 — the spec outranks the
            // implementation). It binds nothing, so there is no member edge
            // to claim and no grandchild row to enqueue, and the serve path
            // answers `Deliverable` over its empty closure. Handing it to
            // the single-image parse below instead would refuse it for a
            // missing `config` an index is not required to carry.
            return Ok(ChildClaims {
                edges: Vec::new(),
                grandchildren: Vec::new(),
            });
        }

        // The coords the ingest is about to build, from the same digest: the
        // request is keyed on `child_digest` and mint-after-verify, so the
        // minted row's `sha256_checksum` cannot be anything else.
        let coords = child_manifest_coords(&repo.format, &parsed.requested_name, child_hash);
        let refs = self
            .oci_handler
            .extract_oci_manifest_blob_refs(&coords, &mut &body[..])
            .map_err(|err| format!("manifest blob references did not parse: {err}"))?;
        Ok(ChildClaims {
            edges: refs
                .iter()
                .map(|blob| ContentReferenceClaim {
                    target_content_hash: blob.hash.clone(),
                    kind: match blob.role {
                        ManifestBlobRole::Config => OCI_CONFIG_KIND,
                        ManifestBlobRole::Layer => OCI_LAYER_KIND,
                    }
                    .to_string(),
                    metadata: json!({
                        "digest": oci_digest_ref(&blob.hash),
                        "media_type": media_type,
                    }),
                })
                .collect(),
            grandchildren: Vec::new(),
        })
    }

    /// Fetch and ingest the child's config and layer blobs — the set
    /// [`blob_targets`] reads out of the claims the child was minted with.
    ///
    /// Why it runs at all: the handler has just written an `oci_config` /
    /// `oci_layer` edge per blob, so it already knows every digest, and for a
    /// quarantined parent nobody else can learn them — a 503 carries no body,
    /// and the manifest body is the only place those digests are published. So
    /// without this the entire tree under a held index stays cold for the
    /// whole window, and the client pull that would have warmed it is the one
    /// the window is refusing.
    ///
    /// Why it is **not** gated on `prefetch_policy.enabled`: this is finishing
    /// the ingest of a tree a client named, which is the same activity (and
    /// the same justification) as the ungated grandchild enqueue beside it.
    /// What the switch governs is hort deciding by itself to fetch something
    /// nobody asked for.
    ///
    /// Why each blob is best-effort: the child manifest's own ingest has
    /// already committed. Failing the row would re-do that work in order to
    /// retry one blob, and the blob is still reachable through the lazy pull
    /// path — which is exactly where every one of them sat before this
    /// existed. So a failure is counted, logged and skipped, and the child
    /// stays `Completed`.
    ///
    /// No `PullDedup`: the sibling
    /// [`PrefetchIngestHandler`](super::prefetch_ingest::PrefetchIngestHandler)
    /// does the same fetch-then-ingest in this layer without one, and this
    /// handler already fetched the child manifest without one. The window a
    /// dedup would close is a redundant upstream GET whose two ingests
    /// converge on the same content hash; closing it costs a new constructor
    /// argument through the composition root and every test construction site.
    ///
    /// Nothing here supplies a quarantine anchor or any window arithmetic:
    /// `ingest_verified` derives each blob's exactly as it would for a lazily
    /// pulled blob of the same manifest. See the module doc's
    /// *This shortens no quarantine window* for why the warm reaches the same
    /// answer either way — which anchor that is depends on whether a
    /// referencing parent is already `Released`, not on the warm.
    async fn warm_child_blobs(
        &self,
        repo: &Repository,
        parsed: &OciIndexChildIngestParams,
        mapping: &RepositoryUpstreamMapping,
        upstream_name: &str,
        edges: &[ContentReferenceClaim],
        summary: &mut ChildSummary,
    ) {
        for blob_hash in blob_targets(edges) {
            summary.blobs_attempted += 1;
            let coords = child_blob_coords(&repo.format, &parsed.requested_name, &blob_hash);
            let blob_digest = oci_digest_ref(&blob_hash);

            // The read path resolves a blob by exactly this path, so this is
            // the question "would a client GET for it still miss?" — and the
            // answer is what keeps a repeat run (step 3's branch, a re-enqueue
            // after a sweep, a cycle) from re-downloading a warm tree. A probe
            // that cannot be answered is NOT read as "absent": re-fetching
            // content the repository may already hold is the posture every
            // presence check in this handler refuses, and the blob is left to
            // the lazy path exactly as any other failure leaves it.
            match find_oci_artifact(
                self.artifacts.as_ref(),
                repo.id,
                OciArtifactRole::Blob,
                &parsed.requested_name,
                &blob_hash,
            )
            .await
            {
                Ok(Some(_)) => {
                    summary.blobs_already_present += 1;
                    continue;
                }
                Ok(None) => {}
                Err(err) => {
                    summary.blobs_failed += 1;
                    tracing::warn!(
                        error = %err,
                        repository = %repo.key,
                        child_digest = %parsed.child_digest,
                        blob_digest = %blob_digest,
                        "oci-index-child-ingest: blob presence lookup failed; leaving this \
                         blob to the lazy pull path",
                    );
                    continue;
                }
            }

            let fetch = match self
                .upstream_proxy
                .fetch_blob(
                    mapping.clone(),
                    upstream_name.to_string(),
                    blob_digest.clone(),
                )
                .await
            {
                Ok(f) => f,
                Err(err) => {
                    if is_upstream_not_found(&err.to_string()) {
                        summary.blobs_not_found += 1;
                        tracing::info!(
                            repository = %repo.key,
                            upstream_name = %upstream_name,
                            child_digest = %parsed.child_digest,
                            blob_digest = %blob_digest,
                            "oci-index-child-ingest: upstream no longer serves a blob this \
                             child references",
                        );
                    } else {
                        summary.blobs_failed += 1;
                        tracing::warn!(
                            error = %err,
                            repository = %repo.key,
                            upstream_name = %upstream_name,
                            child_digest = %parsed.child_digest,
                            blob_digest = %blob_digest,
                            "oci-index-child-ingest: blob fetch failed; leaving this blob to \
                             the lazy pull path",
                        );
                    }
                    continue;
                }
            };

            // The same request the client-path blob pull-through builds, one
            // layer out: `upstream_digest` is the digest the manifest bound,
            // and `ingest_verified` rehashes the streamed bytes against it, so
            // the fetch is verified (ADR 0006) and nothing unverified reaches
            // CAS. `claimed_edges: &[]` because a pulled blob claims only its
            // own content — the `oci_config` / `oci_layer` claims belong to
            // the manifest that references it, and this handler has just
            // written them.
            let request = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo.id,
                coords,
                content_type: BLOB_CONTENT_TYPE.to_string(),
                actor: ApiActor {
                    user_id: Uuid::nil(),
                },
                // `source` is the one key the client path's blob ingest does
                // not write, and it is deliberate here: this fetch is one no
                // client asked for, so the row says which path minted it, and
                // the two rows this handler mints — the manifest and its
                // blobs — carry the same attribution. Nothing reads the key;
                // it is operator-visible provenance, and the properties that
                // must stay indistinguishable from a lazy pull (the
                // quarantine anchor, the release authority) are decided by
                // the rest of this request, not by metadata.
                payload_metadata: json!({
                    "oci_source": "upstream",
                    "oci_upstream_url": mapping.upstream_url,
                    "oci_upstream_name": upstream_name,
                    "source": "oci_index_child_ingest",
                }),
                upstream_digest: blob_hash.clone(),
                upstream_published_at: fetch.last_modified,
                trust_upstream_publish_time: mapping.trust_upstream_publish_time,
            };
            let reader: Box<dyn AsyncRead + Send + Unpin> =
                Box::new(StreamReader::new(fetch.stream));
            match self
                .ingest
                .ingest_verified(request, &[], reader, self.oci_handler.as_ref())
                .await
            {
                Ok(ingested) => {
                    summary.blobs_ingested += 1;
                    tracing::debug!(
                        repository = %repo.key,
                        artifact_id = %ingested.artifact.id,
                        child_digest = %parsed.child_digest,
                        blob_digest = %blob_digest,
                        "oci-index-child-ingest: child blob warmed",
                    );
                }
                Err(err) => {
                    summary.blobs_failed += 1;
                    tracing::warn!(
                        error = %err,
                        repository = %repo.key,
                        child_digest = %parsed.child_digest,
                        blob_digest = %blob_digest,
                        "oci-index-child-ingest: blob ingest failed; leaving this blob to the \
                         lazy pull path",
                    );
                }
            }
        }
    }

    /// Enqueue one `oci-index-child-ingest` row per grandchild of the index
    /// this call ingested, in a single statement.
    ///
    /// Batched for the same reason the pull-through legs' enqueue is: this is
    /// a cohort, bounded only by the domain's per-index child cap, and a
    /// per-row entry point would mean that many round-trips and that many
    /// conflicts surfaced and swallowed one at a time. Rows the
    /// `jobs.idempotency_key` unique index absorbs simply do not come back
    /// with an id — the dedupe key doing its job, not a failure. A statement
    /// error is non-fatal and leaves every grandchild on the lazy pull path.
    async fn enqueue_grandchildren(
        &self,
        repo: &Repository,
        parsed: &OciIndexChildIngestParams,
        grandchildren: &[ContentHash],
        depth: u32,
        summary: &mut ChildSummary,
    ) {
        if grandchildren.is_empty() {
            return;
        }
        // A grandchild inherits its parent's requested name: it is reached
        // through the same client-facing coordinate, so it must resolve
        // through the same mapping. It does NOT inherit the depth — it sits
        // one level deeper, which is what the depth cap counts.
        let rows: Vec<IdempotentEnqueueRow> = grandchildren
            .iter()
            .map(|grandchild| IdempotentEnqueueRow {
                kind: OCI_INDEX_CHILD_INGEST_KIND.to_string(),
                params: child_ingest_params_at_depth(
                    repo.id,
                    &parsed.requested_name,
                    grandchild,
                    depth,
                ),
                priority: queue_priority(OCI_INDEX_CHILD_INGEST_KIND, CHILD_INGEST_TRIGGER_SOURCE),
                trigger_source: CHILD_INGEST_TRIGGER_SOURCE.to_string(),
                idempotency_key: child_ingest_idempotency_key(repo.id, grandchild),
            })
            .collect();
        match self.jobs.enqueue_idempotent_batch(&rows).await {
            Ok(inserted) => {
                summary.grandchildren_enqueued += inserted.len() as u64;
                summary.grandchildren_deduped += (rows.len() - inserted.len()) as u64;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    repository = %repo.key,
                    child_digest = %parsed.child_digest,
                    declared_children = rows.len(),
                    "oci-index-child-ingest: grandchild enqueue failed; those grandchildren \
                     stay on the lazy pull path",
                );
                // All-or-nothing: the statement either inserts the cohort or
                // inserts none of it, so every grandchild is a failure here.
                summary.grandchildren_failed += rows.len() as u64;
            }
        }
    }
}

impl TaskHandler for OciIndexChildIngestHandler {
    fn kind(&self) -> &'static str {
        OCI_INDEX_CHILD_INGEST_KIND
    }

    #[tracing::instrument(skip(self, params))]
    fn run<'a>(
        &'a self,
        params: &'a serde_json::Value,
        _ctx: TaskContext,
    ) -> BoxFuture<'a, DomainResult<TaskOutcome>> {
        Box::pin(async move {
            let parsed: OciIndexChildIngestParams = match serde_json::from_value(params.clone()) {
                Ok(p) => p,
                Err(err) => {
                    return Ok(TaskOutcome::fail(
                        format!("oci-index-child-ingest params JSON invalid: {err}"),
                        false,
                    ));
                }
            };
            let Some(child_hash) = parse_child_digest(&parsed.child_digest) else {
                return Ok(TaskOutcome::fail(
                    format!(
                        "oci-index-child-ingest: child_digest {:?} is not a sha256:<64-hex> \
                         OCI digest",
                        parsed.child_digest
                    ),
                    false,
                ));
            };

            let mut summary = ChildSummary::default();
            let outcome = match self.ingest_child(&parsed, &child_hash, &mut summary).await {
                Ok(o) => o,
                Err(failed) => return Ok(failed),
            };

            // A grandchild that could not be enqueued falls back to the lazy
            // pull path, which is correct but not free: that child's
            // quarantine window no longer starts until a client asks for it.
            // The count reaches `result_summary` regardless; this line is what
            // puts the degradation in front of an operator watching severity.
            if summary.grandchildren_failed > 0 {
                tracing::warn!(
                    repository_id = %parsed.repository_id,
                    requested_name = %parsed.requested_name,
                    child_digest = %parsed.child_digest,
                    grandchildren_failed = summary.grandchildren_failed,
                    grandchildren_enqueued = summary.grandchildren_enqueued,
                    "oci-index-child-ingest: grandchild rows could not be enqueued; eager \
                     ingest degraded to the lazy pull path for those children",
                );
            }

            // The blob half of the same degradation, reported the same way: a
            // blob that could not be warmed is still reachable lazily, but its
            // quarantine window no longer starts until a client asks for it —
            // and for a held parent that is after the parent's own window
            // closes. An upstream 404 is deliberately not in this count; it is
            // not a degradation, there is nothing to warm.
            if summary.blobs_failed > 0 {
                tracing::warn!(
                    repository_id = %parsed.repository_id,
                    requested_name = %parsed.requested_name,
                    child_digest = %parsed.child_digest,
                    blobs_attempted = summary.blobs_attempted,
                    blobs_ingested = summary.blobs_ingested,
                    blobs_failed = summary.blobs_failed,
                    "oci-index-child-ingest: child blobs could not be warmed; eager ingest \
                     degraded to the lazy pull path for those blobs",
                );
            }

            if outcome.is_error() {
                tracing::error!(
                    repository_id = %parsed.repository_id,
                    requested_name = %parsed.requested_name,
                    child_digest = %parsed.child_digest,
                    depth = parsed.depth,
                    outcome = outcome.as_str(),
                    is_index = summary.is_index,
                    membership_edges_written = summary.membership_edges_written,
                    grandchildren_enqueued = summary.grandchildren_enqueued,
                    blobs_ingested = summary.blobs_ingested,
                    blobs_failed = summary.blobs_failed,
                    "oci-index-child-ingest complete",
                );
            } else {
                tracing::info!(
                    repository_id = %parsed.repository_id,
                    requested_name = %parsed.requested_name,
                    child_digest = %parsed.child_digest,
                    depth = parsed.depth,
                    outcome = outcome.as_str(),
                    is_index = summary.is_index,
                    membership_edges_written = summary.membership_edges_written,
                    grandchildren_enqueued = summary.grandchildren_enqueued,
                    blobs_ingested = summary.blobs_ingested,
                    blobs_failed = summary.blobs_failed,
                    "oci-index-child-ingest complete",
                );
            }

            Ok(TaskOutcome::Completed {
                result_summary: json!({
                    "repository_id":            parsed.repository_id,
                    "requested_name":           parsed.requested_name,
                    "child_digest":             parsed.child_digest,
                    "depth":                    parsed.depth,
                    "outcome":                  outcome.as_str(),
                    "is_index":                 summary.is_index,
                    "membership_edges_written": summary.membership_edges_written,
                    "grandchildren_enqueued":   summary.grandchildren_enqueued,
                    "grandchildren_deduped":    summary.grandchildren_deduped,
                    "grandchildren_failed":     summary.grandchildren_failed,
                    "blobs_attempted":          summary.blobs_attempted,
                    "blobs_ingested":           summary.blobs_ingested,
                    "blobs_already_present":    summary.blobs_already_present,
                    "blobs_not_found":          summary.blobs_not_found,
                    "blobs_failed":             summary.blobs_failed,
                }),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap as StdHashMap;

    use chrono::{DateTime, TimeZone, Utc};
    use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::repository::Repository;
    use hort_domain::events::system_actor;
    use hort_domain::oci::{ManifestBlobRef, OCI_IMAGE_INDEX_MEDIA_TYPE};
    use hort_domain::ports::content_reference_index::ContentReferenceIndex;
    use hort_domain::ports::jobs_repository::{JobRow, JobStatus, KindFields};
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };
    use hort_domain::ports::upstream_proxy::ManifestFetch;

    use crate::use_cases::artifact_group_use_case::ArtifactGroupUseCase;
    use crate::use_cases::test_support::{
        sample_repository, MockArtifactGroupLifecyclePort, MockArtifactGroupRepository,
        MockArtifactLifecycle, MockArtifactMetadataRepository, MockArtifactRepository,
        MockContentReferenceIndex, MockCurationRuleRepository, MockEventStore, MockJobsRepository,
        MockPolicyProjectionRepository, MockRepositoryRepository, MockStoragePort,
        MockUpstreamProxy, MockUpstreamResolver, OciMembershipEdgesStubBehaviour,
        StubFormatHandler,
    };
    use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;

    const IMAGE_MANIFEST_MEDIA_TYPE: &str = OCI_IMAGE_MANIFEST_MEDIA_TYPE;

    // ---------- fixtures ------------------------------------------------

    fn test_job_row() -> JobRow {
        let now = DateTime::<Utc>::from_timestamp(0, 0).expect("epoch");
        JobRow {
            id: Uuid::nil(),
            kind: OCI_INDEX_CHILD_INGEST_KIND.to_string(),
            status: JobStatus::Running,
            params: Some(serde_json::Value::Null),
            actor_id: None,
            priority: 0,
            trigger_source: CHILD_INGEST_TRIGGER_SOURCE.to_string(),
            attempts: 1,
            created_at: now,
            updated_at: now,
            completed_at: None,
            last_error: None,
            result_summary: None,
            kind_fields: KindFields::Other,
        }
    }

    fn make_context() -> TaskContext {
        TaskContext {
            task_job_id: Uuid::nil(),
            actor: system_actor(),
            correlation_id: Uuid::nil(),
            job_row: test_job_row(),
        }
    }

    fn deterministic_sha(seed: u32) -> ContentHash {
        let s = format!("{seed:064x}");
        s.parse().expect("64-hex sha")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(bytes))
    }

    fn oci_repo() -> Repository {
        let mut r = sample_repository();
        r.key = "mirror".into();
        r.format = RepositoryFormat::Oci;
        r
    }

    fn mapping_for(repo_id: Uuid, path_prefix: &str) -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: path_prefix.to_string(),
            upstream_url: "https://registry.example".into(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url: false,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// An image-index body declaring `children`, and a single-image manifest
    /// body. Both are real JSON so the domain's structural probes
    /// (`is_image_index` / `index_child_descriptors`) see what production would.
    fn index_body(children: &[ContentHash]) -> Vec<u8> {
        let manifests: Vec<serde_json::Value> = children
            .iter()
            .map(|c| {
                json!({
                    "mediaType": IMAGE_MANIFEST_MEDIA_TYPE,
                    "digest": format!("sha256:{}", c.as_ref()),
                    "size": 7,
                })
            })
            .collect();
        json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": manifests,
        })
        .to_string()
        .into_bytes()
    }

    fn image_manifest_body() -> Vec<u8> {
        json!({
            "schemaVersion": 2,
            "mediaType": IMAGE_MANIFEST_MEDIA_TYPE,
            "config": { "digest": format!("sha256:{}", deterministic_sha(0xC0FF_EE00).as_ref()) },
            "layers": [ { "digest": format!("sha256:{}", deterministic_sha(0xDEC0_0001).as_ref()) } ],
        })
        .to_string()
        .into_bytes()
    }

    fn config_and_layer_refs(n_layers: u32) -> Vec<ManifestBlobRef> {
        let mut out = vec![ManifestBlobRef {
            hash: deterministic_sha(0xC0FF_EE00),
            role: ManifestBlobRole::Config,
        }];
        for i in 0..n_layers {
            out.push(ManifestBlobRef {
                hash: deterministic_sha(0xDEC0_0000 + i),
                role: ManifestBlobRole::Layer,
            });
        }
        out
    }

    /// The mock set behind one handler, kept so a test can seed inputs and
    /// read observations back after `run`.
    struct Fixture {
        handler: OciIndexChildIngestHandler,
        repos: Arc<MockRepositoryRepository>,
        artifacts: Arc<MockArtifactRepository>,
        proxy: Arc<MockUpstreamProxy>,
        resolver: Arc<MockUpstreamResolver>,
        refs: Arc<MockContentReferenceIndex>,
        storage: Arc<MockStoragePort>,
        lifecycle: Arc<MockArtifactLifecycle>,
        jobs: Arc<MockJobsRepository>,
        /// Where the ingest's `payload_metadata` lands, so a test can read
        /// `oci_media_type` back — the one field the OCI serve path turns
        /// into a response `Content-Type`.
        artifact_metadata: Arc<MockArtifactMetadataRepository>,
        repo: Repository,
    }

    /// The `oci_media_type` stored on the child minted for `child_hash`, or
    /// `None` when no row or no field.
    async fn stored_oci_media_type(f: &Fixture, child_hash: &ContentHash) -> Option<String> {
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, child_hash)
            .await
            .expect("query")?;
        f.artifact_metadata
            .find_by_artifact_id(minted.id)
            .await
            .expect("query")?
            .metadata
            .get("oci_media_type")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    }

    /// Build a fully-wired handler over a real `IngestUseCase` and empty
    /// mocks, with the repository + its catch-all mapping already seeded.
    /// `edges` pins what the OCI `FormatHandler` stub derives from a
    /// single-image manifest body.
    async fn fixture(edges: OciMembershipEdgesStubBehaviour) -> Fixture {
        fixture_with_prefix(edges, "").await
    }

    /// As [`fixture`] but with the repository's ONLY upstream mapping scoped
    /// to `mapping_prefix`. With a non-empty prefix the resolver matches only
    /// a requested name that carries it — which is the multi-upstream proxy
    /// shape a catch-all-only lookup could not serve.
    async fn fixture_with_prefix(
        edges: OciMembershipEdgesStubBehaviour,
        mapping_prefix: &str,
    ) -> Fixture {
        let repo = oci_repo();
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let resolver = Arc::new(MockUpstreamResolver::new());
        resolver.insert(mapping_for(repo.id, mapping_prefix));

        let artifacts = Arc::new(MockArtifactRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let refs = Arc::new(MockContentReferenceIndex::new());
        let jobs = Arc::new(MockJobsRepository::default());

        let events = Arc::new(MockEventStore::new());
        // Wired to the reference index so the edges the ingest transition
        // carries actually land there — the mock's stand-in for the Postgres
        // adapter writing them in the artifact's own transaction. Without it
        // the membership pins below would read an empty index and an armed
        // insert failure could not abort the ingest.
        // And through a metadata repo, so the ingest's `payload_metadata`
        // lands where a read can find it — the real Postgres adapter writes
        // the artifact and its metadata row in one transaction, and
        // `oci_media_type` is what the OCI serve path reads back out of it.
        let artifact_metadata = Arc::new(MockArtifactMetadataRepository::new());
        let lifecycle = Arc::new(
            MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                .with_content_references(refs.clone())
                .with_metadata_repo(artifact_metadata.clone()),
        );
        let storage = Arc::new(MockStoragePort::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_uc = Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let ingest = Arc::new(IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events),
            curation_rules,
            group_uc,
            true,
            StdHashMap::new(),
            0,
            refs.clone(),
            policies,
            jobs.clone(),
            crate::use_cases::test_support::provenance_capable_formats(),
        ));

        let oci_handler: Arc<dyn FormatHandler> =
            Arc::new(StubFormatHandler::new("oci").with_oci_membership_edges(edges));

        let handler = OciIndexChildIngestHandler::new(
            repos.clone(),
            artifacts.clone(),
            proxy.clone(),
            resolver.clone(),
            jobs.clone(),
            storage.clone(),
            oci_handler,
            ingest,
        );
        Fixture {
            handler,
            repos,
            artifacts,
            proxy,
            resolver,
            refs,
            storage,
            lifecycle,
            jobs,
            artifact_metadata,
            repo,
        }
    }

    /// The consumer-shaped params for `child_digest`. Spelled out rather than
    /// routed through [`child_ingest_params`] because several tests need a
    /// `child_digest` the producer helper cannot express (a `sha512:` digest,
    /// a hash the proxy was never seeded with).
    fn params(repo_id: Uuid, child_digest: &str) -> serde_json::Value {
        params_named(repo_id, "library/nginx", child_digest)
    }

    /// [`params`] with an explicit client-facing requested name, for the
    /// prefix-scoped-mapping cases. Carries NO `depth` key — the root-level
    /// shape a pull-through leg mints, which every test that does not care
    /// about the depth bound uses.
    fn params_named(repo_id: Uuid, requested_name: &str, child_digest: &str) -> serde_json::Value {
        json!({
            "repository_id": repo_id,
            "requested_name": requested_name,
            "child_digest": child_digest,
        })
    }

    /// [`params`] for a row sitting `depth` levels into a nested-index chain.
    fn params_at_depth(repo_id: Uuid, child_digest: &str, depth: u32) -> serde_json::Value {
        let mut v = params(repo_id, child_digest);
        v["depth"] = json!(depth);
        v
    }

    /// Seed the upstream fixture for `body` at its own digest and return the
    /// `sha256:<hex>` reference the params carry.
    fn seed_child(
        proxy: &MockUpstreamProxy,
        body: &[u8],
        media_type: &str,
        declared_digest: Option<String>,
    ) -> String {
        seed_child_at(
            proxy,
            "",
            "library/nginx",
            body,
            media_type,
            declared_digest,
        )
    }

    /// [`seed_child`] against an explicit `(path_prefix, upstream_name)` pair
    /// — the coordinates the resolver hands the proxy once a prefix-scoped
    /// mapping has stripped the requested name.
    fn seed_child_at(
        proxy: &MockUpstreamProxy,
        path_prefix: &str,
        upstream_name: &str,
        body: &[u8],
        media_type: &str,
        declared_digest: Option<String>,
    ) -> String {
        let digest = format!("sha256:{}", sha256_hex(body));
        proxy.insert_manifest(
            path_prefix,
            upstream_name,
            &digest,
            ManifestFetch {
                bytes: body.to_vec(),
                media_type: media_type.to_string(),
                declared_digest,
                last_modified: None,
            },
        );
        digest
    }

    /// The rows of the one and only cohort the recursion enqueued. The
    /// statement-count assertion lives here so every caller pins "one
    /// statement per nested index", not only the test that says so by name.
    fn single_cohort(jobs: &MockJobsRepository) -> Vec<IdempotentEnqueueRow> {
        let calls = jobs.idempotent_batch_calls();
        assert_eq!(
            calls.len(),
            1,
            "the recursion must issue exactly one enqueue statement per nested index",
        );
        calls.into_iter().next().expect("one cohort")
    }

    /// No row reached the queue by EITHER entry point — the batched one the
    /// recursion uses, or the per-row one it must never fall back to.
    fn assert_no_rows_enqueued(jobs: &MockJobsRepository) {
        assert!(jobs.idempotent_batch_calls().is_empty());
        assert!(jobs.enqueue_calls().is_empty());
    }

    fn completed(outcome: TaskOutcome) -> serde_json::Value {
        match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // =====================================================================
    // kind() + the pure helpers
    // =====================================================================

    #[tokio::test]
    async fn kind_returns_oci_index_child_ingest() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        assert_eq!(f.handler.kind(), OCI_INDEX_CHILD_INGEST_KIND);
        assert_eq!(f.handler.kind(), "oci-index-child-ingest");
    }

    /// The kind must be a valid `jobs.kind` value — i.e. present in the SQL
    /// CHECK's Rust-side mirror. Without this a row of this kind would be
    /// rejected at INSERT with a 23514 that no mock-based test can see.
    #[test]
    fn kind_is_a_member_of_event_task_kinds() {
        use hort_domain::events::EVENT_TASK_KINDS;
        assert!(
            EVENT_TASK_KINDS.contains(&OCI_INDEX_CHILD_INGEST_KIND),
            "{OCI_INDEX_CHILD_INGEST_KIND} MUST appear in EVENT_TASK_KINDS",
        );
    }

    /// Handler-enqueued only: there is no operator-invoke surface, so the
    /// kind must stay OUT of the admin-invokable set.
    #[test]
    fn kind_is_not_admin_invokable() {
        use hort_domain::events::ADMIN_INVOKABLE_TASK_KINDS;
        assert!(
            !ADMIN_INVOKABLE_TASK_KINDS.contains(&OCI_INDEX_CHILD_INGEST_KIND),
            "{OCI_INDEX_CHILD_INGEST_KIND} is handler-enqueued only and must not be \
             admin-invokable",
        );
    }

    #[test]
    fn parse_child_digest_accepts_sha256_and_rejects_everything_else() {
        let hex = "a".repeat(64);
        assert_eq!(
            parse_child_digest(&format!("sha256:{hex}"))
                .expect("valid")
                .as_ref(),
            hex.as_str()
        );
        assert!(parse_child_digest(&format!("sha512:{}", "a".repeat(128))).is_none());
        assert!(parse_child_digest("sha256:not-valid-hex").is_none());
        assert!(parse_child_digest("").is_none());
    }

    #[test]
    fn child_manifest_coords_use_the_manifests_prefix_and_the_given_format() {
        let hash = deterministic_sha(7);
        let alias = RepositoryFormat::Other("future-oci-alias".into());
        let c = child_manifest_coords(&alias, "library/nginx", &hash);
        assert_eq!(
            c.path,
            format!("manifests/library/nginx/sha256:{}", hash.as_ref())
        );
        assert_eq!(c.name, "library/nginx");
        assert_eq!(c.name_as_published, "library/nginx");
        assert_eq!(c.version, None);
        assert!(c.metadata.is_null());
        assert_eq!(c.format, alias);
    }

    #[test]
    fn child_ingest_params_round_trip_through_the_consumer_shape() {
        let repo_id = Uuid::new_v4();
        let hash = deterministic_sha(0xB0B);
        let value = child_ingest_params(repo_id, "dockerhub/library/nginx", &hash);
        let parsed: OciIndexChildIngestParams =
            serde_json::from_value(value).expect("the producer shape must deserialize");
        assert_eq!(parsed.repository_id, repo_id);
        assert_eq!(parsed.requested_name, "dockerhub/library/nginx");
        assert_eq!(parsed.child_digest, oci_digest_ref(&hash));
        assert_eq!(
            parse_child_digest(&parsed.child_digest).expect("consumer parses it back"),
            hash,
            "the producer can only mint a digest the consumer accepts",
        );
        assert_eq!(
            parsed.depth, CHILD_INGEST_ROOT_DEPTH,
            "a pull-through leg observes the index a client asked for, which is the root",
        );
    }

    /// A row whose params carry no `depth` — every row minted before the
    /// field existed — parses as a root-level row rather than failing.
    #[test]
    fn params_without_a_depth_field_parse_as_the_root_level() {
        let parsed: OciIndexChildIngestParams = serde_json::from_value(json!({
            "repository_id": Uuid::new_v4(),
            "requested_name": "library/nginx",
            "child_digest": oci_digest_ref(&deterministic_sha(1)),
        }))
        .expect("a row without `depth` must still deserialize");
        assert_eq!(parsed.depth, CHILD_INGEST_ROOT_DEPTH);
        assert_eq!(root_depth(), CHILD_INGEST_ROOT_DEPTH);
    }

    /// The recursion's producer helper carries the depth it was given, so a
    /// grandchild row is minted one level below its parent.
    #[test]
    fn child_ingest_params_at_depth_round_trips_the_depth() {
        let repo_id = Uuid::new_v4();
        let hash = deterministic_sha(0xD3D);
        let value = child_ingest_params_at_depth(repo_id, "library/nginx", &hash, 3);
        let parsed: OciIndexChildIngestParams =
            serde_json::from_value(value).expect("the producer shape must deserialize");
        assert_eq!(parsed.depth, 3);
        assert_eq!(parsed.repository_id, repo_id);
    }

    #[test]
    fn idempotency_key_is_kind_repo_and_digest() {
        let repo_id = Uuid::new_v4();
        let hash = deterministic_sha(0xC0C);
        let key = child_ingest_idempotency_key(repo_id, &hash);
        assert_eq!(
            key.as_str(),
            format!("oci-index-child-ingest:{repo_id}:{}", oci_digest_ref(&hash))
        );
        // Two repositories asking for the same content are distinct units of
        // work — ADR 0054 anchors per row, so they must not collapse.
        let other = child_ingest_idempotency_key(Uuid::new_v4(), &hash);
        assert_ne!(key.as_str(), other.as_str());
        // …and two children in one repository are distinct too.
        let sibling = child_ingest_idempotency_key(repo_id, &deterministic_sha(0xD0D));
        assert_ne!(key.as_str(), sibling.as_str());
    }

    #[test]
    fn resolve_media_type_falls_back_when_upstream_declares_none() {
        assert_eq!(
            resolve_media_type(Some(IMAGE_MANIFEST_MEDIA_TYPE)),
            IMAGE_MANIFEST_MEDIA_TYPE
        );
        assert_eq!(resolve_media_type(None), FALLBACK_MEDIA_TYPE);
    }

    #[test]
    fn is_index_media_type_recognises_both_index_shapes_only() {
        assert!(is_index_media_type(OCI_IMAGE_INDEX_MEDIA_TYPE));
        assert!(is_index_media_type(DOCKER_MANIFEST_LIST_MEDIA_TYPE));
        assert!(!is_index_media_type(IMAGE_MANIFEST_MEDIA_TYPE));
        assert!(!is_index_media_type(DOCKER_MANIFEST_V2_MEDIA_TYPE));
    }

    #[test]
    fn manifest_accept_covers_both_schemas_and_both_shapes() {
        let accept = manifest_accept();
        for expected in [
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            OCI_IMAGE_INDEX_MEDIA_TYPE,
            DOCKER_MANIFEST_V2_MEDIA_TYPE,
            DOCKER_MANIFEST_LIST_MEDIA_TYPE,
        ] {
            assert!(
                accept.iter().any(|a| a == expected),
                "Accept list is missing {expected}",
            );
        }
    }

    #[test]
    fn child_outcome_labels_and_severity_are_exhaustive() {
        for (outcome, label, is_error) in [
            (ChildOutcome::Ingested, "ingested", false),
            (
                ChildOutcome::IngestedDepthCapped,
                "ingested_depth_capped",
                false,
            ),
            (ChildOutcome::AlreadyPresent, "already_present", false),
            (ChildOutcome::RepositoryMissing, "repository_missing", false),
            (
                ChildOutcome::UpstreamMappingMissing,
                "upstream_mapping_missing",
                false,
            ),
            (ChildOutcome::UpstreamNotFound, "upstream_not_found", false),
            (
                ChildOutcome::UnparseableManifest,
                "unparseable_manifest",
                false,
            ),
            (ChildOutcome::HardFailure, "hard_failure", true),
        ] {
            assert_eq!(outcome.as_str(), label);
            assert_eq!(outcome.is_error(), is_error, "severity for {label}");
        }
    }

    // =====================================================================
    // Param validation — non-retryable rejections
    // =====================================================================

    #[tokio::test]
    async fn run_with_unparseable_params_fails_without_retry() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let outcome = f
            .handler
            .run(&json!({ "repository_id": "not-a-uuid" }), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(!retry, "a malformed params row can never succeed on retry");
                assert!(reason.contains("params JSON invalid"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_with_non_sha256_child_digest_fails_without_retry() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let outcome = f
            .handler
            .run(
                &params(f.repo.id, &format!("sha512:{}", "a".repeat(128))),
                make_context(),
            )
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(!retry);
                assert!(reason.contains("sha256:<64-hex>"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    // =====================================================================
    // Resolution no-ops — Completed, normal severity
    // =====================================================================

    #[tokio::test]
    async fn run_with_missing_repository_completes_as_a_no_op() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let digest = format!("sha256:{}", "d".repeat(64));
        let summary = completed(
            f.handler
                .run(&params(Uuid::new_v4(), &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "repository_missing");
        assert_eq!(f.refs.entry_count(), 0);
        assert_no_rows_enqueued(&f.jobs);
    }

    #[tokio::test]
    async fn run_with_unloadable_repository_fails_with_retry() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        f.repos
            .fail_next_find_by_id(DomainError::Invariant("simulated pool exhaustion".into()));
        let digest = format!("sha256:{}", "d".repeat(64));
        let outcome = f
            .handler
            .run(&params(f.repo.id, &digest), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(retry, "an infrastructure read must be retried, not guessed");
                assert!(reason.contains("not loadable"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_with_no_mapping_prefixing_the_requested_name_completes_as_a_no_op() {
        // The repository's only mapping is scoped to `dockerhub/`, and the
        // row asks for a name that does not carry that prefix — nothing to
        // fetch through.
        let f = fixture_with_prefix(
            OciMembershipEdgesStubBehaviour::Edges(Vec::new()),
            "dockerhub/",
        )
        .await;
        let digest = format!("sha256:{}", "d".repeat(64));
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "upstream_mapping_missing");
        assert_eq!(f.resolver.entry_count(), 1, "the mapping set is unchanged");
    }

    /// A multi-upstream proxy whose mappings are ALL prefix-scoped has no
    /// catch-all. Resolving the client-facing requested name is what keeps
    /// eager child ingest working there instead of silently falling back to
    /// the lazy path for every child.
    #[tokio::test]
    async fn run_with_a_prefix_scoped_mapping_only_still_ingests_the_child() {
        let f = fixture_with_prefix(
            OciMembershipEdgesStubBehaviour::Edges(config_and_layer_refs(1)),
            "dockerhub/",
        )
        .await;
        let body = image_manifest_body();
        // The proxy is keyed on the STRIPPED name the resolver returns, so a
        // catch-all-shaped lookup would miss it entirely.
        let digest = seed_child_at(
            &f.proxy,
            "dockerhub/",
            "library/nginx",
            &body,
            IMAGE_MANIFEST_MEDIA_TYPE,
            None,
        );
        let summary = completed(
            f.handler
                .run(
                    &params_named(f.repo.id, "dockerhub/library/nginx", &digest),
                    make_context(),
                )
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");

        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("minted");
        assert_eq!(
            minted.name, "dockerhub/library/nginx",
            "the eagerly-ingested child records the SAME client-facing name a lazy \
             pull of the same child would record",
        );
    }

    // =====================================================================
    // Local-presence short-circuit
    // =====================================================================

    #[tokio::test]
    async fn run_with_child_already_in_target_repo_makes_no_upstream_request() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let hash: ContentHash = sha256_hex(&body).parse().expect("sha");
        let digest = format!("sha256:{}", hash.as_ref());
        // Deliberately NOT seeded on the proxy: any upstream call would be an
        // unseeded-fixture error and the outcome would not be
        // `already_present`.
        f.artifacts.insert(held_manifest(f.repo.id, &hash));

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "already_present");
        assert_eq!(
            summary["membership_edges_written"], 0,
            "an already-held child writes nothing — no re-mint, no re-anchor"
        );
        assert_eq!(f.refs.entry_count(), 0);
        assert_no_rows_enqueued(&f.jobs);
    }

    #[tokio::test]
    async fn same_checksum_blob_row_does_not_suppress_child_manifest_mint() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let hash: ContentHash = sha256_hex(&body).parse().expect("sha");
        let digest = format!("sha256:{}", hash.as_ref());
        f.artifacts.insert(held_blob(f.repo.id, &body));
        seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("task outcome"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert!(f.refs.entry_count() > 0);
        assert!(
            f.artifacts
                .find_by_path(
                    f.repo.id,
                    &oci_artifact_path(OciArtifactRole::Manifest, "library/nginx", &hash)
                )
                .await
                .unwrap()
                .is_some(),
            "a blob at the same digest must not prevent the child manifest row"
        );
    }

    /// The presence check is scoped to the TARGET repository: the same
    /// content held elsewhere is a different row with a different anchor
    /// (ADR 0054) and must not suppress the mint here.
    #[tokio::test]
    async fn run_with_child_held_only_in_another_repo_still_ingests() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let hash: ContentHash = sha256_hex(&body).parse().expect("sha");
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        f.artifacts.insert(held_manifest(Uuid::new_v4(), &hash));

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
    }

    #[tokio::test]
    async fn same_checksum_manifest_in_another_name_does_not_suppress_child_ingest() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = image_manifest_body();
        let hash = body_hash(&body);
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let mut other = held_manifest(f.repo.id, &hash);
        other.path = oci_artifact_path(OciArtifactRole::Manifest, "other/thing", &hash);
        f.artifacts.insert(other);
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .unwrap(),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert!(f
            .artifacts
            .find_by_path(
                f.repo.id,
                &oci_artifact_path(OciArtifactRole::Manifest, "library/nginx", &hash,)
            )
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn run_with_failing_presence_lookup_fails_with_retry() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        f.artifacts
            .fail_next_find_by_path(DomainError::Invariant("simulated".into()));
        let digest = format!("sha256:{}", "d".repeat(64));
        let outcome = f
            .handler
            .run(&params(f.repo.id, &digest), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(retry);
                assert!(reason.contains("local-presence lookup"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    // =====================================================================
    // Upstream fetch outcomes
    // =====================================================================

    /// An index may legitimately declare a manifest the upstream no longer
    /// serves: normal severity, no escalation.
    #[tokio::test]
    async fn run_with_upstream_404_completes_without_escalating() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        // Unseeded fixture — the mock's default is an
        // `upstream:not_found:…`-sentinel error.
        let digest = format!("sha256:{}", "e".repeat(64));
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "upstream_not_found");
        assert_eq!(f.refs.entry_count(), 0);
    }

    #[tokio::test]
    async fn run_with_upstream_5xx_escalates_as_a_hard_failure() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        f.proxy.fail_next_manifest_with(DomainError::Invariant(
            "upstream:upstream_5xx:mock 503".into(),
        ));
        let digest = format!("sha256:{}", "e".repeat(64));
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(
            summary["outcome"], "hard_failure",
            "a 5xx is a genuine hard failure, distinct from an upstream 404"
        );
        assert!(
            ChildOutcome::HardFailure.is_error(),
            "the completion line for a hard failure escalates to ERROR"
        );
    }

    #[tokio::test]
    async fn run_with_no_cached_body_is_a_hard_failure() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        f.proxy.next_manifest_yields_no_cache_handle();
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "hard_failure");
    }

    #[tokio::test]
    async fn run_with_unreadable_cached_body_is_a_hard_failure() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        f.proxy.next_manifest_yields_unreadable_cache_handle();
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "hard_failure");
        assert_eq!(f.artifacts.snapshot_all().len(), 0, "nothing was minted");
    }

    // =====================================================================
    // Digest verification
    // =====================================================================

    #[tokio::test]
    async fn run_with_declared_digest_mismatch_fails_and_stores_nothing() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = image_manifest_body();
        let digest = seed_child(
            &f.proxy,
            &body,
            IMAGE_MANIFEST_MEDIA_TYPE,
            Some(format!("sha256:{}", "f".repeat(64))),
        );
        let outcome = f
            .handler
            .run(&params(f.repo.id, &digest), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(
                    !retry,
                    "the same upstream content will mismatch again — retrying cannot help"
                );
                assert!(reason.contains("does not match"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(
            f.artifacts.snapshot_all().len(),
            0,
            "a digest mismatch must never reach CAS"
        );
        assert_eq!(f.refs.entry_count(), 0);
    }

    /// A matching declared digest passes the check (and the comparison is
    /// insensitive to header casing).
    #[tokio::test]
    async fn run_with_matching_declared_digest_ingests() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let hex = sha256_hex(&body);
        let digest = format!("sha256:{hex}");
        f.proxy.insert_manifest(
            "",
            "library/nginx",
            &digest,
            ManifestFetch {
                bytes: body.clone(),
                media_type: IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
                declared_digest: Some(format!("SHA256:{}", hex.to_uppercase())),
                last_modified: None,
            },
        );
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
    }

    /// The ingest is keyed on the REQUESTED digest, so a body whose bytes
    /// hash to something else is rejected inside `ingest_verified` — the
    /// mint-after-verify guarantee. Here the upstream declares nothing, so
    /// the header check cannot catch it and only the ingest can.
    #[tokio::test]
    async fn run_with_body_that_does_not_hash_to_the_requested_digest_stores_nothing() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let requested = format!("sha256:{}", "a".repeat(64));
        f.proxy.insert_manifest(
            "",
            "library/nginx",
            &requested,
            ManifestFetch {
                bytes: image_manifest_body(),
                media_type: IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
                declared_digest: None,
                last_modified: None,
            },
        );
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &requested), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "hard_failure");
        assert_eq!(
            f.artifacts.snapshot_all().len(),
            0,
            "mint-after-verify: a non-matching body mints no row"
        );
    }

    // =====================================================================
    // Happy path — single-image child
    // =====================================================================

    #[tokio::test]
    async fn run_ingests_an_image_manifest_child_with_its_config_and_layer_edges() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(2),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["is_index"], false);
        assert_eq!(
            summary["membership_edges_written"], 3,
            "one config edge plus one per layer"
        );
        assert_eq!(summary["grandchildren_enqueued"], 0);

        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("the child manifest row is minted in the target repository");
        assert_eq!(
            minted.path,
            format!("manifests/library/nginx/sha256:{}", sha256_hex(&body)),
            "the row must be reachable by the digest path a later client GET uses"
        );
        assert!(
            f.refs
                .find_by_source_and_kind(f.repo.id, minted.id, OCI_CONFIG_KIND)
                .await
                .expect("query")
                .is_some(),
            "the config blob needs its GC keepalive"
        );
        assert!(f
            .refs
            .find_by_source_and_kind(f.repo.id, minted.id, OCI_LAYER_KIND)
            .await
            .expect("query")
            .is_some());
    }

    #[tokio::test]
    async fn repeat_child_ingest_repairs_missing_claims_without_rewriting_existing_edges() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let child_hash: ContentHash = sha256_hex(&body).parse().expect("child hash");
        let request = VerifiedIngestRequest::ProtocolNative {
            repository_id: f.repo.id,
            coords: child_manifest_coords(&RepositoryFormat::Oci, "library/nginx", &child_hash),
            content_type: IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            actor: ApiActor {
                user_id: Uuid::nil(),
            },
            payload_metadata: serde_json::Value::Null,
            upstream_digest: child_hash.clone(),
            upstream_published_at: None,
            trust_upstream_publish_time: false,
        };
        let first = f
            .handler
            .ingest
            .ingest_verified(
                request,
                &[],
                Box::new(std::io::Cursor::new(body)),
                f.handler.oci_handler.as_ref(),
            )
            .await
            .expect("initial ingest without constituent claims");
        assert_eq!(f.refs.entry_count(), 1, "only primary_content exists");

        let config_hash = deterministic_sha(0xC0FF_EE00);
        assert!(
            f.refs
                .find_by_target(f.repo.id, &config_hash, Some(OCI_CONFIG_KIND))
                .await
                .expect("config claims before repeat")
                .is_empty(),
            "without a claim the config is eligible for storage GC"
        );

        f.storage
            .fail_next_get_truncated(child_hash.clone(), Vec::new());
        let unreadable = f
            .handler
            .run(&params(f.repo.id, &digest), make_context())
            .await
            .expect("task outcome");
        assert!(matches!(
            unreadable,
            TaskOutcome::Failed { retry: true, .. }
        ));
        assert_eq!(f.refs.entry_count(), 1);

        f.refs.fail_next_insert_for_kind(
            OCI_LAYER_KIND,
            DomainError::Invariant("simulated repair failure".into()),
        );
        let failed = f
            .handler
            .run(&params(f.repo.id, &digest), make_context())
            .await
            .expect("task outcome");
        assert!(matches!(failed, TaskOutcome::Failed { retry: true, .. }));
        assert_eq!(
            f.refs.entry_count(),
            1,
            "a failed batch leaves no partial constituent claim"
        );

        let repaired = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("repeat succeeds"),
        );
        assert_eq!(repaired["outcome"], "already_present");
        assert_eq!(repaired["membership_edges_written"], 2);
        assert_eq!(f.refs.entry_count(), 3);
        let config_rows = f
            .refs
            .find_by_target(f.repo.id, &config_hash, Some(OCI_CONFIG_KIND))
            .await
            .expect("config claims after repeat");
        assert_eq!(config_rows.len(), 1, "the config is no longer GC eligible");
        assert_eq!(config_rows[0].source_artifact_id, first.artifact.id);

        let repeated = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("third ingest succeeds"),
        );
        assert_eq!(repeated["membership_edges_written"], 0);
        assert_eq!(f.refs.entry_count(), 3);
        assert_eq!(
            f.refs
                .find_by_target(f.repo.id, &config_hash, Some(OCI_CONFIG_KIND))
                .await
                .expect("config claims after third ingest")[0]
                .recorded_at,
            config_rows[0].recorded_at,
            "an existing claim retains its original timestamp"
        );
    }

    /// The already-present branch is a **repair**, not an admission: the row
    /// exists, so there is no mint to refuse. A stored body that does not
    /// parse has no constituents to claim and the serve path refuses it
    /// anyway, so the repair and the blob warm are both skipped and the
    /// outcome stays `already_present` — such a row predates the gate that
    /// would have refused it, and this handler is not the instrument that
    /// removes it.
    ///
    /// Positive control for this branch:
    /// `repeat_child_ingest_repairs_missing_claims_without_rewriting_existing_edges`,
    /// where the same branch over a derivable body writes both edges.
    #[tokio::test]
    async fn repeat_child_ingest_over_an_underivable_stored_body_repairs_nothing() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Validation(
            "corrupt manifest",
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let child_hash: ContentHash = sha256_hex(&body).parse().expect("child hash");
        f.handler
            .ingest
            .ingest_verified(
                VerifiedIngestRequest::ProtocolNative {
                    repository_id: f.repo.id,
                    coords: child_manifest_coords(
                        &RepositoryFormat::Oci,
                        "library/nginx",
                        &child_hash,
                    ),
                    content_type: IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
                    actor: ApiActor {
                        user_id: Uuid::nil(),
                    },
                    payload_metadata: serde_json::Value::Null,
                    upstream_digest: child_hash.clone(),
                    upstream_published_at: None,
                    trust_upstream_publish_time: false,
                },
                &[],
                Box::new(std::io::Cursor::new(body)),
                f.handler.oci_handler.as_ref(),
            )
            .await
            .expect("a row minted before the admission gate existed");
        assert_eq!(f.refs.entry_count(), 1, "only primary_content exists");

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "already_present");
        assert_eq!(summary["membership_edges_written"], 0);
        assert_eq!(
            summary["blobs_attempted"], 0,
            "no derivable edge means no blob digest to warm",
        );
        assert_eq!(
            f.refs.entry_count(),
            1,
            "nothing is claimed for a body whose constituents are unknown",
        );
    }

    #[tokio::test]
    async fn verified_dedup_inserts_only_missing_claims_and_reports_inserted_rows() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = image_manifest_body();
        let child_hash: ContentHash = sha256_hex(&body).parse().expect("child hash");
        let request = || VerifiedIngestRequest::ProtocolNative {
            repository_id: f.repo.id,
            coords: child_manifest_coords(&RepositoryFormat::Oci, "library/nginx", &child_hash),
            content_type: IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            actor: ApiActor {
                user_id: Uuid::nil(),
            },
            payload_metadata: serde_json::Value::Null,
            upstream_digest: child_hash.clone(),
            upstream_published_at: None,
            trust_upstream_publish_time: false,
        };
        let first = f
            .handler
            .ingest
            .ingest_verified(
                request(),
                &[],
                Box::new(std::io::Cursor::new(body.clone())),
                f.handler.oci_handler.as_ref(),
            )
            .await
            .expect("first ingest");
        let target = deterministic_sha(0xC0FF_EE00);
        let claim = ContentReferenceClaim {
            target_content_hash: target.clone(),
            kind: OCI_CONFIG_KIND.to_string(),
            metadata: json!({"digest": oci_digest_ref(&target)}),
        };
        let second = f
            .handler
            .ingest
            .ingest_verified(
                request(),
                std::slice::from_ref(&claim),
                Box::new(std::io::Cursor::new(body.clone())),
                f.handler.oci_handler.as_ref(),
            )
            .await
            .expect("dedup repairs claim");
        assert_eq!(second.artifact.id, first.artifact.id);
        assert_eq!(second.claimed_edges_written, 1);
        assert_eq!(f.refs.entry_count(), 2);
        let inserted = f
            .refs
            .find_by_target(f.repo.id, &target, Some(OCI_CONFIG_KIND))
            .await
            .expect("claim after dedup");
        assert_eq!(inserted.len(), 1);

        let third = f
            .handler
            .ingest
            .ingest_verified(
                request(),
                &[claim],
                Box::new(std::io::Cursor::new(body.clone())),
                f.handler.oci_handler.as_ref(),
            )
            .await
            .expect("repeated dedup");
        assert_eq!(third.claimed_edges_written, 0);
        assert_eq!(f.refs.entry_count(), 2);
        assert_eq!(
            f.refs
                .find_by_target(f.repo.id, &target, Some(OCI_CONFIG_KIND))
                .await
                .expect("claim after repeated dedup")[0]
                .recorded_at,
            inserted[0].recorded_at,
        );

        use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
        use sha2::{Digest, Sha512};
        let sha512 = hex::encode(Sha512::digest(&body));
        let checksum = UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, sha512)
            .expect("valid upstream checksum");
        let post_put_request = VerifiedIngestRequest::UpstreamPublished {
            repository_id: f.repo.id,
            coords: child_manifest_coords(&RepositoryFormat::Oci, "library/nginx", &child_hash),
            content_type: IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            actor: ApiActor {
                user_id: Uuid::nil(),
            },
            payload_metadata: serde_json::Value::Null,
            upstream_checksum: checksum,
            upstream_published_at: None,
            trust_upstream_publish_time: false,
        };
        let layer = ContentReferenceClaim {
            target_content_hash: deterministic_sha(0xDEC0_0001),
            kind: OCI_LAYER_KIND.to_string(),
            metadata: serde_json::Value::Null,
        };
        let post_put = f
            .handler
            .ingest
            .ingest_verified(
                post_put_request,
                &[layer],
                Box::new(std::io::Cursor::new(body)),
                f.handler.oci_handler.as_ref(),
            )
            .await
            .expect("post-put dedup repairs another claim");
        assert_eq!(post_put.artifact.id, first.artifact.id);
        assert_eq!(post_put.claimed_edges_written, 1);
        assert_eq!(f.refs.entry_count(), 3);
    }

    /// Nothing in this handler computes or overrides a quarantine anchor —
    /// the minted row carries whatever `ingest_verified` derived (ADR 0054).
    #[tokio::test]
    async fn run_mints_the_child_quarantined_without_supplying_an_anchor() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(0),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        // A content hash hort has never seen: `first_seen_for_checksum`
        // returns `None`, so the anchor is the mint instant — a FULL window,
        // exactly what a later lazy pull would have produced.
        completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("minted");
        assert!(
            matches!(minted.quarantine_status, QuarantineStatus::Quarantined),
            "the eagerly-ingested child is held, exactly like a lazily-pulled one",
        );
        // A held row necessarily carries an anchor — the window it is held
        // for is measured from it. Unwrapping rather than tolerating `None`
        // is what makes the "not backdated" claim load-bearing: an absent
        // anchor would satisfy any is-not-backdated predicate vacuously.
        let start = minted
            .quarantine_window_start
            .expect("a Quarantined row carries the anchor its window is measured from");
        assert!(
            start >= minted.created_at - chrono::Duration::seconds(5),
            "the anchor must not be backdated by this handler",
        );
    }

    #[tokio::test]
    async fn run_records_the_upstream_declared_media_type_on_the_minted_row() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(0),
        ))
        .await;
        let body = image_manifest_body();
        // The upstream declares the generic type rather than a manifest one.
        // The handler records it verbatim (the `Some` arm of
        // `resolve_media_type`) and still ingests; the `None` arm is pinned
        // by `resolve_media_type_falls_back_when_upstream_declares_none`.
        let digest = seed_child(&f.proxy, &body, FALLBACK_MEDIA_TYPE, None);
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("minted");
        assert_eq!(minted.content_type, FALLBACK_MEDIA_TYPE);
    }

    /// A single-image body declaring `declared` as its own `mediaType`, or
    /// declaring none at all.
    fn image_manifest_body_declaring(declared: Option<&str>) -> Vec<u8> {
        let mut body = json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", deterministic_sha(0xC0FF_EE00).as_ref()) },
            "layers": [ { "digest": format!("sha256:{}", deterministic_sha(0xDEC0_0001).as_ref()) } ],
        });
        if let Some(d) = declared {
            body["mediaType"] = json!(d);
        }
        body.to_string().into_bytes()
    }

    /// An index body binding `children` and declaring `declared` as its own
    /// `mediaType`, or declaring none at all.
    fn index_body_declaring(children: &[ContentHash], declared: Option<&str>) -> Vec<u8> {
        let manifests: Vec<serde_json::Value> = children
            .iter()
            .map(|c| {
                json!({
                    "mediaType": IMAGE_MANIFEST_MEDIA_TYPE,
                    "digest": format!("sha256:{}", c.as_ref()),
                    "size": 7,
                })
            })
            .collect();
        let mut body = json!({ "schemaVersion": 2, "manifests": manifests });
        if let Some(d) = declared {
            body["mediaType"] = json!(d);
        }
        body.to_string().into_bytes()
    }

    /// **An eagerly-ingested child whose own `mediaType` contradicts its own
    /// structure is refused, and nothing is minted** — the same decision the
    /// request-path admission gate makes over the same bytes, in this
    /// handler's existing terminal answer.
    ///
    /// Terminal and not retried for the reason every refusal on this path is:
    /// the retry fetches the same `child_digest`, so the same bytes, so the
    /// same refusal.
    ///
    /// Positive controls for this gate, on this same site:
    /// `run_stores_the_childs_own_media_type_rather_than_the_upstream_header`,
    /// `run_stores_the_structures_media_type_when_the_child_declares_none`
    /// and `run_records_the_upstream_declared_media_type_on_the_minted_row`
    /// — a gate that refused every body carrying a `mediaType` would pass
    /// this test and fail all three.
    #[tokio::test]
    async fn run_refuses_a_child_whose_media_type_contradicts_its_shape() {
        for declared in [OCI_IMAGE_INDEX_MEDIA_TYPE, DOCKER_MANIFEST_LIST_MEDIA_TYPE] {
            let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
                config_and_layer_refs(1),
            ))
            .await;
            // An index type declared over a config/layers body.
            let body = image_manifest_body_declaring(Some(declared));
            let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
            let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();
            let summary = completed(
                f.handler
                    .run(&params(f.repo.id, &digest), make_context())
                    .await
                    .expect("Ok"),
            );
            assert_eq!(
                summary["outcome"], "unparseable_manifest",
                "{declared} over a config/layers body"
            );
            assert_eq!(summary["membership_edges_written"], 0, "{declared}");
            assert!(
                f.artifacts
                    .find_by_repo_and_checksum(f.repo.id, &child_hash)
                    .await
                    .unwrap()
                    .is_none(),
                "{declared}: a self-contradicting document leaves no artifacts row",
            );
            assert_eq!(f.refs.entry_count(), 0, "{declared}: and no edge either");
        }
        for declared in [IMAGE_MANIFEST_MEDIA_TYPE, DOCKER_MANIFEST_V2_MEDIA_TYPE] {
            let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
            // An image type declared over a body binding children.
            let grandchild = deterministic_sha(0x0BAD_0001);
            let body = index_body_declaring(std::slice::from_ref(&grandchild), Some(declared));
            let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);
            let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();
            let summary = completed(
                f.handler
                    .run(&params(f.repo.id, &digest), make_context())
                    .await
                    .expect("Ok"),
            );
            assert_eq!(
                summary["outcome"], "unparseable_manifest",
                "{declared} over a body binding children"
            );
            assert!(
                f.artifacts
                    .find_by_repo_and_checksum(f.repo.id, &child_hash)
                    .await
                    .unwrap()
                    .is_none(),
                "{declared}: nothing minted",
            );
            assert_eq!(f.refs.entry_count(), 0, "{declared}");
        }
    }

    /// **The child's stored media type is the document's own, not the
    /// upstream response header.** An eagerly-ingested child is served by the
    /// same read path as a lazily-pulled one, out of the same
    /// `oci_media_type` field, so a header stored here is the same
    /// mislabelling re-declared under hort's name — just reached by the
    /// worker instead of by a client GET.
    ///
    /// The upstream header declares the *index* type over a config/layers
    /// body here, so a stored header could not be mistaken for the right
    /// answer; `content_type` beside it still records what the response said.
    #[tokio::test]
    async fn run_stores_the_childs_own_media_type_rather_than_the_upstream_header() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body_declaring(Some(IMAGE_MANIFEST_MEDIA_TYPE));
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(
            stored_oci_media_type(&f, &child_hash).await.as_deref(),
            Some(IMAGE_MANIFEST_MEDIA_TYPE),
            "the served type is the document's own mediaType",
        );
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &child_hash)
            .await
            .expect("query")
            .expect("minted");
        assert_eq!(
            minted.content_type, OCI_IMAGE_INDEX_MEDIA_TYPE,
            "and the transport record of what the upstream answered is unchanged",
        );
    }

    /// A child declaring no `mediaType` is admitted — it is SHOULD in both
    /// spec documents — and stored with the type its structure implies.
    #[tokio::test]
    async fn run_stores_the_structures_media_type_when_the_child_declares_none() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body_declaring(None);
        // The header declares the index type, so the stored single-image type
        // can only have come from the structure.
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(
            stored_oci_media_type(&f, &child_hash).await.as_deref(),
            Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE),
        );
    }

    /// A `mediaType` this registry does not recognise is stored as the
    /// document wrote it: hort cannot judge a future type, and substituting
    /// its own structural guess would be the same mislabelling one source
    /// further in.
    #[tokio::test]
    async fn run_stores_an_unrecognised_child_declaration_verbatim() {
        let future = "application/vnd.example.future.manifest+json";
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body_declaring(Some(future));
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(
            summary["outcome"], "ingested",
            "a type hort cannot judge is not a type it refuses"
        );
        assert_eq!(
            stored_oci_media_type(&f, &child_hash).await.as_deref(),
            Some(future),
        );
    }

    /// A `FormatHandler` that cannot derive the blob set means the child is
    /// **not minted at all**: no artifact row, no `content_references` row,
    /// and a terminal `unparseable_manifest` rather than a retry. The child's
    /// constituents exist nowhere but in its own bytes, so a body that does
    /// not parse is one the serve path refuses for as long as a row exists —
    /// storing it buys an unservable row whose blobs carry no claim against
    /// the storage GC.
    ///
    /// The retry is pointless rather than merely expensive: the next attempt
    /// fetches the same `child_digest`, so the same bytes, so the same
    /// refusal.
    ///
    /// Positive control for this site:
    /// `run_commits_the_membership_edges_with_the_child_transition` — same
    /// fixture, a body the handler *can* derive, minted with both edges. A
    /// gate that fired on everything would fail it.
    #[tokio::test]
    async fn run_with_underivable_blob_refs_mints_nothing_and_does_not_retry() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Validation(
            "corrupt manifest",
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();
        let outcome = f
            .handler
            .run(&params(f.repo.id, &digest), make_context())
            .await
            .expect("Ok");
        assert!(
            matches!(outcome, TaskOutcome::Completed { .. }),
            "the refusal is terminal and reported, not a retrying failure",
        );
        let summary = completed(outcome);
        assert_eq!(summary["outcome"], "unparseable_manifest");
        assert_eq!(summary["membership_edges_written"], 0);
        assert!(
            f.artifacts
                .find_by_repo_and_checksum(f.repo.id, &child_hash)
                .await
                .unwrap()
                .is_none(),
            "a body hort cannot parse leaves no artifacts row behind",
        );
        assert_eq!(
            f.refs.entry_count(),
            0,
            "and no content_references row either",
        );
    }

    /// **The acceptance.** A failed membership edge takes the whole child
    /// ingest with it: no artifact, no event, no edge — and the run reports
    /// `hard_failure`, not `ingested`.
    ///
    /// The edges ride the child's own minting transition, so an armed insert
    /// failure aborts it. What is pinned is not that the edge is missing; it
    /// is that no committed manifest is left behind to out-live it. A live
    /// child manifest whose `oci_config` row never landed has one fewer
    /// claim on that blob's bytes, the storage GC deletes a CAS blob exactly
    /// when no `content_references` row targets its hash, and no sweep
    /// re-derives the edge — `artifacts` records a manifest's own hash, not
    /// what it references. The job row is retried by the worker; the
    /// edgeless manifest was only repairable by re-reading manifest bodies
    /// out of CAS.
    #[tokio::test]
    async fn run_with_failing_edge_insert_rolls_back_the_child_ingest() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(0),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();
        f.refs.fail_next_insert_for_kind(
            OCI_CONFIG_KIND,
            DomainError::Invariant("simulated oci_config insert failure".into()),
        );
        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(
            summary["outcome"], "hard_failure",
            "a failed claim on a constituent's bytes fails the ingest"
        );
        assert_eq!(summary["membership_edges_written"], 0);
        assert_eq!(
            f.refs.entry_count(),
            0,
            "the whole edge set rolls back, including the layer edge the \
             transition had already applied"
        );
        assert!(
            f.artifacts
                .find_by_repo_and_checksum(f.repo.id, &child_hash)
                .await
                .unwrap()
                .is_none(),
            "no child artifact row may survive the rolled-back ingest"
        );
    }

    /// The counter-assertion: on the happy path the child's membership edges
    /// are carried by the very transition that mints it — one lifecycle
    /// call, not an insert afterwards. Without this the rollback test above
    /// would pass against a handler that claimed nothing at all.
    #[tokio::test]
    async fn run_commits_the_membership_edges_with_the_child_transition() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["membership_edges_written"], 2);

        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &child_hash)
            .await
            .unwrap()
            .expect("child minted");
        let kinds = f.lifecycle.ingest_edge_kinds();
        assert_eq!(
            kinds.len(),
            3,
            "the child's own primary_content plus its config and layer claims, \
             all on one call: {kinds:?}"
        );
        assert!(
            kinds.iter().all(|(id, _, _)| *id == minted.id),
            "every edge resolves against the minted row: {kinds:?}"
        );
        assert_eq!(
            f.lifecycle.ingest_edges().len(),
            1,
            "one transition carries the whole set"
        );
    }

    /// **The reader path is not an admission gate, and a missing descriptor
    /// `size` must not be allowed to become one.**
    ///
    /// The hosted manifest-`PUT` admission gate refuses an index whose child
    /// descriptor declares no readable `size`
    /// (`hort-http-oci`'s `check_child_against_descriptor`) — `size` is a
    /// REQUIRED descriptor property, and refusing a document that does not
    /// make a REQUIRED statement is the gate's job. Closing that the tidier
    /// way — a `DescriptorProblem` variant, so the domain projection faults
    /// on it — would reach **here** too, because a fault is seen by both
    /// `IndexChildren` constructors and this path's `into_resolvable` *skips*
    /// each one. The skipped child would then get no `oci_index_member` edge,
    /// and that edge is the GC keepalive on its bytes: an index already in
    /// the catalog would silently lose a member's protection and the bytes it
    /// was holding alive would become collectable.
    ///
    /// So this test stands on the bytes being already stored and
    /// digest-verified. Refusing them here would not un-store anything; it
    /// would mint the manifest with a missing edge.
    #[tokio::test]
    async fn a_grandchild_descriptor_without_a_size_still_earns_its_member_edge() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let grandchildren = [deterministic_sha(1), deterministic_sha(2)];
        let body = index_body_without_child_sizes(&grandchildren);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["is_index"], true);
        assert_eq!(
            summary["membership_edges_written"], 2,
            "a descriptor with no `size` is still an addressable child; dropping its \
             edge would un-keepalive its bytes"
        );

        let edges = f.lifecycle.ingest_edge_kinds();
        for grandchild in &grandchildren {
            assert!(
                edges.iter().any(|(_, kind, target)| {
                    kind == OCI_INDEX_MEMBER_KIND && target == grandchild.as_ref()
                }),
                "no oci_index_member edge for sha256:{}: {edges:?}",
                grandchild.as_ref()
            );
        }
        // And the grandchildren are still enqueued, so the whole cascade
        // below this index is unaffected too.
        assert_eq!(summary["grandchildren_enqueued"], 2);
    }

    /// [`index_body`] with the `size` key omitted from every child
    /// descriptor — the shape the admission gate refuses and this path must
    /// still read.
    fn index_body_without_child_sizes(children: &[ContentHash]) -> Vec<u8> {
        let manifests: Vec<serde_json::Value> = children
            .iter()
            .map(|c| {
                json!({
                    "mediaType": IMAGE_MANIFEST_MEDIA_TYPE,
                    "digest": format!("sha256:{}", c.as_ref()),
                })
            })
            .collect();
        json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": manifests,
        })
        .to_string()
        .into_bytes()
    }

    // =====================================================================
    // Nested index — one enqueue per grandchild
    // =====================================================================

    #[tokio::test]
    async fn run_with_index_child_enqueues_one_row_per_grandchild() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let grandchildren = [deterministic_sha(1), deterministic_sha(2)];
        let body = index_body(&grandchildren);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["is_index"], true);
        assert_eq!(
            summary["membership_edges_written"], 2,
            "one oci_index_member row per declared grandchild"
        );
        assert_eq!(summary["grandchildren_enqueued"], 2);
        assert_eq!(summary["grandchildren_deduped"], 0);
        assert_eq!(summary["grandchildren_failed"], 0);

        let cohort = single_cohort(&f.jobs);
        assert_eq!(cohort.len(), 2);
        for (row, grandchild) in cohort.iter().zip(grandchildren.iter()) {
            assert_eq!(
                row.kind, OCI_INDEX_CHILD_INGEST_KIND,
                "recursion by own kind"
            );
            assert_eq!(
                row.priority,
                queue_priority(OCI_INDEX_CHILD_INGEST_KIND, CHILD_INGEST_TRIGGER_SOURCE)
            );
            assert_eq!(row.trigger_source, CHILD_INGEST_TRIGGER_SOURCE);
            let expected = format!("sha256:{}", grandchild.as_ref());
            assert_eq!(row.params["child_digest"], expected);
            assert_eq!(
                row.params["requested_name"], "library/nginx",
                "the grandchild inherits its parent's client-facing name",
            );
            assert_eq!(
                row.params["repository_id"],
                serde_json::json!(f.repo.id),
                "the grandchild lands in the same repository",
            );
            assert_eq!(
                row.idempotency_key,
                child_ingest_idempotency_key(f.repo.id, grandchild),
                "every grandchild row carries the (repository, child digest) dedupe key",
            );
        }

        // The index itself gets the member edges, and NOT config/layer ones.
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("index row minted");
        assert!(f
            .refs
            .find_by_source_and_kind(f.repo.id, minted.id, OCI_INDEX_MEMBER_KIND)
            .await
            .expect("query")
            .is_some());
        assert!(f
            .refs
            .find_by_source_and_kind(f.repo.id, minted.id, OCI_CONFIG_KIND)
            .await
            .expect("query")
            .is_none());
    }

    /// A nested index carrying grandchild descriptors this registry cannot
    /// address: each is skipped, each is reported, and the addressable
    /// grandchildren keep both their member edge and their row.
    ///
    /// Refusing the nested index instead would give it **no** member edges at
    /// all — the un-keepalived state `oci_membership_edge_backfill` exists to
    /// repair — over one grandchild hort could never fetch. These bytes are
    /// already fetched and digest-verified, so this frame reads a document
    /// that was admitted; it is not itself an admission gate.
    #[tokio::test]
    async fn an_unaddressable_grandchild_costs_only_itself_its_edge_and_its_row() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let good = [deterministic_sha(1), deterministic_sha(2)];
        let body = json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": [
                { "digest": format!("sha256:{}", good[0].as_ref()), "size": 7 },
                { "digest": format!("sha512:{}", "a".repeat(128)), "size": 7 },
                { "mediaType": IMAGE_MANIFEST_MEDIA_TYPE, "size": 7 },
                { "digest": "sha256:not-hex", "size": 7 },
                { "digest": format!("sha256:{}", good[1].as_ref()), "size": 7 },
            ],
        })
        .to_string()
        .into_bytes();
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("an unaddressable grandchild descriptor must not fail the unit"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["is_index"], true);
        assert_eq!(
            summary["membership_edges_written"], 2,
            "one edge per ADDRESSABLE grandchild — the three that name no CAS object get \
             none, and the two that do are unaffected"
        );
        assert_eq!(summary["grandchildren_enqueued"], 2);

        let cohort = single_cohort(&f.jobs);
        let targets: Vec<String> = cohort
            .iter()
            .map(|r| r.params["child_digest"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            targets,
            vec![
                format!("sha256:{}", good[0].as_ref()),
                format!("sha256:{}", good[1].as_ref()),
            ],
        );

        // And the nested index is minted carrying member edges rather than
        // none, which is the whole point of skipping rather than refusing.
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("index row minted");
        assert!(f
            .refs
            .find_by_source_and_kind(f.repo.id, minted.id, OCI_INDEX_MEMBER_KIND)
            .await
            .expect("query")
            .is_some());
    }

    #[tokio::test]
    async fn run_with_duplicate_grandchild_enqueue_counts_it_as_deduped() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let grandchild = deterministic_sha(1);
        let body = index_body(std::slice::from_ref(&grandchild));
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);
        f.jobs.seed_idempotent_key_present(
            child_ingest_idempotency_key(f.repo.id, &grandchild)
                .as_str()
                .to_string(),
        );

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["grandchildren_enqueued"], 0);
        assert_eq!(
            summary["grandchildren_deduped"], 1,
            "the dedupe key doing its job is not a failure"
        );
        assert_eq!(summary["grandchildren_failed"], 0);
    }

    #[tokio::test]
    async fn run_with_failing_grandchild_enqueue_counts_it_as_failed_but_completes() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = index_body(&[deterministic_sha(1)]);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);
        f.jobs
            .fail_next_idempotent_batch(DomainError::Invariant("simulated enqueue failure".into()));

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["grandchildren_failed"], 1);
        assert_eq!(
            summary["membership_edges_written"], 1,
            "the member edge still lands — only the enqueue failed"
        );
    }

    /// An index declaring more children than the domain's per-index cap is
    /// REFUSED by `index_child_descriptors`, never truncated — so the child
    /// is not minted either. An index hort will not enumerate is one whose
    /// closure it cannot resolve, which is the same refusal a body that is not
    /// JSON gets, and accepting it with a partial or empty child set is what
    /// this forecloses.
    ///
    /// Positive control for this site:
    /// `run_with_index_child_enqueues_one_row_per_grandchild` — an index
    /// inside the cap, minted with a member edge and a row per grandchild.
    #[tokio::test]
    async fn run_with_over_cap_index_children_mints_nothing() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let over_cap: Vec<ContentHash> = (0..1_025u32).map(deterministic_sha).collect();
        let body = index_body(&over_cap);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "unparseable_manifest");
        assert_eq!(summary["membership_edges_written"], 0);
        assert_eq!(summary["grandchildren_enqueued"], 0);
        assert!(f.jobs.idempotent_batch_calls().is_empty());
        assert!(
            f.artifacts
                .find_by_repo_and_checksum(f.repo.id, &child_hash)
                .await
                .unwrap()
                .is_none(),
            "an index hort will not enumerate leaves no artifacts row behind",
        );
        assert_eq!(f.refs.entry_count(), 0, "and no content_references row");
    }

    /// An index that binds **no** children is minted, with no member edge and
    /// no grandchild row — not refused.
    ///
    /// `manifests` is REQUIRED on an index and "the size of the array MAY be
    /// zero" (ADR 0011), so this is a valid document and hort reads it: it
    /// binds nothing, so there is no edge for it to be missing and the serve
    /// path answers over its empty closure. `is_image_index` keys on a
    /// non-empty array and so routes it to the single-image arm, where the
    /// `FormatHandler` would refuse it for a `config` an index is not
    /// required to carry — which is exactly what the armed `Validation` stub
    /// here stands for. The mint happening anyway is what pins that the
    /// childless-index arm is reached **before** the blob-ref derivation, and
    /// `run_with_underivable_blob_refs_mints_nothing_and_does_not_retry` is
    /// the negative control on the same stub.
    #[tokio::test]
    async fn run_with_an_index_that_binds_no_children_mints_it_with_no_edges() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Validation(
            "an index carries no config",
        ))
        .await;
        let body = index_body(&[]);
        assert!(
            !is_image_index(&body),
            "the fixture must reach the single-image arm for this test to mean anything"
        );
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(
            summary["outcome"], "ingested",
            "an index declaring zero children is a document hort admits"
        );
        assert_eq!(
            summary["is_index"], true,
            "and the diagnostic says what the body is"
        );
        assert_eq!(summary["membership_edges_written"], 0);
        assert_eq!(summary["grandchildren_enqueued"], 0);
        assert!(f.jobs.idempotent_batch_calls().is_empty());
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &child_hash)
            .await
            .unwrap()
            .expect("the row is minted");
        assert_eq!(
            f.refs.closure_targets_of(
                f.repo.id,
                minted.id,
                &["oci_index_member", "oci_config", "oci_layer"],
            ),
            Vec::<ContentHash>::new(),
            "and claims no constituent, because it binds nothing — the one edge it \
             does carry is the mint's own `primary_content`",
        );
    }

    /// A body declaring `config` / `layers` **beside** an empty `manifests[]`
    /// is minted as the **image** it is, with its config and layer edges — not
    /// as a childless index with none.
    ///
    /// Its empty `manifests[]` is not what any reader of these bytes sees:
    /// `is_image_index` is `false` over them, so the constituent walk takes
    /// the single-image arm and derives config + layers. Admitting it as
    /// "binds nothing" would mint it with zero claims over a closure that is
    /// not empty, leaving both blobs with no claim against a storage GC that
    /// re-derives no tree edge. The stub returning real refs is what makes
    /// the difference observable: the childless arm never reaches it, so this
    /// pins that the body goes past it.
    #[tokio::test]
    async fn run_with_an_empty_manifests_array_beside_config_mints_image_edges() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE_MANIFEST_MEDIA_TYPE,
            "config": { "digest": format!("sha256:{}", deterministic_sha(0xC0FF_EE00).as_ref()) },
            "layers": [ { "digest": format!("sha256:{}", deterministic_sha(0xDEC0_0000).as_ref()) } ],
            "manifests": [],
        })
        .to_string()
        .into_bytes();
        assert!(
            !is_image_index(&body) && !is_childless_image_index(&body),
            "neither predicate claims a hybrid body — it is the single-image arm's"
        );
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        let child_hash: ContentHash = digest.trim_start_matches("sha256:").parse().unwrap();

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(
            summary["is_index"], false,
            "an empty `manifests[]` beside `config` is not an index document"
        );
        assert_eq!(
            summary["membership_edges_written"], 2,
            "its config and its layer, not the childless arm's zero"
        );
        assert_eq!(summary["grandchildren_enqueued"], 0);
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &child_hash)
            .await
            .unwrap()
            .expect("the row is minted");
        assert_eq!(
            f.refs.closure_targets_of(
                f.repo.id,
                minted.id,
                &["oci_index_member", "oci_config", "oci_layer"],
            ),
            vec![
                deterministic_sha(0xC0FF_EE00),
                deterministic_sha(0xDEC0_0000),
            ],
            "the closure the serve path derives over the same bytes",
        );
    }

    /// An index whose every child descriptor uses a non-CAS digest algorithm
    /// is still structurally an index — `manifests[]` is non-empty — but
    /// yields no enumerable children. No statement is issued for an empty
    /// cohort: an `INSERT … VALUES` with no rows is not a query worth
    /// sending, and a recorded empty cohort would read as "the recursion ran"
    /// when nothing did.
    #[tokio::test]
    async fn run_with_an_index_of_only_non_sha256_children_issues_no_statement() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": [ { "digest": format!("sha512:{}", "a".repeat(128)), "size": 7 } ],
        })
        .to_string()
        .into_bytes();
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["is_index"], true);
        assert_eq!(summary["membership_edges_written"], 0);
        assert_eq!(summary["grandchildren_enqueued"], 0);
        assert_no_rows_enqueued(&f.jobs);
    }

    // =====================================================================
    // Depth bound — the fan-out is a finite tree
    // =====================================================================

    /// A row that carries no depth is a root-level row: its grandchildren are
    /// enqueued one level deeper, and nothing about the root path changes.
    #[tokio::test]
    async fn a_root_level_row_enqueues_its_grandchildren_one_level_deeper() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = index_body(&[deterministic_sha(1)]);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(
            summary["depth"], CHILD_INGEST_ROOT_DEPTH,
            "an absent depth param is the root level",
        );
        assert_eq!(summary["grandchildren_enqueued"], 1);

        assert_eq!(
            single_cohort(&f.jobs)[0].params["depth"],
            CHILD_INGEST_ROOT_DEPTH + 1
        );
    }

    /// One level below the cap still recurses, and the row it mints carries
    /// exactly the cap — so the cap is inclusive of rows that exist, and it
    /// is the NEXT level that is refused.
    #[tokio::test]
    async fn a_row_one_level_below_the_cap_still_enqueues_at_the_cap() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = index_body(&[deterministic_sha(1)]);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(
                    &params_at_depth(f.repo.id, &digest, MAX_CHILD_INGEST_DEPTH - 1),
                    make_context(),
                )
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["grandchildren_enqueued"], 1);
        assert_eq!(
            single_cohort(&f.jobs)[0].params["depth"],
            MAX_CHILD_INGEST_DEPTH,
            "the deepest row the recursion ever mints sits AT the cap",
        );
    }

    /// At the cap the chain stops: the index itself is still ingested and its
    /// member edges still written, but no grandchild row is minted. The run
    /// completes under its own outcome label rather than failing — the
    /// refused children stay reachable through the lazy pull path.
    #[tokio::test]
    async fn an_index_at_the_depth_cap_writes_edges_but_enqueues_no_grandchildren() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let grandchildren = [deterministic_sha(1), deterministic_sha(2)];
        let body = index_body(&grandchildren);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(
                    &params_at_depth(f.repo.id, &digest, MAX_CHILD_INGEST_DEPTH),
                    make_context(),
                )
                .await
                .expect("Ok"),
        );
        assert_eq!(
            summary["outcome"], "ingested_depth_capped",
            "refusing to recurse is a completion with its own label, never a failure",
        );
        assert_eq!(summary["depth"], MAX_CHILD_INGEST_DEPTH);
        assert_eq!(summary["is_index"], true);
        assert_eq!(
            summary["membership_edges_written"], 2,
            "the member edges are membership facts about a committed artifact and are \
             written at every depth — only the job rows are bounded",
        );
        assert_eq!(summary["grandchildren_enqueued"], 0);
        assert_eq!(summary["grandchildren_deduped"], 0);
        assert_eq!(summary["grandchildren_failed"], 0);
        assert!(
            f.jobs.idempotent_batch_calls().is_empty(),
            "the depth cap is what makes the fan-out finite; nothing may be enqueued",
        );

        // The index itself IS held — the cap bounds the recursion, not the
        // ingest of the manifest the row names.
        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("the index at the cap is still minted");
        assert!(f
            .refs
            .find_by_source_and_kind(f.repo.id, minted.id, OCI_INDEX_MEMBER_KIND)
            .await
            .expect("query")
            .is_some());
    }

    /// A row past the cap — a stale row from a deploy with a larger cap, or a
    /// hand-crafted one — is capped too: the comparison is `>`, not `==`.
    #[tokio::test]
    async fn an_index_past_the_depth_cap_is_capped_the_same_way() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
        let body = index_body(&[deterministic_sha(1)]);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(
                    &params_at_depth(f.repo.id, &digest, MAX_CHILD_INGEST_DEPTH + 7),
                    make_context(),
                )
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested_depth_capped");
        assert_no_rows_enqueued(&f.jobs);
    }

    /// The cap applies to the recursion only. A single-image child at the cap
    /// has no children to refuse, so it completes as a plain `ingested`.
    #[tokio::test]
    async fn an_image_manifest_at_the_depth_cap_is_not_labelled_depth_capped() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(
                    &params_at_depth(f.repo.id, &digest, MAX_CHILD_INGEST_DEPTH),
                    make_context(),
                )
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["membership_edges_written"], 2);
    }

    /// A cycle terminates on the local-presence short-circuit: once the index
    /// is held, its own row is a no-op rather than a re-fetch.
    #[tokio::test]
    async fn run_twice_for_the_same_child_is_a_no_op_the_second_time() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);

        let first = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(first["outcome"], "ingested");

        let second = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(
            second["outcome"], "already_present",
            "a re-run must not re-mint or re-anchor"
        );
    }

    // =====================================================================
    // Media-type / body-shape cross-check — the body wins
    // =====================================================================

    #[tokio::test]
    async fn run_with_media_type_disagreeing_with_the_body_follows_the_body() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_layer_refs(1),
        ))
        .await;
        // An index body served under a single-image media type: the edges
        // must be `oci_index_member`, not `oci_config`/`oci_layer`.
        let body = index_body(&[deterministic_sha(1)]);
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["is_index"], true, "the body's shape decides");
        assert_eq!(summary["grandchildren_enqueued"], 1);

        let minted = f
            .artifacts
            .find_by_repo_and_checksum(f.repo.id, &sha256_hex(&body).parse().expect("sha"))
            .await
            .expect("query")
            .expect("minted");
        assert!(f
            .refs
            .find_by_source_and_kind(f.repo.id, minted.id, OCI_INDEX_MEMBER_KIND)
            .await
            .expect("query")
            .is_some());
        assert!(
            f.refs
                .find_by_source_and_kind(f.repo.id, minted.id, OCI_CONFIG_KIND)
                .await
                .expect("query")
                .is_none(),
            "a mis-declared Content-Type must not misfile the edges"
        );
    }

    // =====================================================================
    // The blob warm — the child's config and layer bytes, not only its edges
    // =====================================================================

    /// Bodies a *successful* warm can be built on.
    ///
    /// [`config_and_layer_refs`]'s synthetic digests cannot be warmed, and
    /// that is not a fixture shortcoming: the warm ingests through
    /// `ingest_verified`, which rehashes the streamed bytes against the digest
    /// the manifest bound (ADR 0006), and nothing hashes to
    /// `format!("{:064x}", 0xC0FF_EE00)`. So a test that needs the warm to
    /// succeed names its blobs by the hash of bytes it can actually serve,
    /// while the synthetic set keeps driving every refusal path.
    const CONFIG_BLOB: &[u8] = br#"{"architecture":"amd64","os":"linux"}"#;
    const LAYER_BLOB: &[u8] = b"layer-one-bytes";
    const SECOND_LAYER_BLOB: &[u8] = b"layer-two-bytes";
    const THIRD_LAYER_BLOB: &[u8] = b"layer-three-bytes";

    fn body_hash(body: &[u8]) -> ContentHash {
        sha256_hex(body).parse().expect("64-hex sha")
    }

    /// The `ManifestBlobRef` set the OCI stub derives from a single-image
    /// manifest body, naming each body by its REAL digest.
    fn warm_refs(bodies: &[(ManifestBlobRole, &'static [u8])]) -> Vec<ManifestBlobRef> {
        bodies
            .iter()
            .map(|(role, body)| ManifestBlobRef {
                hash: body_hash(body),
                role: *role,
            })
            .collect()
    }

    /// The default single-config-plus-one-layer warm set.
    fn config_and_one_layer() -> Vec<ManifestBlobRef> {
        warm_refs(&[
            (ManifestBlobRole::Config, CONFIG_BLOB),
            (ManifestBlobRole::Layer, LAYER_BLOB),
        ])
    }

    /// Seed each body as an upstream blob fixture keyed on its own digest,
    /// under the catch-all prefix and the default requested name — the exact
    /// key `fetch_blob` is called with.
    fn seed_blobs(proxy: &MockUpstreamProxy, bodies: &[&[u8]]) {
        for body in bodies {
            proxy.insert_blob(
                "",
                "library/nginx",
                &oci_digest_ref(&body_hash(body)),
                body.to_vec(),
                None,
            );
        }
    }

    /// Where the read path resolves `body`'s blob, and therefore where a
    /// warmed row has to be for a later client GET to find it.
    fn blob_path(body: &[u8]) -> String {
        oci_artifact_path(OciArtifactRole::Blob, "library/nginx", &body_hash(body))
    }

    /// Re-seed the fixture's repository with `enabled` on its prefetch
    /// policy, so a test states the configuration it pins instead of
    /// inheriting a fixture default that could change under it.
    fn set_prefetch_enabled(f: &Fixture, enabled: bool) {
        let mut repo = f.repo.clone();
        repo.prefetch_policy.enabled = enabled;
        f.repos.insert(repo);
    }

    /// Every blob row the repository holds, by coords path.
    async fn blob_row(f: &Fixture, body: &[u8]) -> Option<Artifact> {
        f.artifacts
            .find_by_path(f.repo.id, &blob_path(body))
            .await
            .expect("query")
    }

    // ---------- the coords, pinned ---------------------------------------

    /// **The coords acceptance.** A warmed blob row has to sit at exactly
    /// `blobs/sha256:<hex>` — the path a client blob GET resolves — and the
    /// prefix has to come from the domain constant both layers read rather
    /// than from a second literal in this file.
    #[test]
    fn child_blob_coords_use_the_domain_blob_prefix_and_the_given_format() {
        let hash = deterministic_sha(0xB10B);
        let alias = RepositoryFormat::Other("future-oci-alias".into());
        let c = child_blob_coords(&alias, "library/nginx", &hash);
        assert_eq!(
            c.path,
            format!("blobs/library/nginx/sha256:{}", hash.as_ref())
        );
        assert_eq!(
            c.path,
            oci_artifact_path(OciArtifactRole::Blob, "library/nginx", &hash),
            "the prefix must be the domain constant, not a literal re-typed here",
        );
        assert_eq!(c.name, "library/nginx");
        assert_eq!(c.name_as_published, "library/nginx");
        assert_eq!(c.version, None);
        assert!(c.metadata.is_null());
        assert_eq!(c.format, alias);
        assert_ne!(
            c.path,
            child_manifest_coords(&alias, "library/nginx", &hash).path,
            "a blob and a manifest of the same bytes must not collide on \
             (repository_id, path)",
        );
    }

    /// The warm fetches exactly the blobs the child's own edges claim: an
    /// index's `oci_index_member` edges name child manifests, which get their
    /// own job rows, so they are not in the set.
    #[test]
    fn blob_targets_selects_config_and_layer_edges_only() {
        let claim = |kind: &str, seed: u32| ContentReferenceClaim {
            target_content_hash: deterministic_sha(seed),
            kind: kind.to_string(),
            metadata: serde_json::Value::Null,
        };
        let edges = vec![
            claim(OCI_CONFIG_KIND, 1),
            claim(OCI_INDEX_MEMBER_KIND, 2),
            claim(OCI_LAYER_KIND, 3),
            claim("wheel_metadata", 4),
        ];
        assert_eq!(
            blob_targets(&edges),
            vec![deterministic_sha(1), deterministic_sha(3)],
        );
        assert!(blob_targets(&[]).is_empty());
    }

    // ---------- call site 1: the ingest path -----------------------------

    /// **The acceptance.** After a handler run over a child manifest, the
    /// child's config and layer blobs have artifact ROWS — not only
    /// `oci_config` / `oci_layer` edges pointing at bytes nobody fetched.
    #[tokio::test]
    async fn run_warms_the_childs_config_and_layer_blobs_into_artifact_rows() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_one_layer(),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        seed_blobs(&f.proxy, &[CONFIG_BLOB, LAYER_BLOB]);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["membership_edges_written"], 2);
        assert_eq!(summary["blobs_attempted"], 2);
        assert_eq!(summary["blobs_ingested"], 2);
        assert_eq!(summary["blobs_already_present"], 0);
        assert_eq!(summary["blobs_not_found"], 0);
        assert_eq!(summary["blobs_failed"], 0);

        assert_eq!(
            f.proxy.blob_fetches(),
            vec![
                oci_digest_ref(&body_hash(CONFIG_BLOB)),
                oci_digest_ref(&body_hash(LAYER_BLOB)),
            ],
            "the config and then each layer, by the digest the manifest bound",
        );

        for blob in [CONFIG_BLOB, LAYER_BLOB] {
            let row = blob_row(&f, blob)
                .await
                .expect("the warmed blob must be reachable by the path a client GET uses");
            assert_eq!(row.sha256_checksum, body_hash(blob));
            assert_eq!(
                row.name, "library/nginx",
                "a warmed blob records the SAME client-facing name a lazy pull records",
            );
            assert_eq!(row.content_type, "application/octet-stream");
            // **The warm makes nothing downloadable.** It is held exactly as
            // a lazily pulled blob of the same manifest would be: the warm
            // supplies no anchor and no window arithmetic, so the anchor is
            // whatever `ingest_verified` derived (ADR 0054) — here the
            // full window, because the carve-out waives one only where a
            // referencing parent is already `Released` (ADR 0007) and the
            // child manifest that references this blob was minted seconds
            // earlier and is still held. Either way the anchor is not the
            // warm's business, and ADR 0007's release predicate is
            // untouched: the blob needs its own clean scan verdict before a
            // byte of it is served, which is what this assertion pins.
            assert!(matches!(
                row.quarantine_status,
                QuarantineStatus::Quarantined
            ));
            assert!(
                !row.is_downloadable(),
                "a warmed blob is held like any other; the warm carries no release authority",
            );
            assert!(
                row.quarantine_window_start.is_some(),
                "a Quarantined row carries the anchor its window is measured from",
            );
            assert!(
                row.quarantine_deadline.is_none(),
                "the anchor is stored, never a precomputed deadline (ADR 0054)",
            );
        }
    }

    /// An index warms nothing. Its members are child MANIFESTS, fetched by
    /// their own `oci-index-child-ingest` rows — which is also why the client
    /// path's warm is a no-op for an index, and so why this handler is the
    /// only route to a warm multi-arch tree.
    #[tokio::test]
    async fn an_index_child_warms_no_blobs_because_its_members_are_manifests() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_one_layer(),
        ))
        .await;
        let body = index_body(&[deterministic_sha(1), deterministic_sha(2)]);
        let digest = seed_child(&f.proxy, &body, OCI_IMAGE_INDEX_MEDIA_TYPE, None);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["is_index"], true);
        assert_eq!(summary["membership_edges_written"], 2);
        assert_eq!(
            summary["blobs_attempted"], 0,
            "an index's member edges name manifests, not blobs",
        );
        let fetches = f.proxy.blob_fetches();
        assert!(
            fetches.is_empty(),
            "no blob fetch may be issued for an index: {fetches:?}",
        );
    }

    // ---------- call site 2: the already-present path --------------------

    /// **The acceptance for the second call site.** A child minted before the
    /// warm existed has its edges and none of its bytes. The already-present
    /// branch already reads the stored manifest back and re-derives those
    /// digests for the claim repair, so that is where the cold tree gets warm
    /// — and the branch's own docs no longer claim it makes no upstream
    /// request.
    #[tokio::test]
    async fn an_already_present_child_with_cold_blobs_gets_them_warmed() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_one_layer(),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);

        // Run one, with no blob fixtures: the child mints with its edges and
        // its blobs stay absent — the state of every child this handler
        // ingested before the warm existed.
        let first = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(first["outcome"], "ingested");
        assert_eq!(first["blobs_ingested"], 0);
        assert!(blob_row(&f, CONFIG_BLOB).await.is_none());

        // Run two takes the already-present branch, with the blobs now
        // reachable upstream.
        seed_blobs(&f.proxy, &[CONFIG_BLOB, LAYER_BLOB]);
        let second = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(second["outcome"], "already_present");
        assert_eq!(
            second["membership_edges_written"], 0,
            "the manifest's own claims were already intact — nothing re-minted, \
             nothing re-anchored",
        );
        assert_eq!(second["blobs_attempted"], 2);
        assert_eq!(second["blobs_ingested"], 2);
        assert_eq!(second["blobs_failed"], 0);

        for blob in [CONFIG_BLOB, LAYER_BLOB] {
            assert!(
                blob_row(&f, blob).await.is_some(),
                "the already-present branch must leave the child's blobs ingested",
            );
        }
    }

    /// A third run over a fully warm child issues no upstream request at all:
    /// each blob is already held at its coords path and is skipped there,
    /// which is what keeps a re-enqueued or cyclic row from re-downloading a
    /// tree hort already has.
    #[tokio::test]
    async fn a_blob_already_held_at_its_coords_path_is_not_refetched() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_one_layer(),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        seed_blobs(&f.proxy, &[CONFIG_BLOB, LAYER_BLOB]);

        completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        let after_warm = f.proxy.blob_fetches();
        assert_eq!(after_warm.len(), 2);

        let repeat = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(repeat["outcome"], "already_present");
        assert_eq!(repeat["blobs_attempted"], 2);
        assert_eq!(repeat["blobs_already_present"], 2);
        assert_eq!(repeat["blobs_ingested"], 0);
        assert_eq!(
            f.proxy.blob_fetches(),
            after_warm,
            "a blob already held at its coords path must cost no upstream request",
        );
    }

    // ---------- the refusal paths ---------------------------------------

    /// **The acceptance for the failure path.** A blob whose fetch hard-fails
    /// leaves the child row `Completed` and `ingested`, with the failure
    /// counted — the alternative silently turns one bad layer into an
    /// endlessly retried child, and the blob is still reachable through the
    /// lazy pull path, which is where every one of them was before the warm.
    #[tokio::test]
    async fn a_blob_whose_fetch_hard_fails_leaves_the_child_ingested_and_is_counted() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_one_layer(),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        seed_blobs(&f.proxy, &[CONFIG_BLOB, LAYER_BLOB]);
        f.proxy.fail_blob_with(
            &oci_digest_ref(&body_hash(CONFIG_BLOB)),
            DomainError::Invariant("upstream:upstream_5xx:mock 503".into()),
        );

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("a failed blob must not fail the child row"),
        );
        assert_eq!(
            summary["outcome"], "ingested",
            "the child manifest's own ingest stands; the blob warm cannot label it",
        );
        assert_eq!(summary["membership_edges_written"], 2);
        assert_eq!(summary["blobs_attempted"], 2);
        assert_eq!(summary["blobs_failed"], 1);
        assert_eq!(summary["blobs_not_found"], 0);
        assert_eq!(
            summary["blobs_ingested"], 1,
            "one bad blob costs only itself — its siblings are warmed",
        );
        assert!(blob_row(&f, CONFIG_BLOB).await.is_none());
        assert!(blob_row(&f, LAYER_BLOB).await.is_some());
    }

    /// **The acceptance for the 404 path.** An upstream that no longer serves
    /// a blob the child references is not an error and not a retry: it is
    /// counted apart from a failure, so `blobs_failed` stays zero and the
    /// completion line does not escalate. An index may legitimately name a
    /// child whose layers the upstream has since dropped.
    #[tokio::test]
    async fn a_blob_the_upstream_no_longer_serves_is_counted_not_found_not_failed() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_one_layer(),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        // Only the layer is seeded; the unseeded config answers the mock's
        // `upstream:not_found:…` sentinel — the production 404 shape.
        seed_blobs(&f.proxy, &[LAYER_BLOB]);

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("an upstream 404 on a blob is not an error"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["blobs_attempted"], 2);
        assert_eq!(summary["blobs_not_found"], 1);
        assert_eq!(
            summary["blobs_failed"], 0,
            "a 404 is not a degradation — there is nothing to warm and nothing to retry",
        );
        assert_eq!(summary["blobs_ingested"], 1);
        assert_eq!(
            f.proxy
                .blob_fetches()
                .iter()
                .filter(|d| *d == &oci_digest_ref(&body_hash(CONFIG_BLOB)))
                .count(),
            1,
            "a 404 is asked once and not retried inside the run",
        );
    }

    /// Bytes that do not hash to the digest the manifest bound never become a
    /// row. The warm's verification is `ingest_verified`'s own rehash
    /// (ADR 0006), the same one the client-path blob pull-through relies on,
    /// and its refusal is counted as a failure rather than swallowed.
    #[tokio::test]
    async fn a_blob_whose_bytes_do_not_match_the_declared_digest_is_counted_failed() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
            config_and_one_layer(),
        ))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
        seed_blobs(&f.proxy, &[LAYER_BLOB]);
        // The config's digest key serves somebody else's bytes.
        f.proxy.insert_blob(
            "",
            "library/nginx",
            &oci_digest_ref(&body_hash(CONFIG_BLOB)),
            b"not the config blob".to_vec(),
            None,
        );

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["blobs_attempted"], 2);
        assert_eq!(summary["blobs_failed"], 1);
        assert_eq!(summary["blobs_ingested"], 1);
        assert!(
            blob_row(&f, CONFIG_BLOB).await.is_none(),
            "unverified bytes must never become a servable row",
        );
    }

    /// A presence probe that cannot be answered is **not** read as "absent".
    /// Re-fetching content the repository may already hold is the posture
    /// every presence check in this handler refuses; the blob is left to the
    /// lazy pull path and counted, exactly as any other failure leaves it.
    ///
    /// The injected error targets the blob path so the preceding manifest
    /// presence read still succeeds.
    #[tokio::test]
    async fn a_failing_blob_presence_probe_is_counted_failed_and_fetches_nothing() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(warm_refs(&[(
            ManifestBlobRole::Config,
            CONFIG_BLOB,
        )])))
        .await;
        let body = image_manifest_body();
        let child_hash = body_hash(&body);
        let digest = oci_digest_ref(&child_hash);
        // The already-present state, assembled directly: the manifest row at
        // its manifest coords path plus its body in CAS, so the branch reads
        // the body back and re-derives the blob digests as it does in
        // production.
        f.artifacts.insert(held_manifest(f.repo.id, &child_hash));
        f.storage.insert_content(child_hash.clone(), body.clone());
        seed_blobs(&f.proxy, &[CONFIG_BLOB]);
        f.artifacts.fail_find_by_path_at(
            blob_path(CONFIG_BLOB),
            DomainError::Invariant("simulated probe failure".into()),
        );

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("a failed probe must not fail the child row"),
        );
        assert_eq!(summary["outcome"], "already_present");
        assert_eq!(summary["blobs_attempted"], 1);
        assert_eq!(summary["blobs_failed"], 1);
        assert_eq!(summary["blobs_already_present"], 0);
        assert_eq!(summary["blobs_ingested"], 0);
        let fetches = f.proxy.blob_fetches();
        assert!(
            fetches.is_empty(),
            "a probe that could not be answered must not be read as 'absent' and \
             re-fetch content the repository may already hold: {fetches:?}",
        );
        assert!(blob_row(&f, CONFIG_BLOB).await.is_none());
    }

    // ---------- the counters account for every blob ---------------------

    /// **The `result_summary` acceptance.** All four per-blob states in one
    /// run, and `blobs_attempted` closes exactly as their sum — which is what
    /// lets an operator read a warm tree, a cold one, and a tree whose
    /// upstream has dropped its layers apart from each other without reading
    /// logs.
    #[tokio::test]
    async fn result_summary_blob_counters_partition_the_attempted_set() {
        let f = fixture(OciMembershipEdgesStubBehaviour::Edges(warm_refs(&[
            (ManifestBlobRole::Config, CONFIG_BLOB),
            (ManifestBlobRole::Layer, LAYER_BLOB),
            (ManifestBlobRole::Layer, SECOND_LAYER_BLOB),
            (ManifestBlobRole::Layer, THIRD_LAYER_BLOB),
        ])))
        .await;
        let body = image_manifest_body();
        let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);

        // already present: a row the repository already holds at its blob path.
        f.artifacts.insert(held_blob(f.repo.id, CONFIG_BLOB));
        // ingested: reachable upstream.
        seed_blobs(&f.proxy, &[LAYER_BLOB]);
        // not found: SECOND_LAYER_BLOB stays unseeded.
        // failed: a persistent 5xx for the third.
        f.proxy.fail_blob_with(
            &oci_digest_ref(&body_hash(THIRD_LAYER_BLOB)),
            DomainError::Invariant("upstream:upstream_5xx:mock 503".into()),
        );

        let summary = completed(
            f.handler
                .run(&params(f.repo.id, &digest), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["outcome"], "ingested");
        assert_eq!(summary["blobs_attempted"], 4);
        assert_eq!(summary["blobs_already_present"], 1);
        assert_eq!(summary["blobs_ingested"], 1);
        assert_eq!(summary["blobs_not_found"], 1);
        assert_eq!(summary["blobs_failed"], 1);
        for key in [
            "blobs_already_present",
            "blobs_ingested",
            "blobs_not_found",
            "blobs_failed",
        ] {
            assert!(summary[key].is_u64(), "{key} must be in result_summary");
        }
        assert_eq!(
            summary["blobs_attempted"].as_u64().expect("u64"),
            [
                "blobs_already_present",
                "blobs_ingested",
                "blobs_not_found",
                "blobs_failed"
            ]
            .iter()
            .map(|k| summary[k].as_u64().expect("u64"))
            .sum::<u64>(),
            "the four states must partition the attempted set, or a reader cannot tell \
             an unaccounted blob from a counting bug",
        );
        let fetches = f.proxy.blob_fetches();
        assert!(
            !fetches.contains(&oci_digest_ref(&body_hash(CONFIG_BLOB))),
            "the already-held blob must not have been fetched: {fetches:?}",
        );
    }

    // ---------- ungated -------------------------------------------------

    /// **The acceptance for the flag.** The warm is not gated on
    /// `prefetch_policy.enabled`, and the test states both halves because
    /// every OCI proxy runs with it OFF — a one-sided test would pass against
    /// a handler that happened to read the flag the other way round.
    ///
    /// The justification for being ungated is the ungated
    /// `enqueue_grandchildren` three lines up: both are finishing the ingest
    /// of a tree a client named, where the switch governs hort deciding by
    /// itself to fetch something nobody asked for.
    #[tokio::test]
    async fn the_blob_warm_fires_regardless_of_prefetch_policy_enabled() {
        let mut observed = Vec::new();
        for enabled in [false, true] {
            let f = fixture(OciMembershipEdgesStubBehaviour::Edges(
                config_and_one_layer(),
            ))
            .await;
            set_prefetch_enabled(&f, enabled);
            assert_eq!(
                f.repos
                    .find_by_id(f.repo.id)
                    .await
                    .expect("seeded")
                    .prefetch_policy
                    .enabled,
                enabled,
                "the test must pin the configuration it claims to pin",
            );
            let body = image_manifest_body();
            let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
            seed_blobs(&f.proxy, &[CONFIG_BLOB, LAYER_BLOB]);

            let summary = completed(
                f.handler
                    .run(&params(f.repo.id, &digest), make_context())
                    .await
                    .expect("Ok"),
            );
            assert!(
                blob_row(&f, LAYER_BLOB).await.is_some(),
                "prefetch_policy.enabled = {enabled}: the layer must be warmed either way",
            );
            observed.push((
                summary["blobs_attempted"].clone(),
                summary["blobs_ingested"].clone(),
                summary["blobs_failed"].clone(),
                f.proxy.blob_fetches(),
            ));
        }
        assert_eq!(
            observed[0], observed[1],
            "the flag must make no difference at all to the warm",
        );
        assert_eq!(observed[0].1, serde_json::json!(2));
    }

    // ---------- local doubles -------------------------------------------

    /// Synthesise a blob row already held in `repo_id` for `body` — at
    /// `body`'s own digest and the blob coords path the read path resolves,
    /// which is the state the warm must skip without an upstream request.
    fn held_blob(repo_id: Uuid, body: &[u8]) -> Artifact {
        Artifact {
            path: blob_path(body),
            sha256_checksum: body_hash(body),
            size_bytes: body.len() as i64,
            content_type: "application/octet-stream".into(),
            ..held_manifest(repo_id, &body_hash(body))
        }
    }

    /// Synthesise a manifest row already held in `repo_id` at `hash`, at the
    /// identity path the requested name gives it — [`params`]'s
    /// `requested_name`, because that is the path the local-presence
    /// short-circuit resolves. A row at any other path is another name's row.
    fn held_manifest(repo_id: Uuid, hash: &ContentHash) -> Artifact {
        let now = Utc::now();
        Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: "library/nginx".into(),
            name_as_published: "library/nginx".into(),
            version: None,
            path: oci_artifact_path(OciArtifactRole::Manifest, "library/nginx", hash),
            size_bytes: 0,
            sha256_checksum: hash.clone(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: IMAGE_MANIFEST_MEDIA_TYPE.into(),
            quarantine_status: QuarantineStatus::Quarantined,
            rejection_reason: None,
            quarantine_window_start: Some(Utc.timestamp_opt(0, 0).unwrap()),
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    // ---------- the coordinate stamp, observed ----------------------------
    //
    // A child job reaches ingest without passing a serving route, so nothing
    // before ingest asks whether the OCI handler serves the repository. What
    // ingest then answers for a repository the handler does not declare
    // depends on the coordinates' format: stamped from the repository, they
    // describe it, and admission refuses the handler (`which the oci handler
    // does not serve`); stamped with the OCI key, consistency refuses them
    // first (`coords declare oci`). The refusal is logged, not returned, so
    // the log line is the observation.

    /// A format no handler registers. OCI declares no alias today, so this
    /// stands in for the alias it may come to declare: the repository a
    /// child is ingested into is of a format other than the OCI key.
    const UNDECLARED_FORMAT: &str = "future-oci-alias";

    /// The admission refusal for the fixture's repository under
    /// [`UNDECLARED_FORMAT`].
    const ADMISSION_REFUSAL: &str =
        "repository mirror is future-oci-alias, which the oci handler does not serve";

    /// Re-seed the fixture's repository under [`UNDECLARED_FORMAT`].
    fn set_undeclared_format(f: &Fixture) {
        let mut repo = f.repo.clone();
        repo.format = RepositoryFormat::Other(UNDECLARED_FORMAT.into());
        f.repos.insert(repo);
    }

    /// Drive `body` on a current-thread runtime under a capturing
    /// subscriber; return its value and the `error` field of every event
    /// logged with `message`.
    fn errors_logged_as<R>(
        message: &str,
        body: impl std::future::Future<Output = R>,
    ) -> (R, Vec<String>) {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (value, events) = capture_audit_events(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(body)
        });
        let errors = events
            .iter()
            .filter(|event| event.message() == message)
            .map(|event| event.field("error").unwrap_or_default().to_owned())
            .collect();
        (value, errors)
    }

    /// A child manifest is submitted under the format of the repository the
    /// job names, never the OCI key.
    #[test]
    fn a_child_manifest_is_submitted_under_the_repositorys_format() {
        let ((summary, commits), errors) = errors_logged_as(
            "oci-index-child-ingest: ingest_verified failed; nothing minted, no membership edge",
            async {
                let f = fixture(OciMembershipEdgesStubBehaviour::Edges(Vec::new())).await;
                set_undeclared_format(&f);
                let body = image_manifest_body();
                let digest = seed_child(&f.proxy, &body, IMAGE_MANIFEST_MEDIA_TYPE, None);
                let summary = completed(
                    f.handler
                        .run(&params(f.repo.id, &digest), make_context())
                        .await
                        .expect("Ok"),
                );
                (summary, f.lifecycle.committed_transitions().len())
            },
        );

        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains(ADMISSION_REFUSAL), "{errors:?}");
        assert_eq!(
            (summary["outcome"].as_str(), commits),
            (Some("hard_failure"), 0)
        );
    }

    /// A warmed blob is submitted under the format of the repository the job
    /// names, never the OCI key. Observed on the already-present path, the
    /// one that reaches the blob warm without first committing the child
    /// manifest — which ingest would refuse for this repository the same
    /// way, before any blob was warmed.
    #[test]
    fn a_warmed_blob_is_submitted_under_the_repositorys_format() {
        let ((summary, commits), errors) = errors_logged_as(
            "oci-index-child-ingest: blob ingest failed; leaving this blob to the lazy pull path",
            async {
                let f = fixture(OciMembershipEdgesStubBehaviour::Edges(warm_refs(&[(
                    ManifestBlobRole::Config,
                    CONFIG_BLOB,
                )])))
                .await;
                set_undeclared_format(&f);
                let body = image_manifest_body();
                let child_hash = body_hash(&body);
                f.artifacts.insert(held_manifest(f.repo.id, &child_hash));
                f.storage.insert_content(child_hash.clone(), body);
                seed_blobs(&f.proxy, &[CONFIG_BLOB]);
                let summary = completed(
                    f.handler
                        .run(
                            &params(f.repo.id, &oci_digest_ref(&child_hash)),
                            make_context(),
                        )
                        .await
                        .expect("Ok"),
                );
                (summary, f.lifecycle.committed_transitions().len())
            },
        );

        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains(ADMISSION_REFUSAL), "{errors:?}");
        assert_eq!(
            (
                summary["outcome"].as_str(),
                summary["blobs_attempted"].as_u64(),
                summary["blobs_failed"].as_u64(),
                commits,
            ),
            (Some("already_present"), Some(1), Some(1), 0),
        );
    }
}
