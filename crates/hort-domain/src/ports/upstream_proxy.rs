//! Upstream proxy port.
//!
//! Streams blob/manifest content from a configured upstream registry
//! into the local CAS. Format-agnostic at the trait level — OCI is
//! the first consumer (multi-upstream pull-through), but any format
//! with proxy semantics shares the same shape.
//!
//! # Why a port
//!
//! The implementation lives in a dedicated adapter crate
//! (`hort-adapters-upstream-http`) so `reqwest` stays off the
//! `hort-http-oci` dependency edge. The trait is in `hort-domain` so
//! `AppContext` can hold it as `Arc<dyn UpstreamProxy>` without
//! pinning either side to a concrete impl.
//!
//! # Streaming
//!
//! [`UpstreamProxy::fetch_blob`] returns an async byte stream — OCI
//! blobs can be gigabytes, so the implementation MUST stream to the
//! local CAS rather than buffer. Manifest payloads are small (KB)
//! and returned as `Vec<u8>` for simplicity.
//!
//! See `docs/architecture/how-to/oci-pull-through.md` and
//! ADR 0006 (mandatory upstream verification).

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::Stream;

use crate::entities::repository::RepositoryFormat;
use crate::error::{DomainError, DomainResult};
use crate::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping;

use super::BoxFuture;

/// Async byte stream returned by [`UpstreamProxy::fetch_blob`].
///
/// Concrete adapters typically use a `reqwest::Response::bytes_stream`
/// wrapped to map errors. The lifetime is `'static` because the
/// stream may outlive the call (held by the consumer for the
/// duration of a multi-GB CAS write).
pub type BlobStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static>>;

/// Manifest fetch result: `(bytes, media_type)`.
///
/// `media_type` is the upstream-declared `Content-Type` (e.g.
/// `application/vnd.oci.image.manifest.v1+json`). Callers verify it
/// matches what they expect; the proxy itself does no validation
/// beyond returning what the upstream sent.
#[derive(Debug, Clone)]
pub struct ManifestFetch {
    pub bytes: Vec<u8>,
    pub media_type: String,
    /// Upstream-declared content digest header (`Docker-Content-Digest`),
    /// when present. The pull handler uses this to verify
    /// the manifest hash matches before populating the local CAS.
    pub declared_digest: Option<String>,
    /// Parsed `Last-Modified` response header (RFC 7231 §7.1.1.2),
    /// surfaced as an `Option<DateTime<Utc>>` so format crates stay
    /// adapter-free — the raw header lives in the HTTP adapter; the
    /// format crate sees only the parsed value. Absent / unparseable
    /// header → `None`.
    ///
    /// **Why on the manifest envelope too:** `Last-Modified` was
    /// originally surfaced only on the [`BlobFetch`] /
    /// [`ArtifactFetch`] envelopes (commit `51d03d56`). The OCI manifest
    /// path was left at `None`, which left a real operator-visible gap:
    /// under `trust_upstream_publish_time = true`,
    /// blobs would release on their upstream age while manifests stayed
    /// anchored on `ingested_at` — `docker pull` would 503 on the
    /// manifest while every layer/config blob is already released.
    /// Surfacing it here closes the gap symmetrically. Best-effort by
    /// the same contract as the other envelopes.
    pub last_modified: Option<DateTime<Utc>>,
}

/// Artifact fetch result: a streamed body plus optional response
/// metadata. Returned from [`UpstreamProxy::fetch_artifact`].
///
/// `last_modified` is the parsed `Last-Modified` response header
/// (RFC 7231 §7.1.1.2), surfaced as an `Option<DateTime<Utc>>` so
/// format crates stay adapter-free — the raw header lives in the
/// HTTP adapter; the format crate sees only the parsed value.
/// Absent / unparseable header → `None`. The publish-anchored
/// quarantine window (cargo `.crate` tarball) consumes this for
/// `VerifiedIngestRequest.upstream_published_at`.
pub struct ArtifactFetch {
    pub stream: BlobStream,
    pub last_modified: Option<DateTime<Utc>>,
}

/// Blob fetch result: a streamed body plus optional response
/// metadata. Returned from [`UpstreamProxy::fetch_blob`].
///
/// `declared_digest` is the upstream-declared `Docker-Content-Digest`
/// header (when present) — the pull handler cross-checks against
/// what it expected. `last_modified` is the parsed `Last-Modified`
/// response header (RFC 7231 §7.1.1.2). Absent / unparseable header
/// → `None`. The publish-anchored quarantine window (OCI config +
/// layer blobs) consumes this for
/// `VerifiedIngestRequest.upstream_published_at`.
///
/// `status` and `content_length` are the two response facts a consumer
/// cannot recover once the body starts streaming, and they are what makes
/// a broken transfer diagnosable: a read that stops short of a declared
/// length is a short body, and one that stops at no particular offset
/// after a constant interval is a transfer timeout. Only the adapter sees
/// them and only the reader knows how far it got, so the adapter carries
/// them forward rather than logging them where the failure is not yet
/// known. `content_length` is the literal `Content-Length` header — absent
/// for a chunked response, which is itself the useful fact that there was
/// no declared length to fall short of.
pub struct BlobFetch {
    pub stream: BlobStream,
    pub declared_digest: Option<String>,
    pub last_modified: Option<DateTime<Utc>>,
    /// The HTTP status the upstream answered the body with. Always a
    /// success status — a non-2xx is an `Err` and never reaches here — so
    /// this distinguishes a plain `200` from a `206` or any other 2xx an
    /// intermediary substituted.
    pub status: u16,
    /// The declared `Content-Length`, when the upstream sent one.
    pub content_length: Option<u64>,
}

/// A single OCI referrer descriptor (ADR 0027).
///
/// Returned by [`UpstreamProxy::fetch_referrers`] — one entry per
/// `manifests[]` descriptor in the upstream OCI image index served by
/// the Referrers API (`GET /v2/<name>/referrers/<digest>`), or the
/// single descriptor synthesised from the cosign `.sig` tag-scheme
/// fallback. The caller selects descriptors whose `artifact_type` (or
/// `media_type`) is the Sigstore bundle media type, then fetches the
/// referrer manifest + its bundle blob via
/// [`UpstreamProxy::fetch_manifest`] / [`UpstreamProxy::fetch_blob`].
///
/// No `ReferrersIndex` wrapper: the design deliberately returns
/// `Vec<ReferrerDescriptor>` directly — a single-`Vec` newtype carries
/// no behaviour and back-compat is not required pre-v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferrerDescriptor {
    /// The referrer manifest's content digest (`sha256:<hex>`), used as
    /// the `reference` argument to [`UpstreamProxy::fetch_manifest`].
    pub digest: String,
    /// The descriptor's `mediaType` (the manifest media type — e.g.
    /// `application/vnd.oci.image.manifest.v1+json`).
    pub media_type: String,
    /// The descriptor's `artifactType` when present — for a Sigstore
    /// bundle referrer this carries the bundle media type the caller
    /// filters on. `None` when the upstream omits it (some registries
    /// do, in which case the caller falls back to inspecting the
    /// fetched manifest).
    pub artifact_type: Option<String>,
}

/// The answer to "does the upstream have this?" — three states, because
/// two would be a lie.
///
/// Existence is the first question of a pull-through fetch: asking for a
/// checksum of something that may not be there answers a question nobody
/// asked, and for a virtual repository a member that lacks a coordinate is
/// the normal case rather than the exception. So the cheap question goes
/// first — but only if its answer cannot be wrong in the one direction that
/// matters.
///
/// **`Unknown` is why this is not a `bool`.** An upstream that refuses the
/// question (`401`, `403`), does not implement the method (`405`), is
/// failing (`5xx`), or never answered at all (timeout, transport failure)
/// has said *nothing* about whether the artifact exists. Folding any of
/// those into `Absent` would invent a miss for an artifact that is there —
/// and a consumer acting on it would deny content it holds a working path
/// to, which is strictly worse than the cost this enum exists to avoid.
/// There is no fourth state and no `Option`: a caller must say what it does
/// when the upstream did not answer, and the answer is always "fall back to
/// the path you would have taken without asking".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamExistence {
    /// The upstream answered for the resource itself (any `2xx`).
    Present,
    /// The upstream said, cleanly, that it does not have this. Only `404`
    /// and `410` earn this.
    Absent,
    /// The upstream did not answer the question. Every other status, every
    /// transport failure, every timeout, and every implementation that has
    /// not been taught to ask.
    Unknown,
}

impl UpstreamExistence {
    /// Map an HTTP response status onto the three states.
    ///
    /// | Status | State | Why |
    /// |---|---|---|
    /// | `2xx` | `Present` | the upstream answered for the resource |
    /// | `404`, `410` | `Absent` | the only two statuses that *are* "I do not have this" (RFC 9110 §15.5.5, §15.5.11) |
    /// | `1xx`, `3xx` | `Unknown` | an interim or a redirect is not an answer about the resource |
    /// | `401`, `403` | `Unknown` | the question was refused, not answered |
    /// | `405` | `Unknown` | the upstream does not implement the method — it has said nothing about the artifact |
    /// | `429`, every other `4xx` | `Unknown` | throttled or rejected, which is not an inventory statement |
    /// | `5xx` | `Unknown` | the upstream is failing; an artifact it cannot serve today may still be there |
    ///
    /// The match is **total over `u16` with no wildcard**, so the compiler
    /// — not a reviewer — guarantees every status has a stated answer, and
    /// the two `Absent` arms are single-valued so no range edit can widen
    /// them by accident. That direction is the whole point: a status this
    /// table has never seen becomes `Unknown`, never `Absent`.
    #[must_use]
    pub fn from_http_status(status: u16) -> Self {
        match status {
            // Interim responses, and anything below the HTTP range.
            0..=199 => Self::Unknown,
            200..=299 => Self::Present,
            // `3xx` points elsewhere rather than answering; `400` is a
            // malformed request; `401` / `403` refuse the question.
            300..=403 => Self::Unknown,
            404 => Self::Absent,
            // `405 Method Not Allowed` lands here: an upstream that will
            // not answer a HEAD has made no statement about the artifact.
            405..=409 => Self::Unknown,
            410 => Self::Absent,
            // Every remaining `4xx` (`429` included), every `5xx`, and
            // every out-of-range code.
            411..=u16::MAX => Self::Unknown,
        }
    }
}

/// Outbound port: fetch artifact content from an upstream registry.
///
/// Method signatures are deliberately format-agnostic. OCI blobs
/// reach upstream as `<base>/v2/<name>/blobs/<digest>`; manifests as
/// `<base>/v2/<name>/manifests/<reference>`. Adapter implementations
/// own URL composition + auth strategy resolution.
pub trait UpstreamProxy: Send + Sync {
    /// Stream a blob's bytes from `upstream_name@digest` on the
    /// upstream registry described by `mapping`. Returns a
    /// [`BlobFetch`] envelope: the byte stream, the upstream-declared
    /// `Docker-Content-Digest` (when present) so callers can cross-check
    /// before committing to local CAS, and the parsed `Last-Modified`
    /// response header (OCI config + layer
    /// blob `upstream_published_at` hint).
    fn fetch_blob(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        digest: String,
    ) -> BoxFuture<'_, DomainResult<BlobFetch>>;

    /// Fetch a manifest by reference (tag or digest) from
    /// `upstream_name` on the upstream registry.
    ///
    /// `accept` carries the media types the caller is willing to
    /// accept (RFC 7231 §5.3.2 — comma-joined into the upstream
    /// request's `Accept` header). Empty list → adapter falls back
    /// to its default of OCI manifest + Docker v2 manifest.
    ///
    /// Returns a [`ManifestFetchOutcome`] carrying a
    /// [`CachedBodyHandle`] (the body lives on disk; consumers run
    /// per-format projection via the `project_cached` helper in
    /// `hort-formats`) plus the response-header surface
    /// (`media_type`, `declared_digest`, `last_modified`). Method
    /// stays non-generic so the trait remains dyn-compatible.
    fn fetch_manifest(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        reference: String,
        accept: Vec<String>,
    ) -> BoxFuture<'_, DomainResult<ManifestFetchOutcome>>;

    /// Stream a generic artifact body — PyPI wheel/sdist, Cargo
    /// `.crate`, npm tarball. Format-agnostic; the format crate
    /// composes the path (ADR 0006).
    ///
    /// `path` accepts EITHER a mapping-relative path (composed onto
    /// `mapping.upstream_url`) OR an absolute URL — used as-is when it
    /// starts with `https://` or `http://`. The dual mode is required
    /// because PyPI publishes file URLs on a different host
    /// (`files.pythonhosted.org`) than the index (`pypi.org`) and
    /// Cargo splits index/download hosts via `<index>/config.json`.
    ///
    /// **SSRF defence (mandatory):** the adapter resolves an absolute
    /// URL's host and refuses to fetch when it resolves to loopback
    /// (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`,
    /// `fe80::/10`), or RFC 1918 private ranges. Refusal returns
    /// [`crate::error::DomainError::Validation`]. Format handlers
    /// validate their expected host patterns at the inbound-HTTP
    /// boundary; the adapter is defence-in-depth.
    ///
    /// No body cap — artifacts are large by design.
    ///
    /// Returns an [`ArtifactFetch`] envelope: the byte stream and the
    /// parsed `Last-Modified` response header (cargo `.crate`
    /// tarball `upstream_published_at` hint).
    fn fetch_artifact(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
    ) -> BoxFuture<'_, DomainResult<ArtifactFetch>>;

    /// Fetch a small upstream metadata payload.
    /// Used by every non-OCI format to retrieve the body that the
    /// format handler's `parse_upstream_checksum` decodes (npm
    /// packument, PyPI JSON, Cargo sparse-index NDJSON, Maven
    /// `.sha256` sidecar). See ADR 0006.
    ///
    /// `accept` mirrors [`fetch_manifest`](Self::fetch_manifest):
    /// empty → no `Accept` header (defer to upstream default);
    /// non-empty → comma-joined per RFC 7231 §5.3.2.
    ///
    /// Returns a [`MetadataFetchOutcome`] carrying a
    /// [`CachedBodyHandle`]; consumers run per-format projection via
    /// the `project_cached` helper in `hort-formats`. Method stays
    /// non-generic so the trait remains dyn-compatible (ADR 0026).
    fn fetch_metadata(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
        accept: Vec<String>,
    ) -> BoxFuture<'_, DomainResult<MetadataFetchOutcome>>;

    /// Fetch the OCI referrers of `digest` on `upstream_name`
    /// (ADR 0027).
    ///
    /// OCI Distribution Spec v1.1 §referrers-api:
    /// `GET /v2/<name>/referrers/<digest>` returns an OCI image index
    /// whose `manifests[]` are the referrer descriptors. The adapter
    /// falls back to the cosign tag scheme
    /// `GET /v2/<name>/manifests/sha256-<digest>.sig` (the `sha256:`
    /// separator replaced with `sha256-`) when the upstream returns
    /// 404 / unsupported for the Referrers API (e.g. Docker Hub legacy),
    /// synthesising a single descriptor from the `.sig` manifest. When
    /// neither the Referrers API nor the tag scheme yields a referrer,
    /// the result is `Ok(Vec::new())`.
    ///
    /// Returns the descriptors only; the caller fetches the chosen
    /// referrer manifests + bundle blobs via
    /// [`fetch_manifest`](Self::fetch_manifest) /
    /// [`fetch_blob`](Self::fetch_blob).
    ///
    /// **Default impl returns `Ok(Vec::new())`** — "no referrers", the
    /// safe default. Only the real `hort-adapters-upstream-http` adapter
    /// and seedable test mocks override it; every other mock inherits
    /// this default unchanged so the additive method needs no edit to
    /// existing impls.
    fn fetch_referrers(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        digest: String,
    ) -> BoxFuture<'_, DomainResult<Vec<ReferrerDescriptor>>> {
        let _ = (mapping, upstream_name, digest);
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Ask whether the upstream has `path` at all — the cheap question
    /// that precedes every expensive one.
    ///
    /// `path` is composed exactly as [`fetch_artifact`](Self::fetch_artifact)
    /// composes it (mapping-relative, or an absolute URL used as-is with
    /// the same mandatory SSRF check), so a `Present` answer is about the
    /// resource the body fetch would go on to pull and not a near neighbour
    /// of it.
    ///
    /// Consumers call this first and then act on
    /// [`UpstreamExistence`]'s three states:
    ///
    /// - `Absent` → answer the request as a miss, having spent one round
    ///   trip. For a virtual repository this is also what lets the walk
    ///   continue to the next member.
    /// - `Present` → proceed with the verified-pull sequence unchanged.
    ///   Existence is *not* verification: nothing here says anything about
    ///   a checksum, and ADR 0006's "verify before store" is untouched.
    /// - `Unknown` → proceed with the verified-pull sequence unchanged,
    ///   exactly as if this method had never been called. A consumer MUST
    ///   NOT treat `Unknown` as a miss.
    ///
    /// # Why this returns no `Result`
    ///
    /// A failure *is* an answer here — `Unknown` — and a second channel for
    /// it is a second chance to get it wrong: a `?` at a call site would
    /// turn an upstream that could not say into the caller's own error, and
    /// an `unwrap_or(Absent)` would invent the miss this enum exists to
    /// prevent. With one channel, "did not answer" has exactly one spelling
    /// and the mapping from a status to a state is decided in exactly one
    /// place. The detail behind an `Unknown` is logged by the adapter, which
    /// is the only layer that knows the URL and the status; the full pull
    /// then runs anyway and surfaces the real error with its own detail.
    ///
    /// **Default impl returns `Unknown`** — which is precisely "I was not
    /// taught to ask", and leaves every consumer on the path it took before
    /// this method existed. `Absent` would be a catastrophic default and
    /// `Present` a misleading one; only an implementation that actually
    /// asked an upstream may return either. Non-generic, so the trait stays
    /// dyn-compatible (ADR 0026).
    fn probe_artifact(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
    ) -> BoxFuture<'_, UpstreamExistence> {
        let _ = (mapping, path);
        Box::pin(async { UpstreamExistence::Unknown })
    }
}

// ---------------------------------------------------------------------------
// Streaming metadata projection (ADR 0026): types + projector trait
// ---------------------------------------------------------------------------

/// Handle to a cached upstream-body file. Returned by `fetch_metadata`
/// / `fetch_manifest` on either outcome; consumers open `path` (via the
/// `project_cached` helper in `hort-formats`) and stream-parse the body
/// without re-fetching upstream.
///
/// `key` is a format-local identifier (the cache layer keys on it
/// for TTL eviction). `path` is the
/// concrete filesystem path to the committed body. `byte_length` and
/// `fetched_at` are recorded for cache-freshness checks and observability.
#[derive(Debug, Clone)]
pub struct CachedBodyHandle {
    pub key: String,
    pub path: PathBuf,
    pub fetched_at: DateTime<Utc>,
    pub byte_length: u64,
    /// SHA-256 of the raw upstream body, computed while the fetch writes
    /// its tempfile. The mirror uses this to frame a streaming upload.
    pub body_digest: crate::types::ContentHash,
}

/// Outcome of [`UpstreamProxy::fetch_metadata`]. No projection — the
/// body lives on disk at `cache_handle.path`; consumers project from
/// it via `project_cached` in `hort-formats`. `last_modified` is the
/// parsed `Last-Modified` response header
/// (`upstream_published_at` hint for npm / PyPI / Cargo).
#[derive(Debug, Clone)]
pub struct MetadataFetchOutcome {
    pub cache_handle: Option<CachedBodyHandle>,
    pub bytes_read: u64,
    pub last_modified: Option<DateTime<Utc>>,
}

/// Outcome of [`UpstreamProxy::fetch_manifest`]. Mirrors the legacy
/// `ManifestFetch` envelope's header surface — `media_type`,
/// `declared_digest`, and `last_modified` are all consumed downstream
/// (OCI digest verification, content-type dispatch,
/// `trust_upstream_publish_time`). No projection — same shape pattern
/// as [`MetadataFetchOutcome`].
#[derive(Debug, Clone)]
pub struct ManifestFetchOutcome {
    pub cache_handle: Option<CachedBodyHandle>,
    pub bytes_read: u64,
    pub media_type: Option<String>,
    pub declared_digest: Option<String>,
    pub last_modified: Option<DateTime<Utc>>,
}

/// Format-supplied streaming projector. Sync `Read` because the
/// `project_cached` helper opens the cache file synchronously and the
/// projector runs under `tokio::task::spawn_blocking`. Per-format
/// impls declare DTOs that omit unwanted fields; serde's
/// `deserialize_ignored_any` consumes skipped JSON tokens without
/// allocating, bounding memory by the projected shape regardless of
/// upstream body size.
///
/// Name kept generic ("Metadata") even though OCI manifests use it —
/// the shape (typed streaming JSON projection from a `Read` source)
/// is identical, and inventing a separate `ManifestProjector` trait
/// for the same shape just doubles the surface.
pub trait MetadataProjector: Send + 'static {
    type Projection: Send + 'static;
    fn project<R: std::io::Read>(self, reader: R) -> DomainResult<Self::Projection>;
}

/// Compile-through projector: reads the cached body into a `Vec<u8>`.
/// Lives in `hort-domain` because every consumer needs it and it has
/// no I/O dependency (it just calls `Read::read_to_end` on whatever
/// reader the helper hands it).
#[derive(Debug, Clone, Copy, Default)]
pub struct IdentityProjector;

impl MetadataProjector for IdentityProjector {
    type Projection = Vec<u8>;
    fn project<R: std::io::Read>(self, mut reader: R) -> DomainResult<Self::Projection> {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| DomainError::Validation(format!("failed to read cached body: {e}")))?;
        Ok(buf)
    }
}

/// `std::io::Read` wrapper that tracks
/// cumulative bytes consumed. Used by per-format streaming projectors
/// to sample `bytes_consumed()` inside `Visitor::visit_map`'s
/// loop and trip `DomainError::Validation` when a single version-object
/// (npm `versions{}` value, PyPI `releases{}` value, etc.) exceeds the
/// configured per-value cap (default 2 MiB). See ADR 0026.
///
/// Pure Rust, no I/O: `CountingReader` consumes whatever reader the
/// `project_cached` helper hands it. Lives in `hort-domain` because
/// the trait + helpers do and the counter is purely structural — no
/// dependency direction is forced by its location.
///
/// The actual sampling happens inside the
/// per-format projectors for npm and PyPI. The Cargo (NDJSON)
/// and OCI-manifest projectors don't enforce the cap — Cargo
/// is line-bounded by the sparse-index shape, OCI manifests are
/// spec-bounded and never grow per-value-object large.
pub struct CountingReader<R> {
    inner: R,
    bytes_consumed: Arc<std::sync::atomic::AtomicU64>,
}

impl<R> CountingReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_consumed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// Cumulative bytes the wrapped reader has produced. Per-format
    /// projectors sample this before/after `next_value::<…>()` to
    /// measure a single map-entry's value-size.
    pub fn bytes_consumed(&self) -> u64 {
        self.bytes_consumed
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Shared handle to the byte counter — used by per-format
    /// projectors that consume the reader (handing ownership to
    /// `serde_json::Deserializer::from_reader`) but still need to
    /// sample the count from inside a `Visitor::visit_map` loop.
    pub fn counter(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.bytes_consumed)
    }
}

impl<R: std::io::Read> std::io::Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_consumed
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
}

// ---------------------------------------------------------------------------
// Per-format selector
// ---------------------------------------------------------------------------

/// One [`UpstreamProxy`] instance per served read-path format.
///
/// # Why per-format instances
///
/// The adapter takes its `format` metric label at construction time, so a
/// single shared instance attributes **every** format's upstream fetch to
/// one label. That is not merely cosmetic: `hort_upstream_insecure_total`
/// is a security signal, and an operator triaging "which upstream is
/// plaintext?" needs the emitting format to be the real one. This
/// registry is what lets each inbound crate reach the instance carrying
/// its own label. The OCI-family aliases (`Docker`, `Podman`, `Oras`,
/// `WasmOci`, `HelmOci`, …) are all served by the one OCI handler, so they
/// share the [`RepositoryFormat::Oci`] instance rather than getting keys
/// of their own: the key, and so the emitted `format` label, is the
/// *served protocol*.
///
/// # Who states which formats must be present
///
/// The registry holds whatever its builder supplies and carries no list of
/// formats of its own. Which formats need an instance is a fact about which
/// read paths are mounted over it, so the party that will look a format up
/// states it: every consumer of [`Self::for_format`] calls
/// [`Self::assert_wired`] with the same key while it is being built — an
/// inbound crate from its router constructor, a composition adapter from
/// its own constructor. A composition that mounts a read path without
/// wiring its instance therefore fails at boot, naming the format, rather
/// than on the first request through that path.
///
/// # No fallback, by construction
///
/// [`Self::for_format`] deliberately has **no** default arm — a fallback
/// instance is exactly the mis-attribution this type exists to remove.
#[derive(Clone)]
pub struct UpstreamProxyByFormat(
    std::collections::HashMap<RepositoryFormat, Arc<dyn UpstreamProxy>>,
);

impl UpstreamProxyByFormat {
    /// Build the registry from `(format, proxy)` pairs.
    ///
    /// Accepts any set, the empty one included: the registry cannot know
    /// which read paths will be mounted over it, so completeness is
    /// asserted by each of them through [`Self::assert_wired`], not here.
    pub fn new(
        entries: impl IntoIterator<Item = (RepositoryFormat, Arc<dyn UpstreamProxy>)>,
    ) -> Self {
        Self(entries.into_iter().collect())
    }

    /// Build a registry that maps each of `formats` to the SAME instance.
    ///
    /// Test-harness shape only (`build_mock_ctx` seeds one mock proxy and
    /// every format's handler tests read it back) — production composition
    /// uses [`Self::new`] with one per-format instance each carrying its
    /// own `format` metric label. The caller names the formats, exactly as
    /// production composition does.
    pub fn uniform(
        formats: impl IntoIterator<Item = RepositoryFormat>,
        proxy: &Arc<dyn UpstreamProxy>,
    ) -> Self {
        Self::new(
            formats
                .into_iter()
                .map(|format| (format, Arc::clone(proxy))),
        )
    }

    /// Assert that `format` has an instance — the build-time half of
    /// [`Self::for_format`].
    ///
    /// A consumer calls this with the key it will later pass to
    /// [`Self::for_format`], while it is being built and before it can
    /// serve a request, so an incomplete composition fails at boot.
    ///
    /// # Panics
    ///
    /// When `format` has no instance, with a message naming the format.
    pub fn assert_wired(&self, format: &RepositoryFormat) {
        assert!(
            self.0.contains_key(format),
            "read path for format {format} built with no upstream proxy wired for it; \
             the composition root must wire an instance for every format whose read \
             path it mounts"
        );
    }

    /// The proxy instance for `format`.
    ///
    /// # Panics
    ///
    /// Panics for a format that has no instance. Every consumer asserts
    /// its own key through [`Self::assert_wired`] while it is built, so
    /// this is unreachable short of a lookup from a read path that did
    /// not.
    pub fn for_format(&self, format: &RepositoryFormat) -> &Arc<dyn UpstreamProxy> {
        self.0.get(format).unwrap_or_else(|| {
            panic!(
                "no upstream proxy wired for format {format}; a read path that looks \
                 a format up asserts its instance while it is built \
                 (UpstreamProxyByFormat::assert_wired), so this lookup comes from one \
                 that did not"
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::repository_upstream_mapping_repository::UpstreamAuth;
    use chrono::Utc;
    use uuid::Uuid;

    /// Compile-time assertion that the port is dyn-compatible —
    /// held as `Arc<dyn UpstreamProxy>` on `AppContext`.
    #[test]
    fn port_is_dyn_compatible() {
        let _ = size_of::<&dyn UpstreamProxy>();
    }

    fn dummy_mapping() -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path_prefix: "docker".into(),
            upstream_url: "https://registry.example".into(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: crate::entities::managed_by::ManagedBy::Local,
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

    /// An impl that only relies on the default `fetch_referrers` impl —
    /// all other methods are unimplemented (never called by the test).
    struct DefaultReferrersProxy;

    impl UpstreamProxy for DefaultReferrersProxy {
        fn fetch_blob(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _digest: String,
        ) -> BoxFuture<'_, DomainResult<BlobFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_manifest(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _reference: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<ManifestFetchOutcome>> {
            unreachable!("not exercised")
        }
        fn fetch_artifact(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
        ) -> BoxFuture<'_, DomainResult<ArtifactFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_metadata(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<MetadataFetchOutcome>> {
            unreachable!("not exercised")
        }
        // deliberately does NOT override fetch_referrers — inherits the default.
    }

    /// An impl that overrides `fetch_referrers` with a seeded value.
    struct OverridingReferrersProxy(Vec<ReferrerDescriptor>);

    impl UpstreamProxy for OverridingReferrersProxy {
        fn fetch_blob(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _digest: String,
        ) -> BoxFuture<'_, DomainResult<BlobFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_manifest(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _reference: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<ManifestFetchOutcome>> {
            unreachable!("not exercised")
        }
        fn fetch_artifact(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
        ) -> BoxFuture<'_, DomainResult<ArtifactFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_metadata(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<MetadataFetchOutcome>> {
            unreachable!("not exercised")
        }
        fn fetch_referrers(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _digest: String,
        ) -> BoxFuture<'_, DomainResult<Vec<ReferrerDescriptor>>> {
            let seeded = self.0.clone();
            Box::pin(async move { Ok(seeded) })
        }
    }

    /// An impl that overrides `probe_artifact` with a seeded verdict, so
    /// the override is proved to be dispatched rather than merely declared.
    struct ProbingProxy(UpstreamExistence);

    impl UpstreamProxy for ProbingProxy {
        fn fetch_blob(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _digest: String,
        ) -> BoxFuture<'_, DomainResult<BlobFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_manifest(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _reference: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<ManifestFetchOutcome>> {
            unreachable!("not exercised")
        }
        fn fetch_artifact(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
        ) -> BoxFuture<'_, DomainResult<ArtifactFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_metadata(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<MetadataFetchOutcome>> {
            unreachable!("not exercised")
        }
        fn probe_artifact(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
        ) -> BoxFuture<'_, UpstreamExistence> {
            let seeded = self.0;
            Box::pin(async move { seeded })
        }
    }

    /// The default `fetch_referrers` impl returns an empty vec — the
    /// "no referrers" safe default — under dyn dispatch.
    #[tokio::test]
    async fn fetch_referrers_default_returns_empty_under_dyn_dispatch() {
        let proxy: &dyn UpstreamProxy = &DefaultReferrersProxy;
        let out = proxy
            .fetch_referrers(dummy_mapping(), "library/nginx".into(), "sha256:abc".into())
            .await
            .expect("default fetch_referrers");
        assert!(out.is_empty());
    }

    /// An overriding impl returns the seeded descriptors under dyn
    /// dispatch — proving the method is a real override point.
    #[tokio::test]
    async fn fetch_referrers_override_returns_seeded_descriptors_under_dyn_dispatch() {
        let seeded = vec![ReferrerDescriptor {
            digest: "sha256:sig".into(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some("application/vnd.dev.sigstore.bundle.v0.3+json".into()),
        }];
        let proxy: &dyn UpstreamProxy = &OverridingReferrersProxy(seeded.clone());
        let out = proxy
            .fetch_referrers(dummy_mapping(), "library/nginx".into(), "sha256:abc".into())
            .await
            .expect("override fetch_referrers");
        assert_eq!(out, seeded);
    }

    // -- UpstreamExistence ---------------------------------------------

    /// The two statuses that mean "I do not have this", and nothing else
    /// does. `410 Gone` is included because it is the upstream stating the
    /// resource is deliberately no longer there — the same inventory fact
    /// a `404` states (RFC 9110 §15.5.11).
    #[test]
    fn only_404_and_410_map_to_absent() {
        assert_eq!(
            UpstreamExistence::from_http_status(404),
            UpstreamExistence::Absent
        );
        assert_eq!(
            UpstreamExistence::from_http_status(410),
            UpstreamExistence::Absent
        );
        // The neighbours of both, so an off-by-one range edit is caught.
        for near in [403_u16, 405, 409, 411] {
            assert_ne!(
                UpstreamExistence::from_http_status(near),
                UpstreamExistence::Absent,
                "{near} must not be Absent — only 404 and 410 are an inventory statement"
            );
        }
    }

    /// **The regression this unit could introduce, pinned by name.**
    ///
    /// A `405 Method Not Allowed` is an upstream that will not answer the
    /// question — many Maven mirrors and CDNs refuse HEAD outright. Reading
    /// it as `Absent` would invent a miss for an artifact that is there,
    /// which is worse than the four-round-trip cost this check removes:
    /// hort would deny content it holds a working path to, and a virtual
    /// repository would walk past the member that actually has it.
    #[test]
    fn http_405_is_unknown_not_absent() {
        assert_eq!(
            UpstreamExistence::from_http_status(405),
            UpstreamExistence::Unknown,
            "405 Method Not Allowed says nothing about the artifact"
        );
    }

    /// Every other class, stated: an upstream that refuses, throttles,
    /// redirects or is failing has said nothing, and a `2xx` is the only
    /// thing that says "present".
    #[test]
    fn status_classes_map_to_their_stated_states() {
        for present in [200_u16, 201, 204, 206, 299] {
            assert_eq!(
                UpstreamExistence::from_http_status(present),
                UpstreamExistence::Present,
                "{present} answered for the resource"
            );
        }
        for unknown in [
            0_u16,
            100,
            199, // interim / below the range
            301,
            302,
            307,
            399, // a redirect is not an answer
            400,
            401,
            403, // refused, not answered
            429,
            451,
            499, // throttled / rejected
            500,
            502,
            503,
            504,
            599, // failing
            600,
            u16::MAX, // out of range entirely
        ] {
            assert_eq!(
                UpstreamExistence::from_http_status(unknown),
                UpstreamExistence::Unknown,
                "{unknown} must be Unknown — anything but a clean 404/410 is not a miss"
            );
        }
    }

    /// The enum is a plain `Copy` value object: a consumer matches it in
    /// one place and may hand it on without cloning. Also pins `Debug`,
    /// which every failure message above renders through.
    #[test]
    fn existence_is_a_copyable_debuggable_value() {
        let present = UpstreamExistence::Present;
        let copied = present;
        assert_eq!(present, copied);
        // Spelled through `Clone` explicitly: the derive is part of the
        // public shape (a consumer may hold the verdict in a cloneable
        // struct), and `.clone()` on a `Copy` value reads as an accident.
        // `clone_on_copy` is about an accidental clone; cloning a `Copy`
        // value is this statement's entire assertion, so the lint does not
        // apply to it.
        #[allow(clippy::clone_on_copy)]
        let cloned: UpstreamExistence = Clone::clone(&present);
        assert_eq!(cloned, UpstreamExistence::Present);
        assert_eq!(format!("{:?}", UpstreamExistence::Absent), "Absent");
        assert_eq!(format!("{:?}", UpstreamExistence::Unknown), "Unknown");
        assert_ne!(UpstreamExistence::Absent, UpstreamExistence::Unknown);
    }

    /// The default `probe_artifact` impl returns `Unknown` under dyn
    /// dispatch — "I was not taught to ask", which leaves a consumer on
    /// the path it took before the method existed. An implementation that
    /// never asked an upstream must never be able to say `Absent`.
    #[tokio::test]
    async fn probe_artifact_default_is_unknown_under_dyn_dispatch() {
        let proxy: &dyn UpstreamProxy = &DefaultReferrersProxy;
        let out = proxy
            .probe_artifact(dummy_mapping(), "com/example/foo/1.0/foo-1.0.jar".into())
            .await;
        assert_eq!(out, UpstreamExistence::Unknown);
    }

    /// …and it is a real override point: an impl that answers `Absent`
    /// is dispatched to through `&dyn UpstreamProxy`, which is how the
    /// production adapter's answer reaches a format crate.
    #[tokio::test]
    async fn probe_artifact_override_is_dispatched_under_dyn_dispatch() {
        let proxy: &dyn UpstreamProxy = &ProbingProxy(UpstreamExistence::Absent);
        let out = proxy
            .probe_artifact(dummy_mapping(), "com/example/foo/1.0/foo-1.0.jar".into())
            .await;
        assert_eq!(out, UpstreamExistence::Absent);
    }

    // -- UpstreamProxyByFormat -----------------------------------------

    /// A distinct instance per format so `for_format` can be proved to
    /// hand back the RIGHT one, not merely *an* one. The tag is what the
    /// production type carries as its `format` metric label.
    #[derive(Debug)]
    struct TaggedProxy(String);

    impl UpstreamProxy for TaggedProxy {
        fn fetch_blob(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _digest: String,
        ) -> BoxFuture<'_, DomainResult<BlobFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_manifest(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _upstream_name: String,
            _reference: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<ManifestFetchOutcome>> {
            unreachable!("not exercised")
        }
        fn fetch_artifact(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
        ) -> BoxFuture<'_, DomainResult<ArtifactFetch>> {
            unreachable!("not exercised")
        }
        fn fetch_metadata(
            &self,
            _mapping: RepositoryUpstreamMapping,
            _path: String,
            _accept: Vec<String>,
        ) -> BoxFuture<'_, DomainResult<MetadataFetchOutcome>> {
            unreachable!("not exercised")
        }
    }

    /// The formats the registry tests wire. Deliberately not the five
    /// production serves — `Helm` is in it and `Pypi` is not — because the
    /// type holds no notion of which formats are served: it accepts any
    /// set, and each consumer asserts its own key.
    const WIRED: [RepositoryFormat; 3] = [
        RepositoryFormat::Npm,
        RepositoryFormat::Cargo,
        RepositoryFormat::Helm,
    ];

    /// A format [`WIRED`] does not contain.
    const UNWIRED: RepositoryFormat = RepositoryFormat::Pypi;

    /// The registry plus the typed handles it was built from, so a test
    /// can assert identity (`Arc::ptr_eq`) rather than "some instance".
    fn tagged_registry() -> (
        UpstreamProxyByFormat,
        Vec<(RepositoryFormat, Arc<TaggedProxy>)>,
    ) {
        let handles: Vec<(RepositoryFormat, Arc<TaggedProxy>)> = WIRED
            .into_iter()
            .map(|format| {
                let tag = Arc::new(TaggedProxy(format.to_string()));
                (format, tag)
            })
            .collect();
        let registry =
            UpstreamProxyByFormat::new(handles.iter().map(|(format, proxy)| {
                (format.clone(), Arc::clone(proxy) as Arc<dyn UpstreamProxy>)
            }));
        (registry, handles)
    }

    /// Every wired format resolves to ITS OWN instance — the defect this
    /// type closes was one instance answering for all of them.
    #[test]
    fn for_format_returns_the_instance_registered_for_that_format() {
        let (registry, handles) = tagged_registry();
        for (format, handle) in handles {
            assert_eq!(handle.0, format.to_string(), "handle tag sanity");
            let expected: Arc<dyn UpstreamProxy> = handle.clone();
            assert!(
                Arc::ptr_eq(registry.for_format(&format), &expected),
                "for_format({format}) handed back the wrong instance"
            );
        }
    }

    /// `uniform` is the test-harness shape: one instance answering for
    /// every format the caller names.
    #[test]
    fn uniform_maps_every_named_format_to_the_same_instance() {
        let shared: Arc<dyn UpstreamProxy> = Arc::new(TaggedProxy("shared".to_string()));
        let registry = UpstreamProxyByFormat::uniform(WIRED, &shared);
        for format in WIRED {
            registry.assert_wired(&format);
            assert!(
                Arc::ptr_eq(registry.for_format(&format), &shared),
                "uniform() must hand the same instance back for {format}"
            );
        }
    }

    /// …and only those: `uniform` carries no list of its own to widen the
    /// set behind the caller's back.
    #[test]
    #[should_panic(expected = "no upstream proxy wired for format pypi")]
    fn uniform_wires_only_the_formats_it_is_given() {
        let shared: Arc<dyn UpstreamProxy> = Arc::new(TaggedProxy("shared".to_string()));
        let registry = UpstreamProxyByFormat::uniform(WIRED, &shared);
        let _ = registry.for_format(&UNWIRED);
    }

    /// `new` accepts any set, the empty one included. Completeness is not
    /// its statement to make: it cannot know which read paths a
    /// composition will mount over it.
    #[test]
    fn new_accepts_any_set_including_the_empty_one() {
        let empty = UpstreamProxyByFormat::new(std::iter::empty());
        assert!(empty.0.is_empty());
        let (registry, _handles) = tagged_registry();
        assert_eq!(registry.0.len(), WIRED.len());
    }

    /// The build-time assertion passes for every wired format.
    #[test]
    fn assert_wired_accepts_every_wired_format() {
        let (registry, _handles) = tagged_registry();
        for format in WIRED {
            registry.assert_wired(&format);
        }
    }

    /// A read path built over a registry that lacks its format fails while
    /// it is built, and the message names the format — the composition
    /// error an operator has to fix, reported before any request arrives.
    #[test]
    #[should_panic(expected = "read path for format pypi built with no upstream proxy wired")]
    fn assert_wired_refuses_an_unwired_format_and_names_it() {
        let (registry, _handles) = tagged_registry();
        registry.assert_wired(&UNWIRED);
    }

    /// A format with no instance has no fallback — the silent "everything
    /// is oci" attribution is gone for good.
    #[test]
    #[should_panic(expected = "no upstream proxy wired for format pypi")]
    fn for_format_has_no_fallback_for_an_unwired_format() {
        let (registry, _handles) = tagged_registry();
        let _ = registry.for_format(&UNWIRED);
    }

    /// The registry is `Clone` (composition hands it to `AppContext` and
    /// to the upstream-metadata adapter), and the clone shares the same
    /// per-format instances rather than rebuilding them.
    #[test]
    fn clone_shares_the_same_per_format_instances() {
        let (registry, _handles) = tagged_registry();
        let cloned = registry.clone();
        for format in WIRED {
            assert!(Arc::ptr_eq(
                registry.for_format(&format),
                cloned.for_format(&format),
            ));
        }
    }
}
