//! Application-layer adapter for the
//! [`UpstreamIndexCacheInvalidator`](hort_domain::ports::upstream_index_cache_invalidator::UpstreamIndexCacheInvalidator)
//! domain port.
//!
//! See the port contract:
//! `crates/hort-domain/src/ports/upstream_index_cache_invalidator.rs`.
//!
//! # Why this lives in `hort-app` (not `hort-adapters-postgres`)
//!
//! `hort-adapters-postgres` has zero
//! `EphemeralStore` consumers and the implementation here is
//! application-layer orchestration over domain ports (DB-reads via
//! `RepositoryRepository` + `RepositoryUpstreamMappingRepository`,
//! cache writes via `EphemeralStore`). [`PatCache`](crate::use_cases::pat_cache::PatCache)
//! is the production precedent for a domain-port-composed invalidator
//! in `hort-app`.
//!
//! # Where the keys come from
//!
//! This adapter derives no key. The row an inbound crate writes is named
//! by [`FormatHandler::upstream_index_projection_key`]; the writer and
//! this evictor both ask the handler registered for the repository's
//! format, so they cannot disagree about which row holds a package's
//! cached index. The handlers (`hort-formats`) are handed in rather than
//! reached, because `hort-app` cannot depend on a format crate. What each
//! key addresses and what it deliberately leaves alone is on that member.
//!
//! A repository format that resolves no handler yields no keys. That
//! covers the formats with no upstream-index cache (OCI/Docker, Maven,
//! Helm, RPM, Debian, …) and `bower` / `conda`, which no handler claims.
//! The latter is unreachable in practice: this is entered only after an
//! `ArtifactRejected` on an existing artifact, and ingest admits a write
//! only through a handler that declares the repository's format, so a
//! repository whose format no handler declares holds no artifact to
//! reject. A format that gains an upstream-index cache overrides the
//! member and joins with no edit here.
//!
//! # Best-effort, not load-bearing
//!
//! Invalidation failure must NOT roll back the caller's
//! event-store append. The `NonServableStatusFilter` on the
//! next index-build is the load-bearing close on the index-build path;
//! this adapter is defense-in-depth cache hygiene that shortens the
//! freshness-of-revocation-signal window from `TTL` to "immediate OR
//! next index build, whichever fires first".

use std::collections::HashMap;
use std::sync::Arc;

use uuid::Uuid;

use hort_domain::error::DomainResult;
use hort_domain::ports::ephemeral_store::EphemeralStore;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMappingRepository;
use hort_domain::ports::upstream_index_cache_invalidator::UpstreamIndexCacheInvalidator;
use hort_domain::ports::BoxFuture;

/// Application-layer adapter for the
/// [`UpstreamIndexCacheInvalidator`] domain port. See module-level
/// docs for where the keys come from and the best-effort contract.
pub struct AppUpstreamIndexCacheInvalidator {
    repositories: Arc<dyn RepositoryRepository>,
    upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
    /// The **evictable** ephemeral store (`ctx.ephemeral_evictable`).
    /// All three target keyspaces (`npm_packument_proj:`, `pypi_simple_proj:`,
    /// `cargo_index_proj:`) are classified `Evictable` in
    /// [`KEYSPACE_REGISTRY`](crate::ephemeral_keyspace::KEYSPACE_REGISTRY);
    /// the durable store does not hold these keys.
    ephemeral_evictable: Arc<dyn EphemeralStore>,
    /// The handler registry, keyed by `RepositoryFormat::to_string()` — the
    /// lookup every composition root makes, so an alias format (yarn,
    /// pnpm, poetry) resolves the handler it is served by.
    format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
}

impl AppUpstreamIndexCacheInvalidator {
    pub fn new(
        repositories: Arc<dyn RepositoryRepository>,
        upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
        ephemeral_evictable: Arc<dyn EphemeralStore>,
        format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
    ) -> Self {
        Self {
            repositories,
            upstream_mappings,
            ephemeral_evictable,
            format_handlers,
        }
    }
}

impl UpstreamIndexCacheInvalidator for AppUpstreamIndexCacheInvalidator {
    fn invalidate_for_package(
        &self,
        repository_id: Uuid,
        package_raw_name: &str,
    ) -> BoxFuture<'_, DomainResult<u32>> {
        let package = package_raw_name.to_owned();
        Box::pin(async move {
            let repo = self.repositories.find_by_id(repository_id).await?;
            let mappings = self
                .upstream_mappings
                .list_for_repository(repository_id)
                .await?;
            if mappings.is_empty() {
                return Ok(0);
            }

            // The repository's own handler names the keys. No handler, or
            // a handler with no upstream-index cache, yields none and the
            // call is a no-op.
            let Some(handler) = self.format_handlers.get(&repo.format.to_string()) else {
                return Ok(0);
            };
            let keys: Vec<String> = mappings
                .iter()
                .filter_map(|m| handler.upstream_index_projection_key(m.id, &package))
                .collect();
            if keys.is_empty() {
                return Ok(0);
            }

            let mut evicted: u32 = 0;
            for key in &keys {
                self.ephemeral_evictable.delete(key).await?;
                evicted += 1;
            }
            Ok(evicted)
        })
    }
}

// ---------------------------------------------------------------------------
// Post-commit hook helper — extracted because the three emitter sites
// (CurationUseCase::block_one, QuarantineUseCase::record_scan_result
// Reject branch, ApplyConfigUseCase::commit_retroactive_block) cross
// the 3-blocks duplication threshold (CLAUDE.md).
// ---------------------------------------------------------------------------

/// Best-effort post-commit cache-invalidation hook. Called by each
/// `ArtifactRejected` emitter **after** its `commit_*` returns
/// `Ok(_)`. Logs `tracing::debug!` on success (defense-in-depth, not
/// security-relevant) and `tracing::warn!` on failure.
/// Returns `()` — the caller never propagates this error (the event-
/// store append already committed).
pub(crate) async fn invalidate_after_reject(
    invalidator: &Arc<dyn UpstreamIndexCacheInvalidator>,
    artifact_id: Uuid,
    repository_id: Uuid,
    package_name: &str,
) {
    match invalidator
        .invalidate_for_package(repository_id, package_name)
        .await
    {
        Ok(keys_evicted) => {
            tracing::debug!(
                artifact_id = %artifact_id,
                repository_id = %repository_id,
                package = %package_name,
                keys_evicted,
                "upstream index cache invalidated post-ArtifactRejected"
            );
        }
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact_id,
                repository_id = %repository_id,
                package = %package_name,
                error = %e,
                "upstream index cache invalidation failed post-ArtifactRejected; falling back to TTL freshness"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use bytes::Bytes;
    use chrono::Utc;

    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::repository::{Repository, RepositoryFormat};
    use hort_domain::error::{DomainError, DomainResult};
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };

    use super::*;
    use crate::use_cases::test_support::{
        sample_repository, shipped_aliases, shipped_keys_speaking, MockRepositoryRepository,
        MockRepositoryUpstreamMappingRepository, StubFormatHandler,
    };

    // -----------------------------------------------------------------
    // Tiny in-memory EphemeralStore — minimal surface the invalidator
    // needs (`get` + `put` + `delete`). The other trait methods are
    // not exercised by the tests; we panic on call to surface any
    // accidental use clearly.
    // -----------------------------------------------------------------

    struct TestEphemeralStore {
        entries: Mutex<std::collections::HashMap<String, Bytes>>,
        fail_next_delete: Mutex<Option<DomainError>>,
        delete_calls: Mutex<u32>,
    }

    impl TestEphemeralStore {
        fn new() -> Self {
            Self {
                entries: Mutex::new(std::collections::HashMap::new()),
                fail_next_delete: Mutex::new(None),
                delete_calls: Mutex::new(0),
            }
        }

        fn seed(&self, key: &str, value: &[u8]) {
            self.entries
                .lock()
                .unwrap()
                .insert(key.to_owned(), Bytes::copy_from_slice(value));
        }

        fn has(&self, key: &str) -> bool {
            self.entries.lock().unwrap().contains_key(key)
        }

        fn fail_next(&self, e: DomainError) {
            *self.fail_next_delete.lock().unwrap() = Some(e);
        }

        fn delete_call_count(&self) -> u32 {
            *self.delete_calls.lock().unwrap()
        }
    }

    impl EphemeralStore for TestEphemeralStore {
        fn get(&self, key: &str) -> BoxFuture<'_, DomainResult<Option<Bytes>>> {
            let v = self.entries.lock().unwrap().get(key).cloned();
            Box::pin(async move { Ok(v) })
        }

        fn put(&self, key: &str, value: Bytes, _ttl: Duration) -> BoxFuture<'_, DomainResult<()>> {
            self.entries.lock().unwrap().insert(key.to_owned(), value);
            Box::pin(async { Ok(()) })
        }

        fn put_if_absent(
            &self,
            _key: &str,
            _value: Bytes,
            _ttl: Duration,
        ) -> BoxFuture<'_, DomainResult<bool>> {
            unimplemented!("TestEphemeralStore::put_if_absent not exercised by this invalidator")
        }

        fn compare_and_swap(
            &self,
            _key: &str,
            _expected_version: u64,
            _new_value: Bytes,
            _ttl: Duration,
        ) -> BoxFuture<'_, DomainResult<Option<u64>>> {
            unimplemented!("TestEphemeralStore::compare_and_swap not exercised by this invalidator")
        }

        fn delete(&self, key: &str) -> BoxFuture<'_, DomainResult<()>> {
            *self.delete_calls.lock().unwrap() += 1;
            if let Some(e) = self.fail_next_delete.lock().unwrap().take() {
                return Box::pin(async move { Err(e) });
            }
            self.entries.lock().unwrap().remove(key);
            Box::pin(async { Ok(()) })
        }

        fn extend_ttl(&self, _key: &str, _ttl: Duration) -> BoxFuture<'_, DomainResult<()>> {
            unimplemented!("TestEphemeralStore::extend_ttl not exercised by this invalidator")
        }

        // `try_increment_counter` has a default impl on the trait —
        // we deliberately do NOT override it: this invalidator never
        // touches a counter keyspace.
    }

    // -----------------------------------------------------------------
    // Fixtures
    // -----------------------------------------------------------------

    fn make_repo(format: RepositoryFormat) -> Repository {
        let mut r = sample_repository();
        r.format = format;
        r
    }

    fn make_mapping(repo_id: Uuid) -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: String::new(),
            upstream_url: "https://upstream.example/".into(),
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

    /// A registry the way `hort-formats` builds one: each shipped
    /// protocol's stub under its own key and under every alias key its
    /// handler declares, as the same `Arc`. `keyed` protocols keep an
    /// upstream-index cache whose rows are `{prefix}:{mapping_id}:{raw_name}`;
    /// `unkeyed` ones keep none.
    fn handlers(
        keyed: &[(&'static str, &'static str)],
        unkeyed: &[&'static str],
    ) -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut registry: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        let protocols = keyed
            .iter()
            .map(|(protocol, prefix)| {
                let stub = StubFormatHandler::shipped(protocol).with_projection_key_prefix(prefix);
                (*protocol, Arc::new(stub) as Arc<dyn FormatHandler>)
            })
            .chain(unkeyed.iter().map(|protocol| {
                let stub = StubFormatHandler::shipped(protocol);
                (*protocol, Arc::new(stub) as Arc<dyn FormatHandler>)
            }));
        for (protocol, handler) in protocols {
            for key in shipped_keys_speaking(protocol) {
                registry.insert(key, Arc::clone(&handler));
            }
        }
        registry
    }

    fn npm_handlers() -> HashMap<String, Arc<dyn FormatHandler>> {
        handlers(&[("npm", "npm_packument_proj")], &[])
    }

    fn build_invalidator(
        repo: Repository,
        mappings: Vec<RepositoryUpstreamMapping>,
        eph: Arc<TestEphemeralStore>,
        format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
    ) -> AppUpstreamIndexCacheInvalidator {
        let repos = MockRepositoryRepository::new();
        repos.insert(repo);
        let upstreams = MockRepositoryUpstreamMappingRepository::new();
        for m in mappings {
            // Use `upsert` so insertion mirrors the production
            // adapter's semantics (path_prefix == "" is the catch-all;
            // multiple non-empty prefixes coexist).
            futures::executor::block_on(upstreams.upsert(m)).expect("mock upsert never errors");
        }
        AppUpstreamIndexCacheInvalidator::new(
            Arc::new(repos),
            Arc::new(upstreams),
            eph,
            format_handlers,
        )
    }

    // -----------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------

    /// Two mappings, same package. Both cache rows evicted in one call,
    /// each under its own mapping id. Unrelated-package row survives.
    #[tokio::test]
    async fn invalidates_the_handlers_key_for_every_mapping() {
        let repo = make_repo(RepositoryFormat::Npm);
        let m1 = make_mapping(repo.id);
        let mut m2 = make_mapping(repo.id);
        m2.path_prefix = "@scope/".into();
        let eph = Arc::new(TestEphemeralStore::new());
        eph.seed(&format!("npm_packument_proj:{}:lodash", m1.id), b"{}");
        eph.seed(&format!("npm_packument_proj:{}:lodash", m2.id), b"{}");
        eph.seed(&format!("npm_packument_proj:{}:react", m1.id), b"{}");
        let inv = build_invalidator(
            repo.clone(),
            vec![m1.clone(), m2.clone()],
            eph.clone(),
            npm_handlers(),
        );

        let evicted = inv
            .invalidate_for_package(repo.id, "lodash")
            .await
            .expect("invalidate must succeed");

        assert_eq!(evicted, 2, "exactly two cache rows must be evicted");
        assert!(!eph.has(&format!("npm_packument_proj:{}:lodash", m1.id)));
        assert!(!eph.has(&format!("npm_packument_proj:{}:lodash", m2.id)));
        assert!(
            eph.has(&format!("npm_packument_proj:{}:react", m1.id)),
            "unrelated package must survive"
        );
    }

    /// The invalidator hands the member the name exactly as it received
    /// it. Normalising is the member's job: a second normaliser here is
    /// the copy that can drift from the writer's.
    #[tokio::test]
    async fn hands_the_member_the_raw_name_unchanged() {
        let repo = make_repo(RepositoryFormat::Pypi);
        let m = make_mapping(repo.id);
        let eph = Arc::new(TestEphemeralStore::new());
        eph.seed(&format!("pypi_simple_proj:{}:Some.Package", m.id), b"{}");
        eph.seed(&format!("pypi_simple_proj:{}:some-package", m.id), b"{}");
        let inv = build_invalidator(
            repo.clone(),
            vec![m.clone()],
            eph.clone(),
            handlers(&[("pypi", "pypi_simple_proj")], &[]),
        );

        let evicted = inv
            .invalidate_for_package(repo.id, "Some.Package")
            .await
            .expect("invalidate must succeed");

        assert_eq!(evicted, 1);
        assert!(!eph.has(&format!("pypi_simple_proj:{}:Some.Package", m.id)));
        assert!(
            eph.has(&format!("pypi_simple_proj:{}:some-package", m.id)),
            "the invalidator must not rewrite the name before asking the member"
        );
    }

    /// The evictor deletes what the member returns and nothing else: a
    /// per-mapping sibling row in the same family (cargo's
    /// `cargo_index_config:`) is not the member's key and survives.
    #[tokio::test]
    async fn evicts_only_the_member_s_key_never_a_per_mapping_sibling() {
        let repo = make_repo(RepositoryFormat::Cargo);
        let m = make_mapping(repo.id);
        let eph = Arc::new(TestEphemeralStore::new());
        eph.seed(&format!("cargo_index_proj:{}:serde", m.id), b"{}");
        eph.seed(&format!("cargo_index_config:{}", m.id), b"{}");
        let inv = build_invalidator(
            repo.clone(),
            vec![m.clone()],
            eph.clone(),
            handlers(&[("cargo", "cargo_index_proj")], &[]),
        );

        let evicted = inv
            .invalidate_for_package(repo.id, "serde")
            .await
            .expect("invalidate must succeed");

        assert_eq!(evicted, 1);
        assert!(!eph.has(&format!("cargo_index_proj:{}:serde", m.id)));
        assert!(eph.has(&format!("cargo_index_config:{}", m.id)));
    }

    /// An alias format resolves the handler it is served by, through the
    /// registry key `RepositoryFormat::to_string()` renders. A yarn
    /// repository evicts the packument row npm wrote.
    #[tokio::test]
    async fn an_alias_format_evicts_through_the_handler_it_is_served_by() {
        for alias in shipped_aliases("npm") {
            let repo = make_repo(alias.clone());
            let m = make_mapping(repo.id);
            let eph = Arc::new(TestEphemeralStore::new());
            eph.seed(&format!("npm_packument_proj:{}:lodash", m.id), b"{}");
            let inv = build_invalidator(repo.clone(), vec![m.clone()], eph.clone(), npm_handlers());

            let evicted = inv
                .invalidate_for_package(repo.id, "lodash")
                .await
                .expect("invalidate must succeed");

            assert_eq!(evicted, 1, "{alias:?}");
            assert!(!eph.has(&format!("npm_packument_proj:{}:lodash", m.id)));
        }
    }

    /// A repository format no handler serves evicts nothing and touches
    /// no key. This is the one behaviour change from the per-format
    /// dispatch this replaced, which routed `bower` to the npm key and
    /// `conda` to the PyPI key. It drops no reachable behaviour: this is
    /// entered only after an `ArtifactRejected` on an existing artifact,
    /// and ingest admits a write only through a handler that declares the
    /// repository's format, so a `bower` or `conda` repository (no handler
    /// declares either) holds no artifact to reject — see
    /// `ingest_use_case`'s `a_repository_no_handler_serves_cannot_hold_an_artifact`.
    #[tokio::test]
    async fn a_format_no_handler_serves_yields_no_keys() {
        for format in [RepositoryFormat::Bower, RepositoryFormat::Conda] {
            let repo = make_repo(format.clone());
            let m = make_mapping(repo.id);
            let eph = Arc::new(TestEphemeralStore::new());
            // Rows a stale routing would have reached.
            eph.seed(&format!("npm_packument_proj:{}:lodash", m.id), b"{}");
            eph.seed(&format!("pypi_simple_proj:{}:lodash", m.id), b"{}");
            let inv = build_invalidator(
                repo.clone(),
                vec![m.clone()],
                eph.clone(),
                handlers(
                    &[("npm", "npm_packument_proj"), ("pypi", "pypi_simple_proj")],
                    &[],
                ),
            );

            let evicted = inv
                .invalidate_for_package(repo.id, "lodash")
                .await
                .expect("invalidate must succeed");

            assert_eq!(evicted, 0, "{format:?}");
            assert_eq!(eph.delete_call_count(), 0, "{format:?}");
        }
    }

    /// A repo with no upstream mappings yields `Ok(0)` and emits zero
    /// `EphemeralStore::delete` calls. The delete-call counter pins the
    /// no-op contract.
    #[tokio::test]
    async fn repository_with_no_mappings_returns_zero() {
        let repo = make_repo(RepositoryFormat::Npm);
        let eph = Arc::new(TestEphemeralStore::new());
        // Seed something unrelated so a buggy "delete everything" arm
        // would surface as a non-zero call count.
        eph.seed("npm_packument_proj:<some-mapping>:lodash", b"{}");
        let inv = build_invalidator(repo.clone(), Vec::new(), eph.clone(), npm_handlers());

        let evicted = inv
            .invalidate_for_package(repo.id, "lodash")
            .await
            .expect("invalidate must succeed");

        assert_eq!(evicted, 0);
        assert_eq!(
            eph.delete_call_count(),
            0,
            "no upstream mappings means no EphemeralStore::delete calls"
        );
    }

    /// When `EphemeralStore::delete` errors, the invalidator propagates
    /// `Err`. The caller logs `warn!` and does not roll back the
    /// event-store append (that is the contract of
    /// `invalidate_after_reject` — covered by the integration test).
    #[tokio::test]
    async fn ephemeral_store_error_propagates_to_caller() {
        let repo = make_repo(RepositoryFormat::Npm);
        let m = make_mapping(repo.id);
        let eph = Arc::new(TestEphemeralStore::new());
        eph.fail_next(DomainError::Invariant("simulated Redis outage".into()));
        let inv = build_invalidator(repo.clone(), vec![m], eph.clone(), npm_handlers());

        let err = inv
            .invalidate_for_package(repo.id, "lodash")
            .await
            .expect_err("invalidate must propagate the Ephemeral store error");
        assert!(
            err.to_string().contains("simulated Redis outage"),
            "the underlying error must be surfaced to the caller (got: {err})"
        );
    }

    /// A format that keeps no upstream-index cache (the trait default
    /// `None`) returns `Ok(0)` even when upstream mappings exist. A no-op
    /// rather than an error keeps the call site one-line and surfaces no
    /// spurious `warn!`.
    #[tokio::test]
    async fn a_format_with_no_index_cache_yields_no_keys() {
        let repo = make_repo(RepositoryFormat::Oci);
        let m = make_mapping(repo.id);
        let eph = Arc::new(TestEphemeralStore::new());
        let inv = build_invalidator(
            repo.clone(),
            vec![m],
            eph.clone(),
            handlers(&[], &["oci", "maven"]),
        );

        let evicted = inv
            .invalidate_for_package(repo.id, "library/alpine")
            .await
            .expect("invalidate must succeed");

        assert_eq!(evicted, 0);
        assert_eq!(eph.delete_call_count(), 0);
    }

    /// Defence-in-depth — `invalidate_after_reject` is the post-commit
    /// hook helper called by the three emitter sites. The contract is
    /// "log and continue; never propagate". Exercise the success path
    /// here; the failure path is exercised indirectly via the unit
    /// tests on the underlying adapter (which return `Err`) plus the
    /// integration test.
    #[tokio::test]
    async fn invalidate_after_reject_helper_smoke_success() {
        let repo = make_repo(RepositoryFormat::Npm);
        let m = make_mapping(repo.id);
        let eph = Arc::new(TestEphemeralStore::new());
        eph.seed(&format!("npm_packument_proj:{}:lodash", m.id), b"{}");
        let inv: Arc<dyn UpstreamIndexCacheInvalidator> = Arc::new(build_invalidator(
            repo.clone(),
            vec![m.clone()],
            eph.clone(),
            npm_handlers(),
        ));

        // The helper returns `()` and never panics — covers the
        // tracing::debug! success branch.
        invalidate_after_reject(&inv, Uuid::new_v4(), repo.id, "lodash").await;
        assert!(!eph.has(&format!("npm_packument_proj:{}:lodash", m.id)));
    }

    /// Defence-in-depth — `invalidate_after_reject` on the failure
    /// branch logs `warn!` and returns; it does NOT panic or propagate.
    /// This is the contract that lets the three emitter sites call it
    /// as a fire-and-forget hook.
    #[tokio::test]
    async fn invalidate_after_reject_helper_smoke_failure_is_swallowed() {
        let repo = make_repo(RepositoryFormat::Npm);
        let m = make_mapping(repo.id);
        let eph = Arc::new(TestEphemeralStore::new());
        eph.fail_next(DomainError::Invariant("simulated outage".into()));
        let inv: Arc<dyn UpstreamIndexCacheInvalidator> = Arc::new(build_invalidator(
            repo.clone(),
            vec![m],
            eph,
            npm_handlers(),
        ));

        // No `.expect()` / `?` — the helper must absorb the failure.
        invalidate_after_reject(&inv, Uuid::new_v4(), repo.id, "lodash").await;
    }
}
