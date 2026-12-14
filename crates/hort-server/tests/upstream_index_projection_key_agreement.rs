//! The upstream-index cache invalidator and the inbound crates that write
//! the cached index rows agree on the row's key, for every format that
//! caches one.
//!
//! The invalidator (`hort-app`) cannot depend on a format crate, so it
//! asks the registered handler's `upstream_index_projection_key`; the
//! writers (`hort-http-{npm,pypi,cargo}`) build the same key through the
//! same member. This test runs the **real** invalidator over the **real**
//! compiled-in handler registry against rows seeded at the literal key
//! strings the writers' own tests expect, so a change to a key's shape
//! shows up here as a stale row that survived an eviction, with the
//! literal naming what the shape used to be.
//!
//! DB-free and network-free: the repository and mapping repositories are
//! the `hort-app` test doubles and the store is the in-memory adapter.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use uuid::Uuid;

use hort_adapters_ephemeral_memory::InMemoryEphemeralStore;
use hort_app::use_cases::test_support::{
    sample_repository, MockRepositoryRepository, MockRepositoryUpstreamMappingRepository,
};
use hort_app::use_cases::upstream_index_cache_invalidator::AppUpstreamIndexCacheInvalidator;
use hort_domain::entities::managed_by::ManagedBy;
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::ephemeral_store::EphemeralStore;
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMapping, RepositoryUpstreamMappingRepository, UpstreamAuth,
};
use hort_domain::ports::upstream_index_cache_invalidator::UpstreamIndexCacheInvalidator;

fn mapping(repository_id: Uuid) -> RepositoryUpstreamMapping {
    let now = Utc::now();
    RepositoryUpstreamMapping {
        id: Uuid::new_v4(),
        repository_id,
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

async fn put(store: &InMemoryEphemeralStore, key: &str) {
    store
        .put(key, Bytes::from_static(b"row"), Duration::from_secs(3600))
        .await
        .expect("seed put");
}

async fn present(store: &InMemoryEphemeralStore, key: &str) -> bool {
    store.get(key).await.expect("get").is_some()
}

/// One repository of `format`, one mapping, rows at `keys` (each a
/// function of the mapping id), plus `survivors` that must stay. Evict
/// `package` and report which keys are gone.
async fn evict(
    format: RepositoryFormat,
    package: &str,
    keys: &[&str],
    survivors: &[&str],
) -> (Vec<String>, Vec<String>, u32) {
    let mut repo = sample_repository();
    repo.format = format;
    let repo_id = repo.id;
    let m = mapping(repo_id);
    let render = |template: &str| template.replace("{mapping}", &m.id.to_string());

    let repositories = MockRepositoryRepository::new();
    repositories.insert(repo);
    let mappings = MockRepositoryUpstreamMappingRepository::new();
    mappings.upsert(m.clone()).await.expect("mock upsert");
    let store = Arc::new(InMemoryEphemeralStore::new());
    for k in keys.iter().chain(survivors) {
        put(&store, &render(k)).await;
    }

    let invalidator = AppUpstreamIndexCacheInvalidator::new(
        Arc::new(repositories),
        Arc::new(mappings),
        store.clone(),
        hort_formats::compiled_in_format_handlers(),
    );
    let evicted = invalidator
        .invalidate_for_package(repo_id, package)
        .await
        .expect("invalidate");

    let mut gone = Vec::new();
    for k in keys {
        if !present(&store, &render(k)).await {
            gone.push((*k).to_owned());
        }
    }
    let mut kept = Vec::new();
    for k in survivors {
        if present(&store, &render(k)).await {
            kept.push((*k).to_owned());
        }
    }
    (gone, kept, evicted)
}

#[tokio::test]
async fn npm_and_its_aliases_evict_the_encoded_packument_row() {
    for format in [
        RepositoryFormat::Npm,
        RepositoryFormat::Yarn,
        RepositoryFormat::Pnpm,
    ] {
        let (gone, kept, evicted) = evict(
            format.clone(),
            "@types/node",
            &["npm_packument_proj:{mapping}:@types%2fnode"],
            &["npm_packument_proj:{mapping}:@types%2fother"],
        )
        .await;
        assert_eq!(evicted, 1, "{format:?}");
        assert_eq!(gone.len(), 1, "{format:?}: the writer's row must be gone");
        assert_eq!(kept.len(), 1, "{format:?}: a sibling package must survive");
    }
}

#[tokio::test]
async fn pypi_and_poetry_evict_the_one_pep_503_row_whatever_the_spelling() {
    for format in [RepositoryFormat::Pypi, RepositoryFormat::Poetry] {
        let (gone, kept, evicted) = evict(
            format.clone(),
            "Some.Package",
            &["pypi_simple_proj:{mapping}:some-package"],
            &["pypi_simple_proj:{mapping}:other-package"],
        )
        .await;
        assert_eq!(evicted, 1, "{format:?}");
        assert_eq!(gone.len(), 1, "{format:?}");
        assert_eq!(kept.len(), 1, "{format:?}");
    }
}

#[tokio::test]
async fn cargo_evicts_the_sharded_row_and_never_the_per_mapping_config() {
    let (gone, kept, evicted) = evict(
        RepositoryFormat::Cargo,
        "Serde",
        &["cargo_index_proj:{mapping}:se/rd/serde"],
        &[
            "cargo_index_config:{mapping}",
            "cargo_index_proj:{mapping}:se/rd/serde_json",
        ],
    )
    .await;
    assert_eq!(evicted, 1);
    assert_eq!(gone.len(), 1);
    assert_eq!(
        kept.len(),
        2,
        "config row and a neighbour crate must survive"
    );
}

/// Formats that keep no upstream-index cache, and the two repository
/// formats no handler serves, evict nothing and leave every row alone —
/// including the rows the old per-format routing would have reached for
/// `bower` (npm's) and `conda` (PyPI's).
#[tokio::test]
async fn formats_without_an_index_cache_or_a_handler_evict_nothing() {
    for format in [
        RepositoryFormat::Oci,
        RepositoryFormat::Maven,
        RepositoryFormat::Gradle,
        RepositoryFormat::Helm,
        RepositoryFormat::Bower,
        RepositoryFormat::Conda,
    ] {
        let (gone, kept, evicted) = evict(
            format.clone(),
            "lodash",
            &[],
            &[
                "npm_packument_proj:{mapping}:lodash",
                "pypi_simple_proj:{mapping}:lodash",
                "cargo_index_proj:{mapping}:lo/da/lodash",
            ],
        )
        .await;
        assert_eq!(evicted, 0, "{format:?}");
        assert!(gone.is_empty());
        assert_eq!(kept.len(), 3, "{format:?}: no row may be touched");
    }
}
