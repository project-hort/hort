//! `UpstreamMetadataPort` trait, and the derivation of which formats it
//! answers for.
//!
//! Fetch + parse the upstream-advertised version list for a `(format,
//! package)` pair, scoped by a repository's [`RepositoryUpstreamMapping`].
//! Consumed by the discovery use case and the self-service prefetch
//! use case (see `docs/architecture/explanation/prefetch-pipeline.md`).
//!
//! # Which formats take part
//!
//! [`version_discovery_of`] is the one answer, for both consumers and for
//! the port's implementation: a format takes part exactly when the handler
//! the registry resolves for it declares
//! [`VersionDiscovery`]. The consumers refuse any other format
//! before reading anything, with the one wording
//! [`no_version_discovery_message`] gives, and the implementation answers
//! it [`UpstreamFetchError::UnsupportedFormat`].
//!
//! # Why this port lives in `hort-app` (not `hort-domain`)
//!
//! The port composes two halves:
//!
//! * **Parsing side** — the [`VersionDiscovery`] capability group a
//!   format's [`FormatHandler`] declares: `upstream_metadata_path` names
//!   the document a version list is read from, `extract_upstream_versions`
//!   parses it.
//! * **Fetch side** — the existing async helpers in the
//!   `hort-http-<format>` crates (`hort_http_npm::packument::
//!   fetch_raw_with_cache`, `hort_http_pypi::simple_index::
//!   fetch_raw_with_cache`, `hort_http_cargo::index_cache::
//!   fetch_raw_with_cache`) where the serve path already caches that
//!   document, and the upstream proxy's metadata fetch everywhere else.
//!
//! Async + `reqwest` are anti-pattern hard blocks in `hort-domain` per
//! `CLAUDE.md` → architectural direction. So the composing port lives
//! in `hort-app`, while `FormatHandler` itself stays unchanged — bolting
//! `async fn list_versions` onto `FormatHandler` would drag `reqwest`
//! into the pure-parsing layer.
//!
//! # Implementation placement
//!
//! The concrete implementation lives in the dedicated
//! `hort-formats-upstream` crate, composing the per-format inbound-HTTP
//! crates' fetch helpers in one place. This module holds the trait, the
//! typed error import, and the two pure functions above — no impl, no
//! `AppContext` wiring.
//!
//! # Mock
//!
//! A test-support mock lives in [`crate::use_cases::test_support`] under
//! `MockUpstreamMetadataPort`, gated by the `test-support` Cargo feature
//! (the same pattern every other `hort-app` mock uses).

use std::collections::HashMap;
use std::sync::Arc;

use hort_domain::ports::format_handler::{FormatHandler, VersionDiscovery};
use hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping;
use hort_domain::ports::BoxFuture;

use crate::metrics::UpstreamFetchError;

/// Outbound port: fetch + parse the upstream-advertised version list
/// for a `(format, package)` pair, scoped by a repository's
/// [`RepositoryUpstreamMapping`].
///
/// Returns `Result<Vec<String>, UpstreamFetchError>` (NOT
/// `DomainResult<Vec<String>>`). The typed error is mandatory — the
/// consuming discovery + self-service-prefetch use cases emit
/// `hort_discovery_list_versions_total` /
/// `hort_prefetch_self_service_total` with `result` labels drawn from
/// [`crate::metrics::UpstreamErrorKind`]. A flat
/// `DomainError::Validation(String)` from the port would force the use
/// case to re-parse a free-form message to recover the metric label —
/// exactly the classification-after-the-fact the architect-doc
/// "result enums live with the emitting layer" rule is designed to
/// prevent. The adapter (`hort-formats-upstream`)
/// classifies once at fetch time; the use case pattern-matches once
/// at emission time; the metric label is stable across the layer
/// boundary.
///
/// # Dispatch by `format`
///
/// `format` is the repository's declared format, as its `Display` spells
/// it — the key the handler registry is keyed by, so an alias resolves
/// its protocol's handler. The implementation answers through
/// [`version_discovery_of`]: a format whose handler declares no
/// [`VersionDiscovery`], or that has no handler, gets
/// [`UpstreamFetchError::UnsupportedFormat`]. Both consumers refuse such
/// a format before they call, so they meet that variant only if the port
/// was built over a different registry than theirs.
///
/// # Caches
///
/// The impl reuses the existing per-format packument / simple-index /
/// sparse-index caches where the serve path keeps one; this port is the
/// composition surface, not a duplicate cache layer.
pub trait UpstreamMetadataPort: Send + Sync {
    /// Fetch + parse the upstream-advertised version list.
    ///
    /// See the trait-level docs for parameter semantics and the
    /// `UnsupportedFormat` answer for a format that lists no versions.
    fn list_versions<'a>(
        &'a self,
        format: &'a str,
        mapping: &'a RepositoryUpstreamMapping,
        package: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>, UpstreamFetchError>>;
}

/// The handler `handlers` registers for `format`, with the
/// [`VersionDiscovery`] it declares — `None` when no handler is
/// registered for the format, or its handler declares none.
///
/// **The one derivation of which formats [`UpstreamMetadataPort`] answers
/// for.** The capability group is what names the document a version list
/// is read from ([`VersionDiscovery::upstream_metadata_path`]) and the
/// order a "latest" is picked in ([`VersionDiscovery::version_ordering`]),
/// so a format without it has nothing either consumer could ask for. The
/// discovery and self-service prefetch use cases refuse through it before
/// reading anything, and the port's implementation dispatches through it,
/// so the consumers never admit a format the port then turns away — the
/// failure a gate and a port deciding separately would have.
///
/// `format` is a registry key, so an alias resolves its protocol's
/// handler and takes part with it.
pub fn version_discovery_of<'a>(
    handlers: &'a HashMap<String, Arc<dyn FormatHandler>>,
    format: &str,
) -> Option<(&'a Arc<dyn FormatHandler>, &'a dyn VersionDiscovery)> {
    let handler = handlers.get(format)?;
    Some((handler, handler.version_discovery()?))
}

/// What the discovery and self-service prefetch endpoints answer for a
/// format [`version_discovery_of`] gives no version discovery: the
/// repository and its format, and — when the format's handler names one
/// ([`FormatHandler::native_version_listing`]) — the request its own
/// protocol answers with the versions instead.
///
/// One wording for both endpoints. `package` is `None` when the refusal
/// answers a batch rather than one package, and the request then carries
/// a `<name>` placeholder.
pub fn no_version_discovery_message(
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
    repository_key: &str,
    format: &str,
    package: Option<&str>,
) -> String {
    let refusal = format!(
        "repository {repository_key} is format {format}, which does not list versions through \
         discovery or self-service prefetch"
    );
    match handlers.get(format).and_then(|handler| {
        handler.native_version_listing(repository_key, package.unwrap_or("<name>"))
    }) {
        Some(request) => format!("{refusal}; ask its own protocol instead: {request}"),
        None => refusal,
    }
}

#[cfg(test)]
mod tests {
    //! Tests for the `UpstreamMetadataPort` trait surface.
    //!
    //! The trait itself is `dyn`-compatible (object-safe) and uses
    //! `BoxFuture` rather than `async fn` per the workspace
    //! convention — these tests pin that contract by constructing
    //! `Arc<dyn UpstreamMetadataPort>` from the test-support mock and
    //! exercising every branch the mock can produce.
    //!
    //! Behavioural coverage of every `UpstreamFetchError` variant
    //! lives on the mock itself (`crate::use_cases::test_support`); here
    //! we exercise the happy path + the `UnsupportedFormat` short-
    //! circuit so the trait-level dispatch contract is locked in.

    use std::sync::Arc;

    use chrono::Utc;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };
    use uuid::Uuid;

    use crate::metrics::UpstreamFetchError;
    use crate::use_cases::test_support::MockUpstreamMetadataPort;

    use super::UpstreamMetadataPort;

    fn sample_mapping() -> RepositoryUpstreamMapping {
        // A minimal mapping. The mock is keyed on `(format, package)`
        // and ignores the mapping body, so concrete field values are
        // irrelevant — what we want here is *a* valid-shaped mapping
        // so the trait method signature compiles.
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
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

    #[tokio::test]
    async fn dyn_dispatch_returns_seeded_versions_on_happy_path() {
        // The trait MUST be object-safe — composing through `Arc<dyn _>`
        // is how `AppContext` holds the impl.
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("npm", "left-pad", Ok(vec!["1.0.0".into(), "1.1.0".into()]));
        let port: Arc<dyn UpstreamMetadataPort> = Arc::new(mock);

        let got = port
            .list_versions("npm", &sample_mapping(), "left-pad")
            .await
            .expect("happy path returns Ok");
        assert_eq!(got, vec!["1.0.0".to_string(), "1.1.0".to_string()]);
    }

    #[tokio::test]
    async fn dyn_dispatch_propagates_unsupported_format_for_oci() {
        // A format that lists no versions gets `UnsupportedFormat`
        // straight from the port.
        let mock = MockUpstreamMetadataPort::new();
        // No insert for "oci" — the default policy in the mock returns
        // `UnsupportedFormat` for any unseeded format string.
        let port: Arc<dyn UpstreamMetadataPort> = Arc::new(mock);

        let got = port
            .list_versions("oci", &sample_mapping(), "library/alpine")
            .await;
        assert_eq!(got, Err(UpstreamFetchError::UnsupportedFormat));
    }

    #[tokio::test]
    async fn dyn_dispatch_propagates_unsupported_format_for_unknown_format() {
        let mock = MockUpstreamMetadataPort::new();
        let port: Arc<dyn UpstreamMetadataPort> = Arc::new(mock);

        let got = port
            .list_versions("not-a-real-format", &sample_mapping(), "x")
            .await;
        assert_eq!(got, Err(UpstreamFetchError::UnsupportedFormat));
    }

    // -----------------------------------------------------------------
    // The participation derivation and the refusal wording
    // -----------------------------------------------------------------

    use std::collections::HashMap;

    use hort_domain::ports::format_handler::FormatHandler;

    use crate::use_cases::test_support::{participating_stub_registry, StubFormatHandler};

    use super::{no_version_discovery_message, version_discovery_of};

    fn registry() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut handlers = participating_stub_registry();
        handlers.insert(
            "silent".into(),
            Arc::new(StubFormatHandler::new("silent").without_version_discovery()),
        );
        handlers.insert(
            "elsewhere".into(),
            Arc::new(
                StubFormatHandler::new("elsewhere")
                    .without_version_discovery()
                    .with_native_version_listing("/list"),
            ),
        );
        handlers
    }

    /// A format whose handler declares the group resolves that handler and
    /// its group: the handler's own key, not some other entry's.
    #[test]
    fn a_participating_handler_resolves_with_its_discovery() {
        let handlers = registry();
        let (handler, discovery) =
            version_discovery_of(&handlers, "npm").expect("npm's handler declares the group");
        assert_eq!(handler.format_key(), "npm");
        assert_eq!(
            discovery.upstream_metadata_path("p"),
            handlers["npm"]
                .version_discovery()
                .and_then(|group| group.upstream_metadata_path("p"))
        );
    }

    /// Registered but declaring no group, and not registered at all, are
    /// the same answer: there is no document to read versions from either
    /// way.
    #[test]
    fn a_format_without_the_group_or_without_a_handler_resolves_none() {
        let handlers = registry();
        assert!(version_discovery_of(&handlers, "silent").is_none());
        assert!(version_discovery_of(&handlers, "elsewhere").is_none());
        assert!(version_discovery_of(&handlers, "unregistered").is_none());
    }

    /// The refusal names the repository and its format, and stops there
    /// when the format names no request of its own — whether because its
    /// handler names none or because it has no handler.
    #[test]
    fn the_refusal_names_the_repository_and_format() {
        let handlers = registry();
        for format in ["silent", "unregistered"] {
            assert_eq!(
                no_version_discovery_message(&handlers, "r", format, Some("p")),
                format!(
                    "repository r is format {format}, which does not list versions through \
                     discovery or self-service prefetch"
                )
            );
        }
    }

    /// Where the format's handler names the request its own protocol
    /// answers, the refusal points at it: for the one package asked about,
    /// or under a placeholder for a batch.
    #[test]
    fn the_refusal_points_at_the_formats_own_listing() {
        let handlers = registry();
        assert_eq!(
            no_version_discovery_message(&handlers, "r", "elsewhere", Some("p")),
            "repository r is format elsewhere, which does not list versions through discovery or \
             self-service prefetch; ask its own protocol instead: GET /list/r/p"
        );
        assert!(
            no_version_discovery_message(&handlers, "r", "elsewhere", None)
                .ends_with("ask its own protocol instead: GET /list/r/<name>")
        );
    }
}
