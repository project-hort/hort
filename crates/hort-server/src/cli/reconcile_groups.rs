//! `hort-server reconcile-groups` — group-membership reconciliation
//! sweep CLI.
//!
//! Inbound adapter for
//! [`hort_app::use_cases::group_reconcile_use_case::GroupReconcileUseCase`].
//! This module parses CLI arguments, builds the
//! composition (event store + read ports + group use case + the
//! compiled-in format-handler registry), invokes the use case, and maps
//! the [`ReconcileReport`] to a process exit code.
//!
//! **Exit codes (following the `scrub` precedent):**
//! - `0` on a successful sweep run regardless of per-event outcomes —
//!   the sweep is OBSERVABILITY-BY-METRIC, not gated. A run with
//!   `event_read_error > 0` exits `0` because the operator-visible
//!   signal is the metric on the dashboard + the `warn!` log line,
//!   not the exit code.
//! - `FAILURE` on config/connection errors — the sweep never ran.
//!
//! **Scope decision:** this is a one-shot operator-triggered job; we
//! use the native async runtime directly and share the same
//! `run_with_runtime` helper `scrub`/`migrate`/`admin` use.

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use chrono::{DateTime, Utc};
use clap::Args;
use sqlx::postgres::PgPoolOptions;
use tracing::info;

use hort_adapters_postgres::artifact_group_lifecycle::PgArtifactGroupLifecycle;
use hort_adapters_postgres::artifact_group_repo::PgArtifactGroupRepository;
use hort_adapters_postgres::artifact_repo::PgArtifactRepository;
use hort_adapters_postgres::event_store::PgEventStore;
use hort_adapters_postgres::repository_repo::PgRepositoryRepository;
use hort_app::event_store_publisher::EventStorePublisher;
use hort_app::use_cases::artifact_group_use_case::ArtifactGroupUseCase;
use hort_app::use_cases::group_reconcile_use_case::{GroupReconcileUseCase, ReconcileReport};
use hort_domain::ports::artifact_group_lifecycle::ArtifactGroupLifecyclePort;
use hort_domain::ports::artifact_group_repository::ArtifactGroupRepository;
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::event_store::EventStore;
use hort_domain::ports::repository_repository::RepositoryRepository;

use crate::config::MinimalConfig;
use crate::{pg_identity, telemetry};

/// Arguments to `hort-server reconcile-groups`.
#[derive(Debug, Args)]
pub struct ReconcileGroupsArgs {
    /// Lower bound (RFC 3339) for `ArtifactIngested` events to
    /// consider. Omit to use the use case's default — the last 7
    /// days. Events stored before this cutoff are skipped silently
    /// (no counter increment, no log line).
    #[arg(long)]
    pub since: Option<DateTime<Utc>>,
}

/// Entry point. Delegates to [`super::run_with_runtime`] which builds
/// a Tokio runtime, runs [`run_async`], and maps the
/// [`ReconcileReport`] to a process exit code. Per module docstring,
/// the sweep always exits `0` on a successful run; per-event outcomes
/// are surfaced via the metric + tracing, not the exit code.
pub fn run(args: ReconcileGroupsArgs) -> ExitCode {
    super::run_with_runtime(move || run_async(args), report_to_exit_code)
}

async fn run_async(args: ReconcileGroupsArgs) -> anyhow::Result<ReconcileReport> {
    // `reconcile-groups` is a DB-only subcommand (ADR 0009),
    // so it parses `MinimalConfig`. The `include_repository_label`
    // field rides on `MinimalConfig` for exactly this callsite.
    let cfg = MinimalConfig::from_env().context("parsing environment")?;
    telemetry::init_tracing(cfg.log_format)?;

    info!(
        since = ?args.since,
        "hort-server reconcile-groups starting"
    );

    let pool = PgPoolOptions::new()
        .connect_with(pg_identity::connect_options(&cfg.database_url)?)
        .await
        .context("connecting to postgres")?;

    // Hold the concrete `PgEventStore` Arc so we can pass it into
    // the Postgres lifecycle adapter (its `new` expects the concrete
    // type); the use case takes the trait-object clone below.
    let pg_event_store: Arc<PgEventStore> = Arc::new(
        PgEventStore::new(pool.clone())
            .await
            .context("constructing event store (is the immutability trigger installed?)")?,
    );
    let event_store: Arc<dyn EventStore> = pg_event_store.clone();
    // The reconcile-groups CLI is a one-shot dispatcher-free
    // path; wrap the event store in a no-broadcast publisher so the
    // `GroupReconcileUseCase` keeps its `Arc<EventStorePublisher>` shape.
    let event_publisher = Arc::new(EventStorePublisher::without_broadcast(event_store));
    let groups: Arc<dyn ArtifactGroupRepository> =
        Arc::new(PgArtifactGroupRepository::new(pool.clone()));
    let group_lifecycle: Arc<dyn ArtifactGroupLifecyclePort> =
        Arc::new(PgArtifactGroupLifecycle::new(pg_event_store.clone()));
    let artifacts: Arc<dyn ArtifactRepository> = Arc::new(PgArtifactRepository::new(
        pool.clone(),
        pg_event_store.clone(),
    ));
    let repositories: Arc<dyn RepositoryRepository> =
        Arc::new(PgRepositoryRepository::new(pool.clone()));
    // Mirror the server's repository-label flag so dashboards line up
    // with serving-path emissions.
    let use_case = compose_sweep(
        event_publisher,
        groups,
        group_lifecycle,
        artifacts,
        repositories,
        cfg.include_repository_label,
    );

    let report = use_case
        .run(args.since)
        .await
        .context("running group-reconcile sweep")?;

    // One-line summary for shell capture. Operators parse the metric
    // + tracing for detail; this line is for humans running the
    // command interactively.
    println!(
        "reconcile-groups: healed={} already_linked={} handler_declined={} event_read_error={}",
        report.healed, report.already_linked, report.handler_declined, report.event_read_error
    );

    Ok(report)
}

/// The sweep, composed over its ports and over the format-handler registry
/// every composition root holds: [`hort_formats::compiled_in_format_handlers`],
/// the call the server makes for its curation and policy wiring and the
/// worker re-exports for its scan path.
///
/// The sweep does not choose its handlers, because whether a format's
/// artifacts form groups is the handler's answer and not the sweep's. A
/// handler with a grouping concept (Maven, which Gradle resolves to) returns
/// a membership from `classify_group_member`; one without returns `None` —
/// the single-file formats, and OCI, whose groups are attached when a
/// manifest is pushed rather than per ingested file — and the event lands on
/// `handler_declined` by that answer alone. So the whole registry is the
/// right set: a narrower one cannot make the sweep act on a format that has
/// no groups, it can only hide one that has them from the instrument meant
/// to heal them. A handler added to the built-in set reaches the sweep with
/// no edit here.
///
/// The registry is built through [`hort_formats::registry_of`], the one
/// place a registry key is derived from a handler, so the aliases each
/// handler lists (`gradle`, `yarn`, `pnpm`, `poetry`) reach it here exactly
/// as they do in the scan and prefetch paths. Hand-inserting keys would
/// leave every alias repository `handler_declined`.
fn compose_sweep(
    event_publisher: Arc<EventStorePublisher>,
    groups: Arc<dyn ArtifactGroupRepository>,
    group_lifecycle: Arc<dyn ArtifactGroupLifecyclePort>,
    artifacts: Arc<dyn ArtifactRepository>,
    repositories: Arc<dyn RepositoryRepository>,
    include_repository_label: bool,
) -> GroupReconcileUseCase {
    let group_use_case = Arc::new(ArtifactGroupUseCase::new(
        groups.clone(),
        group_lifecycle,
        include_repository_label,
    ));
    GroupReconcileUseCase::new(
        event_publisher,
        groups,
        artifacts,
        repositories,
        group_use_case,
        hort_formats::compiled_in_format_handlers(),
        include_repository_label,
    )
}

/// Map a [`ReconcileReport`] to an [`ExitCode`].
///
/// Always [`ExitCode::SUCCESS`] on a successful run — see module
/// docstring for the rationale (observability-by-metric, not gated).
fn report_to_exit_code(_report: &ReconcileReport) -> ExitCode {
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: super::super::Command,
    }

    // -- the registry the sweep routes through -------------------------------

    use std::collections::BTreeSet;

    use hort_app::event_store_publisher::wrap_for_test;
    use hort_app::use_cases::test_support::{
        api_actor, sample_artifact, sample_repository, MockArtifactGroupLifecyclePort,
        MockArtifactGroupRepository, MockArtifactRepository, MockEventStore,
        MockRepositoryRepository, VALID_SHA256,
    };
    use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
    use hort_domain::entities::repository::{Repository, RepositoryFormat};
    use hort_domain::events::{
        Actor, ArtifactIngested, DomainEvent, IngestSource, PersistedEvent, StreamCategory,
        StreamId,
    };
    use hort_domain::types::ArtifactCoords;
    use uuid::Uuid;

    /// The sweep's ports, as mocks that read back what was committed
    /// through them: a heal the lifecycle port accepts is what the next
    /// `find_by_member` sees.
    struct Ports {
        events: Arc<MockEventStore>,
        groups: Arc<MockArtifactGroupRepository>,
        lifecycle: Arc<MockArtifactGroupLifecyclePort>,
        artifacts: Arc<MockArtifactRepository>,
        repositories: Arc<MockRepositoryRepository>,
    }

    impl Ports {
        fn new() -> Self {
            let groups = Arc::new(MockArtifactGroupRepository::new());
            Self {
                events: Arc::new(MockEventStore::new()),
                lifecycle: Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone())),
                groups,
                artifacts: Arc::new(MockArtifactRepository::new()),
                repositories: Arc::new(MockRepositoryRepository::new()),
            }
        }

        /// The sweep `run_async` runs, composed by the function it calls.
        fn sweep(&self) -> GroupReconcileUseCase {
            compose_sweep(
                wrap_for_test(self.events.clone()),
                self.groups.clone(),
                self.lifecycle.clone(),
                self.artifacts.clone(),
                self.repositories.clone(),
                true,
            )
        }

        /// Store `coords` as an artifact in a repository of its format,
        /// seed the `ArtifactIngested` the sweep replays for it, and run
        /// the sweep once. Returns the artifact's id and the report.
        async fn sweep_over(&self, coords: &ArtifactCoords) -> (Uuid, ReconcileReport) {
            let repository = Repository {
                format: coords.format.clone(),
                ..sample_repository()
            };
            let artifact = Artifact {
                repository_id: repository.id,
                name: coords.name.clone(),
                name_as_published: coords.name_as_published.clone(),
                version: coords.version.clone(),
                path: coords.path.clone(),
                ..sample_artifact(QuarantineStatus::None)
            };
            let ingested = DomainEvent::ArtifactIngested(ArtifactIngested {
                artifact_id: artifact.id,
                repository_id: repository.id,
                name: artifact.name.clone(),
                version: artifact.version.clone(),
                sha256: VALID_SHA256.parse().unwrap(),
                size_bytes: artifact.size_bytes,
                source: IngestSource::Direct,
                metadata: coords.metadata.clone(),
                metadata_blob: None,
                upstream_published_at: None,
            });
            ingested
                .validate_for_storage()
                .expect("an event the event store accepts");
            let artifact_id = artifact.id;
            self.events.set_category(
                StreamCategory::Artifact,
                vec![PersistedEvent {
                    event_id: Uuid::new_v4(),
                    stream_id: StreamId::artifact(artifact_id),
                    stream_position: 0,
                    global_position: 1,
                    event: ingested,
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: Actor::Api(api_actor()),
                    event_version: 1,
                    stored_at: Utc::now(),
                }],
            );
            self.repositories.insert(repository);
            self.artifacts.insert(artifact);
            (artifact_id, self.sweep().run(None).await.unwrap())
        }
    }

    /// The coords the sweep rebuilds for a stored artifact: the row's
    /// identity and path under its repository's format.
    fn stored(format: RepositoryFormat, name: &str, version: &str, path: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: name.into(),
            name_as_published: name.into(),
            version: Some(version.into()),
            path: path.into(),
            format,
            metadata: serde_json::Value::Null,
        }
    }

    /// The sweep looks a format up in the registry the composition roots
    /// look it up in — the one `hort_formats::compiled_in_format_handlers`
    /// builds, which the server hands its curation and policy wiring and
    /// the worker re-exports for its scan path — so a handler added to the
    /// built-in set reaches the sweep with no edit to it. The registry is
    /// read off the use case `run_async` runs, composed by the function
    /// `run_async` calls, so what is compared is what the sweep routes by.
    #[test]
    fn the_sweep_routes_through_the_registry_every_composition_root_holds() {
        let roots = hort_formats::compiled_in_format_handlers();
        let sweep = Ports::new().sweep();
        let held = sweep.handlers();

        assert!(
            !roots.is_empty(),
            "two empty registries would agree on everything below"
        );
        assert_eq!(
            held.keys().collect::<BTreeSet<_>>(),
            roots.keys().collect::<BTreeSet<_>>()
        );
        for (key, handler) in &roots {
            assert_eq!(held[key].format_key(), handler.format_key(), "{key}");
        }
    }

    /// A Maven artifact whose ingest-time group link never committed is
    /// healed into its GAV group as the group's primary `jar` — and a
    /// Gradle one the same way, through the alias that resolves the Maven
    /// handler. Neither is `handler_declined`.
    #[tokio::test]
    async fn an_unlinked_maven_or_gradle_artifact_is_healed_not_declined() {
        for format in [RepositoryFormat::Maven, RepositoryFormat::Gradle] {
            let ports = Ports::new();
            let jar = stored(
                format.clone(),
                "com.example:lib",
                "1.0.0",
                "com/example/lib/1.0.0/lib-1.0.0.jar",
            );

            let (artifact_id, report) = ports.sweep_over(&jar).await;
            let healed = ReconcileReport {
                healed: 1,
                ..ReconcileReport::default()
            };
            assert_eq!(report, healed, "{format}");

            let group = ports
                .groups
                .find_by_member(artifact_id)
                .await
                .unwrap()
                .expect("the artifact is linked");
            assert_eq!(group.coords.name, "com.example:lib", "{format}");
            assert_eq!(group.coords.version.as_deref(), Some("1.0.0"), "{format}");
            assert_eq!(group.coords.format, format);
            assert_eq!(group.primary_role, "jar", "{format}");

            // The heal landed in the projection the sweep reads, so a
            // second run finds the artifact linked instead of healing it
            // again.
            let again = ports.sweep().run(None).await.unwrap();
            let linked = ReconcileReport {
                already_linked: 1,
                ..ReconcileReport::default()
            };
            assert_eq!(again, linked, "{format}");
            assert_eq!(ports.lifecycle.commit_call_count(), 1, "{format}");
        }
    }

    /// `handler_declined` from a handler that is there and declines. OCI's
    /// groups are attached when a manifest is pushed, never per ingested
    /// file, so its handler answers `None` from `classify_group_member` —
    /// and the sweep holds that handler, so the count below cannot have
    /// come from a missing registry entry. The counter is live for a
    /// format with no grouping concept, not only for a format nothing
    /// serves.
    #[tokio::test]
    async fn an_oci_artifact_is_declined_by_its_handler_not_for_want_of_one() {
        let ports = Ports::new();
        let manifest = stored(
            RepositoryFormat::Oci,
            "library/alpine",
            "3.20",
            "manifests/sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        );
        let sweep = ports.sweep();
        let oci = sweep
            .handlers()
            .get(&manifest.format.to_string())
            .expect("the sweep holds an OCI handler");
        assert!(oci
            .classify_group_member(&manifest, &manifest.path)
            .is_none());

        let (artifact_id, report) = ports.sweep_over(&manifest).await;
        let declined = ReconcileReport {
            handler_declined: 1,
            ..ReconcileReport::default()
        };
        assert_eq!(report, declined);
        assert_eq!(ports.lifecycle.commit_call_count(), 0);
        assert!(ports
            .groups
            .find_by_member(artifact_id)
            .await
            .unwrap()
            .is_none());
    }

    /// The other way to `handler_declined`: a format no handler serves.
    /// Native conda has none, so its artifact is declined at the lookup,
    /// before any handler is asked.
    #[tokio::test]
    async fn a_conda_artifact_is_declined_because_no_handler_serves_conda() {
        let ports = Ports::new();
        let package = stored(
            RepositoryFormat::Conda,
            "numpy",
            "1.26.4",
            "linux-64/numpy-1.26.4-py312h8753938_0.conda",
        );
        assert!(!ports
            .sweep()
            .handlers()
            .contains_key(&package.format.to_string()));

        let (_, report) = ports.sweep_over(&package).await;
        let declined = ReconcileReport {
            handler_declined: 1,
            ..ReconcileReport::default()
        };
        assert_eq!(report, declined);
        assert_eq!(ports.lifecycle.commit_call_count(), 0);
    }

    // -- CLI parsing --------------------------------------------------------

    #[test]
    fn reconcile_groups_parses_without_since() {
        let cli = TestCli::try_parse_from(["hort-server", "reconcile-groups"]).unwrap();
        let super::super::Command::ReconcileGroups(args) = cli.command else {
            panic!("expected ReconcileGroups");
        };
        assert!(args.since.is_none());
    }

    #[test]
    fn reconcile_groups_parses_with_since() {
        let cli = TestCli::try_parse_from([
            "hort-server",
            "reconcile-groups",
            "--since",
            "2026-04-01T00:00:00Z",
        ])
        .unwrap();
        let super::super::Command::ReconcileGroups(args) = cli.command else {
            panic!("expected ReconcileGroups");
        };
        let since = args.since.expect("since parsed");
        assert_eq!(since.to_rfc3339(), "2026-04-01T00:00:00+00:00");
    }

    #[test]
    fn reconcile_groups_rejects_invalid_since() {
        let err =
            TestCli::try_parse_from(["hort-server", "reconcile-groups", "--since", "not-a-date"])
                .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn reconcile_groups_help_renders() {
        let err =
            TestCli::try_parse_from(["hort-server", "reconcile-groups", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let rendered = err.to_string();
        assert!(rendered.contains("since"));
    }

    // -- Exit-code mapping --------------------------------------------------

    #[test]
    fn report_with_any_counts_maps_to_success() {
        // The sweep is observability-by-metric; per-event outcomes do
        // NOT gate the exit code. A non-zero event_read_error still
        // maps to SUCCESS — operators see the signal via the metric
        // dashboard, not the shell exit status.
        let r = ReconcileReport {
            healed: 1,
            already_linked: 2,
            handler_declined: 3,
            event_read_error: 4,
        };
        assert_eq!(
            format!("{:?}", report_to_exit_code(&r)),
            format!("{:?}", ExitCode::SUCCESS)
        );
    }

    #[test]
    fn report_default_maps_to_success() {
        assert_eq!(
            format!("{:?}", report_to_exit_code(&ReconcileReport::default())),
            format!("{:?}", ExitCode::SUCCESS)
        );
    }
}
