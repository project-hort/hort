//! Composition smoke tests.
//!
//! These tests do NOT spin up a real Postgres connection — that is
//! tested via `hort-adapters-postgres`'s DATABASE_URL-gated suite. Here
//! we only verify the binary's wiring shape: the config parses, the
//! intermediate types compose, and the public functions advertise
//! the signatures the binary `main` consumes.

#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use hort_worker::composition::ScannerUnavailable;
use hort_worker::config::{LogFormat, StorageConfig, WorkerConfig};
use serial_test::serial;

/// Shared mutex guarding env-var manipulation across tests in this
/// integration-test binary. Cargo runs different test binaries
/// sequentially by default; this guards the intra-binary
/// parallelism case.
fn env_lock() -> &'static Mutex<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    &LOCK
}

/// `DATABASE_URL` as this test process was launched with it.
///
/// [`clear_slots`] removes the variable for the config-parsing tests and
/// never puts it back, and libtest gives no ordering guarantee between
/// them and the DB-backed test below — so a plain
/// `env::var("DATABASE_URL")` there reads whatever the last config test
/// left behind, not what the operator configured, and the test
/// self-skips for a reason that has nothing to do with the machine
/// having a database. [`clear_slots`] forces this before it removes
/// anything, so the captured value is always the launch value.
static LAUNCH_DATABASE_URL: LazyLock<Option<String>> =
    LazyLock::new(|| std::env::var("DATABASE_URL").ok());

fn clear_slots() {
    // Pin the launch value before removing it — see LAUNCH_DATABASE_URL.
    let _launch = &*LAUNCH_DATABASE_URL;
    for s in [
        "HORT_DATABASE_URL",
        "DATABASE_URL",
        "HORT_LOG_FORMAT",
        "HORT_STORAGE_BACKEND",
        "HORT_STORAGE_FILESYSTEM_PATH",
        "HORT_REDIS_URL_EVICTABLE",
        "HORT_SCANNER_TRIVY_BIN",
        "HORT_SCANNER_OSV_BIN",
        "HORT_ADVISORY_OSV_API_URL",
        "HORT_ADVISORY_OSV_BULK_URL",
        "HORT_ADVISORY_OSV_VULNS_URL",
        "HORT_ADVISORY_WATCH_ECOSYSTEMS",
        "HORT_STATEFUL_UPLOAD_STAGING_DIR",
        "HORT_SCANNER_POLL_INTERVAL_SECS",
        "HORT_SCANNER_BATCH_SIZE",
        "HORT_SCANNER_MAX_ATTEMPTS",
        "HORT_SCANNER_LOCK_DURATION_SECS",
        "HORT_WORKER_ID",
        "POD_NAME",
    ] {
        std::env::remove_var(s);
    }
}

#[test]
fn worker_config_parses_with_minimum_required_env() {
    let _g = env_lock().lock().unwrap();
    clear_slots();
    std::env::set_var("HORT_DATABASE_URL", "postgres://x/y");
    std::env::set_var("HORT_STORAGE_FILESYSTEM_PATH", "/var/lib/hort/cas");

    let cfg = WorkerConfig::from_env().expect("parses with required vars");

    // Round-trip the load-bearing fields the binary's `main` reads.
    assert_eq!(cfg.minimal.log_format, LogFormat::Pretty);
    assert!(matches!(cfg.storage, StorageConfig::Filesystem { .. }));
    assert!(cfg.batch_size >= 1);
    assert!(cfg.max_attempts >= 1);
}

/// `WorkerConfig.lock_duration` round-trips through the env-var parser
/// to the value the worker consumes when calling
/// `ScanOrchestrationUseCase::claim_pending` in the poll loop.
/// Parsing and propagation through the config struct must not lose the
/// value. The actual claim-call wiring lives in
/// `poll_loop::process_one_batch` at line
/// `claim_pending(.., ctx.config.lock_duration)`.
#[test]
fn worker_config_lock_duration_roundtrips_through_env() {
    let _g = env_lock().lock().unwrap();
    clear_slots();
    std::env::set_var("HORT_DATABASE_URL", "postgres://x/y");
    std::env::set_var("HORT_STORAGE_FILESYSTEM_PATH", "/tmp/hort");
    // Pick a value distinct from the default (900s) so a regression
    // that silently dropped the override would visibly fail.
    std::env::set_var("HORT_SCANNER_LOCK_DURATION_SECS", "1234");

    let cfg = WorkerConfig::from_env().expect("parses with custom lock duration");

    assert_eq!(
        cfg.lock_duration,
        std::time::Duration::from_secs(1234),
        "HORT_SCANNER_LOCK_DURATION_SECS override must land on cfg.lock_duration",
    );

    // Default also lands on the field — pin both branches of the
    // env parser.
    clear_slots();
    std::env::set_var("HORT_DATABASE_URL", "postgres://x/y");
    std::env::set_var("HORT_STORAGE_FILESYSTEM_PATH", "/tmp/hort");
    let default_cfg = WorkerConfig::from_env().expect("parses with default lock duration");
    assert_eq!(
        default_cfg.lock_duration,
        std::time::Duration::from_secs(900),
        "default lock duration must be 900s",
    );
}

#[test]
fn worker_config_with_explicit_overrides() {
    let _g = env_lock().lock().unwrap();
    clear_slots();
    std::env::set_var("HORT_DATABASE_URL", "postgres://x/y");
    std::env::set_var("HORT_STORAGE_FILESYSTEM_PATH", "/tmp/hort");
    std::env::set_var("HORT_LOG_FORMAT", "json");
    std::env::set_var("HORT_SCANNER_TRIVY_BIN", "/opt/trivy");
    std::env::set_var("HORT_SCANNER_OSV_BIN", "/opt/osv-scanner");
    std::env::set_var("HORT_SCANNER_POLL_INTERVAL_SECS", "10");
    std::env::set_var("HORT_SCANNER_BATCH_SIZE", "8");
    std::env::set_var("HORT_SCANNER_MAX_ATTEMPTS", "3");
    std::env::set_var("HORT_SCANNER_LOCK_DURATION_SECS", "1800");
    std::env::set_var("HORT_WORKER_ID", "explicit-worker");

    let cfg = WorkerConfig::from_env().expect("parses with overrides");

    assert_eq!(cfg.minimal.log_format, LogFormat::Json);
    assert_eq!(cfg.trivy_bin, PathBuf::from("/opt/trivy"));
    assert_eq!(cfg.osv_scanner_bin, PathBuf::from("/opt/osv-scanner"));
    assert_eq!(cfg.poll_interval.as_secs(), 10);
    assert_eq!(cfg.batch_size, 8);
    assert_eq!(cfg.max_attempts, 3);
    assert_eq!(cfg.lock_duration.as_secs(), 1800);
    assert_eq!(cfg.worker_id, "explicit-worker");
}

/// Assert that the `seed-import` handler is in the dispatcher's
/// registered-kinds set after `build_app_context` finishes. Runs only
/// when `DATABASE_URL` is set (the composition root asserts a current
/// schema before any other DB work, so we need a real pool); skips with
/// a stderr note otherwise.
///
/// Also pins the other always-registered kinds so a regression that
/// silently drops any of them surfaces here.
///
/// **This test has exactly one skip condition, and a dead database is
/// not it.** `build_app_context` is allowed to fail here for one reason
/// only: a configured scanner binary missing from `PATH`, which the
/// composition root reports as a typed [`ScannerUnavailable`]. That is a
/// property of the developer's machine, not of the wiring this test
/// asserts. Every other failure — an unreachable pool, a schema behind
/// the binary, a handler that stopped registering — is the test's
/// subject and fails it. The branch used to swallow all of them alike,
/// so the test reported `ok` against a dead `DATABASE_URL`; it is not a
/// connect-and-discard, so `db_gate_not_silent` never saw it.
///
/// It also touches the shared `DATABASE_URL` target rather than an
/// isolated database (the composition root connects to whatever URL it
/// is configured with), so it carries `#[serial(hort_pg_db)]` and
/// migrates that target itself before calling in — `assert_schema_current`
/// would otherwise pass or fail purely on whether some earlier test
/// binary happened to have migrated it. The migration goes through
/// `connect_or_panic` + `migrate_or_panic` rather than
/// `shared_migrated_pool`, which reads `DATABASE_URL` itself: a sibling
/// test in this binary clears that variable (see `clear_slots`), so the
/// URL has to be passed in explicitly rather than re-read here.
#[tokio::test]
#[serial(hort_pg_db)]
async fn build_app_context_registers_seed_import_handler() {
    let database_url = match LAUNCH_DATABASE_URL.as_deref() {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => {
            eprintln!(
                "DATABASE_URL not set; skipping DB-gated composition smoke \
                 (build_app_context_registers_seed_import_handler)"
            );
            return;
        }
    };
    // Establish the precondition `assert_schema_current` checks rather
    // than inheriting it from whichever test binary happened to migrate
    // the shared target first. Both helpers panic — not skip — when the
    // declared database cannot be reached or migrated, which is the
    // whole point: from here on, a failure means a failure.
    let pool = hort_adapters_postgres::test_support::connect_or_panic(&database_url).await;
    hort_adapters_postgres::test_support::migrate_or_panic(&pool).await;

    // Build a minimal WorkerConfig — same shape as
    // `build_app_context_signature_compiles` below, but pointing at
    // the real test DB.
    let cfg = WorkerConfig {
        minimal: hort_worker::config::MinimalConfig {
            database_url,
            log_format: LogFormat::Pretty,
        },
        storage: StorageConfig::Filesystem {
            root: PathBuf::from("/tmp/hort-worker-smoke-cas"),
        },
        redis_url_evictable: None,
        // Trivy + osv-scanner must be on PATH for the strict
        // fail-fast health-check; `trivy` / `osv-scanner` names
        // mirror the binary defaults so a developer with both
        // installed sees the test exercise the full path. If
        // either is missing, the health-check fails and the test
        // surfaces that as the build_app_context error — which is
        // the correct behaviour: we want operators / CI to know
        // the worker would refuse to boot.
        trivy_enabled: true,
        trivy_bin: PathBuf::from("trivy"),
        trivy_db_dir: None,
        osv_enabled: true,
        osv_scanner_bin: PathBuf::from("osv-scanner"),
        // Cosign provenance OFF for the smoke (the verifier needs a
        // pinned trust root; the smoke exercises the scanner/advisory
        // path, not provenance).
        provenance_cosign_enabled: false,
        provenance_trusted_root_file: None,
        provenance_cosign_public_keys_file: None,
        advisory_osv_url: String::new(),
        advisory_osv_bulk_url: String::new(),
        advisory_osv_vulns_url: String::new(),
        advisory_watch_ecosystems: None,
        poll_interval: std::time::Duration::from_secs(5),
        batch_size: 4,
        // Deliberately NOT `HORT_SCANNER_MAX_ATTEMPTS`'s default of 6:
        // the assertion below is that the dispatcher closes rows out
        // against the operator's number, and at the default it would
        // pass against a hard-coded one too.
        max_attempts: 7,
        // Likewise NOT the default `1`: the assertion below is that the
        // dispatcher reserves the operator's number of slots per class,
        // and at the default it would pass against a hard-coded one too.
        reserved_slots_per_class: 3,
        // Likewise NOT the domain default of 300 s: the assertion below
        // is that the per-class audit answers at the operator's
        // threshold, and at the default it would pass against a
        // hard-coded one too.
        class_service_threshold: std::time::Duration::from_secs(111),
        lock_duration: std::time::Duration::from_secs(900),
        worker_id: "hort-worker-smoke".to_string(),
        finding_merge_allow_informed_downgrade: true,
        rotation_namespaces: std::collections::HashSet::new(),
        public_registry_host: None,
        include_service_account_label: true,
        refcount_reconcile_on_startup: false,
        retention_database_url: None,
        audit_retention_floors: hort_worker::config::AuditRetentionFloors {
            authentication: std::time::Duration::from_secs(180 * 86_400),
            artifact_lifecycle: std::time::Duration::from_secs(1080 * 86_400),
            artifact_downloaded: std::time::Duration::from_secs(90 * 86_400),
            api_token_used: std::time::Duration::from_secs(1080 * 86_400),
        },
        retention_stream_mode: hort_worker::config::RetentionStreamMode::Delete,
        lock_timeout_ms: 120_000,
        metrics_bind_addr: None,
    };

    let output = match hort_worker::composition::build_app_context(&cfg, None, None).await {
        Ok(o) => o,
        Err(e) if e.downcast_ref::<ScannerUnavailable>().is_some() => {
            // The one tolerated failure: the strict fail-fast
            // health-check found no `trivy` / `osv-scanner` on PATH.
            // That is the composition root behaving correctly on a
            // machine without the scanner binaries, and this test
            // asserts wiring shape, not scanner installation.
            eprintln!(
                "skipping the seed-import registration assertion: a configured \
                 scanner binary is not on PATH: {e:#}"
            );
            return;
        }
        Err(e) => panic!(
            "build_app_context failed for a reason other than a missing scanner \
             binary — that is the wiring this test exists to assert, not an \
             environment gap: {e:#}"
        ),
    };

    // One attempt budget, two holders. The scan orchestrator spends its
    // cap to decide the ARTIFACT's terminal state (an exhausted scan
    // records `ScanIndeterminate`, or leaves an already-quarantined
    // artifact alone) and the dispatcher spends this one to decide the
    // ROW's. They are halves of one boundary: a dispatcher that failed
    // the row on a smaller number would leave a terminal row with no
    // verdict behind it, and a larger one would re-drive a scan whose
    // verdict was already recorded. The composition root is the single
    // place that number is read, so this is where the two can be seen
    // to agree.
    assert_eq!(
        output.dispatcher.attempt_cap(),
        cfg.max_attempts,
        "the dispatcher must close rows out against WorkerConfig::max_attempts          (HORT_SCANNER_MAX_ATTEMPTS), the same field ScanOrchestrationConfig::max_attempts          is assigned from"
    );

    // The per-class reserved share reaches the dispatcher, which is the
    // only place it can be seen to: one of the two allocation points it
    // governs — the per-kind run permits — is internal to the process,
    // so a share that was configured and never threaded would be
    // indistinguishable from the default (ADR 0066 D4).
    assert_eq!(
        output.dispatcher.reserved_slots_per_class(),
        cfg.reserved_slots_per_class,
        "the dispatcher must reserve WorkerConfig::reserved_slots_per_class          (HORT_SCANNER_RESERVED_SLOTS_PER_CLASS) slots per non-empty waited-on class"
    );

    // The per-class service threshold reaches the dispatcher, for the
    // sharper version of the same reason: the verdict it feeds is
    // emitted by a DIFFERENT process (`hort-server`'s gauge), so a
    // threshold that was configured here and never threaded would look
    // exactly like one that was never set — the worker's log would
    // simply answer at the default while the operator's gauge answered
    // at theirs (ADR 0066 D5).
    assert_eq!(
        output.dispatcher.class_service_threshold(),
        cfg.class_service_threshold,
        "the dispatcher must audit per-class service against \
         WorkerConfig::class_service_threshold \
         (HORT_TASK_CLASS_SERVICE_THRESHOLD_SECS)"
    );

    let kinds: std::collections::HashSet<&str> =
        output.dispatcher.registered_kinds().into_iter().collect();
    assert!(
        kinds.contains("seed-import"),
        "SeedImportHandler must be registered with the dispatcher; \
         got kinds = {kinds:?}"
    );
    // Pin a small set of always-on siblings as a co-regression check —
    // if the composition root ever silently drops one of these the
    // assertion above would still pass under a partial-wiring
    // refactor.
    for expected in [
        "seed-import",
        "scan",
        "cron-rescan-tick",
        "advisory-watch-tick",
        "quarantine-release-sweep",
        "prefetch-tick",
        // Cascade triad (driver, leaf, retention).
        "prefetch-dependencies",
        "prefetch",
        "prefetch-row-retention-sweep",
        "replay-seen-prune",
        "noop",
    ] {
        assert!(
            kinds.contains(expected),
            "expected always-on dispatcher kind {expected:?} missing; \
             got kinds = {kinds:?}"
        );
    }
    // And the converse for in-process kinds: the server runs them on the
    // replica whose local state they work on, so a worker registering one
    // would claim nothing (they are never queued) and, worse, read as if
    // it did the work.
    for in_process in hort_domain::events::IN_PROCESS_TASK_KINDS {
        assert!(
            !kinds.contains(in_process),
            "in-process kind {in_process:?} must not be registered on the worker; \
             got kinds = {kinds:?}"
        );
    }
}

/// `build_app_context(&cfg).await -> anyhow::Result<WorkerContext>` is
/// the call shape `main` consumes. We can't actually run it without
/// a live Postgres pool, but referencing the function in a `let
/// async move { ... }` block proves at compile time that the shape
/// hasn't drifted from what the binary entrypoint expects.
#[test]
fn build_app_context_signature_compiles() {
    fn _proof() {
        let cfg = WorkerConfig {
            minimal: hort_worker::config::MinimalConfig {
                database_url: String::new(),
                log_format: LogFormat::Pretty,
            },
            storage: StorageConfig::Filesystem {
                root: PathBuf::from("/tmp"),
            },
            redis_url_evictable: None,
            // Load-bearing scanner enable flags.
            trivy_enabled: true,
            trivy_bin: PathBuf::from("trivy"),
            trivy_db_dir: None,
            osv_enabled: true,
            osv_scanner_bin: PathBuf::from("osv-scanner"),
            // Cosign provenance OFF (signature-compiles smoke; provenance
            // is exercised by the hort-app orchestration unit tests).
            provenance_cosign_enabled: false,
            provenance_trusted_root_file: None,
            provenance_cosign_public_keys_file: None,
            advisory_osv_url: String::new(),
            advisory_osv_bulk_url: String::new(),
            advisory_osv_vulns_url: String::new(),
            advisory_watch_ecosystems: None,
            poll_interval: std::time::Duration::from_secs(5),
            batch_size: 4,
            max_attempts: 5,
            reserved_slots_per_class: 1,
            class_service_threshold: std::time::Duration::from_secs(300),
            lock_duration: std::time::Duration::from_secs(900),
            worker_id: String::new(),
            finding_merge_allow_informed_downgrade: true,
            // Rotation reconciler config slots.
            rotation_namespaces: std::collections::HashSet::new(),
            public_registry_host: None,
            // Default `true` posture for the per-SA metric label.
            include_service_account_label: true,
            // Retention composition config slots (ADR 0020).
            refcount_reconcile_on_startup: true,
            retention_database_url: None,
            audit_retention_floors: hort_worker::config::AuditRetentionFloors {
                authentication: std::time::Duration::from_secs(180 * 86_400),
                artifact_lifecycle: std::time::Duration::from_secs(1080 * 86_400),
                artifact_downloaded: std::time::Duration::from_secs(90 * 86_400),
                api_token_used: std::time::Duration::from_secs(1080 * 86_400),
            },
            retention_stream_mode: hort_worker::config::RetentionStreamMode::Delete,
            // Defense-in-depth seal-pool lock_timeout (ADR 0020;
            // default 120000ms; 0 = disabled escape hatch).
            lock_timeout_ms: 120_000,
            // Worker /metrics listener bind (None = off).
            metrics_bind_addr: None,
        };
        // Compiler check only — never awaited. The two `None`s are
        // the `Option<&ExtraTrustAnchors>` and `Option<&Path>`
        // parameters; production callers pass the parsed anchors and
        // the merged subprocess-CA-bundle path from
        // `extra_ca::read_and_propagate()`.
        let _fut: std::pin::Pin<Box<dyn std::future::Future<Output = _>>> = Box::pin(
            hort_worker::composition::build_app_context(&cfg, None, None),
        );
        let _typed: std::pin::Pin<
            Box<
                dyn std::future::Future<
                    Output = anyhow::Result<hort_worker::composition::BuildOutput>,
                >,
            >,
        > = _fut;
    }
    // Function exists; if its body fails to type-check, the test
    // fails at compile time. No runtime work — composition needs a
    // live Postgres pool.
    let _: fn() = _proof;
}
