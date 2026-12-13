//! The prefetch planner's selection, through each format's real
//! comparator, does not depend on the order upstream listed the versions.
//!
//! `PrefetchUseCase::plan` sorts the candidates newest-first and truncates
//! to the policy depth. Two things can make that selection follow the
//! input order instead of the version set: a comparator that is not a
//! total order (Maven's `MNG-6568` triple), and two spellings of one
//! version that compare `Equal` (`1` and `1.0`). The sets below hold both,
//! and every permutation of each must plan the same versions in the same
//! order.

use chrono::Utc;
use hort_app::use_cases::prefetch_use_case::PrefetchUseCase;
use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::entities::managed_by::ManagedBy;
use hort_domain::entities::repository::{
    IndexMode, PrefetchPolicy, PrefetchTrigger, ReplicationPriority, Repository, RepositoryFormat,
    RepositoryType,
};
use hort_domain::ports::format_handler::VersionOrdering;
use uuid::Uuid;

use crate::maven::MavenVersionOrdering;
use crate::npm::NpmSemverOrdering;
use crate::pypi::Pep440Ordering;
use crate::version_ordering_laws::permutations;

fn repository(depth: u32) -> Repository {
    Repository {
        id: Uuid::nil(),
        key: "selection".into(),
        name: "selection".into(),
        description: None,
        format: RepositoryFormat::Maven,
        repo_type: RepositoryType::Proxy,
        storage_backend: "filesystem".into(),
        storage_path: "/data/repos/selection".into(),
        upstream_url: Some("https://upstream.example".into()),
        index_upstream_url: None,
        is_public: true,
        download_audit_enabled: false,
        replication_priority: ReplicationPriority::OnDemand,
        promotion: None,
        curation_rule_names: Vec::new(),
        index_mode: IndexMode::ReleasedOnly,
        prefetch_policy: PrefetchPolicy {
            enabled: true,
            triggers: vec![PrefetchTrigger::Scheduled],
            depth,
            ..PrefetchPolicy::default()
        },
        created_at: Utc::now(),
        updated_at: Utc::now(),
        managed_by: ManagedBy::Local,
        managed_by_digest: None,
    }
}

/// Assert every permutation of `upstream` plans `expected`, with `held`
/// already in the catalog.
fn assert_plan_is_order_independent(
    ordering: &dyn VersionOrdering,
    upstream: &[&str],
    held: &[&str],
    depth: u32,
    expected: &[&str],
) {
    let repo = repository(depth);
    let held: Vec<(String, QuarantineStatus)> = held
        .iter()
        .map(|v| (v.to_string(), QuarantineStatus::Released))
        .collect();
    for listed in permutations(upstream) {
        let plan = PrefetchUseCase::new().plan(
            &repo,
            "pkg",
            PrefetchTrigger::Scheduled,
            &listed,
            &held,
            ordering,
        );
        assert_eq!(
            plan.versions, expected,
            "upstream listed as {listed:?} must plan the same versions"
        );
    }
}

/// `MNG-6568`'s triple: under a cycle, depth 1 planned a different
/// "newest" depending on the listing.
#[test]
fn maven_plan_over_the_mng_6568_triple_does_not_depend_on_listing_order() {
    assert_plan_is_order_independent(
        &MavenVersionOrdering,
        &["0", "x", "0-alpha"],
        &[],
        1,
        &["x"],
    );
}

/// `1`, `1.0` and `1-ga` are one Maven version; truncation at depth 2
/// keeps the same two of them whatever the listing.
#[test]
fn maven_plan_over_equal_spellings_does_not_depend_on_listing_order() {
    assert_plan_is_order_independent(
        &MavenVersionOrdering,
        &["0", "x", "0-alpha", "1", "1.0", "1-ga"],
        &[],
        2,
        &["1.0", "1-ga"],
    );
    // Held `0`: everything at or below it is not newer.
    assert_plan_is_order_independent(
        &MavenVersionOrdering,
        &["0", "x", "0-alpha", "1", "1.0", "1-ga"],
        &["0"],
        4,
        &["1.0", "1-ga", "1", "x"],
    );
}

#[test]
fn pypi_plan_over_equal_spellings_does_not_depend_on_listing_order() {
    assert_plan_is_order_independent(
        &Pep440Ordering,
        &["1.0", "1.0.0", "1.0-rc1", "1.0rc1", "0.9", "1.0+local"],
        &[],
        3,
        &["1.0+local", "1.0.0", "1.0"],
    );
}

#[test]
fn npm_plan_over_equal_spellings_does_not_depend_on_listing_order() {
    assert_plan_is_order_independent(
        &NpmSemverOrdering,
        &["1.0.0", "v1.0.0", "1.0.0+build", "1.0.0-rc.1", "0.9.0", "1"],
        &[],
        3,
        &["v1.0.0", "1.0.0+build", "1.0.0"],
    );
}
