//! A `type: virtual` repository declared under a format alias — `gradle`,
//! `poetry`, `yarn`, `pnpm` — clears the offline `validate-config` gate
//! with a hosted and a proxy member of the same alias.
//!
//! An alias names a format whose clients speak another format's protocol:
//! the handler registry files the protocol's handler under the alias key as
//! well, so a repository declared with it resolves that handler, and the
//! protocol's route — which runs the virtual member walk — serves it. So the
//! formats a virtual may be declared with are each virtual-serving crate's
//! protocol expanded over the registry, never a list a crate keeps beside
//! the handler's own `alias_formats()`: a hand-kept list is how `yarn`,
//! `pnpm` and `poetry` virtuals were refused at apply while their routes
//! served them.
//!
//! Runs the same `StaticConfigValidator` the `hort-server validate-config`
//! CLI and the gitops boot construct, over row 0 and every lint row, from
//! the composition root's own capability sets — nothing stubbed. The
//! member's format still has to equal the virtual's (row 12), which the
//! last test holds: deriving the virtual-capable set widens which formats a
//! virtual may have, not what it may aggregate.
//!
//! No DB required: the validator is pure over its inputs.

use std::path::PathBuf;
use std::sync::Arc;

use hort_app::lint::{LintConfig, LintFinding, StaticConfigValidator};
use hort_app::storage_backend::EffectiveStorageBackend;
use hort_config::DesiredState;

/// The validator the offline CLI builds — same constructor, same
/// compiled-in facts.
fn cli_validator() -> StaticConfigValidator {
    StaticConfigValidator::new(
        Arc::new(hort_server::format_capabilities::provenance_capable_formats()),
        Arc::new(hort_server::format_capabilities::version_discovery_capable_formats()),
        Arc::new(hort_server::format_capabilities::composite_capable_formats()),
        Arc::new(hort_server::format_capabilities::scan_coverage()),
        Arc::new(hort_server::format_capabilities::virtual_serve_capable_formats()),
        Arc::new(hort_server::format_capabilities::index_upstream_url_formats()),
        Arc::new(hort_server::format_capabilities::upstream_name_prefix_formats()),
        Some(EffectiveStorageBackend::Filesystem),
    )
    .with_grant_lint_base(LintConfig::default())
}

fn repository(name: &str, format: &str, body: &str) -> (PathBuf, Vec<u8>) {
    let yaml = format!(
        "apiVersion: project-hort.de/v1\n\
         kind: ArtifactRepository\n\
         metadata:\n  name: {name}\n\
         spec:\n  name: \"{name}\"\n  format: {format}\n{body}\
         \x20 isPublic: true\n  replicationPriority: local_only\n"
    );
    (
        PathBuf::from(format!("repositories/{name}.yaml")),
        yaml.into_bytes(),
    )
}

fn upstream_mapping(repository: &str) -> (PathBuf, Vec<u8>) {
    let yaml = format!(
        "apiVersion: project-hort.de/v1\n\
         kind: UpstreamMapping\n\
         metadata:\n  name: {repository}\n\
         spec:\n  repository: {repository}\n  pathPrefix: \"\"\n\
         \x20 upstreamUrl: https://upstream.example\n  auth:\n    type: anonymous\n"
    );
    (
        PathBuf::from(format!("upstreams/{repository}.yaml")),
        yaml.into_bytes(),
    )
}

/// A virtual of `virtual_format` over a hosted and a proxy member of
/// `member_format`, the hosted member first so it owns its names.
fn virtual_tree(virtual_format: &str, member_format: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let hosted = format!("{member_format}-internal");
    let proxy = format!("{member_format}-public");
    vec![
        repository(
            &hosted,
            member_format,
            "  type: hosted\n  storage:\n    backend: filesystem\n",
        ),
        repository(
            &proxy,
            member_format,
            "  type: proxy\n  storage:\n    backend: filesystem\n  proxy:\n    \
             upstreamUrl: https://upstream.example\n",
        ),
        upstream_mapping(&proxy),
        repository(
            &format!("{virtual_format}-virt"),
            virtual_format,
            &format!("  type: virtual\n  virtualMembers:\n    - {hosted}\n    - {proxy}\n"),
        ),
    ]
}

/// Row 0, then every lint row: the findings an apply of `files` fails on.
fn rejections(files: Vec<(PathBuf, Vec<u8>)>) -> Vec<String> {
    let desired = DesiredState::parse_files(files).unwrap_or_else(|errs| panic!("{errs}"));
    if let Err(errs) = desired.validate() {
        return vec![errs.to_string()];
    }
    cli_validator()
        .validate(&desired)
        .errors
        .iter()
        .map(|f: &LintFinding| format!("[{:?}] {}", f.rule, f.message))
        .collect()
}

/// Every alias the shipped handlers declare, applied as a virtual over a
/// hosted and a proxy member of the same alias, is accepted.
#[test]
fn every_alias_virtual_over_members_of_its_own_alias_is_accepted() {
    let rejected: Vec<String> = ["gradle", "poetry", "yarn", "pnpm"]
        .into_iter()
        .flat_map(|alias| rejections(virtual_tree(alias, alias)))
        .collect();
    assert!(
        rejected.is_empty(),
        "an alias virtual is refused at apply:\n  {}",
        rejected.join("\n  ")
    );
}

/// The alias is in the virtual-capable set because its handler is filed
/// under it, and for no other reason — a format no handler is filed under
/// stays refused, with the derived set rendered in the message.
#[test]
fn a_format_no_handler_is_filed_under_stays_refused_as_a_virtual() {
    let rejected = rejections(virtual_tree("bower", "bower"));
    assert!(
        rejected
            .iter()
            .any(|r| r.contains("VirtualRepositoryRequiresVirtualServe")
                && r.contains("`poetry`")
                && r.contains("`yarn`")),
        "{rejected:?}"
    );
}

/// Apply still requires a member's format to equal the virtual's: an
/// alias virtual over members of its protocol's own key is refused, so the
/// widened set admits no cross-format aggregate.
#[test]
fn an_alias_virtual_over_members_of_its_protocol_key_is_refused() {
    let rejected = rejections(virtual_tree("poetry", "pypi"));
    assert!(
        rejected
            .iter()
            .any(|r| r.contains("VirtualMemberFormatNotEnforced")),
        "{rejected:?}"
    );
}
