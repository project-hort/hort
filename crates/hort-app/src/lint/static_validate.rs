//! `StaticConfigValidator` — the snapshot-free subset of the gitops
//! apply-time validation/lint pass, extracted as a **pure** value.
//!
//! # Why this exists
//!
//! The apply pipeline ([`ApplyConfigUseCase::run_pre_write_validation`])
//! runs a sequence of config checks before the first managed-write. Some
//! depend on the current-state snapshot or the live worker registry and
//! are kept inline on the apply path; the rest are **desired-only**
//! functions of static deployment facts. This struct holds exactly those
//! static facts and runs exactly those checks, so the same logic can be
//! reused by the offline `hort-server validate-config` command **without**
//! drifting from what apply enforces — the no-drift guarantee. The struct
//! cannot hold a snapshot or a port, so the snapshot-free invariant is
//! *structural*, not conventional.
//!
//! # Purity contract
//!
//! [`StaticConfigValidator::validate`] runs the rows **in apply's row
//! order**, **collecting all findings** — no early return, no metric
//! emission, no `tracing`. The caller owns surfacing:
//!
//! - **apply** ([`crate::use_cases::apply_config_use_case`]) walks the
//!   report and, on the **first rule with error findings**, emits that
//!   rule's `hort_apply_config_linter_total` metric (where the rule has
//!   one — see [`LinterRule::metric_rule`]) once per finding, then aborts
//!   with that rule's `AppError::Domain(DomainError::Validation(_))`.
//!   Warnings are non-aborting. This reproduces the historical
//!   first-failing-row-aborts behaviour byte-identically.
//! - the **validate-config CLI** may surface every finding at once
//!   (collect-all — strictly more information, same reject *set*).
//!
//! Each [`LintFinding`] carries the [`LinterRule`] that produced it (not
//! a bare string) precisely so the apply caller can emit the per-rule
//! metric; the validator itself emits nothing.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use chrono::Utc;
use hort_config::envelope::Envelope;
use hort_config::permission_grant::GrantSubjectSpec;
use hort_config::scan_policy::ScanPolicySpec;
use hort_config::scope::ScopeSpec;
use hort_config::DesiredState;
use hort_domain::entities::managed_by::ManagedBy;
use hort_domain::entities::rbac::{ClaimMapping, GrantSubject, Permission, PermissionGrant};
use hort_domain::entities::scan_policy::{
    NegligibleAction, ProvenanceConfigError, ProvenanceConfigWarning, ProvenanceMode,
    ScanEnforcement, ScanPolicyProjection, SeverityThreshold,
};
use hort_domain::events::PolicyScope;
use uuid::Uuid;

use crate::lint::{LintConfig, RuleAction};
// The ScanPolicy wire->domain provenance mappers are shared
// with apply via `hort_app::provenance` (single source, no duplication).
use crate::provenance::{provenance_identities_from_spec, provenance_mode_from_spec};
use crate::scanning::ScanCoverage;
use crate::storage_backend::EffectiveStorageBackend;

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when
/// `trust_upstream_publish_time = true` collides with a resolved
/// `ScanPolicy.scan_backends.is_empty()`. The metric is emitted once
/// per offending `RepositoryUpstreamMapping`. Catalog entry update
/// ships in the same PR (`docs/metrics-catalog.md` —
/// `hort_apply_config_linter_total` row).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site (no duplicated
/// string literal).
pub(crate) const RULE_TRUST_UPSTREAM_PUBLISH_TIME_REQUIRES_SCAN_BACKENDS: &str =
    "trust_upstream_publish_time_requires_scan_backends";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `PrefetchPolicy`
/// envelope carries a non-`None` `max_age_days`. The field is accepted
/// at apply but the planner ignores it; the linter closes the
/// accepted-but-inert anti-pattern on its canonical exemplar. One
/// increment per offending `PrefetchPolicy`. Catalog entry update ships
/// in the same PR (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED: &str =
    "prefetch_max_age_days_not_implemented";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `PrefetchPolicy`
/// envelope declares `transitive_deps` or `scheduled` on a format whose
/// handler does not declare the `VersionDiscovery` capability group
/// (ADR 0005) — the same accepted-but-inert anti-pattern
/// [`RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED`] closes for
/// `maxAgeDays`. One increment per offending trigger.
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_PREFETCH_TRIGGER_REQUIRES_VERSION_DISCOVERY: &str =
    "prefetch_trigger_requires_version_discovery";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `ScanPolicy` pairs a
/// `scanBackends` entry with a repository whose format that backend
/// cannot analyse — the scanner capability map applied to the apply
/// path. The same accepted-but-inert anti-pattern
/// [`RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED`] closes for
/// `maxAgeDays`, on the scan axis (ADR 0015). One increment per
/// offending finding.
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_SCAN_BACKEND_CAPABILITY: &str = "scan_backend_capability";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `RetentionPolicy`
/// envelope's predicate uses `UnusedFor` — at the root or nested inside
/// a `Composite`. No port supplies a last-download anchor, so the
/// evaluator measures the interval from the artifact's creation time and
/// `UnusedFor(N)` decides exactly what `AgeExceeds(N)` decides; a
/// risk-significant field whose runtime meaning is not the one it names
/// is the ADR 0015 block in its mislabelled (rather than merely inert)
/// form. One increment per offending `RetentionPolicy`. Retired together
/// with the rule — see
/// [`hort_config::desired::validate_retention_unused_for_not_implemented`]
/// for the exact retirement trigger.
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_RETENTION_UNUSED_FOR_NOT_IMPLEMENTED: &str =
    "retention_unused_for_not_implemented";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `ScanPolicy`
/// envelope declares a `licensePolicy` the scan path cannot apply —
/// the evaluator is handed an empty licence list, so every rule in the
/// policy matches nothing. The same accepted-but-inert anti-pattern
/// [`RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED`] closes for
/// `maxAgeDays`, on the licence axis (ADR 0015). One increment per
/// offending `ScanPolicy`. Retired together with the rule — see
/// [`hort_config::desired::validate_scan_policy_license_policy_not_implemented`]
/// for the exact retirement trigger.
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_SCAN_POLICY_LICENSE_POLICY_NOT_IMPLEMENTED: &str =
    "scan_policy_license_policy_not_implemented";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when an `Exclusion`
/// envelope's `scope` names a repository. The finding filter never
/// reads the scope, so the waiver clears its CVE for every repository
/// the parent policy governs — the ADR 0015 block in the form where
/// the operator's edit looks like a narrowing and acts like a
/// widening. One increment per offending `Exclusion`. Retired together
/// with the rule — see
/// [`hort_config::desired::validate_exclusion_scope_not_implemented`].
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_EXCLUSION_SCOPE_NOT_IMPLEMENTED: &str = "exclusion_scope_not_implemented";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `virtualMembers`
/// entry's format differs from its virtual repository's. Only apply
/// compares the two for equality — serve-time member resolution checks
/// that the member's format belongs to the protocol serving the virtual,
/// not that it is the virtual's — so a member of a sibling format is
/// resolved for the virtual's format and owns the names it holds there
/// (ADR 0031 name-level pinning). The same
/// ADR 0015 block on the virtual-aggregation axis. One increment per
/// offending (virtual, member) pair. Retired together with the rule —
/// see
/// [`hort_config::desired::validate_virtual_member_formats_not_enforced`].
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_VIRTUAL_MEMBER_FORMAT_NOT_ENFORCED: &str =
    "virtual_member_format_not_enforced";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `ScanPolicy`
/// envelope declares a `maxArtifactAge`. The cap is parsed, projected,
/// event-sourced and persisted, and the age evaluator that would act on
/// it has no caller on any scan, release or retention path — so no
/// artifact is ever flagged for age. The same accepted-but-inert
/// anti-pattern [`RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED`] closes
/// for `maxAgeDays`, on the staleness axis one policy kind over
/// (ADR 0015). One increment per offending `ScanPolicy`. Retired
/// together with the rule — see
/// [`hort_config::desired::validate_scan_policy_max_artifact_age_not_implemented`]
/// for the exact retirement trigger.
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_SCAN_POLICY_MAX_ARTIFACT_AGE_NOT_IMPLEMENTED: &str =
    "scan_policy_max_artifact_age_not_implemented";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `ScanPolicy`
/// envelope declares the **retired** `compositeVerdictMode`. A composed
/// OCI image's scan verdict decides its manifest's release
/// unconditionally (ADR 0064 D2), so neither value selects anything and
/// nothing reads the field — the same ADR 0015 accepted-but-inert
/// surface [`RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED`] closes for
/// `maxAgeDays`, on the composition axis.
///
/// **Retired, not deferred**, which is why this label does not end in
/// `_not_implemented`: there is no future implementation that gives the
/// field a consumer, so the operator's move is to delete the line and
/// not to wait for a release. In its sharpest form, too — the field used
/// to decide whether the composed verdict reached the artifact at all,
/// so an operator who typed either value was making a threat-model
/// decision that accepting the field now would silently void. The
/// reasoning and the retirement trigger live on
/// [`hort_config::desired::validate_scan_policy_composite_verdict_mode_retired`].
/// One increment per offending `ScanPolicy`. Catalog entry update ships
/// in the same PR (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_SCAN_POLICY_COMPOSITE_VERDICT_MODE_RETIRED: &str =
    "scan_policy_composite_verdict_mode_retired";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when an `ArtifactRepository`
/// envelope declares the deprecated `storage.path`. The field is parsed,
/// persisted and read by nothing that places a blob — placement is the
/// one global CAS adapter selected by `HORT_STORAGE_BACKEND` — so it is
/// the same ADR 0015 accepted-but-inert surface
/// [`RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED`] closes for
/// `maxAgeDays`, on the storage axis.
///
/// **The only rule label defined in this module whose metric result is
/// `warn` rather than `reject`** — the four grant-rule labels in
/// [`crate::lint::permission_grants`] already span all three results,
/// but every inert-field row here rejects. `maxAgeDays` had no writers,
/// so rejecting it failed no existing apply; `storage.path` was
/// effectively mandatory before it became `Option`, so a reject would
/// fail the first apply after an upgrade for every operator at once over
/// a field that changes nothing. The reasoning is on
/// [`hort_config::desired::validate_repository_storage_path_deprecated`],
/// which also carries the retirement trigger. One increment per
/// offending repository. Catalog entry update ships in the same PR
/// (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_REPOSITORY_STORAGE_PATH_DEPRECATED: &str =
    "repository_storage_path_deprecated";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when an `ArtifactRepository`
/// envelope declares the **retired** `quotaBytes`. No use case has ever
/// compared the value to a usage figure, so every byte past the declared
/// limit was admitted — the same ADR 0015 accepted-but-inert surface
/// [`RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED`] closes for
/// `maxAgeDays`, on the capacity axis and in its sharpest form: the
/// apply *range-checked* the field, which is a stronger claim that it
/// works than merely accepting it.
///
/// **Retired, not deferred**, which is why this label does not end in
/// `_not_implemented` like its eleven inert-field siblings: enforcement
/// was decided against rather than postponed, so the operator's move is
/// to delete the line and not to wait for a release. The reasoning and
/// the retirement trigger live on
/// [`hort_config::desired::validate_repository_quota_bytes_retired`].
/// One increment per offending repository. Catalog entry update ships in
/// the same PR (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_REPOSITORY_QUOTA_BYTES_RETIRED: &str = "repository_quota_bytes_retired";

/// `rule` label value for
/// `hort_apply_config_linter_total` emitted when a `ScanPolicy` waives
/// scanning outright (`scanBackends: []`) for a repository whose format
/// composes its artifacts before assessing them — today `oci`, the one
/// format whose handler carries the composite capability.
///
/// A composed OCI image's scan verdict decides its manifest's release,
/// and it is now the **only** verdict that does (ADR 0064 D2): an OCI
/// blob is a composition constituent
/// ([`CompositionRole::of`](hort_domain::types::CompositionRole::of)
/// answers so through the format's own capability), so nothing a layer
/// reports in isolation condemns or clears anything.
/// `ScanOrchestrationUseCase::run_scan` returns `SkippedNoBackends` on an
/// empty backend list **before** a composition is resolved, so under this
/// pairing no manifest the policy governs is ever composed and no image is
/// ever assessed — while the waiver still supplies `ScanWaived` as the
/// release authority, so the images serve. The operator has waived the one
/// analysis that can say anything about an OCI artifact at all.
///
/// The surviving half of the retired
/// `composite_verdict_promoted_requires_scan_backends`, which paired the
/// waiver with `compositeVerdictMode: promoted`. That half stopped being
/// an operator opt-in when the composite verdict became unconditionally
/// authoritative, so what used to need two declarations now needs one —
/// which makes the rejection **wider**, not narrower, and is why it could
/// not stay a per-envelope rule: the second half is now the governed
/// repository's `format`, which no single `ScanPolicy` envelope carries.
///
/// **Scoped to the composing formats deliberately, and this is the
/// load-bearing half.**
/// `scanBackends: []` is a supported, documented operator waiver for
/// every other format — a hosted npm or Maven repository the operator has
/// decided not to scan releases on `ScanWaived` exactly as before, and a
/// blanket ban would delete that surface
/// ([`hort_config::desired::validate_trust_upstream_publish_time_against_scan_backends`]
/// is the only other row that reads an empty list, and it too rejects a
/// *pairing* rather than the waiver itself). What makes a composing
/// format different is not that scanning matters more there but that the
/// composition is the unit of assessment, so a waiver removes the
/// assessment of the artifact rather than of its parts.
///
/// **Not retired by a future implementation**, like
/// [`RULE_TRUST_UPSTREAM_PUBLISH_TIME_REQUIRES_SCAN_BACKENDS`] and unlike
/// the inert-field rows: a waived scan composes nothing under any
/// scanner that ships later. One increment per offending (policy,
/// repository) pairing. Catalog entry update ships in the same PR
/// (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_OCI_REPOSITORY_REQUIRES_SCAN_BACKENDS: &str =
    "oci_repository_requires_scan_backends";

/// `rule` label value for `hort_apply_config_linter_total` emitted when a
/// `type: virtual` repository declares a format no mounted inbound crate
/// serves virtually. Its `virtualMembers` would be persisted as membership
/// edges and served by nothing — the ADR 0015 inert-field block, of which
/// `virtualMembers` was the canonical instance.
///
/// **Not retired by a future implementation**, like
/// [`RULE_PREFETCH_TRIGGER_REQUIRES_VERSION_DISCOVERY`]: the row's answer
/// is derived from each serving crate's statement and the handler
/// registry, so a crate that starts serving virtuals, or a handler that
/// gains an alias, lifts the rejection for those formats with no edit to the
/// row. One increment per offending repository. Catalog entry update ships
/// in the same change (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_VIRTUAL_REPOSITORY_REQUIRES_VIRTUAL_SERVE: &str =
    "virtual_repository_requires_virtual_serve";

/// `rule` label value for `hort_apply_config_linter_total` emitted when a
/// repository declares `proxy.indexUpstreamUrl` on a format no fetch reads
/// the override for. The override would be persisted and never used — the
/// ADR 0015 inert-field block.
///
/// **Not retired by a future implementation**, like
/// [`RULE_VIRTUAL_REPOSITORY_REQUIRES_VIRTUAL_SERVE`]: the row's answer is
/// the set derived from the serving crate's declaration, so a protocol that
/// starts reading the override lifts the rejection for its formats with no
/// edit to the row. One increment per offending repository. Catalog entry
/// update ships in the same change (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_INDEX_UPSTREAM_URL_REQUIRES_CONSUMER: &str =
    "index_upstream_url_requires_consumer";

/// `rule` label value for `hort_apply_config_linter_total` emitted when an
/// `UpstreamMapping` declares `upstreamNamePrefix` against a repository
/// whose format no fetch splices the prefix into. The prefix would be
/// persisted and never sent — the ADR 0015 inert-field block.
///
/// **Not retired by a future implementation**, for
/// [`RULE_INDEX_UPSTREAM_URL_REQUIRES_CONSUMER`]'s reason: the answer is
/// the set derived from the proxy adapter's declaration. One increment per
/// offending mapping. Catalog entry update ships in the same change
/// (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_UPSTREAM_NAME_PREFIX_REQUIRES_CONSUMER: &str =
    "upstream_name_prefix_requires_consumer";

/// `rule` label value for `hort_apply_config_linter_total` emitted when a
/// repository declares a plaintext (`http://`) `proxy.indexUpstreamUrl`
/// whose catch-all `UpstreamMapping` does not carry `insecureUpstreamUrl:
/// true`, or carries TLS material. The index documents are fetched through
/// that mapping re-pointed at the override, so the override would carry the
/// mapping's credential in the clear without the operator's opt-in — and a
/// mapping carrying TLS material cannot be re-pointed at a plaintext URL at
/// all, opt-in or not, because that material requires https.
///
/// **Not retired by a future implementation**: a plaintext index is a
/// credential-leak surface under any implementation, and the opt-in is the
/// only switch (ADR 0010). One increment per offending repository. Catalog
/// entry update ships in the same change (`docs/metrics-catalog.md`).
///
/// Single source of truth shared between [`LinterRule::metric_rule`] and
/// the apply caller's emission site.
pub(crate) const RULE_INDEX_UPSTREAM_URL_PLAINTEXT_REQUIRES_OPT_IN: &str =
    "index_upstream_url_plaintext_requires_opt_in";

/// The snapshot-free apply-config lint rules.
///
/// The discriminant is carried on every [`LintFinding`] so the apply
/// caller can emit `hort_apply_config_linter_total{rule,result}` for the
/// rules that have a metric (see [`Self::metric_rule`]) and reproduce the
/// historical first-failing-row abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinterRule {
    /// Row 2 — `ServiceAccount.federatedIdentities[].issuer` cross-kind FK
    /// against `desired.oidc_issuers`. Reject (no metric today).
    SaIssuerFk,
    /// Row 3 — under-constrained `federatedIdentities[]`.
    /// Advisory warning (no metric, never aborts).
    UnderConstrainedFederatedIdentities,
    /// Row 5 — `trust_upstream_publish_time = true` × resolved
    /// `scan_backends:[]` cross-opt-in collapse. Reject + metric.
    TrustUpstreamPublishTimeRequiresScanBackends,
    /// Row 6 — accepted-but-inert `PrefetchPolicy.max_age_days`.
    /// Reject + metric.
    PrefetchMaxAgeDaysNotImplemented,
    /// Row 6b — a `PrefetchPolicy.triggers` entry (`transitive_deps` /
    /// `scheduled`) that requires the `VersionDiscovery` capability group
    /// on a format whose handler does not declare it. Reject + metric.
    /// The capability set is a required [`StaticConfigValidator::new`]
    /// parameter (see [`StaticConfigValidator::version_discovery_capable_formats`]),
    /// so this row always runs.
    PrefetchTriggerRequiresVersionDiscovery,
    /// Row 7 — provenance-config linter: backend/identity
    /// domain rules + the apply-only no-verifier-format rule (reject) and
    /// the `verify_if_present`-without-identities advisory (warn). No
    /// metric today.
    ProvenanceConfig,
    /// Row 7b — per-repo `storage.backend` ≠ the deployment's effective
    /// global backend. Reject (no metric today).
    RepoStorageBackendMismatch,
    /// Row 7c — a `ScanPolicy.scanBackends` entry paired with a
    /// repository whose format that backend cannot analyse, or a
    /// repository whose format no compiled-in backend covers at all.
    /// Reject + metric. The answer is the scanner capability map
    /// ([`ScanCoverage`](crate::scanning::ScanCoverage)) — the join of
    /// each compiled-in backend's own claim with the shapes each registered
    /// format can store — handed in as a **required**
    /// [`StaticConfigValidator::new`] parameter, so the row always runs
    /// wherever the validator does.
    ScanBackendCapability,
    /// Row 8 — the permission-grant linter
    /// ([`crate::lint::lint_permission_grants`]) run **offline** for the
    /// `validate-config` CLI. Reject *or* warn,
    /// depending on the underlying [`crate::lint::RuleAction`]. Emits
    /// **no** `hort_apply_config_linter_total` metric from the validator:
    /// apply keeps its own (load-bearing) emission on the
    /// real port-built desired set, and the CLI is metric-free — so
    /// [`Self::metric_rule`] returns `None` here.
    PermissionGrant,
    /// Row 9 — a `RetentionPolicy` predicate using `UnusedFor` while no
    /// last-download signal is implemented (the evaluator falls back to
    /// the creation time, so the predicate silently means `AgeExceeds`).
    /// Reject + metric. Appended as the LAST row deliberately: apply
    /// aborts on the first row with error findings, so appending is the
    /// only placement that cannot change which message an already-failing
    /// config rejects with.
    RetentionUnusedForNotImplemented,
    /// Row 10 — a `ScanPolicy.licensePolicy` declaring licence rules the
    /// scan path evaluates against an empty licence list. Reject +
    /// metric. Appended after row 9 for row 9's own reason: a row
    /// inserted anywhere earlier changes which message an
    /// already-failing config rejects with.
    ScanPolicyLicensePolicyNotImplemented,
    /// Row 11 — an `Exclusion.scope` naming a repository while the
    /// finding filter never reads the scope. Reject + metric. Appended
    /// after row 10, same reason.
    ExclusionScopeNotImplemented,
    /// Row 12 — a `virtualMembers` entry whose format differs from its
    /// virtual repository's, which serve-time member resolution does not
    /// compare for equality. Reject + metric. Appended after row 11, same reason.
    VirtualMemberFormatNotEnforced,
    /// Row 13 — a `ScanPolicy.maxArtifactAge` declaring a staleness cap
    /// the age evaluator never applies (it has no production caller).
    /// Reject + metric. Appended after row 12, same reason.
    ScanPolicyMaxArtifactAgeNotImplemented,
    /// Row 14 — two `ServiceAccount` envelopes declaring the same
    /// `fallbackRotation.targetSecret` `(namespace, name)`. Reject (no
    /// metric — see [`Self::metric_rule`]). Appended after row 13, same
    /// reason: apply aborts on the first row with error findings, so
    /// appending is the only placement that leaves every existing
    /// config's reject message exactly as it was.
    SaRotationTargetConflict,
    /// Row 15 — a `ScanPolicy` declaring the **retired**
    /// `compositeVerdictMode`, which no longer selects anything
    /// (ADR 0064 D2). Reject + metric. Appended after row 14, same
    /// reason: apply aborts on the first row with error findings, so
    /// appending is the only placement that leaves every existing
    /// config's reject message exactly as it was.
    ScanPolicyCompositeVerdictModeRetired,
    /// Row 16 — an `ArtifactRepository` declaring the deprecated,
    /// placement-inert `storage.path`. **Warn + metric** — the only
    /// inert-field row that does not reject (see
    /// [`RULE_REPOSITORY_STORAGE_PATH_DEPRECATED`] for why the field's
    /// install base, not a softer reading of ADR 0015, is the
    /// difference). Appended after row 15: it produces no error
    /// findings, so its placement cannot change which message an
    /// already-failing config rejects with either way, and appending
    /// keeps the row order one monotonic list.
    RepositoryStoragePathDeprecated,
    /// Row 17 — an `ArtifactRepository` declaring the **retired**
    /// `quotaBytes`, which nothing has ever enforced. Reject + metric.
    /// Appended after row 16 for row 9's own reason: apply aborts on the
    /// first row with error findings, so appending is the only placement
    /// that leaves every existing config's reject message exactly as it
    /// was.
    RepositoryQuotaBytesRetired,
    /// Row 18 — an **effective** `ScanPolicy` waiving scanning
    /// (`scanBackends: []`) for a repository whose format is in
    /// [`StaticConfigValidator::composite_capable_formats`]. Reject +
    /// metric. The reasoning, and why the row is scoped to the composing
    /// formats rather than a blanket ban on the waiver, is on
    /// [`RULE_OCI_REPOSITORY_REQUIRES_SCAN_BACKENDS`].
    ///
    /// Evaluated over the **effective** pairing, not the declared scope —
    /// it shares row 7c's resolver
    /// ([`effective_repositories_for`]) for the reason row 7c does: a
    /// global waiver never reaches a repository that declares a policy of
    /// its own, so linting the declared scope would reject a pairing the
    /// runtime never forms.
    ///
    /// Appended after row 17 for row 9's own reason: apply aborts on the
    /// first row with error findings, so appending is the only placement
    /// that leaves every existing config's reject message exactly as it
    /// was. That ordering is why the row is collected at the end of
    /// [`StaticConfigValidator::validate`] in its own walk rather than
    /// inside the rows 7/7c pass — `static_validator_and_apply_agree_on_reject_rule`
    /// compares the report's **first** error against the apply table's
    /// first row with findings, so a finding pushed at row 7c's position
    /// while the table entry sits last would make the two disagree.
    OciRepositoryRequiresScanBackends,
    /// Row 19 — a `type: virtual` repository whose format is absent from
    /// [`StaticConfigValidator::virtual_serve_capable_formats`], the formats
    /// some mounted inbound crate serves virtually. Reject +
    /// metric. The set is a **required** [`StaticConfigValidator::new`]
    /// parameter, so the row always runs wherever the validator does.
    ///
    /// Appended after row 18 for row 9's own reason: apply aborts on the
    /// first row with error findings, so appending is the only placement
    /// that leaves every existing config's reject message exactly as it
    /// was.
    VirtualRepositoryRequiresVirtualServe,
    /// Row 20 — a repository declaring `proxy.indexUpstreamUrl` whose
    /// format is absent from
    /// [`StaticConfigValidator::index_upstream_url_formats`], the formats
    /// whose fetches read the override. Reject + metric. The set is a
    /// **required** [`StaticConfigValidator::new`] parameter, so the row
    /// always runs wherever the validator does.
    ///
    /// Appended after row 19 for row 9's own reason. The rejection used to
    /// be part of row 0, so a configuration that also carries a row 1–19
    /// error now aborts on that error first; the set of configurations
    /// refused is unchanged.
    IndexUpstreamUrlRequiresConsumer,
    /// Row 21 — an `UpstreamMapping` declaring `upstreamNamePrefix` whose
    /// repository's format is absent from
    /// [`StaticConfigValidator::upstream_name_prefix_formats`], the formats
    /// whose fetches carry the prefix. Reject + metric. A **required**
    /// [`StaticConfigValidator::new`] parameter, for row 20's reason.
    ///
    /// Appended after row 20, and formerly part of row 0, for row 20's
    /// reasons.
    UpstreamNamePrefixRequiresConsumer,
    /// Row 22 — a repository declaring a plaintext (`http://`)
    /// `proxy.indexUpstreamUrl` whose catch-all `UpstreamMapping` does not
    /// carry `insecureUpstreamUrl: true` (or which has no catch-all mapping
    /// at all), or carries TLS material, which requires https whatever the
    /// opt-in says. Reject + metric. Pure function of the desired state, so
    /// it needs no composition-root set.
    ///
    /// The cross-object half of the rule a plaintext `upstreamUrl` already
    /// meets per envelope in row 0: one envelope cannot see whether the
    /// mapping the override travels through has opted in. Appended after
    /// row 21 for row 9's own reason — apply aborts on the first row with
    /// error findings, so appending is the only placement that leaves every
    /// existing config's reject message exactly as it was.
    IndexUpstreamUrlPlaintextRequiresOptIn,
}

impl LinterRule {
    /// The `rule` label value `crate::metrics::emit_apply_config_linter`
    /// takes for this rule, or `None` for rules that emit **no**
    /// `hort_apply_config_linter_total` metric today.
    ///
    /// Only the cross-opt-in collapse and the inert-field rejects tick the
    /// counter on the apply path; every other rule emits no linter metric
    /// (verified against `apply_config_use_case::run_pre_write_validation`
    /// — `SaIssuerFk`, `UnderConstrainedFederatedIdentities`, `ProvenanceConfig`,
    /// and `RepoStorageBackendMismatch` have no `emit_apply_config_linter` call). The
    /// returned string is the **same** const the apply caller's emission
    /// site uses (single source of truth — no duplicated literal).
    pub fn metric_rule(&self) -> Option<&'static str> {
        match self {
            Self::TrustUpstreamPublishTimeRequiresScanBackends => {
                Some(RULE_TRUST_UPSTREAM_PUBLISH_TIME_REQUIRES_SCAN_BACKENDS)
            }
            Self::PrefetchMaxAgeDaysNotImplemented => {
                Some(RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED)
            }
            Self::PrefetchTriggerRequiresVersionDiscovery => {
                Some(RULE_PREFETCH_TRIGGER_REQUIRES_VERSION_DISCOVERY)
            }
            Self::ScanBackendCapability => Some(RULE_SCAN_BACKEND_CAPABILITY),
            Self::RetentionUnusedForNotImplemented => {
                Some(RULE_RETENTION_UNUSED_FOR_NOT_IMPLEMENTED)
            }
            Self::ScanPolicyLicensePolicyNotImplemented => {
                Some(RULE_SCAN_POLICY_LICENSE_POLICY_NOT_IMPLEMENTED)
            }
            Self::ExclusionScopeNotImplemented => Some(RULE_EXCLUSION_SCOPE_NOT_IMPLEMENTED),
            Self::VirtualMemberFormatNotEnforced => {
                Some(RULE_VIRTUAL_MEMBER_FORMAT_NOT_ENFORCED)
            }
            Self::ScanPolicyMaxArtifactAgeNotImplemented => {
                Some(RULE_SCAN_POLICY_MAX_ARTIFACT_AGE_NOT_IMPLEMENTED)
            }
            Self::ScanPolicyCompositeVerdictModeRetired => {
                Some(RULE_SCAN_POLICY_COMPOSITE_VERDICT_MODE_RETIRED)
            }
            Self::RepositoryStoragePathDeprecated => {
                Some(RULE_REPOSITORY_STORAGE_PATH_DEPRECATED)
            }
            Self::RepositoryQuotaBytesRetired => Some(RULE_REPOSITORY_QUOTA_BYTES_RETIRED),
            Self::OciRepositoryRequiresScanBackends => {
                Some(RULE_OCI_REPOSITORY_REQUIRES_SCAN_BACKENDS)
            }
            Self::VirtualRepositoryRequiresVirtualServe => {
                Some(RULE_VIRTUAL_REPOSITORY_REQUIRES_VIRTUAL_SERVE)
            }
            Self::IndexUpstreamUrlRequiresConsumer => {
                Some(RULE_INDEX_UPSTREAM_URL_REQUIRES_CONSUMER)
            }
            Self::UpstreamNamePrefixRequiresConsumer => {
                Some(RULE_UPSTREAM_NAME_PREFIX_REQUIRES_CONSUMER)
            }
            Self::IndexUpstreamUrlPlaintextRequiresOptIn => {
                Some(RULE_INDEX_UPSTREAM_URL_PLAINTEXT_REQUIRES_OPT_IN)
            }
            Self::SaIssuerFk
            | Self::UnderConstrainedFederatedIdentities
            | Self::ProvenanceConfig
            | Self::RepoStorageBackendMismatch
            // Row 14 — follows its nearest sibling `SaIssuerFk`, which
            // carries none. The rejection is the whole signal: the
            // operator's two ServiceAccounts name one Secret, and a
            // counter of how often an unchanged config was re-applied
            // adds nothing they would act on.
            | Self::SaRotationTargetConflict
            // Row 8 — the grant linter emits no metric from the validator.
            // `apply_permission_grants` keeps its own emission over the
            // port-built desired set, and the offline `validate-config`
            // path must invent no series at all.
            | Self::PermissionGrant => None,
        }
    }
}

/// Structured fields for an advisory **warning**, carrying the typed values
/// the apply path emits as `tracing::warn!` STRUCTURED fields (operator log /
/// SIEM pipelines key on them). The validator is the single
/// source of these facts; apply formats them for its `warn!` channel and the
/// CLI prints the flat [`LintFinding::message`], so neither channel loses
/// information. `None` on every error finding and on row-8 grant-lint warnings
/// (which carry no structured fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarnContext {
    /// Row 3 — an under-constrained `federatedIdentities[]` entry.
    /// Mirrors the original apply
    /// `warn!(service_account, federated_identity_index, issuer, "…— {detail}")`.
    UnderConstrainedFederatedIdentities {
        /// The owning `ServiceAccount.metadata.name`.
        service_account: String,
        /// 0-based index into `spec.federatedIdentities`.
        federated_identity_index: usize,
        /// The `issuer` reference of the offending FI.
        issuer: String,
        /// The detector's core message (the `{}` the apply log template fills).
        detail: String,
    },
    /// Row 7 — a `provenanceMode: verify_if_present` policy with no
    /// `provenanceIdentities`. Mirrors the original apply `warn!(policy, "…")`.
    ProvenanceVerifyIfPresent {
        /// The offending `ScanPolicy.metadata.name`.
        policy: String,
    },
    /// Row 16 — an `ArtifactRepository` declaring the deprecated
    /// `storage.path`.
    RepositoryStoragePathDeprecated {
        /// The offending `ArtifactRepository.metadata.name`.
        repository: String,
        /// The detector's core sentence (the `{}` the apply log template
        /// fills).
        detail: String,
    },
}

/// A single lint finding tagged with the [`LinterRule`] that produced
/// it. The `rule` is the same discriminant
/// `crate::metrics::emit_apply_config_linter` consumes (via
/// [`LinterRule::metric_rule`]); the CLI just prints `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFinding {
    /// The rule that produced this finding.
    pub rule: LinterRule,
    /// The fully-rendered operator-facing message — the exact string the apply
    /// path historically put in its `Validation` error (errors), or the text
    /// the CLI prints (warnings). For warnings with a [`Self::warn_context`],
    /// the apply path emits the structured fields instead of this flat string.
    pub message: String,
    /// Structured fields for the apply-path `warn!` on advisory warnings (rows
    /// 3 and 7); `None` for errors and for findings with no structured context.
    /// The CLI ignores this and prints [`Self::message`].
    pub warn_context: Option<WarnContext>,
}

impl LintFinding {
    /// A hard-reject finding (no structured warn context).
    fn error(rule: LinterRule, message: String) -> Self {
        Self {
            rule,
            message,
            warn_context: None,
        }
    }

    /// An advisory finding. `warn_context` carries the apply-path structured
    /// `warn!` fields (rows 3 / 7) or `None` (row 8, which has none).
    fn warning(rule: LinterRule, message: String, warn_context: Option<WarnContext>) -> Self {
        Self {
            rule,
            message,
            warn_context,
        }
    }
}

/// The collected output of [`StaticConfigValidator::validate`]. Errors
/// are hard-reject findings (apply aborts on the first rule with any);
/// warnings are advisory (apply emits them but does not abort).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticLintReport {
    /// Hard-reject findings, in apply's row order.
    pub errors: Vec<LintFinding>,
    /// Advisory findings, in apply's row order.
    pub warnings: Vec<LintFinding>,
}

/// The snapshot-free apply-config validator. Holds only **static**
/// deployment facts — no ports, no `CurrentSnapshot`, no `EnvSnapshot`.
pub struct StaticConfigValidator {
    /// Row 7 — the set of repository-format strings some registered
    /// `ProvenancePort` covers (Tier-1 = `{"oci"}`). A `Required`
    /// provenance policy resolving to a format absent from this set is a
    /// hard reject (no verifier ⇒ the artifact would stay `Pending`
    /// forever).
    provenance_capable_formats: Arc<HashSet<String>>,
    /// Row 6b — the set of repository-format strings whose compiled-in
    /// `FormatHandler` declares the `VersionDiscovery` capability group
    /// (ADR 0005). A **required** [`Self::new`] parameter: there is no
    /// runtime default that answers row 6b's rejection question
    /// correctly in either direction, so a caller that forgets to supply
    /// the real set fails to build instead of silently skipping the row.
    /// Production (`gitops_boot` / the offline `validate-config` CLI)
    /// passes the set derived from the real handler registry's own
    /// declarations — never a maintained format list, so a format that
    /// gains (or loses) the capability changes row 6b's verdict with no
    /// edit here.
    version_discovery_capable_formats: Arc<HashSet<String>>,
    /// Row 18 — the set of repository-format strings whose compiled-in
    /// `FormatHandler` carries the composite capability
    /// (`FormatHandler::composite_format`, ADR 0064's 2026-12-05
    /// amendment): the formats whose artifacts are composed before they
    /// are assessed, so a scan waiver removes the assessment of the
    /// artifact rather than of its parts.
    ///
    /// A **required** [`Self::new`] parameter, for row 6b's reason: there
    /// is no default that answers row 18 correctly in either direction.
    /// Empty would silently stop rejecting the waiver for every composing
    /// format, and a maintained format list here would be a statement
    /// about which formats compose held below the formats, a second answer
    /// beside the capability that could drift from it. Production
    /// (`gitops_boot` / the offline `validate-config` CLI) passes the set
    /// derived from the real handler registry's own capability, so a
    /// format that gains or loses the capability changes row 18's verdict
    /// with no edit here.
    composite_capable_formats: Arc<HashSet<String>>,
    /// Row 7c — the scanner capability map: which compiled-in backend can
    /// produce a verdict for which repository format, joined from each
    /// backend's own claim and the shapes each registered format can store
    /// ([`ScanCoverage::join`]).
    ///
    /// A **required** [`Self::new`] parameter, for row 6b's reason: no
    /// default answers row 7c correctly. An empty map would reject every
    /// non-empty `scanBackends` as covering nothing, and a written-out
    /// format list here would be a second statement of what the backends
    /// and the formats already declare — the statement that, keyed by
    /// format name, named no alias and so rejected a backend on a `gradle`
    /// repository that reads the same jars it reads under `maven`.
    /// Production (`gitops_boot` / the offline `validate-config` CLI)
    /// passes the map joined from the build's compiled-in claims and
    /// handler registry.
    scan_coverage: Arc<ScanCoverage>,
    /// Row 19 — the formats some mounted inbound HTTP crate serves as a
    /// `type: virtual` repository, derived by the composition root: each
    /// serving crate states whether its protocol serves virtuals, and the
    /// handler registry expands each that does to every key it resolves,
    /// aliases included. Whether is the crate's fact — member resolution
    /// runs there — and which formats is the registry's; neither is a list
    /// held here.
    ///
    /// A **required** [`Self::new`] parameter, for row 6b's reason: no
    /// default answers row 19 correctly. Empty would refuse every virtual
    /// repository, and a format list written out here would be a second
    /// statement of what the serving routes resolve — the statement that,
    /// keyed by protocol name, refuses a `gradle` virtual the Maven crate
    /// serves. Production (`gitops_boot` / the offline `validate-config`
    /// CLI) passes the composition root's derived set.
    virtual_serve_capable_formats: Arc<HashSet<String>>,
    /// Row 20 — the format registry keys whose fetches read
    /// `proxy.indexUpstreamUrl`: every key whose handler speaks the
    /// protocol the cargo serving crate declares it reads the override
    /// for, assembled by the composition root. The fact is the reading
    /// crate's, not a format name held here.
    ///
    /// A **required** [`Self::new`] parameter, for row 6b's reason: no
    /// default answers row 20 correctly. Empty would refuse every override,
    /// and a format named here is the second statement this field replaced.
    index_upstream_url_formats: Arc<HashSet<String>>,
    /// Row 21 — the format registry keys whose fetches carry an
    /// `UpstreamMapping`'s `upstreamNamePrefix`: every key whose handler
    /// speaks the protocol the proxy adapter declares it splices the
    /// prefix for, assembled by the composition root. A **required**
    /// [`Self::new`] parameter, for row 20's reason.
    upstream_name_prefix_formats: Arc<HashSet<String>>,
    /// Row 7b — the deployment's effective global storage backend kind.
    /// `None` ⇒ row 7b is skipped (the apply harness / a composition that
    /// did not opt in); the CLI always supplies `Some`.
    effective_storage_backend: Option<EffectiveStorageBackend>,
    /// Row 8 — opt-in permission-grant linter. `None`
    /// (the [`Self::new`] default) ⇒ row 8 is **skipped**. `Some(base)` ⇒
    /// row 8 runs (via [`Self::with_grant_lint_base`]), with `base` the
    /// composition-root `LintConfig` (the secure default unless the root
    /// opted out) that the desired state's `PermissionGrantLintConfig`
    /// resolves on top of — identical to apply's resolution. The grant
    /// linter emits **no** metric from here (a [`metrics::NoopRecorder`]
    /// swallows them — validator purity; the CLI is metric-free).
    ///
    /// **Both** production callers opt in: the offline `validate-config`
    /// CLI, and the apply pre-write pass. The latter is what makes the
    /// grant lint's rejection reachable before the apply's first write —
    /// its own grant stage runs after the repository, policy and mapping
    /// writes, so a rejection that only happened there left a refused
    /// tightening beside a committed loosening. The stage keeps its gate
    /// (over the port-built set) and keeps the metric; this row carries
    /// the rejection, and carries no metric.
    grant_lint_base: Option<LintConfig>,
}

impl StaticConfigValidator {
    /// Construct the validator from the static facts the composition root
    /// holds. `effective_storage_backend = None` skips row 7b exactly as
    /// the apply path does when the builder was never called.
    ///
    /// Row 8 (the permission-grant linter) is **off** by default
    /// (`grant_lint_base = None`), so a composition that has no
    /// `LintConfig` to resolve against — a test harness, say — gets a
    /// validator that cannot answer the row rather than one that answers
    /// it from an invented default. Both production callers opt in via
    /// [`Self::with_grant_lint_base`]; see that field's doc.
    ///
    /// Every capability set is a positional, required argument so that no
    /// caller can construct a validator that silently skips a row; how the
    /// composition root assembles them is its own concern, not this
    /// constructor's.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provenance_capable_formats: Arc<HashSet<String>>,
        version_discovery_capable_formats: Arc<HashSet<String>>,
        composite_capable_formats: Arc<HashSet<String>>,
        scan_coverage: Arc<ScanCoverage>,
        virtual_serve_capable_formats: Arc<HashSet<String>>,
        index_upstream_url_formats: Arc<HashSet<String>>,
        upstream_name_prefix_formats: Arc<HashSet<String>>,
        effective_storage_backend: Option<EffectiveStorageBackend>,
    ) -> Self {
        Self {
            provenance_capable_formats,
            version_discovery_capable_formats,
            composite_capable_formats,
            scan_coverage,
            virtual_serve_capable_formats,
            index_upstream_url_formats,
            upstream_name_prefix_formats,
            effective_storage_backend,
            grant_lint_base: None,
        }
    }

    /// Enable row 8 (the permission-grant linter) with `base` as the
    /// composition-root `LintConfig` (the secure [`LintConfig::default`]
    /// unless the root opted out via `with_lint_config`).
    ///
    /// Both production callers call this, for the same reason and with the
    /// same `base`: [`Self::validate`] reproduces the grant verdict without
    /// a DB, so the offline `validate-config` CLI can report it and the
    /// apply pre-write pass can *reject* on it before entering a stage that
    /// writes. What licenses the offline reproduction is that the grant
    /// rules read only the subject shape, the permission and whether the
    /// grant is repo-scoped — never a resolved id value (see
    /// [`Self::collect_permission_grants`]).
    ///
    /// Builder, not a `new` argument, so a caller with no `LintConfig` in
    /// hand gets row 8 disabled by construction rather than defaulted.
    pub fn with_grant_lint_base(mut self, base: LintConfig) -> Self {
        self.grant_lint_base = Some(base);
        self
    }

    /// Run every snapshot-free check over `desired`, **in apply's row
    /// order**, collecting all findings. Pure — no ports, no DB, no
    /// `EnvSnapshot`, no metric or `tracing` emission. The caller owns
    /// surfacing (see the module docs).
    pub fn validate(&self, desired: &DesiredState) -> StaticLintReport {
        let mut report = StaticLintReport::default();

        // Row 2 — SA→issuer cross-kind FK (desired-only; the historical
        // `snapshot` arg was already unused — it lints against
        // `desired.oidc_issuers`).
        for message in validate_service_account_issuer_fk(desired) {
            report
                .errors
                .push(LintFinding::error(LinterRule::SaIssuerFk, message));
        }

        // Row 3 — under-constrained federatedIdentities advisory. The
        // `message` is the FULLY-RENDERED line the CLI prints; the
        // `warn_context` carries the typed fields the apply path re-emits as
        // structured `warn!` fields (service_account / federated_identity_index
        // / issuer), byte-identically to the original.
        for env in &desired.service_accounts {
            for finding in hort_config::detect_under_constrained_federated_identities(env) {
                report.warnings.push(LintFinding::warning(
                    LinterRule::UnderConstrainedFederatedIdentities,
                    format!(
                        "gitops apply: under-constrained federatedIdentities — {}",
                        finding.message
                    ),
                    Some(WarnContext::UnderConstrainedFederatedIdentities {
                        service_account: finding.service_account.clone(),
                        federated_identity_index: finding.index,
                        issuer: finding.issuer.clone(),
                        detail: finding.message.clone(),
                    }),
                ));
            }
        }

        // Row 5 — trust_upstream_publish_time × scan_backends:[].
        for err in hort_config::desired::validate_trust_upstream_publish_time_against_scan_backends(
            desired,
        ) {
            report.errors.push(LintFinding::error(
                LinterRule::TrustUpstreamPublishTimeRequiresScanBackends,
                err.to_string(),
            ));
        }

        // Row 6 — accepted-but-inert PrefetchPolicy.max_age_days.
        for err in hort_config::desired::validate_prefetch_max_age_days_not_implemented(desired) {
            report.errors.push(LintFinding::error(
                LinterRule::PrefetchMaxAgeDaysNotImplemented,
                err.to_string(),
            ));
        }

        // Row 6b — PrefetchPolicy.triggers entries that require the
        // VersionDiscovery capability group on a format whose handler
        // does not declare it.
        for err in hort_config::desired::validate_prefetch_triggers_require_version_discovery(
            desired,
            self.version_discovery_capable_formats.as_ref(),
        ) {
            report.errors.push(LintFinding::error(
                LinterRule::PrefetchTriggerRequiresVersionDiscovery,
                err.to_string(),
            ));
        }

        // Rows 7 and 7c — the per-`ScanPolicy` pass.
        self.collect_scan_policy_rows(desired, &mut report);

        // Row 7b — per-repo vs global storage-backend mismatch.
        for message in self.collect_repo_storage_backend_mismatch(desired) {
            report.errors.push(LintFinding::error(
                LinterRule::RepoStorageBackendMismatch,
                message,
            ));
        }

        // Row 8 — the permission-grant linter. Runs for both callers that
        // opted in via `with_grant_lint_base` (the offline CLI, and the
        // apply pre-write pass — which rejects on it before any stage
        // writes); skipped when no `LintConfig` was supplied.
        if let Some(base) = self.grant_lint_base.as_ref() {
            self.collect_permission_grants(base, desired, &mut report);
        }

        // Row 9 — a RetentionPolicy predicate using `UnusedFor` (root or
        // nested) while no last-download signal is implemented. Last in
        // row order on purpose: apply aborts on the first row with error
        // findings, so appending leaves every existing config's reject
        // message exactly as it was.
        for err in hort_config::desired::validate_retention_unused_for_not_implemented(desired) {
            report.errors.push(LintFinding::error(
                LinterRule::RetentionUnusedForNotImplemented,
                err.to_string(),
            ));
        }

        // Rows 10, 11 and 12 — the three further accepted-but-inert
        // operator surfaces (ADR 0015): a `licensePolicy` the scan path
        // evaluates against no licences, an `Exclusion.scope` the
        // finding filter never reads, and a `virtualMembers` entry whose
        // format nothing compares against the virtual's. Appended after
        // row 9, in that order, for row 9's own reason — apply aborts on
        // the first row with error findings, so appending is the only
        // placement that leaves every existing config's reject message
        // exactly as it was.
        for err in
            hort_config::desired::validate_scan_policy_license_policy_not_implemented(desired)
        {
            report.errors.push(LintFinding::error(
                LinterRule::ScanPolicyLicensePolicyNotImplemented,
                err.to_string(),
            ));
        }
        for err in hort_config::desired::validate_exclusion_scope_not_implemented(desired) {
            report.errors.push(LintFinding::error(
                LinterRule::ExclusionScopeNotImplemented,
                err.to_string(),
            ));
        }
        for err in hort_config::desired::validate_virtual_member_formats_not_enforced(desired) {
            report.errors.push(LintFinding::error(
                LinterRule::VirtualMemberFormatNotEnforced,
                err.to_string(),
            ));
        }

        // Row 13 — a `ScanPolicy.maxArtifactAge` declaring a staleness
        // cap the age evaluator never applies (ADR 0015). Appended after
        // row 12 for row 9's own reason — apply aborts on the first row
        // with error findings, so appending is the only placement that
        // leaves every existing config's reject message exactly as it
        // was.
        for err in
            hort_config::desired::validate_scan_policy_max_artifact_age_not_implemented(desired)
        {
            report.errors.push(LintFinding::error(
                LinterRule::ScanPolicyMaxArtifactAgeNotImplemented,
                err.to_string(),
            ));
        }

        // Row 14 — two ServiceAccounts declaring one
        // `fallbackRotation.targetSecret`. The reconciler's ownership
        // barrier makes one of the two collide on every tick, so the
        // configuration cannot do what it says (ADR 0015). Appended
        // after row 13 for row 9's own reason — apply aborts on the
        // first row with error findings, so appending is the only
        // placement that leaves every existing config's reject message
        // exactly as it was.
        for message in validate_service_account_rotation_target_conflicts(desired) {
            report.errors.push(LintFinding::error(
                LinterRule::SaRotationTargetConflict,
                message,
            ));
        }

        // Row 15 — a `ScanPolicy` declaring the retired
        // `compositeVerdictMode`. The composed image's verdict decides
        // its manifest's release unconditionally (ADR 0064 D2), so
        // neither value selects anything and nothing reads the field —
        // accepting it while nothing reads it is the ADR 0015
        // inert-field block, and in its sharpest form, because the field
        // used to decide whether the composed verdict reached the
        // artifact at all. Appended after row 14 for row 9's own
        // reason — apply aborts on the first row with error findings, so
        // appending is the only placement that leaves every existing
        // config's reject message exactly as it was.
        for err in
            hort_config::desired::validate_scan_policy_composite_verdict_mode_retired(desired)
        {
            report.errors.push(LintFinding::error(
                LinterRule::ScanPolicyCompositeVerdictModeRetired,
                err.to_string(),
            ));
        }

        // Row 16 — an `ArtifactRepository` declaring the deprecated
        // `storage.path`. The one inert-field row that WARNS: the field
        // was effectively mandatory before it became `Option`, so a
        // reject would fail the first apply after an upgrade for every
        // operator at once over a value that routes nothing (the
        // reasoning and the retirement trigger live on the detector).
        // Shaped like row 3: the `message` is the FULLY-RENDERED line
        // the CLI prints, and the `warn_context` carries the typed
        // repository key the apply path re-emits as a structured `warn!`
        // field.
        for finding in hort_config::desired::validate_repository_storage_path_deprecated(desired) {
            report.warnings.push(LintFinding::warning(
                LinterRule::RepositoryStoragePathDeprecated,
                format!(
                    "gitops apply: deprecated storage.path — {}",
                    finding.message
                ),
                Some(WarnContext::RepositoryStoragePathDeprecated {
                    repository: finding.repository,
                    detail: finding.message,
                }),
            ));
        }

        // Row 17 — an `ArtifactRepository` declaring the retired
        // `quotaBytes`. Unlike row 16 this one REJECTS: the field is in
        // no documentation, example or deploy file, so there is no
        // install base a reject would park, and unlike its inert-field
        // siblings it was range-checked at apply and echoed back by the
        // admin effective-config response — an operator could watch the
        // field be validated and read it back while nothing compared it
        // to a usage figure. Appended after row 16 for row 9's own
        // reason — apply aborts on the first row with error findings, so
        // appending is the only placement that leaves every existing
        // config's reject message exactly as it was.
        for err in hort_config::desired::validate_repository_quota_bytes_retired(desired) {
            report.errors.push(LintFinding::error(
                LinterRule::RepositoryQuotaBytesRetired,
                err.to_string(),
            ));
        }

        // Row 18 — an effective `ScanPolicy` waiving scanning outright
        // for a repository of a composing format. The composition is the
        // unit of assessment for such an artifact and now the only thing
        // that carries a verdict on one (ADR 0064 D2), and the waiver
        // returns before a composition is resolved — so the images serve
        // on the waiver's own release authority with nothing having
        // assessed them. The waiver stays supported for every other
        // format, which is why this is a separate row rather than a wider
        // reading of row 7c (`collect_oci_scan_waiver` carries the
        // reasoning).
        //
        // Walked here rather than in the rows 7/7c pass even though it
        // shares their tables: the report's first error and the apply
        // table's first row with findings have to name the same row
        // (`static_validator_and_apply_agree_on_reject_rule`), and this
        // row's table entry is last. Appended for row 9's own reason —
        // apply aborts on the first row with error findings, so
        // appending is the only placement that leaves every existing
        // config's reject message exactly as it was.
        let (declared_repos, repos_with_scoped_policy) = effective_scope_tables(desired);
        for env in &desired.scan_policies {
            collect_oci_scan_waiver(
                env,
                &repos_with_scoped_policy,
                &declared_repos,
                &self.composite_capable_formats,
                &mut report,
            );
        }

        // Row 19 — a `type: virtual` repository on a format no mounted
        // inbound crate serves virtually: its `virtualMembers` would be
        // persisted and served by nothing (ADR 0015). Appended after row 18
        // for row 9's own reason — apply aborts on the first row with error
        // findings, so appending is the only placement that leaves every
        // existing config's reject message exactly as it was.
        for err in hort_config::desired::validate_virtual_repository_requires_virtual_serve(
            desired,
            self.virtual_serve_capable_formats.as_ref(),
        ) {
            report.errors.push(LintFinding::error(
                LinterRule::VirtualRepositoryRequiresVirtualServe,
                err.to_string(),
            ));
        }

        // Rows 20 and 21 — a per-format field on a format whose fetches do
        // not read it: persisted and never used (ADR 0015). Appended after
        // row 19 for row 9's own reason.
        for err in hort_config::desired::validate_index_upstream_url_requires_consumer(
            desired,
            self.index_upstream_url_formats.as_ref(),
        ) {
            report.errors.push(LintFinding::error(
                LinterRule::IndexUpstreamUrlRequiresConsumer,
                err.to_string(),
            ));
        }
        for err in hort_config::desired::validate_upstream_name_prefix_requires_consumer(
            desired,
            self.upstream_name_prefix_formats.as_ref(),
        ) {
            report.errors.push(LintFinding::error(
                LinterRule::UpstreamNamePrefixRequiresConsumer,
                err.to_string(),
            ));
        }

        // Row 22 — a plaintext index override the catch-all mapping has not
        // opted into: the override would carry that mapping's credential in
        // the clear. Appended after row 21 for row 9's own reason.
        for err in
            hort_config::desired::validate_index_upstream_url_plaintext_requires_opt_in(desired)
        {
            report.errors.push(LintFinding::error(
                LinterRule::IndexUpstreamUrlPlaintextRequiresOptIn,
                err.to_string(),
            ));
        }

        report
    }

    /// Row 8 — run the permission-grant
    /// linter ([`crate::lint::lint_permission_grants`]) **offline**,
    /// reproducing apply's grant verdict without a DB.
    ///
    /// The apply stage (`apply_permission_grants`) builds the desired
    /// grant set by resolving repository / service-account references to
    /// their **DB ids**. The grant rules, however, read only
    /// `grant.subject` (`Claims(sorted)` / `User(uid)`),
    /// `grant.repository_id.is_none()`, `grant.permission`, and
    /// `sa_owned_user_ids` membership — **never** any id *value*. So the
    /// verdict is invariant to which concrete UUIDs the DB would have
    /// assigned: this method replicates the expansion with
    /// **placeholder** ids (a fixed non-nil repo id when a grant is
    /// repo-scoped; a deterministic per-SA backing-user id), and the
    /// only consistency requirement — that an SA-subject grant's
    /// `User(uid)` matches an entry in `sa_owned_user_ids` — is preserved
    /// by threading the *same* synthetic id into both.
    ///
    /// The [`LintConfig`] is resolved via the shared
    /// [`crate::lint::resolve_effective_lint_config`] — byte-identical to
    /// apply's resolution (single-sourced, no drift).
    ///
    /// Metric-free: the linter emits `hort_apply_config_linter_total`
    /// internally; we run it under a [`metrics::NoopRecorder`] so **no**
    /// series escapes — the validator is pure and the CLI is metric-free.
    /// The apply path keeps its own emission on its own call site.
    fn collect_permission_grants(
        &self,
        base: &LintConfig,
        desired: &DesiredState,
        report: &mut StaticLintReport,
    ) {
        // A fixed, non-nil placeholder repository id. The rules only test
        // `repository_id.is_none()`; the value is never read, so one
        // stable id for every repo-scoped grant is faithful.
        let placeholder_repo_id = Uuid::from_u128(0x6961_6161_0000_0000_0000_0000_0000_0001);

        let mut grants: Vec<PermissionGrant> = Vec::new();
        let mut sa_owned_user_ids: HashSet<Uuid> = HashSet::new();

        // (a) envelope-declared grants — mirrors apply's branch (a).
        for env in &desired.permission_grants {
            // `validate_permission_grant` (row 0 / parse) already gated
            // the permission string, so `from_str` is provably reachable
            // only on a valid value here; fall back to `Read` for totality
            // (matching `PermissionGrantSpec::diff_identity`'s accepted
            // unreachable default) rather than introducing a row-8 error
            // for input row 0 already rejects.
            let permission = Permission::from_str(&env.spec.permission).unwrap_or(Permission::Read);
            // Apply resolves `Some(name)` to the repo's DB id; offline we
            // only need `Some(_)` vs `None` (an unresolved name is row 0's
            // cross-validate concern, not row 8's).
            let repository_id = env.spec.repository.as_ref().map(|_| placeholder_repo_id);
            let subject = match &env.spec.subject {
                GrantSubjectSpec::Claims { required } => {
                    let mut sorted = required.clone();
                    sorted.sort();
                    GrantSubject::Claims(sorted)
                }
                // A malformed userId is row 0's rejection
                // (`validate_permission_grant` checks UUID syntax), and
                // row 0 runs before this row on both the apply and the
                // offline path — so the fallback below is for totality,
                // not a verdict. Should it ever be reached, a non-UUID
                // string yields a fresh placeholder uid: never SA-owned,
                // so it lints exactly as a bare hand-declared direct-user
                // grant, which is the faithful verdict.
                GrantSubjectSpec::User { user_id } => GrantSubject::User(
                    Uuid::parse_str(user_id.trim()).unwrap_or_else(|_| Uuid::new_v4()),
                ),
                // A `serviceAccount` subject resolves (apply-side) to the
                // SA's backing-user UUID and is exempt from the
                // direct-user-grant rule (SA-provenance). Offline we
                // synthesise the SAME deterministic per-SA id branch (b)
                // uses and thread it into `sa_owned_user_ids`, so a
                // global / curate serviceAccount grant lints exactly as
                // it applies (Pass, justified by provenance) rather than
                // tripping the high-privilege reject arm. A dangling SA
                // name is row 0's cross-validate concern.
                GrantSubjectSpec::ServiceAccount { name } => {
                    let backing_user_id = synthetic_sa_backing_user_id(name);
                    sa_owned_user_ids.insert(backing_user_id);
                    GrantSubject::User(backing_user_id)
                }
            };
            grants.push(synthetic_grant(subject, repository_id, permission));
        }

        // (b) ServiceAccount-declared identities. Every declared SA's
        // backing user belongs in the `sa_owned_user_ids` exemption set
        // — explicit SA-subject grant docs resolve to
        // `User(backing_user_id)` and rely on the set to pass the
        // `direct-user-grant-without-justification` rule (non-Admin
        // arm). The set derives from the service-account set itself,
        // unconditionally; the SA envelope contributes no grants (it is
        // identity + federation binding only).
        for env in &desired.service_accounts {
            sa_owned_user_ids.insert(synthetic_sa_backing_user_id(&env.metadata.name));
        }

        // claim_mappings — the `claim-name-collision` rule reads only
        // `claim`; every other field is a placeholder (matches apply's
        // minimal projection).
        let claim_mappings: Vec<ClaimMapping> = desired
            .claim_mappings
            .iter()
            .map(|env| ClaimMapping {
                id: Uuid::new_v4(),
                idp_group: env.spec.idp_group.clone(),
                claim: env.spec.claim.clone(),
                managed_by: ManagedBy::GitOps,
                managed_by_digest: None,
            })
            .collect();

        // Resolve the effective config exactly as apply does (shared
        // pure core — no drift).
        let effective_cfg = crate::lint::resolve_effective_lint_config(base, desired);

        // Run the linter with NO observable side-effects, so the validator
        // stays pure:
        //  - a `NoopRecorder` swallows the `hort_apply_config_linter_total`
        //    series the linter emits internally (the CLI is metric-free);
        //  - a `NoSubscriber` swallows the linter's internal
        //    `tracing::error!("apply-config linter: grant rejected — gitops
        //    apply will fail", repository_id = …)` per-reject lines. Those are
        //    apply-path operator feedback; on the offline validate path they
        //    would (a) duplicate the clean `LintFinding` the CLI prints and
        //    (b) leak this row's synthetic placeholder `repository_id` —
        //    meaningless to an operator. The CLI surfaces every finding via
        //    the returned `outcome`, so suppressing the linter's own logging
        //    loses nothing. (`apply_permission_grants`' own gate keeps both
        //    — untouched.)
        let outcome =
            tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
                metrics::with_local_recorder(&metrics::NoopRecorder, || {
                    crate::lint::lint_permission_grants(
                        &grants,
                        &claim_mappings,
                        &sa_owned_user_ids,
                        &effective_cfg,
                    )
                })
            });

        for violation in &outcome.violations {
            let message = format!(
                "permission-grant linter rule `{}` {}",
                violation.rule,
                match violation.action {
                    RuleAction::Reject =>
                        "rejected this grant/claim-mapping \
                         (secure-by-default — relax via an explicit, \
                         audited operator LintConfig downgrade)",
                    RuleAction::Warn => "flagged this grant/claim-mapping (non-blocking)",
                    // `lint_permission_grants` never records a `Pass`
                    // violation, so this arm is unreachable; kept for
                    // totality.
                    RuleAction::Pass => "passed",
                }
            );
            // Row-8 grant-lint findings carry no structured warn fields: the
            // CLI prints `message`, and the apply pre-write pass renders the
            // error findings into its abort message. The *warn* findings are
            // not surfaced on the apply path at all —
            // `apply_permission_grants`' own gate logs those. So
            // `warn_context` is `None`.
            match violation.action {
                RuleAction::Reject => report
                    .errors
                    .push(LintFinding::error(LinterRule::PermissionGrant, message)),
                RuleAction::Warn => report.warnings.push(LintFinding::warning(
                    LinterRule::PermissionGrant,
                    message,
                    None,
                )),
                RuleAction::Pass => {}
            }
        }
    }

    /// Rows 7 and 7c — the single pass over `desired.scan_policies`.
    ///
    /// Both rows are functions of one `ScanPolicy` envelope plus the
    /// declared repositories' formats, so they share one walk and one
    /// `repo_format_by_name` map. Findings interleave per policy (row 7
    /// then row 7c for each envelope); that is invisible to the apply
    /// caller, which selects findings by [`LinterRule`] rather than by
    /// report position.
    ///
    /// Row 18 reads the same two [`effective_scope_tables`] as row 7c but
    /// is **not** collected here: its report position has to match its
    /// position in the apply table, which is last (see
    /// [`LinterRule::OciRepositoryRequiresScanBackends`]).
    fn collect_scan_policy_rows(&self, desired: &DesiredState, report: &mut StaticLintReport) {
        let repo_format_by_name: HashMap<&str, &str> = desired
            .repositories
            .iter()
            .map(|r| (r.metadata.name.as_str(), r.spec.format.as_str()))
            .collect();
        let (declared_repos, repos_with_scoped_policy) = effective_scope_tables(desired);

        for env in &desired.scan_policies {
            self.collect_provenance_config(env, &repo_format_by_name, report);
            collect_scan_backend_capability(
                env,
                &self.scan_coverage,
                &repos_with_scoped_policy,
                &declared_repos,
                report,
            );
        }
    }

    /// Row 7 — collect one `ScanPolicy`'s provenance-config findings
    /// (errors + the `verify_if_present`-without-identities warning), in
    /// the same sub-order the apply path evaluates: the domain hook
    /// (`NonOffWithoutBackends` → `RequiredWithoutIdentities`, plus the
    /// warn) first, then the apply-only `Required`-no-verifier rule.
    ///
    /// Collect-all: unlike the apply path (which aborts on the first
    /// violation within the row), the caller pushes every policy's
    /// findings so the CLI can surface them all. The apply caller still
    /// aborts on the first error finding — preserving the historical
    /// single-message reject.
    fn collect_provenance_config<'a>(
        &self,
        env: &Envelope<ScanPolicySpec>,
        repo_format_by_name: &HashMap<&'a str, &'a str>,
        report: &mut StaticLintReport,
    ) {
        let policy_name = env.metadata.name.as_str();
        let mode = provenance_mode_from_spec(&env.spec.provenance_mode);

        // (1) Domain hook — backend/identity rules + the warn.
        match provenance_projection_for_lint(env, mode).validate_provenance_config() {
            Err(ProvenanceConfigError::NonOffWithoutBackends) => {
                report.errors.push(LintFinding::error(
                    LinterRule::ProvenanceConfig,
                    format!(
                        "ScanPolicy `{policy_name}`: provenanceMode `{mode}` requires a \
                         non-empty `provenanceBackends` — with no verifier backend the mode \
                         is inert. Set `provenanceBackends: [cosign]` or `provenanceMode: off`."
                    ),
                ));
            }
            Err(ProvenanceConfigError::RequiredWithoutIdentities) => {
                report.errors.push(LintFinding::error(
                    LinterRule::ProvenanceConfig,
                    format!(
                        "ScanPolicy `{policy_name}`: provenanceMode `required` with an empty \
                         `provenanceIdentities` would accept ANY signer (the any-signer \
                         footgun). Declare at least one allowed `{{issuer, san}}` pattern."
                    ),
                ));
            }
            Err(ProvenanceConfigError::KeyedBackendWithInertIdentities) => {
                report.errors.push(LintFinding::error(
                    LinterRule::ProvenanceConfig,
                    format!(
                        "ScanPolicy `{policy_name}`: a `cosign-key`-only scope sets \
                         `provenanceIdentities`, but identity patterns are INERT for the keyed \
                         backend — the pinned public key is the trust anchor (ADR 0039). Remove \
                         `provenanceIdentities`, or add the keyless `cosign` backend that uses them."
                    ),
                ));
            }
            Ok(warnings) => {
                for w in warnings {
                    match w {
                        ProvenanceConfigWarning::VerifyIfPresentWithoutIdentities => {
                            // CLI message folds the policy name in (so the
                            // printed line names it); the `warn_context`
                            // carries `policy` as the structured field the
                            // apply path re-emits byte-identically to the
                            // original `warn!(policy = …, "…")` (review L1).
                            report.warnings.push(LintFinding::warning(
                                LinterRule::ProvenanceConfig,
                                format!(
                                    "gitops apply: ScanPolicy provenanceMode \
                                     `verify_if_present` with empty `provenanceIdentities` — \
                                     tampering is detected (a forged/untrusted signature is \
                                     rejected) but no signer is pinned. Often intended; \
                                     declare `provenanceIdentities` to enforce which signer \
                                     is trusted. (policy: `{policy_name}`)"
                                ),
                                Some(WarnContext::ProvenanceVerifyIfPresent {
                                    policy: policy_name.to_string(),
                                }),
                            ));
                        }
                    }
                }
            }
        }

        // (2) Apply-only rule — `Required` on a no-verifier format.
        if mode == ProvenanceMode::Required {
            if let Some(format) =
                self.first_uncovered_required_format(&env.spec.scope, repo_format_by_name)
            {
                report.errors.push(LintFinding::error(
                    LinterRule::ProvenanceConfig,
                    format!(
                        "ScanPolicy `{policy_name}`: provenanceMode `required` resolves to \
                         repository format `{format}`, which has no registered provenance \
                         verifier (static backend→format capability map; Tier 1 covers `oci` \
                         via cosign). A `required` policy on a no-verifier format leaves \
                         artifacts `Pending` forever (never timer-releasing). Use \
                         `provenanceMode: verify_if_present`/`off`, or scope this policy to an \
                         OCI repository — npm/PyPI/cargo/Maven verifiers are not yet implemented."
                    ),
                ));
            }
        }
    }

    /// Row 7 helper — the first repository format a `Required` policy
    /// scope resolves to that is absent from
    /// [`Self::provenance_capable_formats`] (no verifier), or `None` when
    /// every applicable format is covered.
    ///
    /// - `Repository(name)` → that one repository's format (an
    ///   unresolved name is left to the scope-existence validator and
    ///   treated as "covered" here so this linter does not double-report
    ///   it).
    /// - `Global` → every declared repository's format; the first
    ///   uncovered one (deterministic order) is reported.
    fn first_uncovered_required_format<'a>(
        &self,
        scope: &ScopeSpec,
        repo_format_by_name: &HashMap<&'a str, &'a str>,
    ) -> Option<&'a str> {
        match scope {
            ScopeSpec::Repository(r) => repo_format_by_name
                .get(r.repository.as_str())
                .copied()
                .filter(|format| !self.provenance_capable_formats.contains(*format)),
            ScopeSpec::Global => {
                let mut uncovered: Vec<&str> = repo_format_by_name
                    .values()
                    .copied()
                    .filter(|format| !self.provenance_capable_formats.contains(*format))
                    .collect();
                uncovered.sort_unstable();
                uncovered.into_iter().next()
            }
        }
    }

    /// Row 7b — collect per-repo `storage.backend` mismatches against the
    /// deployment's effective global backend. `None` slot ⇒ no findings
    /// (the cross-check is skipped, identical to the apply path). An
    /// omitted `storage:` block inherits the global backend by
    /// construction, so only a *supplied* backend can disagree.
    ///
    /// Collect-all: unlike the apply path (which aborts on the first
    /// mismatch), this returns every mismatch. The apply caller still
    /// aborts on the first.
    fn collect_repo_storage_backend_mismatch(&self, desired: &DesiredState) -> Vec<String> {
        let Some(eff) = self.effective_storage_backend else {
            return Vec::new();
        };
        let expected = eff.as_spec_str();
        let mut messages = Vec::new();
        for env in &desired.repositories {
            let Some(storage) = env.spec.storage.as_ref() else {
                continue;
            };
            let got = storage.backend.as_str();
            if got != expected {
                messages.push(format!(
                    "ArtifactRepository `{}`: storage.backend `{got}` differs from \
                     the deployment's effective global storage backend `{expected}`. \
                     Per-repository storage backend routing is NOT supported in v2 \
                     — blob placement is the single global storage adapter. Set \
                     storage.backend to `{expected}` (the deployment's backend), or \
                     omit the per-repo `storage:` block entirely to inherit the \
                     deployment backend (the block is \
                     optional, so the omit remedy is actually parseable); \
                     per-repository storage routing is a known future work item.",
                    env.metadata.name
                ));
            }
        }
        messages
    }
}

/// Row 7c — reject a `ScanPolicy.scanBackends` entry that cannot
/// produce a verdict for a repository the policy actually governs.
///
/// The answer is the **scanner capability map** (`coverage`,
/// [`ScanCoverage`]), injected through the validator's required
/// constructor parameter. It used to be read directly, as a record kept
/// in `hort-app`, so that no caller could forget to supply it; a required
/// parameter gives the same guarantee — a caller that forgets it does not
/// compile — and is what lets the map be the **join** of each backend's
/// own claim with the shapes each registered format can store, which
/// `hort-app` cannot compute itself because it links neither the
/// backends' claim crates nor the format handlers. The join is a pure
/// function of values compiled into the binary and reads no
/// `scanner_registry`, so there is no boot-ordering hazard in answering
/// from it here (H20, see [`crate::scanning`]).
///
/// This is ADR 0015's accepted-but-inert rejection on the scan axis: a
/// `scanBackends` entry that produces no verdict for a repository's
/// format reads in the policy as a second scan authority while
/// analysing nothing at runtime, which is precisely the
/// field-accepted-but-inert shape that decision closes fail-closed.
///
/// # The unit of evaluation is the effective pairing, not the scope
///
/// Runtime policy resolution is **repo-scoped wins over global**
/// ([`crate::use_cases::policy_resolution`]), so a global policy never
/// reaches a repository that declares one of its own. Linting the
/// declared scope would therefore reject a global `[trivy, osv]` for an
/// OCI repository whose own scoped policy already says `[trivy]` — a
/// pairing the runtime never forms. This row lints what the runtime
/// will do instead, which is the one deliberate difference from row 7
/// (which lints the declared scope).
///
/// An unresolved scope repository name yields no finding: the
/// scope-existence validator owns that error, and double-reporting one
/// root cause is the behaviour row 7 already avoids.
///
/// An empty `scanBackends` never triggers the row — it is the explicit
/// operator waiver ("this repository is not scanned"), a decision, not
/// an inert pairing.
///
/// Two rejection shapes, both hard errors, deterministic order
/// (policy declaration order × repository declaration order × backend
/// declaration order):
///
/// 1. **The backend does not analyse the format** but another compiled-in
///    backend does — the operator has a fix available, so the message
///    names it.
/// 2. **No compiled-in backend covers the format at all** — choosing a
///    different backend cannot help, so the only honest remedies are the
///    explicit waiver or removing the repository from the scope. Emitted
///    once per (policy, repository): the shape is a property of the
///    format, so repeating it per backend would say the same thing
///    twice.
fn collect_scan_backend_capability(
    env: &Envelope<ScanPolicySpec>,
    coverage: &ScanCoverage,
    repos_with_scoped_policy: &HashSet<&str>,
    declared_repos: &[(&str, &str)],
    report: &mut StaticLintReport,
) {
    if env.spec.scan_backends.is_empty() {
        return;
    }
    let policy_name = env.metadata.name.as_str();
    // The repository's declared `format:` IS the format-handler registry
    // key: the registry holds each handler under its own format string and
    // under every alias it lists (`hort_formats::registry_of`), and the
    // capability map is joined over those same keys. An alias — `gradle`,
    // which resolves the Maven handler — stores the rows its protocol
    // stores, so it is covered exactly where its protocol is; shape 2 is
    // left to a format no registered handler serves, whose rows have no
    // shape any backend reads. The worker pairs on the same map, so what
    // this row accepts is what the scan run invokes.
    for (repo, format) in
        effective_repositories_for(&env.spec.scope, repos_with_scoped_policy, declared_repos)
    {
        let covering = coverage.covering(format);
        if covering.is_empty() {
            report.errors.push(LintFinding::error(
                LinterRule::ScanBackendCapability,
                format!(
                    "ScanPolicy `{policy_name}`: repository `{repo}` (format `{format}`) has \
                     no compiled-in scanner coverage — every {format} artifact would record a \
                     not-applicable assessment, never a scan. Waive scanning explicitly for it \
                     (`scanBackends: []` in a policy scoped to `{repo}`) or exclude it from \
                     this policy's scope."
                ),
            ));
            continue;
        }
        let alternatives = covering
            .iter()
            .map(|b| format!("`{b}`"))
            .collect::<Vec<_>>()
            .join(", ");
        for backend in &env.spec.scan_backends {
            if coverage.covers(backend, format) {
                continue;
            }
            report.errors.push(LintFinding::error(
                LinterRule::ScanBackendCapability,
                format!(
                    "ScanPolicy `{policy_name}`: scanBackends entry `{backend}` cannot analyse \
                     repository `{repo}` (format `{format}`) — static scanner capability map; \
                     `{backend}` produces no verdict for any {format} artifact, so this pairing \
                     would accept at apply and analyse nothing at runtime. Use a backend that \
                     covers {format} ({alternatives}), remove `{backend}` from this policy, or \
                     scope a separate policy to this repository. Coverage per format: \
                     docs/architecture/explanation/scanning-pipeline.md."
                ),
            ));
        }
    }
}

/// Row 18 — reject an **effective** `ScanPolicy` that waives scanning
/// outright (`scanBackends: []`) for a repository whose format is in
/// `composite_capable_formats` — the formats whose handler carries the
/// composite capability, handed in by the validator rather than named
/// here.
///
/// The rejection's reasoning, and why the row is scoped to the composing
/// formats rather than a blanket ban on the waiver, is on
/// [`RULE_OCI_REPOSITORY_REQUIRES_SCAN_BACKENDS`]. In short: the
/// composition is the unit of assessment for an OCI artifact and now the
/// only thing that carries a verdict on one (ADR 0064 D2), and
/// `ScanOrchestrationUseCase::run_scan` returns `SkippedNoBackends` on an
/// empty backend list before a composition is resolved — so the images
/// serve on the waiver's own `ScanWaived` authority with nothing ever
/// having assessed them.
///
/// # The exact complement of row 7c, by construction
///
/// [`collect_scan_backend_capability`] returns early on an empty
/// `scanBackends` — the waiver is a decision, not an inert pairing — and
/// this row returns early on a **non**-empty one. So the two rows
/// partition the `scanBackends` space and neither can restate the
/// other's verdict: row 7c never sees the list this row judges. That is
/// what "a separate rule beside the capability row" means here, and it is
/// why folding the two together would change what row 7c asserts.
///
/// # The unit of evaluation is the effective pairing, not the scope
///
/// Shares row 7c's resolver ([`effective_repositories_for`]) and its
/// reason: runtime policy resolution is repo-scoped-wins-over-global
/// ([`crate::use_cases::policy_resolution`]), so a **global** waiver
/// never reaches an OCI repository that declares a policy of its own and
/// must not be rejected against it. The declared scope carries no format
/// of its own — a `ScanPolicy` is `global` or `{repository: X}`, never
/// `{format: oci}` — so "governs an OCI repository" is a question only
/// the resolved pairing can answer.
///
/// An unresolved scope repository name yields no finding, exactly as in
/// rows 7 and 7c: the scope-existence validator owns that error and
/// double-reporting one root cause is what those rows already avoid.
///
/// One finding per (policy, OCI repository) pairing, in deterministic
/// order (policy declaration order × repository declaration order). A
/// global waiver over three OCI repositories is three findings and names
/// each, because the operator's fix is per repository: a scoped policy
/// for one of them does not answer for the other two.
fn collect_oci_scan_waiver(
    env: &Envelope<ScanPolicySpec>,
    repos_with_scoped_policy: &HashSet<&str>,
    declared_repos: &[(&str, &str)],
    composite_capable_formats: &HashSet<String>,
    report: &mut StaticLintReport,
) {
    if !env.spec.scan_backends.is_empty() {
        return;
    }
    let policy_name = env.metadata.name.as_str();
    for (repo, format) in
        effective_repositories_for(&env.spec.scope, repos_with_scoped_policy, declared_repos)
            .into_iter()
            .filter(|(_, format)| composite_capable_formats.contains(*format))
    {
        report.errors.push(LintFinding::error(
            LinterRule::OciRepositoryRequiresScanBackends,
            format!(
                "ScanPolicy `{policy_name}`: an empty `scanBackends` waives scanning for OCI \
                 repository `{repo}`, whose artifacts are assessed as a composed image and \
                 only as one. The scan returns before a composition is resolved, so no \
                 manifest this policy governs is ever composed and no image is ever \
                 assessed — while the waiver itself is the release authority, so those \
                 images serve with nothing having looked at them. A layer's own findings \
                 cannot stand in: an OCI blob is a composition constituent, so a statement \
                 about its isolated filesystem is a statement about a tree nothing runs \
                 (ADR 0064 D2). Declare the backends that should assess the composition \
                 (`scanBackends: [trivy]`), or scope a policy with backends to `{repo}` so \
                 this waiver no longer governs it. The waiver stays supported for every \
                 non-`{format}` format, where the artifact hort stores is the \
                 artifact it assesses."
            ),
        ));
    }
}

/// The two tables an **effective-scope** `ScanPolicy` row reads, in one
/// declaration both rows share: the declared repositories as
/// `(name, format)` pairs in declaration order, and the names that carry
/// a repository-scoped `ScanPolicy` of their own.
///
/// Rows 7c and 18 are the two, and they must agree about which pairings
/// the runtime forms or the same config would be accepted by one and
/// rejected by the other over the same resolution. Declaration order is
/// what makes both rows' findings deterministic, and every repository
/// either walks has a format by construction — no lookup that could
/// miss.
///
/// The scoped-policy set is why a global policy is linted against *some*
/// repositories and not others: runtime resolution is
/// repo-scoped-wins-over-global
/// ([`crate::use_cases::policy_resolution`]), so a global policy never
/// reaches a repository in this set.
fn effective_scope_tables(desired: &DesiredState) -> (Vec<(&str, &str)>, HashSet<&str>) {
    let declared_repos: Vec<(&str, &str)> = desired
        .repositories
        .iter()
        .map(|r| (r.metadata.name.as_str(), r.spec.format.as_str()))
        .collect();
    let repos_with_scoped_policy: HashSet<&str> = desired
        .scan_policies
        .iter()
        .filter_map(|env| match &env.spec.scope {
            ScopeSpec::Repository(r) => Some(r.repository.as_str()),
            ScopeSpec::Global => None,
        })
        .collect();
    (declared_repos, repos_with_scoped_policy)
}

/// Rows 7c and 18 helper — the declared repositories a policy's
/// `scanBackends` actually govern at runtime, as `(name, format)` pairs in
/// declaration order.
///
/// - `Repository(name)` → that repository alone, and only when it is
///   declared (an unresolved name belongs to the scope-existence
///   validator).
/// - `Global` → every declared repository that does **not** carry a
///   repository-scoped policy of its own, because the scoped one wins
///   and the global never reaches it.
fn effective_repositories_for<'a>(
    scope: &ScopeSpec,
    repos_with_scoped_policy: &HashSet<&str>,
    declared_repos: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    declared_repos
        .iter()
        .copied()
        .filter(|(name, _)| match scope {
            ScopeSpec::Repository(r) => *name == r.repository.as_str(),
            ScopeSpec::Global => !repos_with_scoped_policy.contains(name),
        })
        .collect()
}

/// Row 2 — `ServiceAccount.federatedIdentities[].issuer` cross-kind FK
/// against the *post-apply* set of OidcIssuers, which is exactly
/// `desired.oidc_issuers` (a snapshot issuer
/// being deleted by omission must NOT satisfy the FK). Returns one
/// rendered error string per violation; the caller joins them into a
/// single `DomainError::Validation`.
///
/// Desired-only — the historical apply helper took an unused `_snapshot`
/// argument; this pure form drops it.
fn validate_service_account_issuer_fk(desired: &DesiredState) -> Vec<String> {
    let declared_issuers: HashSet<&str> = desired
        .oidc_issuers
        .iter()
        .map(|e| e.metadata.name.as_str())
        .collect();
    let mut errors = Vec::new();
    for env in &desired.service_accounts {
        for (idx, fi) in env.spec.federated_identities.iter().enumerate() {
            if !declared_issuers.contains(fi.issuer.as_str()) {
                errors.push(format!(
                    "ServiceAccount `{}` references unknown OidcIssuer `{}` via \
                     spec.federatedIdentities[{idx}].issuer — declare a kind: OidcIssuer \
                     with metadata.name `{}` or correct the reference",
                    env.metadata.name, fi.issuer, fi.issuer
                ));
            }
        }
    }
    errors
}

/// Row 14 — two `ServiceAccount` envelopes must not declare the same
/// `fallbackRotation.targetSecret`. Returns one rendered error string
/// per conflicting envelope beyond the first declarer; the caller joins
/// them into a single `DomainError::Validation`.
///
/// A target's identity is `(namespace, name)`: the same Secret *name* in
/// two different namespaces is two Secrets and is fine.
///
/// Why this is a reject and not an advisory: the rotation reconciler's
/// ownership barrier refuses to overwrite a Secret owned by another
/// ServiceAccount, so every tick one of the two SAs collides and never
/// rotates — the operator's declared rotation does not happen. The
/// per-envelope validator cannot see this (it is handed one envelope at
/// a time), which is why the rule lives here rather than in
/// `hort_config::service_account::validate_target_secret`.
///
/// Each finding names the conflicting envelope **and** the first
/// declarer, so three ServiceAccounts sharing one target produce two
/// findings that between them name all three.
///
/// Desired-only, like [`validate_service_account_issuer_fk`]: a target
/// held by a snapshot ServiceAccount being deleted by omission is not a
/// conflict.
fn validate_service_account_rotation_target_conflicts(desired: &DesiredState) -> Vec<String> {
    let mut first_declarer: HashMap<(&str, &str), &str> = HashMap::new();
    let mut errors = Vec::new();
    for env in &desired.service_accounts {
        let Some(rotation) = env.spec.fallback_rotation.as_ref() else {
            continue;
        };
        let target = (
            rotation.target_secret.namespace.as_str(),
            rotation.target_secret.name.as_str(),
        );
        match first_declarer.get(&target) {
            None => {
                first_declarer.insert(target, env.metadata.name.as_str());
            }
            Some(first) => errors.push(format!(
                "ServiceAccount `{}` declares the same \
                 spec.fallbackRotation.targetSecret as ServiceAccount `{first}` \
                 (namespace `{}`, name `{}`) — two ServiceAccounts rotating one Secret \
                 overwrite each other's credential on every tick, so consumers end up \
                 holding the wrong identity; give each ServiceAccount its own \
                 targetSecret",
                env.metadata.name, target.0, target.1
            )),
        }
    }
    errors
}

/// Row 8 — build one synthetic [`PermissionGrant`] for
/// the offline linter. `id` / `created_at` / `managed_by_digest` are
/// placeholders: the grant rules read only `subject`, `repository_id`'s
/// `is_none()`, and `permission`, so these fields never influence the
/// verdict.
fn synthetic_grant(
    subject: GrantSubject,
    repository_id: Option<Uuid>,
    permission: Permission,
) -> PermissionGrant {
    PermissionGrant {
        id: Uuid::new_v4(),
        subject,
        repository_id,
        permission,
        managed_by: ManagedBy::GitOps,
        managed_by_digest: None,
        created_at: Utc::now(),
    }
}

/// Row 8 — a stable synthetic backing-user id for a
/// ServiceAccount, derived deterministically from its name. Only its
/// *consistency* matters: the same id is threaded into both an
/// SA-subject grant's `User(uid)` subject and the `sa_owned_user_ids`
/// exemption set, so the linter's provenance exemption fires exactly as
/// on the apply path (where it would be the SA's real DB
/// `backing_user_id`). A v5 UUID over a fixed namespace keeps distinct
/// SAs distinct and is stable across runs.
fn synthetic_sa_backing_user_id(sa_name: &str) -> Uuid {
    // Fixed, arbitrary namespace UUID for SA-backing-user synthesis.
    const NS: Uuid = Uuid::from_u128(0x5341_4f57_4e45_4400_0000_0000_0000_0001);
    Uuid::new_v5(&NS, sa_name.as_bytes())
}

/// Build the transient [`ScanPolicyProjection`] the
/// domain provenance hook consumes. Only the three provenance fields are
/// load-bearing (the hook reads no others); every other field is a
/// placeholder.
fn provenance_projection_for_lint(
    env: &Envelope<ScanPolicySpec>,
    mode: ProvenanceMode,
) -> ScanPolicyProjection {
    let now = Utc::now();
    ScanPolicyProjection {
        policy_id: Uuid::nil(),
        name: env.metadata.name.clone(),
        scope: PolicyScope::Global,
        severity_threshold: SeverityThreshold::High,
        quarantine_duration_secs: 0,
        require_approval: env.spec.require_approval,
        provenance_mode: mode,
        provenance_backends: env.spec.provenance_backends.clone(),
        provenance_identities: provenance_identities_from_spec(&env.spec.provenance_identities),
        max_artifact_age_secs: None,
        license_policy: serde_json::Value::Null,
        archived: false,
        scan_backends: Vec::new(),
        rescan_interval_hours: 0,
        negligible_action: NegligibleAction::Ignore,
        enforcement: ScanEnforcement::Reject,
        stream_version: 0,
        created_at: now,
        updated_at: now,
    }
}

/// Test doubles for the validator's capability sets: each the set the
/// shipped build derives, as `use_cases::test_support` states it once for
/// every `hort-app` test, so a row judges a test configuration as it judges
/// a deployment's. `hort-app` cannot reach the handler registry or the
/// serving crates (ADR 0008), so each is a statement rather than a
/// derivation — held equal to the derivation by `hort-server`'s
/// `tests/shipped_protocols_agree.rs`, which is what keeps one of these
/// from judging with a larger set than production does and passing.
#[cfg(test)]
pub(crate) mod doubles {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::use_cases::test_support::{
        shipped_index_upstream_url_formats, shipped_upstream_name_prefix_formats,
        shipped_virtual_serve_formats,
    };

    /// Row 19's input: the formats a `type: virtual` repository can be
    /// served for.
    pub(crate) fn served_virtually() -> Arc<HashSet<String>> {
        Arc::new(shipped_virtual_serve_formats())
    }

    /// Row 20's input: the formats whose fetches read
    /// `proxy.indexUpstreamUrl`.
    pub(crate) fn index_upstream_url_readers() -> Arc<HashSet<String>> {
        Arc::new(shipped_index_upstream_url_formats())
    }

    /// Row 21's input: the formats whose fetches carry
    /// `upstreamNamePrefix`.
    pub(crate) fn name_prefix_carriers() -> Arc<HashSet<String>> {
        Arc::new(shipped_upstream_name_prefix_formats())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Test-only now that the provenance mappers moved to `crate::provenance`:
    // `SignerIdentitySpec` is referenced only by fixtures.
    use hort_config::envelope::{ApiVersion, Kind, Metadata};
    use hort_config::oidc_issuer::OidcIssuerSpec;
    use hort_config::repository::{RepositorySpec, StorageSpec};
    use hort_config::retention_policy::RetentionPolicySpec;
    use hort_config::scan_policy::SignerIdentitySpec;
    use hort_config::scope::RepositoryScope;
    use hort_config::service_account::{
        FallbackRotationSpec, FederatedIdentitySpec, ServiceAccountSpec, TargetSecretSpec,
    };
    use hort_config::upstream_mapping::UpstreamMappingSpec;
    use hort_domain::entities::repository::IndexMode;
    use std::collections::BTreeMap;

    fn formats(items: &[&str]) -> Arc<HashSet<String>> {
        Arc::new(items.iter().map(|s| (*s).to_string()).collect())
    }

    fn oci_validator() -> StaticConfigValidator {
        // No test in this module exercises row 6b. Row 18's composing set
        // is the one the shipped registry derives (`oci`), so the row-18
        // tests below read the verdict a deployment reads.
        StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            None,
        )
    }

    // ---- envelope builders (mirror the apply test-module shapes) ------

    fn repo_env(name: &str, format: &str) -> Envelope<RepositorySpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::ArtifactRepository,
            metadata: Metadata { name: name.into() },
            spec: RepositorySpec {
                name: name.into(),
                description: None,
                format: format.into(),
                repo_type: "proxy".into(),
                // No `path`: it is deprecated, and row 16 warns on every
                // declaration — so the shared builder carries the shape
                // this repository's own trees carry, and a test that
                // wants the row-16 finding opts in explicitly rather
                // than every other test in the module inheriting it.
                storage: Some(StorageSpec {
                    backend: "filesystem".into(),
                    path: None,
                }),
                proxy: Some(hort_config::repository::ProxySpec {
                    upstream_url: "https://example.com".into(),
                    index_upstream_url: None,
                }),
                virtual_members: None,
                is_public: true,
                download_audit_enabled: false,
                index_mode: IndexMode::default(),
                prefetch_policy: hort_domain::entities::repository::PrefetchPolicy::default(),
                // `None` for the same reason as `path` above: row 17
                // rejects every declaration, so a shared builder that
                // carried a value would fail every test in the module.
                quota_bytes: None,
                replication_priority: "immediate".into(),
                promotion: None,
                curation_rules: None,
            },
        }
    }

    fn oidc_issuer_env(name: &str) -> Envelope<OidcIssuerSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::OidcIssuer,
            metadata: Metadata { name: name.into() },
            spec: OidcIssuerSpec {
                issuer_url: format!("https://{name}.example.com"),
                audiences: vec!["hort-server".into()],
                jwks_refresh_interval: "1h".into(),
                allowed_algorithms: vec!["RS256".into()],
                require_jti: true,
            },
        }
    }

    /// An SA whose single FI references `issuer` with a repository +
    /// environment claim (well-constrained — no under-constrained warning).
    fn sa_env_well_constrained(name: &str, issuer: &str) -> Envelope<ServiceAccountSpec> {
        let mut claims = BTreeMap::new();
        claims.insert("repository".to_string(), "my-org/my-repo".to_string());
        claims.insert("environment".to_string(), "production".to_string());
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::ServiceAccount,
            metadata: Metadata { name: name.into() },
            spec: ServiceAccountSpec {
                federated_identities: vec![FederatedIdentitySpec {
                    issuer: issuer.into(),
                    claims,
                }],
                fallback_rotation: None,
            },
        }
    }

    /// An SA whose single FI references `issuer` with ONLY a repository
    /// claim (under-constrained — the Class-1 warning shape).
    fn sa_env_under_constrained(name: &str, issuer: &str) -> Envelope<ServiceAccountSpec> {
        let mut claims = BTreeMap::new();
        claims.insert("repository".to_string(), "my-org/my-repo".to_string());
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::ServiceAccount,
            metadata: Metadata { name: name.into() },
            spec: ServiceAccountSpec {
                federated_identities: vec![FederatedIdentitySpec {
                    issuer: issuer.into(),
                    claims,
                }],
                fallback_rotation: None,
            },
        }
    }

    fn upstream_mapping_env(
        name: &str,
        repository: &str,
        upstream_url: &str,
        trust_pt: bool,
    ) -> Envelope<UpstreamMappingSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::UpstreamMapping,
            metadata: Metadata { name: name.into() },
            spec: UpstreamMappingSpec {
                repository: repository.into(),
                path_prefix: "pkg/".into(),
                upstream_url: upstream_url.into(),
                upstream_name_prefix: None,
                auth: hort_config::upstream_mapping::UpstreamAuthSpec {
                    r#type: "anonymous".into(),
                    username: None,
                },
                secret_ref: None,
                insecure_upstream_url: false,
                trust_upstream_publish_time: trust_pt,
                mtls_cert_ref: None,
                mtls_key_ref: None,
                ca_bundle_ref: None,
                pinned_cert_sha256: None,
                allowed_realm_hosts: Vec::new(),
                not_found_cache_seconds: None,
            },
        }
    }

    fn scan_policy_repo_scope(
        name: &str,
        repository: &str,
        mode: &str,
        provenance_backends: Vec<&str>,
        provenance_identities: Vec<SignerIdentitySpec>,
        scan_backends: Vec<&str>,
    ) -> Envelope<ScanPolicySpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::ScanPolicy,
            metadata: Metadata { name: name.into() },
            spec: ScanPolicySpec {
                scope: ScopeSpec::Repository(RepositoryScope {
                    repository: repository.into(),
                }),
                severity_threshold: "high".into(),
                quarantine_duration: "24h".into(),
                require_approval: true,
                provenance_mode: mode.into(),
                provenance_backends: provenance_backends
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                provenance_identities,
                // Absent, like `license_policy`'s `Null`: both are
                // apply-time rejections when declared, so a fixture that
                // is expected to lint cleanly on the dimension under
                // test must leave them inert.
                max_artifact_age: None,
                license_policy: serde_json::Value::Null,
                scan_backends: scan_backends.into_iter().map(str::to_string).collect(),
                rescan_interval_hours: 24,
                negligible_action: "ignore".into(),
                enforcement: "reject".into(),
                composite_verdict_mode: None,
            },
        }
    }

    fn sample_identity_spec() -> SignerIdentitySpec {
        SignerIdentitySpec {
            issuer: "https://token.actions.githubusercontent.com".into(),
            san: "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main"
                .into(),
        }
    }

    /// A global-scope `ScanPolicy` with the given `scan_backends` and no
    /// provenance configuration (so only row 7c can fire).
    fn scan_policy_global(name: &str, scan_backends: Vec<&str>) -> Envelope<ScanPolicySpec> {
        let mut env = scan_policy_repo_scope(name, "unused", "off", vec![], vec![], scan_backends);
        env.spec.scope = ScopeSpec::Global;
        env
    }

    /// A repository-scoped `ScanPolicy` with the given `scan_backends`
    /// and no provenance configuration (so only row 7c can fire).
    fn scan_policy_scoped(
        name: &str,
        repository: &str,
        scan_backends: Vec<&str>,
    ) -> Envelope<ScanPolicySpec> {
        scan_policy_repo_scope(name, repository, "off", vec![], vec![], scan_backends)
    }

    fn capability_errors(report: &StaticLintReport) -> Vec<&LintFinding> {
        report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::ScanBackendCapability)
            .collect()
    }

    /// A `RetentionPolicy` envelope carrying `predicate` verbatim (the
    /// wire form is an opaque `serde_json::Value`) over `AllRepos`, so
    /// nothing but row 9 can fire on it.
    fn retention_policy_env(
        name: &str,
        predicate: serde_json::Value,
    ) -> Envelope<RetentionPolicySpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::RetentionPolicy,
            metadata: Metadata { name: name.into() },
            spec: RetentionPolicySpec {
                predicate,
                scope: serde_json::json!("AllRepos"),
                held_states: Default::default(),
            },
        }
    }

    fn unused_for_errors(report: &StaticLintReport) -> Vec<&LintFinding> {
        report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::RetentionUnusedForNotImplemented)
            .collect()
    }

    // ---- metric_rule() -------------------------------------------------

    #[test]
    fn metric_rule_is_some_only_for_trust_pt_and_prefetch() {
        assert_eq!(
            LinterRule::TrustUpstreamPublishTimeRequiresScanBackends.metric_rule(),
            Some(RULE_TRUST_UPSTREAM_PUBLISH_TIME_REQUIRES_SCAN_BACKENDS)
        );
        assert_eq!(
            LinterRule::PrefetchMaxAgeDaysNotImplemented.metric_rule(),
            Some(RULE_PREFETCH_MAX_AGE_DAYS_NOT_IMPLEMENTED)
        );
        assert_eq!(LinterRule::SaIssuerFk.metric_rule(), None);
        assert_eq!(
            LinterRule::UnderConstrainedFederatedIdentities.metric_rule(),
            None
        );
        assert_eq!(LinterRule::ProvenanceConfig.metric_rule(), None);
        assert_eq!(LinterRule::RepoStorageBackendMismatch.metric_rule(), None);
        assert_eq!(
            LinterRule::ScanBackendCapability.metric_rule(),
            Some(RULE_SCAN_BACKEND_CAPABILITY)
        );
        assert_eq!(
            LinterRule::RetentionUnusedForNotImplemented.metric_rule(),
            Some(RULE_RETENTION_UNUSED_FOR_NOT_IMPLEMENTED)
        );
    }

    // ---- clean desired -------------------------------------------------

    #[test]
    fn clean_desired_yields_empty_report() {
        let desired = DesiredState::default();
        let report = oci_validator().validate(&desired);
        assert!(report.errors.is_empty(), "no errors: {:?}", report.errors);
        assert!(
            report.warnings.is_empty(),
            "no warnings: {:?}",
            report.warnings
        );
    }

    // ---- row 2: SA issuer FK ------------------------------------------

    #[test]
    fn sa_issuer_fk_violation_is_reported() {
        let desired = DesiredState {
            // SA references an issuer that is NOT declared.
            service_accounts: vec![sa_env_well_constrained("ci", "missing-idp")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].rule, LinterRule::SaIssuerFk);
        assert!(report.errors[0].message.contains("ci"));
        assert!(report.errors[0].message.contains("missing-idp"));
    }

    #[test]
    fn sa_issuer_fk_satisfied_when_issuer_declared() {
        let desired = DesiredState {
            oidc_issuers: vec![oidc_issuer_env("github-actions")],
            service_accounts: vec![sa_env_well_constrained("ci", "github-actions")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            report
                .errors
                .iter()
                .all(|f| f.rule != LinterRule::SaIssuerFk),
            "no SA-issuer-FK error expected: {:?}",
            report.errors
        );
    }

    // ---- row 3: under-constrained FI warning --------------------------

    #[test]
    fn under_constrained_fi_is_a_warning_not_an_error() {
        let desired = DesiredState {
            oidc_issuers: vec![oidc_issuer_env("github-actions")],
            service_accounts: vec![sa_env_under_constrained("ci-loose", "github-actions")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
        assert_eq!(report.warnings.len(), 1);
        assert_eq!(
            report.warnings[0].rule,
            LinterRule::UnderConstrainedFederatedIdentities
        );
        let msg = &report.warnings[0].message;
        // The fully-rendered apply log line: the prefix + the detector
        // message (carries SA name, issuer, and the risk detail).
        assert!(msg.contains("under-constrained federatedIdentities"));
        assert!(msg.contains("ci-loose"));
        assert!(msg.contains("github-actions"));
        assert!(msg.contains("discriminating"));
    }

    #[test]
    fn well_constrained_fi_emits_no_warning() {
        let desired = DesiredState {
            oidc_issuers: vec![oidc_issuer_env("github-actions")],
            service_accounts: vec![sa_env_well_constrained("ci-tight", "github-actions")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            report.warnings.is_empty(),
            "well-constrained FI: {:?}",
            report.warnings
        );
    }

    // ---- row 5: trust_pt × scan_backends:[] ---------------------------

    #[test]
    fn trust_pt_with_empty_scan_backends_is_reported() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-mirror", "oci")],
            upstream_mappings: vec![upstream_mapping_env(
                "m1",
                "oci-mirror",
                "https://registry-1.docker.io",
                true,
            )],
            scan_policies: vec![scan_policy_repo_scope(
                "p1",
                "oci-mirror",
                "off",
                vec![],
                vec![],
                vec![], // scan waived → collapse
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::TrustUpstreamPublishTimeRequiresScanBackends)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("oci-mirror"));
        assert!(hits[0].message.contains("p1"));
    }

    #[test]
    fn trust_pt_with_scanner_is_not_reported() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-mirror", "oci")],
            upstream_mappings: vec![upstream_mapping_env(
                "m1",
                "oci-mirror",
                "https://registry-1.docker.io",
                true,
            )],
            scan_policies: vec![scan_policy_repo_scope(
                "p1",
                "oci-mirror",
                "off",
                vec![],
                vec![],
                vec!["trivy"], // scanner runs → no collapse
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            report
                .errors
                .iter()
                .all(|f| f.rule != LinterRule::TrustUpstreamPublishTimeRequiresScanBackends),
            "no collapse error expected: {:?}",
            report.errors
        );
    }

    // ---- row 6: prefetch max_age_days ---------------------------------

    #[test]
    fn prefetch_max_age_days_is_reported() {
        let mut repo = repo_env("npm-proxy", "npm");
        repo.spec.prefetch_policy.max_age_days = Some(90);
        let desired = DesiredState {
            repositories: vec![repo],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::PrefetchMaxAgeDaysNotImplemented)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("npm-proxy"));
        assert!(hits[0].message.contains("maxAgeDays"));
    }

    // ---- row 7: provenance config -------------------------------------

    #[test]
    fn provenance_required_on_no_verifier_format_is_reported() {
        let desired = DesiredState {
            repositories: vec![repo_env("npm-proxy", "npm")],
            scan_policies: vec![scan_policy_repo_scope(
                "p-req-npm",
                "npm-proxy",
                "required",
                vec!["cosign"],
                vec![sample_identity_spec()],
                vec!["trivy"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::ProvenanceConfig)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("npm"));
        assert!(hits[0].message.contains("p-req-npm"));
    }

    #[test]
    fn provenance_non_off_with_empty_backends_is_reported() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_repo_scope(
                "p-no-backends",
                "oci-proxy",
                "verify_if_present",
                vec![],
                vec![sample_identity_spec()],
                vec!["trivy"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::ProvenanceConfig)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("p-no-backends"));
        assert!(hits[0].message.contains("provenanceBackends"));
    }

    #[test]
    fn provenance_required_with_empty_identities_is_reported() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_repo_scope(
                "p-req-no-ids",
                "oci-proxy",
                "required",
                vec!["cosign"],
                vec![],
                vec!["trivy"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::ProvenanceConfig)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("p-req-no-ids"));
        assert!(hits[0].message.contains("provenanceIdentities"));
    }

    #[test]
    fn provenance_keyed_only_with_inert_identities_is_reported() {
        // ADR 0039 §4: a `cosign-key`-only scope that sets `provenanceIdentities`
        // is rejected — the patterns are inert for the keyed backend (the pinned
        // key is the anchor). Exercises the `KeyedBackendWithInertIdentities` arm.
        let desired = DesiredState {
            repositories: vec![repo_env("oci-first-party", "oci")],
            scan_policies: vec![scan_policy_repo_scope(
                "p-keyed-inert-ids",
                "oci-first-party",
                "required",
                vec!["cosign-key"],
                vec![sample_identity_spec()],
                vec!["trivy"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::ProvenanceConfig)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("p-keyed-inert-ids"));
        assert!(hits[0].message.contains("cosign-key"));
        assert!(hits[0].message.contains("provenanceIdentities"));
    }

    #[test]
    fn provenance_verify_if_present_without_identities_is_a_warning() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_repo_scope(
                "p-verify-no-ids",
                "oci-proxy",
                "verify_if_present",
                vec!["cosign"],
                vec![],
                vec!["trivy"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
        let hits: Vec<_> = report
            .warnings
            .iter()
            .filter(|f| f.rule == LinterRule::ProvenanceConfig)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("p-verify-no-ids"));
        assert!(hits[0].message.contains("verify_if_present"));
    }

    #[test]
    fn provenance_global_required_reports_first_uncovered_format() {
        let desired = DesiredState {
            repositories: vec![
                repo_env("oci-proxy", "oci"),
                repo_env("cargo-proxy", "cargo"),
            ],
            scan_policies: vec![Envelope {
                api_version: ApiVersion::V1,
                kind: Kind::ScanPolicy,
                metadata: Metadata {
                    name: "p-global".into(),
                },
                spec: ScanPolicySpec {
                    scope: ScopeSpec::Global,
                    severity_threshold: "high".into(),
                    quarantine_duration: "24h".into(),
                    require_approval: true,
                    provenance_mode: "required".into(),
                    provenance_backends: vec!["cosign".into()],
                    provenance_identities: vec![sample_identity_spec()],
                    max_artifact_age: None,
                    license_policy: serde_json::Value::Null,
                    scan_backends: vec!["trivy".into()],
                    rescan_interval_hours: 24,
                    negligible_action: "ignore".into(),
                    enforcement: "reject".into(),
                    composite_verdict_mode: None,
                },
            }],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::ProvenanceConfig)
            .collect();
        assert_eq!(hits.len(), 1);
        // cargo is the uncovered format (oci is covered).
        assert!(hits[0].message.contains("cargo"));
    }

    #[test]
    fn provenance_repository_scope_unresolved_name_is_treated_as_covered() {
        // A Required policy scoped to a repository that is NOT declared:
        // the name does not resolve, so this linter treats it as covered
        // (the scope-existence validator owns that error) — no
        // provenance error from this rule.
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_repo_scope(
                "p-dangling",
                "does-not-exist",
                "required",
                vec!["cosign"],
                vec![sample_identity_spec()],
                vec!["trivy"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            report
                .errors
                .iter()
                .all(|f| f.rule != LinterRule::ProvenanceConfig),
            "dangling scope must not produce a provenance error: {:?}",
            report.errors
        );
    }

    // ---- row 7b: storage backend mismatch -----------------------------

    #[test]
    fn storage_backend_mismatch_reported_when_backend_some() {
        let mut repo = repo_env("s3-on-fs", "oci");
        repo.spec.storage.as_mut().unwrap().backend = "s3".into();
        let desired = DesiredState {
            repositories: vec![repo],
            ..Default::default()
        };
        let v = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            Some(EffectiveStorageBackend::Filesystem),
        );
        let report = v.validate(&desired);
        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::RepoStorageBackendMismatch)
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("s3"));
        assert!(hits[0].message.contains("filesystem"));
    }

    #[test]
    fn storage_backend_matching_is_not_reported() {
        let repo = repo_env("fs-on-fs", "oci"); // backend = filesystem
        let desired = DesiredState {
            repositories: vec![repo],
            ..Default::default()
        };
        let v = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            Some(EffectiveStorageBackend::Filesystem),
        );
        let report = v.validate(&desired);
        assert!(
            report
                .errors
                .iter()
                .all(|f| f.rule != LinterRule::RepoStorageBackendMismatch),
            "matching backend: {:?}",
            report.errors
        );
    }

    #[test]
    fn storage_backend_none_skips_row_7b() {
        // backend = s3 per repo, but the validator was built with None →
        // row 7b is skipped entirely (the apply-harness behaviour).
        let mut repo = repo_env("s3-unchecked", "oci");
        repo.spec.storage.as_mut().unwrap().backend = "s3".into();
        let desired = DesiredState {
            repositories: vec![repo],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired); // None backend
        assert!(
            report.errors.is_empty(),
            "None backend must skip row 7b: {:?}",
            report.errors
        );
    }

    #[test]
    fn storage_backend_omitted_block_not_reported() {
        let mut repo = repo_env("omitted", "oci");
        repo.spec.storage = None;
        let desired = DesiredState {
            repositories: vec![repo],
            ..Default::default()
        };
        let v = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            Some(EffectiveStorageBackend::S3),
        );
        let report = v.validate(&desired);
        assert!(
            report.errors.is_empty(),
            "omitted storage inherits — no mismatch: {:?}",
            report.errors
        );
    }

    // ---- row 16: deprecated storage.path ------------------------------

    /// The row produces a **warning**, never an error, and the warning
    /// carries the typed repository key in its `WarnContext` so the
    /// apply path can attach it as a structured `tracing` field rather
    /// than leaving it only in prose.
    #[test]
    fn declared_storage_path_warns_and_never_errors() {
        let mut repo = repo_env("legacy-path", "oci");
        repo.spec.storage.as_mut().unwrap().path = Some("/var/lib/hort/legacy-path".into());
        let desired = DesiredState {
            repositories: vec![repo],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);

        assert!(
            report
                .errors
                .iter()
                .all(|f| f.rule != LinterRule::RepositoryStoragePathDeprecated),
            "the deprecation must never reach the error channel — a reject \
             would fail every apply that still carries the field: {:?}",
            report.errors
        );
        let hits: Vec<_> = report
            .warnings
            .iter()
            .filter(|f| f.rule == LinterRule::RepositoryStoragePathDeprecated)
            .collect();
        assert_eq!(hits.len(), 1, "one per declaring repository: {hits:?}");
        assert!(
            hits[0].message.contains("legacy-path")
                && hits[0].message.contains("HORT_STORAGE_BACKEND"),
            "the CLI-printed message names the offender and what does route \
             placement: {}",
            hits[0].message
        );
        assert_eq!(
            hits[0].warn_context,
            Some(WarnContext::RepositoryStoragePathDeprecated {
                repository: "legacy-path".into(),
                detail: hort_config::desired::validate_repository_storage_path_deprecated(&desired)
                    [0]
                .message
                .clone(),
            }),
            "the typed key must reach the apply path, single-sourced from \
             the detector: {:?}",
            hits[0].warn_context
        );
    }

    /// The remedy is silent, on both of its shapes — a declared block
    /// with no `path`, and no block at all.
    #[test]
    fn storage_path_absent_produces_no_warning() {
        for (name, drop_block) in [("keeps-block", false), ("drops-block", true)] {
            let mut repo = repo_env(name, "oci"); // builder carries path: None
            if drop_block {
                repo.spec.storage = None;
            }
            let desired = DesiredState {
                repositories: vec![repo],
                ..Default::default()
            };
            let report = oci_validator().validate(&desired);
            assert!(
                report
                    .warnings
                    .iter()
                    .all(|f| f.rule != LinterRule::RepositoryStoragePathDeprecated),
                "`{name}` declares no path and must be silent: {:?}",
                report.warnings
            );
        }
    }

    /// The row carries a metric, and it is the one rule here whose
    /// result is `warn`. Pinned on the label value rather than on
    /// `is_some()`, because a label that drifts from the catalog is a
    /// silently-renamed series.
    #[test]
    fn row_16_metric_label_matches_the_catalog() {
        assert_eq!(
            LinterRule::RepositoryStoragePathDeprecated.metric_rule(),
            Some("repository_storage_path_deprecated")
        );
    }

    // ---- row 17: retired quotaBytes -----------------------------------

    /// The row **rejects**, unlike its row-16 neighbour: the field is in
    /// no documentation, example or deploy file, so there is no install
    /// base a reject would park, and it was range-checked at apply —
    /// which made it look more load-bearing than the siblings that were
    /// merely accepted.
    #[test]
    fn declared_quota_bytes_is_rejected_once_per_repository() {
        let mut alpha = repo_env("alpha", "oci");
        alpha.spec.quota_bytes = Some(1_073_741_824);
        let mut beta = repo_env("beta", "oci");
        beta.spec.quota_bytes = Some(1);
        let desired = DesiredState {
            repositories: vec![alpha, beta, repo_env("gamma", "oci")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);

        let hits: Vec<_> = report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::RepositoryQuotaBytesRetired)
            .collect();
        assert_eq!(hits.len(), 2, "one per declaring repository: {hits:?}");
        assert!(
            hits[0].message.contains("alpha") && hits[1].message.contains("beta"),
            "each error names its own offender: {hits:?}"
        );
        assert!(
            !hits.iter().any(|f| f.message.contains("gamma")),
            "the repository declaring none is untouched: {hits:?}"
        );
        assert!(
            hits[0].message.contains("retired") && hits[0].message.contains("never enforced"),
            "the operator must read `retired`, not a deferral: {}",
            hits[0].message
        );
        assert!(
            report
                .warnings
                .iter()
                .all(|f| f.rule != LinterRule::RepositoryQuotaBytesRetired),
            "a retirement that only warned would keep accepting the field, \
             which is the anti-pattern rather than a close of it: {:?}",
            report.warnings
        );
    }

    /// The remedy is silent — the counter-assertion that the rejection
    /// is not over-broad. Every other test in this module relies on it
    /// (the shared builder declares no quota), so a rule that fired on
    /// absence would fail the whole file; pinning it here is what names
    /// the reason.
    #[test]
    fn quota_bytes_absent_produces_no_finding() {
        let desired = DesiredState {
            repositories: vec![repo_env("no-quota", "oci")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            report
                .errors
                .iter()
                .chain(report.warnings.iter())
                .all(|f| f.rule != LinterRule::RepositoryQuotaBytesRetired),
            "dropping the line is the remedy: {report:?}"
        );
    }

    /// Row 17 is LAST in row order. A config that trips both row 6 and
    /// row 17 must still abort on row 6 — appending the row cannot
    /// change which message an already-failing config rejects with.
    #[test]
    fn quota_bytes_row_17_is_last_in_row_order() {
        let mut repo = repo_env("npm-inert", "oci");
        repo.spec.prefetch_policy.max_age_days = Some(90);
        repo.spec.quota_bytes = Some(1_073_741_824);
        let desired = DesiredState {
            repositories: vec![repo],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let rules: Vec<LinterRule> = report.errors.iter().map(|f| f.rule).collect();
        let pos = |want: LinterRule| rules.iter().position(|r| *r == want).unwrap();
        assert!(
            pos(LinterRule::PrefetchMaxAgeDaysNotImplemented)
                < pos(LinterRule::RepositoryQuotaBytesRetired),
            "{rules:?}"
        );
    }

    /// The row carries a metric. Pinned on the label value rather than
    /// on `is_some()`, because a label that drifts from the catalog is a
    /// silently-renamed series — and this one deliberately does not end
    /// in `_not_implemented` like its inert-field siblings, because the
    /// field is retired rather than pending.
    #[test]
    fn row_17_metric_label_matches_the_catalog() {
        assert_eq!(
            LinterRule::RepositoryQuotaBytesRetired.metric_rule(),
            Some("repository_quota_bytes_retired")
        );
    }

    // ---- row 7c: scan-backend capability ------------------------------

    /// Shape 1 on a repository-scoped policy: `osv` reads only an SBOM
    /// and OCI exposes none, so the pairing analyses nothing. The
    /// message must carry the pairing, the reason and the alternative.
    #[test]
    fn scan_backend_that_cannot_analyse_the_format_is_reported_on_a_scoped_policy() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped(
                "p-oci",
                "oci-proxy",
                vec!["trivy", "osv"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits = capability_errors(&report);
        assert_eq!(hits.len(), 1, "{:?}", report.errors);
        let msg = &hits[0].message;
        assert_eq!(
            *msg,
            "ScanPolicy `p-oci`: scanBackends entry `osv` cannot analyse repository \
             `oci-proxy` (format `oci`) — static scanner capability map; `osv` produces no \
             verdict for any oci artifact, so this pairing would accept at apply and analyse \
             nothing at runtime. Use a backend that covers oci (`trivy`), remove `osv` from \
             this policy, or scope a separate policy to this repository. Coverage per format: \
             docs/architecture/explanation/scanning-pipeline.md."
        );
    }

    /// Shape 1 on a global policy: the pairing is formed per repository,
    /// so a global `[trivy, osv]` over an OCI repository is rejected for
    /// that repository even though the policy names no repository at all
    /// — the alpha-fixture shape.
    #[test]
    fn global_policy_is_reported_per_governed_repository() {
        let desired = DesiredState {
            repositories: vec![
                repo_env("npm-proxy", "npm"),
                repo_env("oci-proxy", "oci"),
                repo_env("oci-hosted", "oci"),
            ],
            scan_policies: vec![scan_policy_global("alpha-default", vec!["trivy", "osv"])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits = capability_errors(&report);
        assert_eq!(
            hits.len(),
            2,
            "one finding per governed OCI repository, none for npm: {:?}",
            report.errors
        );
        assert!(
            hits[0].message.contains("`oci-proxy`"),
            "{}",
            hits[0].message
        );
        assert!(
            hits[1].message.contains("`oci-hosted`"),
            "{}",
            hits[1].message
        );
    }

    /// Shape 2: `conda` resolves no handler, so its rows have no shape any
    /// backend reads and no backend assesses its artifacts. Choosing a
    /// different backend cannot help, so the message offers the waiver
    /// instead — and says it once per repository, not once per backend.
    #[test]
    fn a_format_no_backend_covers_is_reported_once_with_the_waiver_remedy() {
        let desired = DesiredState {
            repositories: vec![repo_env("conda-hosted", "conda")],
            scan_policies: vec![scan_policy_scoped(
                "p-conda",
                "conda-hosted",
                vec!["trivy", "osv"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits = capability_errors(&report);
        assert_eq!(hits.len(), 1, "{:?}", report.errors);
        assert_eq!(
            hits[0].message,
            "ScanPolicy `p-conda`: repository `conda-hosted` (format `conda`) has no \
             compiled-in scanner coverage — every conda artifact would record a \
             not-applicable assessment, never a scan. Waive scanning explicitly for it \
             (`scanBackends: []` in a policy scoped to `conda-hosted`) or exclude it from \
             this policy's scope."
        );
    }

    /// **The four aliases are accepted where their protocol is.** `gradle`,
    /// `poetry`, `yarn` and `pnpm` each resolve their protocol's handler,
    /// so the map joined over the registry covers them with the backends
    /// that cover the protocol — and a policy naming both backends on one
    /// of them applies clean, where it was rejected as shape 2, with the
    /// scanning waiver as the only remedy offered.
    ///
    /// The other direction, from the same validator shape: a map joined
    /// over the protocols' keys alone — the keys a written-out format list
    /// named — still rejects every alias as covered by nobody. What moved
    /// the verdict is that the join reads the registry key.
    #[test]
    fn an_alias_is_accepted_by_the_join_and_rejected_by_a_map_that_names_no_alias() {
        use crate::scanning::doubles::{handlers, PAYLOAD, SUPPLIED_BOM};
        use crate::scanning::ScanCoverage;

        let protocols_only: HashMap<_, _> = handlers()
            .into_iter()
            .filter(|(key, handler)| key.as_str() == handler.format_key())
            .collect();
        let names_no_alias = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            Arc::new(ScanCoverage::join(
                &[PAYLOAD, SUPPLIED_BOM],
                &protocols_only,
            )),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            None,
        );
        for alias in ["gradle", "poetry", "yarn", "pnpm"] {
            let desired = DesiredState {
                repositories: vec![repo_env("aliased", alias)],
                scan_policies: vec![scan_policy_scoped(
                    "p-aliased",
                    "aliased",
                    vec!["trivy", "osv"],
                )],
                ..Default::default()
            };

            let report = oci_validator().validate(&desired);
            assert!(
                capability_errors(&report).is_empty(),
                "`{alias}` is covered by both backends: {:?}",
                report.errors
            );

            let report = names_no_alias.validate(&desired);
            let hits = capability_errors(&report);
            assert_eq!(hits.len(), 1, "{alias}: {:?}", report.errors);
            assert!(
                hits[0].message.contains("no compiled-in scanner coverage")
                    && hits[0].message.contains(&format!("(format `{alias}`)")),
                "{}",
                hits[0].message
            );
        }
    }

    /// Shape 2 reaches a global policy the same way shape 1 does.
    #[test]
    fn a_format_no_backend_covers_is_reported_under_a_global_policy_too() {
        let desired = DesiredState {
            repositories: vec![repo_env("generic-hosted", "generic")],
            scan_policies: vec![scan_policy_global("p-global", vec!["trivy"])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits = capability_errors(&report);
        assert_eq!(hits.len(), 1, "{:?}", report.errors);
        assert!(hits[0].message.contains("no compiled-in scanner coverage"));
        assert!(hits[0].message.contains("`generic-hosted`"));
    }

    /// The deliberate difference from row 7: the unit of evaluation is
    /// the EFFECTIVE pairing. A repository with its own scoped policy is
    /// never reached by the global one, so the global's backends are not
    /// linted against it.
    #[test]
    fn a_repository_with_its_own_policy_is_not_linted_against_the_global_one() {
        let desired = DesiredState {
            repositories: vec![repo_env("npm-proxy", "npm"), repo_env("oci-proxy", "oci")],
            scan_policies: vec![
                scan_policy_global("global-both", vec!["trivy", "osv"]),
                // The OCI repository overrides the global policy, so the
                // inert `osv × oci` pairing never forms at runtime.
                scan_policy_scoped("oci-only-trivy", "oci-proxy", vec!["trivy"]),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            capability_errors(&report).is_empty(),
            "the scoped policy wins at runtime, so the global pairing is never formed: {:?}",
            report.errors
        );
    }

    /// The explicit waiver is a decision, not an inert pairing — it never
    /// trips the row, whatever the repository's format.
    ///
    /// Row-7c-scoped, and deliberately **not** a claim that the waiver
    /// applies: the OCI half of this fixture is row 18's rejection
    /// (`row18_an_oci_repository_under_a_scan_waiver_rejects`). The two
    /// rows partition the `scanBackends` space, so what this asserts is
    /// that row 7c does not also speak to the list row 18 judges.
    #[test]
    fn an_empty_scan_backends_list_never_triggers_the_row() {
        let desired = DesiredState {
            repositories: vec![repo_env("gradle-hosted", "gradle"), repo_env("oci", "oci")],
            scan_policies: vec![
                scan_policy_scoped("p-gradle", "gradle-hosted", vec![]),
                scan_policy_scoped("p-oci", "oci", vec![]),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            capability_errors(&report).is_empty(),
            "an explicit waiver is never an inert pairing: {:?}",
            report.errors
        );
    }

    /// An unresolved scope repository name belongs to the
    /// scope-existence validator; row 7c stays quiet so one root cause
    /// produces one error (the row-7 precedent).
    #[test]
    fn an_unresolved_scope_repository_produces_no_capability_finding() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped(
                "p-dangling",
                "does-not-exist",
                vec!["osv"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            capability_errors(&report).is_empty(),
            "dangling scope is the scope-existence validator's error: {:?}",
            report.errors
        );
    }

    /// Every pairing the shipped staging / dogfood trees declare must
    /// pass — the row would otherwise park a real deployment at boot.
    #[test]
    fn every_shipped_staging_and_dogfood_pairing_passes() {
        let desired = DesiredState {
            repositories: vec![
                repo_env("ttrekkbar-maven", "maven"),
                repo_env("hort-crates", "cargo"),
                repo_env("npm-proxy", "npm"),
                repo_env("docker-io", "oci"),
                repo_env("maven-proxy", "maven"),
            ],
            scan_policies: vec![
                scan_policy_scoped("maven-scan", "ttrekkbar-maven", vec!["trivy"]),
                scan_policy_scoped("hort-crates-scan", "hort-crates", vec!["osv"]),
                scan_policy_scoped("npm-scan", "npm-proxy", vec!["osv", "trivy"]),
                scan_policy_scoped("dockerhub-scan", "docker-io", vec!["trivy"]),
                scan_policy_scoped("maven-proxy-scan", "maven-proxy", vec!["osv"]),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            capability_errors(&report).is_empty(),
            "no shipped pairing may be rejected: {:?}",
            report.errors
        );
    }

    /// One finding per (policy, repository, backend): two inert entries
    /// on one OCI repository under one policy yield two findings, in the
    /// policy's own backend order.
    #[test]
    fn findings_are_one_per_policy_repository_backend_in_declared_order() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped(
                "p-oci",
                "oci-proxy",
                // `grype` is not a compiled-in backend at all; the map
                // answers `false` for every format, so it is inert here
                // for the same reason `osv` is.
                vec!["osv", "trivy", "grype"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits = capability_errors(&report);
        assert_eq!(hits.len(), 2, "{:?}", report.errors);
        assert!(
            hits[0].message.contains("entry `osv`"),
            "{}",
            hits[0].message
        );
        assert!(
            hits[1].message.contains("entry `grype`"),
            "{}",
            hits[1].message
        );
    }

    // ---- collect-all: no early return ---------------------------------

    #[test]
    fn multiple_failing_rows_all_collected_in_row_order() {
        // Build a desired that trips: row 2 (SA→missing issuer), row 5
        // (trust_pt × scan_backends:[]), row 6 (max_age_days), row 7
        // (provenance Required on npm), row 7b (s3 on filesystem deploy).
        let mut npm_repo = repo_env("npm-proxy", "npm");
        npm_repo.spec.prefetch_policy.max_age_days = Some(90);
        npm_repo.spec.storage.as_mut().unwrap().backend = "s3".into();

        let desired = DesiredState {
            repositories: vec![npm_repo],
            // SA referencing an undeclared issuer (row 2) AND
            // under-constrained (row 3 warning).
            service_accounts: vec![sa_env_under_constrained("ci-loose", "missing-idp")],
            upstream_mappings: vec![upstream_mapping_env(
                "m1",
                "npm-proxy",
                "https://npm.example.com",
                true,
            )],
            scan_policies: vec![scan_policy_repo_scope(
                "p-req-npm",
                "npm-proxy",
                "required",
                vec!["cosign"],
                vec![sample_identity_spec()],
                vec![], // scan waived → row 5 collapse too
            )],
            ..Default::default()
        };
        let v = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            Some(EffectiveStorageBackend::Filesystem),
        );
        let report = v.validate(&desired);

        // Errors collected for every failing row — proves no early return.
        let rules: Vec<LinterRule> = report.errors.iter().map(|f| f.rule).collect();
        assert!(rules.contains(&LinterRule::SaIssuerFk), "{rules:?}");
        assert!(
            rules.contains(&LinterRule::TrustUpstreamPublishTimeRequiresScanBackends),
            "{rules:?}"
        );
        assert!(
            rules.contains(&LinterRule::PrefetchMaxAgeDaysNotImplemented),
            "{rules:?}"
        );
        assert!(rules.contains(&LinterRule::ProvenanceConfig), "{rules:?}");
        assert!(
            rules.contains(&LinterRule::RepoStorageBackendMismatch),
            "{rules:?}"
        );

        // And in apply's row order: SaIssuerFk before trust_pt before
        // prefetch before provenance before storage-backend.
        let pos = |want: LinterRule| rules.iter().position(|r| *r == want).unwrap();
        assert!(
            pos(LinterRule::SaIssuerFk)
                < pos(LinterRule::TrustUpstreamPublishTimeRequiresScanBackends)
        );
        assert!(
            pos(LinterRule::TrustUpstreamPublishTimeRequiresScanBackends)
                < pos(LinterRule::PrefetchMaxAgeDaysNotImplemented)
        );
        assert!(
            pos(LinterRule::PrefetchMaxAgeDaysNotImplemented) < pos(LinterRule::ProvenanceConfig)
        );
        assert!(pos(LinterRule::ProvenanceConfig) < pos(LinterRule::RepoStorageBackendMismatch));

        // The under-constrained FI warning is still collected.
        assert!(report
            .warnings
            .iter()
            .any(|f| f.rule == LinterRule::UnderConstrainedFederatedIdentities));
    }

    // ---- row 9: retention predicate `UnusedFor` ------------------------

    #[test]
    fn retention_unused_for_at_the_root_is_reported() {
        let desired = DesiredState {
            retention_policies: vec![retention_policy_env(
                "reclaim-cold",
                serde_json::json!({ "UnusedFor": 7_776_000u64 }),
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits = unused_for_errors(&report);
        assert_eq!(hits.len(), 1, "{:?}", report.errors);
        assert!(hits[0].message.contains("reclaim-cold"));
        assert!(
            hits[0].message.contains("AgeExceeds"),
            "the message must name the alternative: {}",
            hits[0].message
        );
    }

    /// The hole a root-only rule leaves: a `Composite` child evaluates
    /// exactly like a root predicate, so it must reject exactly like one.
    #[test]
    fn retention_unused_for_nested_in_a_composite_is_reported() {
        let desired = DesiredState {
            retention_policies: vec![retention_policy_env(
                "reclaim-nested",
                serde_json::json!({
                    "Composite": [
                        "Or",
                        [
                            { "AgeExceeds": 2_592_000u64 },
                            { "Composite": ["And", [{ "UnusedFor": 60u64 }]] }
                        ]
                    ]
                }),
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let hits = unused_for_errors(&report);
        assert_eq!(hits.len(), 1, "{:?}", report.errors);
        assert!(
            hits[0].message.contains("Composite"),
            "a nested hit must say where it is: {}",
            hits[0].message
        );
    }

    /// `AgeExceeds` is the semantics `UnusedFor` accidentally delivers
    /// today — the one predicate the rule must never touch.
    #[test]
    fn retention_age_exceeds_is_not_reported() {
        let desired = DesiredState {
            retention_policies: vec![retention_policy_env(
                "retain-90d",
                serde_json::json!({ "AgeExceeds": 7_776_000u64 }),
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    /// An unresolvable predicate is the per-spec validator's error; row 9
    /// stays silent rather than piling a second one on the same envelope.
    #[test]
    fn retention_unparsable_predicate_is_not_reported_by_row_9() {
        let desired = DesiredState {
            retention_policies: vec![retention_policy_env(
                "retain-bogus",
                serde_json::json!({ "NotAPredicate": 1 }),
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(unused_for_errors(&report).is_empty(), "{:?}", report.errors);
    }

    /// Row 9 is LAST in row order. A config that trips both row 6 and
    /// row 9 must still abort on row 6 — appending the row cannot change
    /// which message an already-failing config rejects with.
    #[test]
    fn retention_row_9_is_last_in_row_order() {
        let mut inert_repo = repo_env("npm-inert", "npm");
        inert_repo.spec.prefetch_policy.max_age_days = Some(90);
        let desired = DesiredState {
            repositories: vec![inert_repo],
            retention_policies: vec![retention_policy_env(
                "reclaim-cold",
                serde_json::json!({ "UnusedFor": 60u64 }),
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let rules: Vec<LinterRule> = report.errors.iter().map(|f| f.rule).collect();
        let pos = |want: LinterRule| rules.iter().position(|r| *r == want).unwrap();
        assert!(
            pos(LinterRule::PrefetchMaxAgeDaysNotImplemented)
                < pos(LinterRule::RetentionUnusedForNotImplemented),
            "{rules:?}"
        );
    }

    // ---- row 8: permission-grant linter -------------------------------

    use hort_config::claim_mapping::ClaimMappingSpec;
    use hort_config::lint_config::{
        PermissionGrantLintConfigSpec, RuleActionSpec, RuleOverridesSpec,
    };
    use hort_config::permission_grant::{GrantSubjectSpec, PermissionGrantSpec};

    /// A validator with row 8 ENABLED at the secure-default base config.
    fn grant_lint_validator() -> StaticConfigValidator {
        StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            None,
        )
        .with_grant_lint_base(LintConfig::default())
    }

    fn claims_grant_env(
        name: &str,
        required: &[&str],
        permission: &str,
        repository: Option<&str>,
    ) -> Envelope<PermissionGrantSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::PermissionGrant,
            metadata: Metadata { name: name.into() },
            spec: PermissionGrantSpec {
                subject: GrantSubjectSpec::Claims {
                    required: required.iter().map(|s| (*s).to_string()).collect(),
                },
                permission: permission.into(),
                repository: repository.map(Into::into),
            },
        }
    }

    fn user_grant_env(
        name: &str,
        user_id: &str,
        permission: &str,
        repository: Option<&str>,
    ) -> Envelope<PermissionGrantSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::PermissionGrant,
            metadata: Metadata { name: name.into() },
            spec: PermissionGrantSpec {
                subject: GrantSubjectSpec::User {
                    user_id: user_id.into(),
                },
                permission: permission.into(),
                repository: repository.map(Into::into),
            },
        }
    }

    fn sa_grant_env(
        name: &str,
        sa_name: &str,
        permission: &str,
        repository: Option<&str>,
    ) -> Envelope<PermissionGrantSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::PermissionGrant,
            metadata: Metadata { name: name.into() },
            spec: PermissionGrantSpec {
                subject: GrantSubjectSpec::ServiceAccount {
                    name: sa_name.into(),
                },
                permission: permission.into(),
                repository: repository.map(Into::into),
            },
        }
    }

    fn claim_mapping_env(name: &str, idp_group: &str, claim: &str) -> Envelope<ClaimMappingSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::ClaimMapping,
            metadata: Metadata { name: name.into() },
            spec: ClaimMappingSpec {
                idp_group: idp_group.into(),
                claim: claim.into(),
            },
        }
    }

    /// A minimal identity-only `ServiceAccount` envelope.
    fn sa_env(name: &str) -> Envelope<ServiceAccountSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::ServiceAccount,
            metadata: Metadata { name: name.into() },
            spec: ServiceAccountSpec {
                federated_identities: vec![],
                fallback_rotation: None,
            },
        }
    }

    /// A `fallbackRotation`-only `ServiceAccount` envelope pointed at a
    /// given target Secret. No `federatedIdentities`, so row 2 stays
    /// silent and a row-14 finding is the report's first error.
    fn sa_env_with_rotation_target(
        name: &str,
        namespace: &str,
        secret_name: &str,
    ) -> Envelope<ServiceAccountSpec> {
        Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::ServiceAccount,
            metadata: Metadata { name: name.into() },
            spec: ServiceAccountSpec {
                federated_identities: vec![],
                fallback_rotation: Some(FallbackRotationSpec {
                    target_secret: TargetSecretSpec {
                        name: secret_name.into(),
                        namespace: namespace.into(),
                        format: "dockerconfigjson".into(),
                    },
                    rotation_interval: "6h".into(),
                    validity: "24h".into(),
                }),
            },
        }
    }

    fn rotation_conflict_findings(report: &StaticLintReport) -> Vec<&str> {
        report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::SaRotationTargetConflict)
            .map(|f| f.message.as_str())
            .collect()
    }

    // ---- Row 14 — two ServiceAccounts, one rotation target ------------

    /// Two ServiceAccounts sharing `(namespace, name)` reject, and the
    /// message names both accounts and the target so the operator can fix
    /// it without searching.
    #[test]
    fn row14_two_sas_sharing_a_rotation_target_reject() {
        let desired = DesiredState {
            service_accounts: vec![
                sa_env_with_rotation_target("ci-a", "ci-system", "shared-secret"),
                sa_env_with_rotation_target("ci-b", "ci-system", "shared-secret"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = rotation_conflict_findings(&report);
        assert_eq!(findings.len(), 1, "one finding per later declarer");
        let message = findings[0];
        for needle in ["`ci-b`", "`ci-a`", "`ci-system`", "`shared-secret`"] {
            assert!(
                message.contains(needle),
                "row-14 message must name {needle}; got: {message}"
            );
        }
        assert!(
            report.warnings.is_empty(),
            "row 14 is an error, not a warning"
        );
    }

    /// The same Secret *name* in two different namespaces is two Secrets.
    #[test]
    fn row14_same_secret_name_in_two_namespaces_is_accepted() {
        let desired = DesiredState {
            service_accounts: vec![
                sa_env_with_rotation_target("ci-a", "ci-system", "hort-pull-secret"),
                sa_env_with_rotation_target("ci-b", "build-system", "hort-pull-secret"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            rotation_conflict_findings(&report).is_empty(),
            "target identity is (namespace, name), not name alone"
        );
    }

    /// Same namespace, different Secret names — the ordinary two-SA shape.
    #[test]
    fn row14_distinct_targets_in_one_namespace_are_accepted() {
        let desired = DesiredState {
            service_accounts: vec![
                sa_env_with_rotation_target("ci-a", "ci-system", "secret-a"),
                sa_env_with_rotation_target("ci-b", "ci-system", "secret-b"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(rotation_conflict_findings(&report).is_empty());
    }

    /// Three ServiceAccounts on one target report *usefully*: two
    /// findings, which between them name all three accounts — not one
    /// finding that leaves the third invisible, and not a pairwise
    /// explosion.
    #[test]
    fn row14_three_sas_sharing_one_target_name_all_three() {
        let desired = DesiredState {
            service_accounts: vec![
                sa_env_with_rotation_target("ci-a", "ci-system", "shared-secret"),
                sa_env_with_rotation_target("ci-b", "ci-system", "shared-secret"),
                sa_env_with_rotation_target("ci-c", "ci-system", "shared-secret"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = rotation_conflict_findings(&report);
        assert_eq!(
            findings.len(),
            2,
            "one finding per declarer beyond the first"
        );
        let joined = findings.join(" | ");
        for needle in ["`ci-a`", "`ci-b`", "`ci-c`"] {
            assert!(
                joined.contains(needle),
                "every conflicting ServiceAccount must be named across the findings; \
                 {needle} is missing from: {joined}"
            );
        }
    }

    /// Two independent conflicts in one bundle are both reported — the
    /// row collects, it does not stop at the first pair.
    #[test]
    fn row14_two_independent_conflicts_are_both_reported() {
        let desired = DesiredState {
            service_accounts: vec![
                sa_env_with_rotation_target("ci-a", "ci-system", "secret-one"),
                sa_env_with_rotation_target("ci-b", "ci-system", "secret-one"),
                sa_env_with_rotation_target("ci-c", "build-system", "secret-two"),
                sa_env_with_rotation_target("ci-d", "build-system", "secret-two"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = rotation_conflict_findings(&report);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|m| m.contains("`ci-b`")));
        assert!(findings.iter().any(|m| m.contains("`ci-d`")));
    }

    /// A ServiceAccount with no `fallbackRotation` declares no target and
    /// cannot conflict — including with another one just like it.
    #[test]
    fn row14_service_accounts_without_rotation_never_conflict() {
        let desired = DesiredState {
            service_accounts: vec![sa_env("fed-only-a"), sa_env("fed-only-b")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(rotation_conflict_findings(&report).is_empty());
    }

    /// One ServiceAccount with a rotation target is the common case and
    /// is silent.
    #[test]
    fn row14_single_rotating_service_account_is_accepted() {
        let desired = DesiredState {
            service_accounts: vec![sa_env_with_rotation_target(
                "ci-a",
                "ci-system",
                "hort-pull-secret",
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(rotation_conflict_findings(&report).is_empty());
    }

    /// Row 14 is appended: a bundle tripping an earlier row AND row 14
    /// still rejects with the earlier row's message, because apply aborts
    /// on the first row with error findings.
    #[test]
    fn row14_is_appended_after_the_existing_rows() {
        let mut inert = repo_env("npm-inert", "npm");
        inert.spec.prefetch_policy.max_age_days = Some(90);
        let desired = DesiredState {
            repositories: vec![inert],
            service_accounts: vec![
                sa_env_with_rotation_target("ci-a", "ci-system", "shared-secret"),
                sa_env_with_rotation_target("ci-b", "ci-system", "shared-secret"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert_eq!(
            report.errors.first().map(|f| f.rule),
            Some(LinterRule::PrefetchMaxAgeDaysNotImplemented),
            "row 6 must still be the first error — row 14 is appended last"
        );
        assert_eq!(rotation_conflict_findings(&report).len(), 1);
    }

    /// Row 14 carries no `hort_apply_config_linter_total` label, like its
    /// nearest sibling row 2.
    #[test]
    fn row14_emits_no_linter_metric() {
        assert_eq!(LinterRule::SaRotationTargetConflict.metric_rule(), None);
    }

    // ---- row 15: the retired compositeVerdictMode ----------------------

    /// Every row-15 finding in a report, by message, so a test asserts
    /// what the operator reads rather than a count.
    fn retired_composite_mode_findings(report: &StaticLintReport) -> Vec<&str> {
        report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::ScanPolicyCompositeVerdictModeRetired)
            .map(|f| f.message.as_str())
            .collect()
    }

    #[test]
    fn row15_a_declared_composite_verdict_mode_rejects() {
        for declared in ["promoted", "observed"] {
            let mut env = scan_policy_global("p-declares-the-mode", vec!["trivy"]);
            env.spec.composite_verdict_mode = Some(declared.into());
            let desired = DesiredState {
                scan_policies: vec![env],
                ..Default::default()
            };
            let report = oci_validator().validate(&desired);
            let findings = retired_composite_mode_findings(&report);
            assert_eq!(findings.len(), 1, "`{declared}`: {findings:?}");
            assert!(findings[0].contains("p-declares-the-mode"), "{findings:?}");
            assert!(
                findings[0].contains("retired"),
                "the operator must read that the field is gone: {findings:?}"
            );
        }
    }

    /// A policy that never named the field applies — including one that
    /// waives scanning, which the row this replaced did reach.
    #[test]
    fn row15_an_omitted_composite_verdict_mode_is_accepted() {
        for env in [
            scan_policy_global("p-scanning", vec!["trivy"]),
            scan_policy_global("p-waived", vec![]),
        ] {
            let desired = DesiredState {
                scan_policies: vec![env],
                ..Default::default()
            };
            let report = oci_validator().validate(&desired);
            assert!(
                retired_composite_mode_findings(&report).is_empty(),
                "{:?}",
                report.errors
            );
        }
    }

    /// Row 15 is appended: a bundle tripping an earlier row AND row 15
    /// still rejects with the earlier row's message, because apply
    /// aborts on the first row with error findings.
    #[test]
    fn row15_is_appended_after_the_existing_rows() {
        let mut inert = repo_env("npm-inert", "npm");
        inert.spec.prefetch_policy.max_age_days = Some(90);
        let mut declares = scan_policy_global("p-declares-the-mode", vec!["trivy"]);
        declares.spec.composite_verdict_mode = Some("promoted".into());
        let desired = DesiredState {
            repositories: vec![inert],
            scan_policies: vec![declares],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert_eq!(
            report.errors.first().map(|f| f.rule),
            Some(LinterRule::PrefetchMaxAgeDaysNotImplemented),
            "row 6 must still be the first error — row 15 is appended last"
        );
        assert_eq!(retired_composite_mode_findings(&report).len(), 1);
    }

    /// Row 15's metric key is the one the catalog and the apply's
    /// emission site share.
    #[test]
    fn row15_emits_its_catalogued_linter_metric() {
        assert_eq!(
            LinterRule::ScanPolicyCompositeVerdictModeRetired.metric_rule(),
            Some("scan_policy_composite_verdict_mode_retired"),
        );
    }

    // ---- row 18: an OCI repository governed by a scan waiver -----------

    /// Every row-18 finding in a report, by message, so a test asserts
    /// what the operator reads rather than a count.
    fn oci_waiver_findings(report: &StaticLintReport) -> Vec<&str> {
        report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::OciRepositoryRequiresScanBackends)
            .map(|f| f.message.as_str())
            .collect()
    }

    /// The rejection, on a repository-scoped waiver. The message must
    /// carry the pairing, why an OCI waiver is different from any other
    /// one, and both remedies.
    #[test]
    fn row18_an_oci_repository_under_a_scan_waiver_rejects() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped("p-oci-waived", "oci-proxy", vec![])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = oci_waiver_findings(&report);
        assert_eq!(findings.len(), 1, "{:?}", report.errors);
        assert_eq!(
            findings[0],
            "ScanPolicy `p-oci-waived`: an empty `scanBackends` waives scanning for OCI \
             repository `oci-proxy`, whose artifacts are assessed as a composed image and \
             only as one. The scan returns before a composition is resolved, so no \
             manifest this policy governs is ever composed and no image is ever \
             assessed — while the waiver itself is the release authority, so those \
             images serve with nothing having looked at them. A layer's own findings \
             cannot stand in: an OCI blob is a composition constituent, so a statement \
             about its isolated filesystem is a statement about a tree nothing runs \
             (ADR 0064 D2). Declare the backends that should assess the composition \
             (`scanBackends: [trivy]`), or scope a policy with backends to `oci-proxy` so \
             this waiver no longer governs it. The waiver stays supported for every \
             non-`oci` format, where the artifact hort stores is the artifact it assesses."
        );
    }

    /// **The counter-assertion this row exists around.** `scanBackends:
    /// []` is a supported, documented operator waiver for every non-OCI
    /// format, and a blanket ban would delete that surface. Five formats
    /// whose artifacts hort assesses as the artifact it stores — one of
    /// them (`conda`) with no scanner coverage at all, so it waives for
    /// the strongest available reason — all apply clean.
    #[test]
    fn row18_a_non_oci_scan_waiver_is_still_accepted() {
        for format in ["npm", "pypi", "maven", "gradle", "conda"] {
            let desired = DesiredState {
                repositories: vec![repo_env("not-oci", format)],
                scan_policies: vec![scan_policy_scoped("p-waived", "not-oci", vec![])],
                ..Default::default()
            };
            let report = oci_validator().validate(&desired);
            assert!(
                oci_waiver_findings(&report).is_empty(),
                "the explicit scan waiver must stay supported for `{format}`: {:?}",
                report.errors
            );
            assert!(
                report.errors.is_empty(),
                "and no other row may reject it either: {:?}",
                report.errors
            );
        }
    }

    /// **The row reads the capability, not a format name.** The same OCI
    /// waiver, judged by a validator whose composing set is empty, is not
    /// this row's subject: nothing in the row names `oci`, so a format
    /// that loses the capability leaves the row with no edit here.
    #[test]
    fn row18_a_format_outside_the_composing_set_is_not_this_rows_subject() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped("p-oci-waived", "oci-proxy", vec![])],
            ..Default::default()
        };
        let report = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&[]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            None,
        )
        .validate(&desired);
        assert!(
            oci_waiver_findings(&report).is_empty(),
            "{:?}",
            report.errors
        );
    }

    /// And the other direction: a format in the composing set is rejected
    /// whatever its name, and the remedy line names that format rather
    /// than one the row assumed.
    #[test]
    fn row18_a_format_in_the_composing_set_is_rejected_by_its_own_name() {
        let desired = DesiredState {
            repositories: vec![repo_env("layered", "npm")],
            scan_policies: vec![scan_policy_scoped("p-waived", "layered", vec![])],
            ..Default::default()
        };
        let report = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["npm"]),
            crate::scanning::doubles::coverage(),
            doubles::served_virtually(),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            None,
        )
        .validate(&desired);
        let findings = oci_waiver_findings(&report);
        assert_eq!(findings.len(), 1, "{:?}", report.errors);
        assert!(
            findings[0].contains("for every non-`npm` format"),
            "{}",
            findings[0]
        );
    }

    /// The resolver case that decides the row: a **global** waiver is a
    /// finding for an OCI repository that declares no policy of its own,
    /// because repo-scoped-wins-over-global means the global one is what
    /// the runtime resolves for it. The npm repository beside it is not a
    /// finding, so the walk is per governed repository and not per
    /// policy.
    #[test]
    fn row18_a_global_waiver_reaches_an_oci_repository_with_no_policy_of_its_own() {
        let desired = DesiredState {
            repositories: vec![repo_env("npm-proxy", "npm"), repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_global("p-global-waiver", vec![])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = oci_waiver_findings(&report);
        assert_eq!(
            findings.len(),
            1,
            "one finding for the OCI repository, none for npm: {:?}",
            report.errors
        );
        assert!(findings[0].contains("`oci-proxy`"), "{findings:?}");
        assert!(findings[0].contains("`p-global-waiver`"), "{findings:?}");
    }

    /// The other half of the same resolution, and the reason the row
    /// cannot lint the declared scope: the **same** global waiver is
    /// **not** a finding when every OCI repository carries a scanning
    /// policy of its own, because the scoped policy wins and the global
    /// waiver never reaches one. Rejecting it here would reject a pairing
    /// the runtime never forms.
    #[test]
    fn row18_a_global_waiver_is_silent_when_every_oci_repository_is_scoped_elsewhere() {
        let desired = DesiredState {
            repositories: vec![repo_env("npm-proxy", "npm"), repo_env("oci-proxy", "oci")],
            scan_policies: vec![
                scan_policy_global("p-global-waiver", vec![]),
                scan_policy_scoped("p-oci-scanning", "oci-proxy", vec!["trivy"]),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            oci_waiver_findings(&report).is_empty(),
            "the scoped policy wins, so the global waiver governs no OCI \
             repository: {:?}",
            report.errors
        );
        assert!(
            report.errors.is_empty(),
            "and nothing else rejects this shipped shape: {:?}",
            report.errors
        );
    }

    /// A policy that declares backends is row 7c's subject, never this
    /// row's — the early return on a non-empty list is what keeps the two
    /// rows a partition of the `scanBackends` space.
    #[test]
    fn row18_a_policy_with_backends_is_not_this_rows_subject() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped(
                "p-oci-scanning",
                "oci-proxy",
                vec!["trivy"],
            )],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            oci_waiver_findings(&report).is_empty(),
            "{:?}",
            report.errors
        );
    }

    /// An unresolved scope repository name belongs to the
    /// scope-existence validator; row 18 stays quiet so one root cause
    /// produces one message, exactly as rows 7 and 7c do.
    #[test]
    fn row18_an_unresolved_scope_name_is_not_this_rows_finding() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped("p-typo", "oci-prxoy", vec![])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            oci_waiver_findings(&report).is_empty(),
            "{:?}",
            report.errors
        );
    }

    /// One finding per (policy, OCI repository) pairing, in repository
    /// declaration order: a global waiver over two OCI repositories names
    /// both, because a scoped policy for one of them does not answer for
    /// the other.
    #[test]
    fn row18_findings_are_one_per_governed_oci_repository_in_declared_order() {
        let desired = DesiredState {
            repositories: vec![
                repo_env("oci-proxy", "oci"),
                repo_env("npm-proxy", "npm"),
                repo_env("oci-hosted", "oci"),
            ],
            scan_policies: vec![scan_policy_global("p-global-waiver", vec![])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = oci_waiver_findings(&report);
        assert_eq!(findings.len(), 2, "{:?}", report.errors);
        assert!(findings[0].contains("`oci-proxy`"), "{findings:?}");
        assert!(findings[1].contains("`oci-hosted`"), "{findings:?}");
    }

    /// Row 18 is appended: a bundle tripping an earlier row AND row 18
    /// still rejects with the earlier row's message, because apply aborts
    /// on the first row with error findings.
    #[test]
    fn row18_is_appended_after_the_existing_rows() {
        let mut inert = repo_env("npm-inert", "npm");
        inert.spec.prefetch_policy.max_age_days = Some(90);
        let desired = DesiredState {
            repositories: vec![inert, repo_env("oci-proxy", "oci")],
            scan_policies: vec![scan_policy_scoped("p-oci-waived", "oci-proxy", vec![])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert_eq!(
            report.errors.first().map(|f| f.rule),
            Some(LinterRule::PrefetchMaxAgeDaysNotImplemented),
            "row 6 must still be the first error — row 18 is appended last"
        );
        assert_eq!(oci_waiver_findings(&report).len(), 1);
    }

    /// Row 18's metric key is the one the catalog and the apply's
    /// emission site share.
    #[test]
    fn row18_emits_its_catalogued_linter_metric() {
        assert_eq!(
            LinterRule::OciRepositoryRequiresScanBackends.metric_rule(),
            Some("oci_repository_requires_scan_backends"),
        );
    }

    // ---- row 19: type: virtual × the formats served virtually -----------

    /// A `type: virtual` repository on `format` aggregating one member the
    /// bundle does not declare — row 12's dangling-member skip keeps the
    /// member out of every other row, so row 19 is the only one judging it.
    fn virtual_env(name: &str, format: &str) -> Envelope<RepositorySpec> {
        let mut env = repo_env(name, format);
        env.spec.repo_type = "virtual".into();
        env.spec.proxy = None;
        env.spec.virtual_members = Some(vec!["member".into()]);
        env
    }

    fn virtual_serve_findings(report: &StaticLintReport) -> Vec<&str> {
        report
            .errors
            .iter()
            .filter(|f| f.rule == LinterRule::VirtualRepositoryRequiresVirtualServe)
            .map(|f| f.message.as_str())
            .collect()
    }

    /// No inbound crate serves an `oci` virtual, so its `virtualMembers`
    /// would be served by nothing. The finding renders the set it was
    /// judged against, so the operator reads what the build serves.
    #[test]
    fn row19_rejects_a_virtual_on_a_format_no_crate_serves_virtually() {
        let desired = DesiredState {
            repositories: vec![virtual_env("all-oci", "oci")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = virtual_serve_findings(&report);
        assert_eq!(findings.len(), 1, "{:?}", report.errors);
        assert!(findings[0].contains("`all-oci`"), "{}", findings[0]);
        assert!(
            findings[0]
                .contains("`cargo`, `gradle`, `maven`, `npm`, `pnpm`, `poetry`, `pypi`, `yarn`"),
            "{}",
            findings[0]
        );
    }

    /// A `gradle` virtual is served by the Maven crate, whose protocol the
    /// registry files `gradle` under; a validator handed the protocol names
    /// alone refuses it. The second half is what makes the first worth
    /// asserting.
    #[test]
    fn row19_accepts_a_gradle_virtual_the_maven_crate_serves() {
        let desired = DesiredState {
            repositories: vec![virtual_env("all-gradle", "gradle")],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert!(
            virtual_serve_findings(&report).is_empty(),
            "{:?}",
            report.errors
        );

        let protocols_only = StaticConfigValidator::new(
            formats(&["oci"]),
            formats(&[]),
            formats(&["oci"]),
            crate::scanning::doubles::coverage(),
            formats(&["cargo", "maven", "npm", "pypi"]),
            doubles::index_upstream_url_readers(),
            doubles::name_prefix_carriers(),
            None,
        );
        assert_eq!(
            virtual_serve_findings(&protocols_only.validate(&desired)).len(),
            1
        );
    }

    /// Row 19 is appended: a bundle tripping row 18 AND row 19 still
    /// rejects with row 18's message first.
    #[test]
    fn row19_is_appended_after_the_existing_rows() {
        let desired = DesiredState {
            repositories: vec![repo_env("oci-proxy", "oci"), virtual_env("all-oci", "oci")],
            scan_policies: vec![scan_policy_scoped("p-oci-waived", "oci-proxy", vec![])],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        assert_eq!(
            report.errors.first().map(|f| f.rule),
            Some(LinterRule::OciRepositoryRequiresScanBackends),
            "row 18 must still be the first error — row 19 is appended last"
        );
        assert_eq!(
            report.errors.last().map(|f| f.rule),
            Some(LinterRule::VirtualRepositoryRequiresVirtualServe),
        );
    }

    /// Row 19's metric key is the one the catalog and the apply's
    /// emission site share.
    #[test]
    fn row19_emits_its_catalogued_linter_metric() {
        assert_eq!(
            LinterRule::VirtualRepositoryRequiresVirtualServe.metric_rule(),
            Some("virtual_repository_requires_virtual_serve"),
        );
    }

    // ---- rows 20 and 21: per-format fields × the formats that read them --

    fn findings_of(report: &StaticLintReport, rule: LinterRule) -> Vec<&str> {
        report
            .errors
            .iter()
            .filter(|f| f.rule == rule)
            .map(|f| f.message.as_str())
            .collect()
    }

    fn with_index_override(name: &str, format: &str) -> Envelope<RepositorySpec> {
        let mut env = repo_env(name, format);
        env.spec.proxy = Some(hort_config::repository::ProxySpec {
            upstream_url: "https://example.com".into(),
            index_upstream_url: Some("https://index.example.com".into()),
        });
        env
    }

    fn prefixed_mapping(name: &str, repository: &str) -> Envelope<UpstreamMappingSpec> {
        let mut env = upstream_mapping_env(name, repository, "https://example.com", false);
        env.spec.upstream_name_prefix = Some("docker.io".into());
        env
    }

    /// The ADR 0015 guarantee for `indexUpstreamUrl` at the validator: an
    /// override on a format no fetch reads it for is an error, and the
    /// finding renders the set it was judged against. The override on the
    /// reading format is not.
    #[test]
    fn row20_rejects_an_index_override_no_fetch_reads() {
        let desired = DesiredState {
            repositories: vec![
                with_index_override("npm-mirror", "npm"),
                with_index_override("crates-mirror", "cargo"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = findings_of(&report, LinterRule::IndexUpstreamUrlRequiresConsumer);
        assert_eq!(findings.len(), 1, "{:?}", report.errors);
        assert!(findings[0].contains("`npm-mirror`"), "{}", findings[0]);
        assert!(findings[0].contains("`cargo`"), "{}", findings[0]);
    }

    /// The ADR 0015 guarantee for `upstreamNamePrefix` at the validator.
    #[test]
    fn row21_rejects_a_name_prefix_no_fetch_carries() {
        let desired = DesiredState {
            repositories: vec![repo_env("npm-mirror", "npm"), repo_env("oci-mirror", "oci")],
            upstream_mappings: vec![
                prefixed_mapping("npm-um", "npm-mirror"),
                prefixed_mapping("oci-um", "oci-mirror"),
            ],
            ..Default::default()
        };
        let report = oci_validator().validate(&desired);
        let findings = findings_of(&report, LinterRule::UpstreamNamePrefixRequiresConsumer);
        assert_eq!(findings.len(), 1, "{:?}", report.errors);
        assert!(findings[0].contains("`npm-um`"), "{}", findings[0]);
        assert!(findings[0].contains("`oci`"), "{}", findings[0]);
    }

    /// Rows 20 and 21 are appended in that order: a bundle tripping row 19,
    /// row 20 and row 21 rejects with row 19's message first.
    #[test]
    fn rows20_and_21_are_appended_after_the_existing_rows() {
        let desired = DesiredState {
            repositories: vec![
                virtual_env("all-oci", "oci"),
                with_index_override("npm-mirror", "npm"),
            ],
            upstream_mappings: vec![prefixed_mapping("npm-um", "npm-mirror")],
            ..Default::default()
        };
        let rules: Vec<LinterRule> = oci_validator()
            .validate(&desired)
            .errors
            .iter()
            .map(|f| f.rule)
            .collect();
        assert_eq!(
            rules,
            vec![
                LinterRule::VirtualRepositoryRequiresVirtualServe,
                LinterRule::IndexUpstreamUrlRequiresConsumer,
                LinterRule::UpstreamNamePrefixRequiresConsumer,
            ]
        );
    }

    /// Rows 20's and 21's metric keys are the ones the catalog and the
    /// apply's emission site share.
    #[test]
    fn rows20_and_21_emit_their_catalogued_linter_metrics() {
        assert_eq!(
            LinterRule::IndexUpstreamUrlRequiresConsumer.metric_rule(),
            Some("index_upstream_url_requires_consumer"),
        );
        assert_eq!(
            LinterRule::UpstreamNamePrefixRequiresConsumer.metric_rule(),
            Some("upstream_name_prefix_requires_consumer"),
        );
    }

    /// A cargo proxy with a plaintext index override, and its catch-all
    /// mapping carrying the given opt-in.
    fn plaintext_index_desired(opted_in: bool) -> DesiredState {
        let mut repo = repo_env("crates-mirror", "cargo");
        repo.spec.proxy = Some(hort_config::repository::ProxySpec {
            upstream_url: "https://example.com".into(),
            index_upstream_url: Some("http://index.internal".into()),
        });
        let mut mapping =
            upstream_mapping_env("crates-um", "crates-mirror", "https://crates.io", false);
        mapping.spec.path_prefix = String::new();
        mapping.spec.insecure_upstream_url = opted_in;
        DesiredState {
            repositories: vec![repo],
            upstream_mappings: vec![mapping],
            ..Default::default()
        }
    }

    /// Row 22 at the validator: a plaintext index override is an error
    /// unless the catch-all mapping it travels through carries the opt-in.
    #[test]
    fn row22_rejects_a_plaintext_index_override_without_the_opt_in() {
        let report = oci_validator().validate(&plaintext_index_desired(false));
        let findings = findings_of(&report, LinterRule::IndexUpstreamUrlPlaintextRequiresOptIn);
        assert_eq!(findings.len(), 1, "{:?}", report.errors);
        assert!(findings[0].contains("`crates-mirror`"), "{}", findings[0]);
        assert!(findings[0].contains("`crates-um`"), "{}", findings[0]);
        assert!(
            findings[0].contains("insecureUpstreamUrl: true"),
            "{}",
            findings[0]
        );

        let report = oci_validator().validate(&plaintext_index_desired(true));
        assert!(
            findings_of(&report, LinterRule::IndexUpstreamUrlPlaintextRequiresOptIn).is_empty(),
            "{:?}",
            report.errors
        );
    }

    /// Row 22's TLS half at the validator: a catch-all carrying TLS
    /// material cannot be re-pointed at a plaintext override even under
    /// the opt-in — the runtime's `with_upstream_url` refuses it on every
    /// pull — so the bundle is an error, and its message names the
    /// conflict rather than the opt-in already set.
    #[test]
    fn row22_rejects_a_plaintext_index_override_through_a_catch_all_carrying_tls_material() {
        let mut desired = plaintext_index_desired(true);
        desired.upstream_mappings[0].spec.pinned_cert_sha256 = Some("a".repeat(64));
        let report = oci_validator().validate(&desired);
        let findings = findings_of(&report, LinterRule::IndexUpstreamUrlPlaintextRequiresOptIn);
        assert_eq!(findings.len(), 1, "{:?}", report.errors);
        assert!(findings[0].contains("`crates-um`"), "{}", findings[0]);
        assert!(
            findings[0].contains("carries TLS material (pinnedCertSha256)"),
            "{}",
            findings[0]
        );
        assert!(
            !findings[0].contains("Set insecureUpstreamUrl: true"),
            "{}",
            findings[0]
        );
    }

    /// Row 22 is appended after row 21: a bundle tripping both rejects
    /// with row 21's message first.
    #[test]
    fn row22_is_appended_after_row21() {
        let mut desired = plaintext_index_desired(false);
        desired.repositories.push(repo_env("npm-mirror", "npm"));
        desired
            .upstream_mappings
            .push(prefixed_mapping("npm-um", "npm-mirror"));
        let rules: Vec<LinterRule> = oci_validator()
            .validate(&desired)
            .errors
            .iter()
            .map(|f| f.rule)
            .collect();
        assert_eq!(
            rules,
            vec![
                LinterRule::UpstreamNamePrefixRequiresConsumer,
                LinterRule::IndexUpstreamUrlPlaintextRequiresOptIn,
            ]
        );
    }

    #[test]
    fn row22_emits_its_catalogued_linter_metric() {
        assert_eq!(
            LinterRule::IndexUpstreamUrlPlaintextRequiresOptIn.metric_rule(),
            Some("index_upstream_url_plaintext_requires_opt_in"),
        );
    }

    fn grant_findings(report: &StaticLintReport) -> usize {
        report
            .errors
            .iter()
            .chain(report.warnings.iter())
            .filter(|f| f.rule == LinterRule::PermissionGrant)
            .count()
    }

    /// (a) A single-claim grant rejects (no allowlist).
    #[test]
    fn row8_single_claim_grant_rejects() {
        let desired = DesiredState {
            permission_grants: vec![claims_grant_env(
                "solo",
                &["team-alpha"],
                "read",
                Some("repo-x"),
            )],
            ..Default::default()
        };
        let report = grant_lint_validator().validate(&desired);
        assert!(report
            .errors
            .iter()
            .any(|f| f.rule == LinterRule::PermissionGrant));
        // The message names the underlying rule key.
        assert!(report
            .errors
            .iter()
            .any(|f| f.rule == LinterRule::PermissionGrant
                && f.message.contains("single-claim-grant")));
    }

    /// (b) A wildcard-repo (repository: None) non-admin Claims grant rejects.
    #[test]
    fn row8_wildcard_repo_non_admin_rejects() {
        let desired = DesiredState {
            permission_grants: vec![claims_grant_env(
                "everywhere",
                &["developer", "ops"],
                "write",
                None,
            )],
            ..Default::default()
        };
        let report = grant_lint_validator().validate(&desired);
        assert!(report
            .errors
            .iter()
            .any(|f| f.rule == LinterRule::PermissionGrant
                && f.message.contains("wildcard-repo-non-admin")));
    }

    /// (c) An unjustified direct-User high-privilege (wildcard Admin) grant
    /// rejects.
    #[test]
    fn row8_unjustified_high_priv_direct_user_rejects() {
        let uid = Uuid::new_v4().to_string();
        let desired = DesiredState {
            permission_grants: vec![user_grant_env("god-mode", &uid, "admin", None)],
            ..Default::default()
        };
        let report = grant_lint_validator().validate(&desired);
        assert!(report
            .errors
            .iter()
            .any(|f| f.rule == LinterRule::PermissionGrant
                && f.message
                    .contains("direct-user-grant-without-justification")));
    }

    /// (d) A reserved-claim-name collision rejects.
    #[test]
    fn row8_reserved_claim_collision_rejects() {
        let desired = DesiredState {
            claim_mappings: vec![claim_mapping_env("bad", "ops-group", "service_account")],
            ..Default::default()
        };
        let report = grant_lint_validator().validate(&desired);
        assert!(report
            .errors
            .iter()
            .any(|f| f.rule == LinterRule::PermissionGrant
                && f.message.contains("claim-name-collision")));
    }

    /// (e) A standalone GLOBAL `serviceAccount`-subject grant naming a
    /// declared SA is exempt offline (ADR 0037 / spec §9) — it resolves
    /// to the SA's (deterministic, synthetic) backing user, which is
    /// threaded into the sa_owned set, so the provenance exemption fires
    /// exactly as on the apply path. Without the threading this global
    /// Read grant would trip the high-privilege direct-user reject arm.
    #[test]
    fn row8_global_service_account_subject_grant_is_exempt() {
        let desired = DesiredState {
            service_accounts: vec![sa_env("maintainer-dev")],
            permission_grants: vec![sa_grant_env(
                "maintainer-dev-global-read",
                "maintainer-dev",
                "read",
                None, // global
            )],
            ..Default::default()
        };
        let report = grant_lint_validator().validate(&desired);
        assert_eq!(
            grant_findings(&report),
            0,
            "a global serviceAccount-subject grant must be exempt (provenance): {:?}",
            report.errors
        );
    }

    /// (f) A clean grant set produces no row-8 findings: a multi-claim
    /// repo-scoped grant + a declared SA + ordinary claim mappings. The
    /// SA envelope contributes only its exemption-set entry — no grants.
    #[test]
    fn row8_clean_set_no_findings() {
        let desired = DesiredState {
            permission_grants: vec![claims_grant_env(
                "scoped-write",
                &["developer", "team-alpha"],
                "write",
                Some("repo-x"),
            )],
            service_accounts: vec![sa_env("ci-bot")],
            claim_mappings: vec![claim_mapping_env("m1", "dev-group", "developer")],
            ..Default::default()
        };
        let report = grant_lint_validator().validate(&desired);
        assert_eq!(
            grant_findings(&report),
            0,
            "clean set must produce no row-8 findings: {:?}",
            report
        );
    }

    /// With `grant_lint_base = None` (the `new` default), row 8 produces NO
    /// findings even for a grant set that WOULD reject — the row is opt-in
    /// by construction, so a composition with no `LintConfig` in hand gets
    /// silence rather than a verdict derived from an invented default.
    #[test]
    fn row8_disabled_by_default_produces_no_findings() {
        let desired = DesiredState {
            permission_grants: vec![claims_grant_env("solo", &["team-alpha"], "read", None)],
            claim_mappings: vec![claim_mapping_env("bad", "g", "service_account")],
            ..Default::default()
        };
        // `oci_validator()` is built via `new` ⇒ grant_lint_base = None.
        let report = oci_validator().validate(&desired);
        assert_eq!(
            grant_findings(&report),
            0,
            "row 8 must be off when grant_lint_base is None: {:?}",
            report.errors
        );
    }

    /// An operator downgrade in the desired `PermissionGrantLintConfig`
    /// reaches row 8 — a wildcard-repo-non-admin grant downgraded to `warn`
    /// lands as a warning, not an error (proves the resolver is consulted).
    #[test]
    fn row8_operator_downgrade_lands_as_warning() {
        let lint_env = Envelope {
            api_version: ApiVersion::V1,
            kind: Kind::PermissionGrantLintConfig,
            metadata: Metadata {
                name: "rbac-lint".into(),
            },
            spec: PermissionGrantLintConfigSpec {
                single_claim_allowlist: Vec::new(),
                rule_overrides: RuleOverridesSpec {
                    wildcard_repo_non_admin: Some(RuleActionSpec::Warn),
                    ..RuleOverridesSpec::default()
                },
            },
        };
        let desired = DesiredState {
            permission_grants: vec![claims_grant_env(
                "everywhere",
                &["developer", "ops"],
                "write",
                None,
            )],
            lint_config: Some(lint_env),
            ..Default::default()
        };
        let report = grant_lint_validator().validate(&desired);
        assert!(
            report
                .errors
                .iter()
                .all(|f| f.rule != LinterRule::PermissionGrant),
            "downgraded rule must not be an error: {:?}",
            report.errors
        );
        assert!(report
            .warnings
            .iter()
            .any(|f| f.rule == LinterRule::PermissionGrant
                && f.message.contains("wildcard-repo-non-admin")));
    }

    /// Metric-suppression: running `validate()` with row 8 enabled INSIDE
    /// a `DebuggingRecorder` records ZERO `hort_apply_config_linter_total`
    /// series — the local `NoopRecorder` swallowed every emission the grant
    /// linter makes internally, so the CLI path emits no metric.
    #[test]
    fn row8_emits_no_linter_metric() {
        use metrics_util::debugging::DebuggingRecorder;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            // A grant set that fires multiple rules (single-claim +
            // wildcard) — the linter would emit several series if not
            // suppressed.
            let desired = DesiredState {
                permission_grants: vec![claims_grant_env("solo", &["team-alpha"], "read", None)],
                claim_mappings: vec![claim_mapping_env("bad", "g", "service_account")],
                ..Default::default()
            };
            let report = grant_lint_validator().validate(&desired);
            // Sanity: row 8 DID run (so the suppression is meaningful).
            assert!(
                report
                    .errors
                    .iter()
                    .any(|f| f.rule == LinterRule::PermissionGrant),
                "row 8 must have produced findings for this corpus"
            );
        });
        let metrics = snapshotter.snapshot().into_vec();
        let linter: Vec<_> = metrics
            .iter()
            .filter(|(k, _, _, _)| k.key().name() == "hort_apply_config_linter_total")
            .collect();
        assert!(
            linter.is_empty(),
            "the validator's row 8 must emit NO hort_apply_config_linter_total \
             series (NoopRecorder suppression), got {}",
            linter.len()
        );
    }
}
