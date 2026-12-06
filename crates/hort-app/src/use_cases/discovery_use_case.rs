//! [`DiscoveryUseCase`].
//!
//! The repo-keyed, JWT-only discovery endpoint backing
//! `GET /api/v1/repositories/{repo_key}/discovery/versions/{package_name}`.
//! Composes locally-held versions (via the extended
//! [`ArtifactRepository::package_version_status`]) with upstream-advertised
//! versions (via [`UpstreamMetadataPort::list_versions`]) and overlays
//! per-version statuses.
//!
//! # Why this lives outside the unified index pipeline
//!
//! The all-statuses invariant is load-bearing: discovery returns *every*
//! status
//! (`Released`, `Quarantined`, `QuarantinedAwaitingRelease`, `Rejected`,
//! `ScanIndeterminate`, `Unknown`) because the operator-UX axis is "show
//! me what's there and why I can or cannot use it." Composing the
//! unified-index filters (the non-servable-status filter and the
//! index-mode filter — see
//! `docs/architecture/explanation/index-construction.md`) or the
//! index-builder spine would silently strip the
//! quarantined / rejected / scan-indeterminate rows the operator
//! explicitly wants to see. The unified pipeline continues to gate the
//! package-manager-client serve path; these are different consumers with
//! deliberately divergent shapes.
//!
//! # Gate order
//!
//! 1. **Token-kind gate** — `caller.token_kind` must be `CliSession` OR
//!    `ServiceAccount`. The CI triage caller this surface was specified
//!    for (`docs/ci/hort-quarantine-integration.md`) is a read-only,
//!    non-admin service account keyed on
//!    [`DiscoveryVersionStatus`], so a CliSession-only gate refuses the
//!    one identity the endpoint exists to serve — and refuses it *with*
//!    the grants that document prescribes. PATs (and no token kind at
//!    all) are still rejected with `Forbidden`. This fires first
//!    (cheapest — no repo resolution required) and emits
//!    `result="token_kind_denied"`. The gate alone grants NO authority:
//!    Gate 2 is what admits or denies a service-account caller.
//! 2. **RBAC gate** — `Permission::Read` on the resolved repo. Denial
//!    returns the same `NotFound` as a missing repo and emits
//!    `result="permission_denied"`.
//! 3. **Format refusal** — if the handler the registry resolves for the
//!    repo's format declares no [`VersionDiscovery`], or there is no
//!    handler ([`version_discovery_of`], the derivation self-service
//!    prefetch and the upstream port share), the use case emits
//!    `result="format_unsupported"` and returns
//!    [`no_version_discovery_message`] wrapped in
//!    [`DomainError::Validation`] — **before either half of the listing
//!    is read.** Such a format's listing is empty for two independent
//!    reasons: the upstream half has no document to read versions from,
//!    and the held half has no version to read, because the format's
//!    rows need not carry one (an OCI row carries a digest and a tag,
//!    and `version: None`). Refusing on the upstream call alone left a
//!    repository without a catch-all mapping to answer `200` with an
//!    empty listing — indistinguishable from "this package has no
//!    versions", which is the answer the refusal exists not to give.
//!
//! All ticks emit from this layer (per the architect-doc *"Emission by
//! layer"* rule). The inbound `hort-http-discovery` handler is a thin
//! wrapper that maps `AppError` → `ApiError` and emits no business
//! metric.
//!
//! # Status overlay
//!
//! Per AK-held version `(version, status, quarantine_until)`:
//!
//! | HORT status              | `quarantine_until`     | Surfaced as                              |
//! |------------------------|------------------------|------------------------------------------|
//! | `Released`             | any                    | [`DiscoveryVersionStatus::Released`]     |
//! | `Quarantined`          | `Some(d)` where `d > now()` | [`DiscoveryVersionStatus::Quarantined { quarantine_until: d }`] |
//! | `Quarantined`          | `Some(d)` where `d <= now()` | [`DiscoveryVersionStatus::QuarantinedAwaitingRelease`] |
//! | `Quarantined`          | `None`                 | [`DiscoveryVersionStatus::QuarantinedAwaitingRelease`] (conservative) |
//! | `Rejected`             | any                    | [`DiscoveryVersionStatus::Rejected`]     |
//! | `ScanIndeterminate`    | any                    | [`DiscoveryVersionStatus::ScanIndeterminate`] |
//! | `None`                 | any                    | [`DiscoveryVersionStatus::Released`] (un-quarantined hosted upload) |
//!
//! Upstream versions that are not in HORT's held set surface as
//! [`DiscoveryVersionStatus::Unknown`]. AK-held versions that are not in
//! the upstream set still surface — discovery is the union view.
//!
//! ## `quarantine_until = None` edge case
//!
//! When HORT reports a row with `quarantine_status = Quarantined` but
//! `quarantine_deadline = None`, the use case picks the conservative
//! sub-state: [`DiscoveryVersionStatus::QuarantinedAwaitingRelease`]. The
//! conservative choice is correct because:
//!
//! - "deadline not set" is structurally equivalent to "deadline already
//!   elapsed" — the operator cannot rely on the timer firing.
//! - Operators dashboarding "stuck quarantines" should see this row in
//!   the awaiting-release bucket, not the active-window bucket.
//! - The [`DiscoveryVersionStatus::Quarantined`] arm carries a
//!   `DateTime<Utc>` payload; synthesising `Utc::now()` for a missing
//!   deadline would be a lie about the policy state.
//!
//! # Observability
//!
//! - `#[tracing::instrument(skip(self))]` on the public method.
//!   **No `err`** per the architect-doc Observability rule
//!   ("`err` conflates privilege denials with infrastructure errors").
//! - Token-kind denial / permission denial → `tracing::info!` (audit
//!   trail).
//! - Success → `tracing::debug!` with `format` + `repo_key` + version
//!   count. **Package name is intentionally not logged at debug** — it
//!   would inflate index cardinality on busy deployments.
//! - One `hort_discovery_list_versions_total{format, repository, result}`
//!   tick per call (single-package shape — no per-item ticks).
//!
//! [`VersionDiscovery`]: hort_domain::ports::format_handler::VersionDiscovery

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use chrono::Utc;
use tracing::instrument;

use hort_domain::entities::api_token::TokenKind;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::discovery::{
    DiscoveryListing, DiscoveryVersionEntry, DiscoveryVersionStatus,
};
use hort_domain::entities::rbac::Permission;
use hort_domain::entities::repository::Repository;
use hort_domain::error::DomainError;
use hort_domain::policy::{effective_quarantine_deadline, DefaultPolicy};
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::policy_projection_repository::PolicyProjectionRepository;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMappingRepository;

use crate::error::{AppError, AppResult};
use crate::metrics::{emit_discovery_list_versions, values, DiscoveryResult, UpstreamFetchError};
use crate::ports::upstream_metadata::{
    no_version_discovery_message, version_discovery_of, UpstreamMetadataPort,
};
use crate::rbac::RbacEvaluator;
use crate::use_cases::policy_resolution::resolve_active_policy_for_repo;

// The triage caller this endpoint was specified for
// (docs/ci/hort-quarantine-integration.md §"The hort side") is a
// read + prefetch-only, non-admin ServiceAccount bearer that classifies each
// locked dependency off `DiscoveryVersionStatus`, and the grant that same
// document prescribes for it is `permission: read`. ServiceAccount is
// therefore accepted here alongside CliSession; the RBAC gate immediately
// below (Gate 2) is what actually authorizes it (`Permission::Read` on the
// resolved repository) — no separate SA-specific logic. PATs stay rejected,
// matching the self-service prefetch route in
// `self_service_prefetch_use_case.rs`: admitting them is a question about
// ADR 0013's token-kind hierarchy, and it has to be answered for both routes
// at once rather than drifting apart one route at a time.
const TOKEN_KIND_DENIED_MESSAGE: &str =
    "this endpoint requires a CLI session or service-account token";

/// Application use case for the repo-keyed discovery endpoint.
///
/// Concrete `pub struct`, NOT a trait — mirrors every other use case in
/// `crates/hort-app/src/use_cases/` (`CurationUseCase`, `QuarantineUseCase`,
/// `PatchCandidateUseCase`, …). Use cases are not dyn-dispatched in this
/// codebase; introducing a `pub trait DiscoveryUseCase` would be a one-off
/// pattern with no justification.
pub struct DiscoveryUseCase {
    repositories: Arc<dyn RepositoryRepository>,
    artifacts: Arc<dyn ArtifactRepository>,
    upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
    upstream_metadata: Arc<dyn UpstreamMetadataPort>,
    rbac: Arc<ArcSwap<RbacEvaluator>>,
    policies: Arc<dyn PolicyProjectionRepository>,
    /// Format-handler registry keyed by `RepositoryFormat`'s `Display`
    /// output, alias keys included — the composition root's
    /// `compiled_in_format_handlers()`, the registry self-service
    /// prefetch and the upstream port are built over. Gate 3 refuses a
    /// format whose handler declares no version discovery. Required
    /// rather than defaulted: an empty registry would refuse every
    /// format.
    format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
}

impl DiscoveryUseCase {
    /// Construct a new `DiscoveryUseCase` from its outbound ports and the
    /// format-handler registry.
    pub fn new(
        repositories: Arc<dyn RepositoryRepository>,
        artifacts: Arc<dyn ArtifactRepository>,
        upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
        upstream_metadata: Arc<dyn UpstreamMetadataPort>,
        rbac: Arc<ArcSwap<RbacEvaluator>>,
        policies: Arc<dyn PolicyProjectionRepository>,
        format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
    ) -> Self {
        Self {
            repositories,
            artifacts,
            upstream_mappings,
            upstream_metadata,
            rbac,
            policies,
            format_handlers,
        }
    }

    /// List versions for `(repo_key, package_name)` with per-version
    /// status overlay. See module-level doc for the full contract.
    #[instrument(skip(self), fields(repo_key = %repo_key))]
    pub async fn list_versions(
        &self,
        repo_key: &str,
        package_name: &str,
        caller: Option<&CallerPrincipal>,
    ) -> AppResult<DiscoveryListing> {
        // -------- Gate 0: anonymous read-endpoint pattern ------
        //
        // The discovery GET routes through `extract_optional_principal`
        // (`hort-http-core::router.rs:313-318` — GET/HEAD/OPTIONS), so the
        // caller arrives as `Option`. A `None` here means no token, or a
        // token the read-path middleware could not validate. Reject with
        // 401 (`AppError::Unauthorized`). This returns BEFORE any metric
        // tick, so the "anonymous → 401 + NO tick" invariant holds: an
        // unauthenticated request never reaches the emission sites below.
        let caller = caller
            .ok_or_else(|| AppError::Unauthorized("discovery requires authentication".into()))?;

        // -------- Gate 1: token-kind (cheapest first) -----------------
        //
        // Pre-repo-resolution — fires before any port I/O. The `format`
        // label is unknown here because we have not resolved the repo
        // yet; emit `FORMAT_UNKNOWN` per the catalog's missing-format
        // sentinel rule. The `repository` label collapses to
        // `REPOSITORY_ALL` for pre-resolution gate ticks.
        //
        // CliSession OR ServiceAccount — see the
        // `TOKEN_KIND_DENIED_MESSAGE` comment above for why the
        // service-account kind is admitted. PATs and the no-token-kind case
        // remain denied here.
        if !matches!(
            caller.token_kind,
            Some(TokenKind::CliSession) | Some(TokenKind::ServiceAccount)
        ) {
            tracing::info!(
                caller_user_id = %caller.user_id,
                caller_token_kind = ?caller.token_kind,
                outcome = "denied",
                "discovery list_versions denied: token kind is not CliSession or ServiceAccount",
            );
            emit_discovery_list_versions(
                values::FORMAT_UNKNOWN,
                values::REPOSITORY_ALL,
                DiscoveryResult::TokenKindDenied,
            );
            return Err(AppError::Domain(DomainError::Forbidden(
                TOKEN_KIND_DENIED_MESSAGE.into(),
            )));
        }

        // -------- Resolve repository (unfiltered lookup) -------------
        //
        // This lookup does not filter visibility: Gate 2 must return the
        // same `NotFound` envelope when Read is denied. Discovery does NOT
        // use `RepositoryAccessUseCase` because that helper is shaped around
        // `AccessLevel::{Read, Write}` and discovery checks token kind
        // before resolving the repository.
        let repository = match self.repositories.find_by_key(repo_key).await {
            Ok(r) => r,
            Err(DomainError::NotFound { .. }) => {
                // Do NOT tick a metric for a missing repo — the
                // architect-doc ceiling on `result` cardinality (12)
                // does not include a "repo not found" bucket, and adding
                // one would push past the ceiling without operator-
                // actionable benefit. Callers see a 404 envelope from
                // the inbound layer; that is the signal.
                return Err(AppError::Domain(DomainError::NotFound {
                    entity: "Repository",
                    id: repo_key.to_string(),
                }));
            }
            Err(other) => return Err(AppError::Domain(other)),
        };
        let format_label = repository.format.to_string();
        let repository_label = repository.key.clone();

        // -------- Gate 2: RBAC `Permission::Read` ---------------------
        if !self
            .rbac
            .load()
            .authorize(caller, Permission::Read, Some(repository.id))
        {
            tracing::info!(
                caller_user_id = %caller.user_id,
                repository = %repository.key,
                outcome = "denied",
                "discovery list_versions denied: missing Permission::Read on repository",
            );
            emit_discovery_list_versions(
                &format_label,
                &repository_label,
                DiscoveryResult::PermissionDenied,
            );
            // Missing and invisible repositories have byte-identical client
            // errors so Read cannot enumerate private repository keys.
            // Token-kind refusal may remain Forbidden: it precedes lookup.
            return Err(AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                id: repo_key.to_string(),
            }));
        }

        // -------- Gate 3: the format lists versions at all -----------
        //
        // Before either half is read — see the module doc for why
        // refusing on the upstream call alone answered an empty listing.
        if version_discovery_of(&self.format_handlers, &format_label).is_none() {
            return Err(self.refuse_format(&repository, package_name));
        }

        // -------- Fetch AK-held versions + quarantine anchors ---------
        //
        // Discovery reads the immutable `quarantine_window_start`
        // anchor via the dedicated `package_version_anchors` query — NOT
        // the hot `package_version_status` serve path (which returns no
        // deadline and stays an index-only scan). The live deadline is
        // computed below from the resolved policy duration.
        let held_anchors = self
            .artifacts
            .package_version_anchors(repository.id, package_name)
            .await
            .map_err(AppError::Domain)?;

        // Resolve the active quarantine-window duration for this repo so
        // each quarantined row's anchor becomes its live deadline
        // (`anchor + duration`). Absent policy → the quarantine-by-default
        // duration (ADR 0007).
        let policy = resolve_active_policy_for_repo(&*self.policies, repository.id).await?;
        let quarantine_duration = chrono::Duration::seconds(
            policy
                .as_ref()
                .map(|p| p.quarantine_duration_secs)
                .unwrap_or_else(DefaultPolicy::quarantine_duration_secs),
        );
        let held: Vec<(
            String,
            hort_domain::entities::artifact::QuarantineStatus,
            Option<chrono::DateTime<Utc>>,
        )> = held_anchors
            .into_iter()
            .map(|(version, status, anchor)| {
                let deadline =
                    anchor.map(|a| effective_quarantine_deadline(a, quarantine_duration));
                (version, status, deadline)
            })
            .collect();

        // -------- Fetch upstream-advertised versions ------------------
        //
        // A repo with no upstream mapping (hosted-only) yields an
        // empty `unknown` set. The mapping resolver here mirrors every
        // other prefetch / proxy call site (longest-prefix not relevant
        // — discovery is repo-scoped, not path-scoped): pick the
        // catch-all (`path_prefix == ""`) mapping if present.
        let mapping_opt = self
            .upstream_mappings
            .list_for_repository(repository.id)
            .await
            .map_err(AppError::Domain)?
            .into_iter()
            .find(|m| m.path_prefix.is_empty());

        let upstream_versions: Vec<String> = if let Some(mapping) = mapping_opt {
            match self
                .upstream_metadata
                .list_versions(&format_label, &mapping, package_name)
                .await
            {
                Ok(v) => v,
                Err(UpstreamFetchError::UnsupportedFormat) => {
                    // Gate 3 and the port derive participation from the
                    // same registry, so the port answers this only if it
                    // was built over a different one. Its answer is the
                    // same fact, and gets the same refusal.
                    return Err(self.refuse_format(&repository, package_name));
                }
                Err(other) => {
                    // Map the typed fetch error to its discovery result
                    // label via the `UpstreamErrorKind` taxonomy (no
                    // free-form re-parsing — the adapter classified once
                    // at the boundary; the use case translates once
                    // here). All non-OCI errors collapse the listing to
                    // "AK-held only" + the tick on the failure bucket;
                    // the response is still a `Success` shape at the
                    // *envelope* level (200 OK with `unknown = []`), the
                    // metric records that the upstream half of the call
                    // did not complete cleanly.
                    let kind = other
                        .as_upstream_error_kind()
                        // The `UnsupportedFormat` arm is handled above;
                        // every other variant returns `Some(_)`.
                        .expect("non-UnsupportedFormat variants always classify");
                    let result = DiscoveryResult::from_upstream_error_kind(kind);
                    tracing::info!(
                        repository = %repository.key,
                        format = %format_label,
                        upstream_error = ?other,
                        "discovery list_versions: upstream-fetch failed, returning AK-held set only",
                    );
                    emit_discovery_list_versions(&format_label, &repository_label, result);
                    // The upstream-fetch outcome is the single point of
                    // taxonomic alignment with `UpstreamErrorKind`; the
                    // response still serializes with an empty unknown-set
                    // (the metric distinguishes upstream-call cleanliness,
                    // not listing emptiness).
                    return Ok(build_listing(
                        package_name,
                        &format_label,
                        held,
                        Vec::new(),
                        Utc::now(),
                    ));
                }
            }
        } else {
            // No upstream mapping → empty unknown set; we still
            // tick `Success` (the call assembled a listing cleanly).
            Vec::new()
        };

        // -------- Assemble + emit success ----------------------------
        let now = Utc::now();
        let listing = build_listing(package_name, &format_label, held, upstream_versions, now);
        let version_count = listing.versions.len();
        tracing::debug!(
            format = %format_label,
            repo_key = %repository.key,
            version_count,
            "discovery list_versions succeeded",
        );
        emit_discovery_list_versions(&format_label, &repository_label, DiscoveryResult::Success);
        Ok(listing)
    }

    /// Refuse `repository`'s format as one that lists no versions: tick
    /// `format_unsupported` and answer the one refusal wording, naming
    /// what to ask instead where the format's handler names it.
    fn refuse_format(&self, repository: &Repository, package_name: &str) -> AppError {
        let format_label = repository.format.to_string();
        let key = &repository.key;
        tracing::info!(repository = %key, format = %format_label, "refused: lists no versions");
        emit_discovery_list_versions(
            &format_label,
            &repository.key,
            DiscoveryResult::FormatUnsupported,
        );
        AppError::Domain(DomainError::Validation(no_version_discovery_message(
            &self.format_handlers,
            &repository.key,
            &format_label,
            Some(package_name),
        )))
    }
}

/// Pure status-overlay assembly — separate function so unit tests can
/// exercise every status-overlay arm without wiring the full use case.
///
/// `held` is the AK-side projection (`version, status, quarantine_until`);
/// `upstream` is the upstream-advertised set. HORT rows win when both sets
/// list the same version. `now` is the comparison anchor used to
/// discriminate `Quarantined` from `QuarantinedAwaitingRelease`; passing
/// it explicitly makes the boundary test deterministic.
fn build_listing(
    package: &str,
    format: &str,
    held: Vec<(
        String,
        hort_domain::entities::artifact::QuarantineStatus,
        Option<chrono::DateTime<Utc>>,
    )>,
    upstream: Vec<String>,
    now: chrono::DateTime<Utc>,
) -> DiscoveryListing {
    use hort_domain::entities::artifact::QuarantineStatus;
    use std::collections::HashSet;

    let mut versions: Vec<DiscoveryVersionEntry> = Vec::new();
    let mut held_set: HashSet<String> = HashSet::with_capacity(held.len());

    for (version, status, quarantine_until) in held.into_iter() {
        held_set.insert(version.clone());
        let status = match status {
            // `None` is the "un-quarantined hosted upload" shape; the
            // operator-facing UX of discovery is *"what versions does
            // HORT hold and what's their status?"* — no-quarantine and
            // released are observationally equivalent here.
            QuarantineStatus::None | QuarantineStatus::Released => DiscoveryVersionStatus::Released,
            QuarantineStatus::Quarantined => match quarantine_until {
                Some(deadline) if deadline > now => DiscoveryVersionStatus::Quarantined {
                    quarantine_until: deadline,
                },
                // deadline elapsed OR `None` (conservative — see
                // module-level "edge case" note).
                _ => DiscoveryVersionStatus::QuarantinedAwaitingRelease,
            },
            QuarantineStatus::Rejected => DiscoveryVersionStatus::Rejected,
            QuarantineStatus::ScanIndeterminate => DiscoveryVersionStatus::ScanIndeterminate,
        };
        versions.push(DiscoveryVersionEntry { version, status });
    }

    for version in upstream.into_iter() {
        if held_set.contains(&version) {
            // HORT already lists this version with a real status — the
            // overlay never demotes a known status to `Unknown`.
            continue;
        }
        versions.push(DiscoveryVersionEntry {
            version,
            status: DiscoveryVersionStatus::Unknown,
        });
    }

    DiscoveryListing {
        package: package.to_string(),
        format: format.to_string(),
        versions,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    use arc_swap::ArcSwap;
    use chrono::{DateTime, Duration, Utc};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};

    use hort_domain::entities::api_token::TokenCap;
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::caller::CallerPrincipal;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
    use hort_domain::entities::repository::Repository;
    use hort_domain::entities::scan_policy::ScanPolicyProjection;
    use hort_domain::events::PolicyScope;
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };
    use uuid::Uuid;

    use crate::use_cases::test_support::tracing_capture::capture_audit_events;
    use crate::use_cases::test_support::{
        participating_stub_registry, sample_repository, MockArtifactRepository,
        MockPolicyProjectionRepository, MockRepositoryRepository,
        MockRepositoryUpstreamMappingRepository, MockUpstreamMetadataPort, StubFormatHandler,
    };

    // --- fixtures --------------------------------------------------------

    fn caller_cli_session(claims: &[&str]) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:sub".into(),
            username: "alice".into(),
            email: "alice@example.com".into(),
            claims: claims.iter().map(|s| (*s).to_string()).collect(),
            token_kind: Some(TokenKind::CliSession),
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    fn caller_with_token_kind(claims: &[&str], kind: Option<TokenKind>) -> CallerPrincipal {
        let mut c = caller_cli_session(claims);
        c.token_kind = kind;
        c
    }

    /// A faithful service-account principal for `user_id`, cap-bound to
    /// `cap`.
    ///
    /// **Claimless by construction** — only the short-lived, IdP-backed
    /// `CliSession` kind carries non-admin claims (ADR 0012/0013); a
    /// federation-minted service-account bearer arrives with `claims: []`,
    /// so a `GrantSubject::Claims` grant can never authorize it and its
    /// authority has to come from a `GrantSubject::User` grant on the
    /// backing user. **Cap-bound by construction** — the exchange snapshots
    /// the SA's effective grants onto the bearer (ADR 0044), so a
    /// production SA principal always arrives with `Some(cap)` and is
    /// evaluated under the full two-leg AND (grants ∧ cap), never under the
    /// cap-free shortcut a `None` cap would take.
    fn caller_service_account(user_id: Uuid, cap: Vec<Permission>) -> CallerPrincipal {
        let mut c = caller_with_token_kind(&[], Some(TokenKind::ServiceAccount));
        c.user_id = user_id;
        c.token_cap = Some(TokenCap {
            permissions: cap,
            repository_ids: None,
            per_repository_permissions: None,
        });
        c
    }

    /// A `CliSession` principal for `user_id`, claimless and cap-free —
    /// the CliSession half of a comparison whose only variables are the
    /// token kind and the cap leg those kinds legitimately differ on
    /// (ADR 0036: CliSession carries a `None` cap by design). Both halves
    /// resolve their authority through the SAME
    /// [`evaluator_with_user_grant`] row, so the listing each one gets is
    /// comparable without a second grant shape in play.
    fn caller_cli_session_for(user_id: Uuid) -> CallerPrincipal {
        let mut c = caller_cli_session(&[]);
        c.user_id = user_id;
        c
    }

    /// A single `GrantSubject::User` grant — the shape a
    /// `kind: serviceAccount` gitops subject resolves to at apply
    /// (ADR 0037).
    fn evaluator_with_user_grant(
        user_id: Uuid,
        repo_id: Uuid,
        permission: Permission,
    ) -> RbacEvaluator {
        RbacEvaluator::new(vec![PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::User(user_id),
            repository_id: Some(repo_id),
            permission,
            created_at: Utc::now(),
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        }])
    }

    fn npm_repo() -> Repository {
        let mut r = sample_repository();
        r.format = hort_domain::entities::repository::RepositoryFormat::Npm;
        r.is_public = false;
        r
    }

    fn oci_repo() -> Repository {
        let mut r = sample_repository();
        r.format = hort_domain::entities::repository::RepositoryFormat::Oci;
        r.is_public = false;
        r
    }

    fn evaluator_with_read_grant(claim: &str, repo_id: Uuid) -> RbacEvaluator {
        RbacEvaluator::new(vec![PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::Claims(vec![claim.to_string()]),
            repository_id: Some(repo_id),
            permission: Permission::Read,
            created_at: Utc::now(),
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        }])
    }

    fn empty_evaluator() -> RbacEvaluator {
        RbacEvaluator::new(Vec::new())
    }

    fn mapping(repo_id: Uuid) -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: String::new(),
            upstream_url: "https://registry.example/".into(),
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

    /// The registry the use case is built over: a participating handler
    /// under each of npm, pypi, cargo and maven, and under `oci` one that
    /// declares no version discovery and names its own protocol's listing.
    fn registry() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut handlers = participating_stub_registry();
        handlers.insert(
            "oci".into(),
            Arc::new(
                StubFormatHandler::new("oci")
                    .without_version_discovery()
                    .with_native_version_listing("/v2"),
            ),
        );
        handlers
    }

    struct Harness {
        uc: DiscoveryUseCase,
        repos: Arc<MockRepositoryRepository>,
        artifacts: Arc<MockArtifactRepository>,
        mappings: Arc<MockRepositoryUpstreamMappingRepository>,
        upstream: Arc<MockUpstreamMetadataPort>,
        policies: Arc<MockPolicyProjectionRepository>,
    }

    fn wire(repo: Repository, evaluator: RbacEvaluator) -> Harness {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo);
        let artifacts = Arc::new(MockArtifactRepository::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        let upstream = Arc::new(MockUpstreamMetadataPort::new());
        let rbac = Arc::new(ArcSwap::from_pointee(evaluator));
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let uc = DiscoveryUseCase::new(
            repos.clone(),
            artifacts.clone(),
            mappings.clone(),
            upstream.clone(),
            rbac,
            policies.clone(),
            registry(),
        );
        Harness {
            uc,
            repos,
            artifacts,
            mappings,
            upstream,
            policies,
        }
    }

    /// Capture metrics + run a future, then return the snapshot. Mirrors
    /// the `capture` helper in `purge_use_case_tests.rs`.
    fn capture<F>(f: F) -> Vec<(metrics_util::CompositeKey, DebugValue)>
    where
        F: FnOnce() -> futures::future::BoxFuture<'static, ()> + Send + 'static,
    {
        let recorder = DebuggingRecorder::new();
        let snapshotter: Snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(f());
        });
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(k, _u, _d, v)| (k, v))
            .collect()
    }

    fn counter_value(
        snap: &[(metrics_util::CompositeKey, DebugValue)],
        name: &str,
        result_label: &str,
    ) -> Option<u64> {
        for (key, value) in snap {
            if key.key().name() != name {
                continue;
            }
            let labels: HashMap<&str, &str> =
                key.key().labels().map(|l| (l.key(), l.value())).collect();
            if labels.get("result") != Some(&result_label) {
                continue;
            }
            if let DebugValue::Counter(v) = value {
                return Some(*v);
            }
        }
        None
    }

    // --- Gate 0: anonymous -----------------------------------------------

    #[test]
    fn anonymous_caller_returns_unauthorized_and_no_tick() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                // Wire a fully-granted evaluator so the ONLY thing that can
                // deny is the anonymous gate — proves Gate 0 fires first,
                // before token-kind / RBAC / any port I/O.
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                let err =
                    h.uc.list_versions("any-key", "left-pad", None)
                        .await
                        .expect_err("anonymous caller must be rejected");
                assert!(
                    matches!(err, AppError::Unauthorized(_)),
                    "anonymous → AppError::Unauthorized (maps to 401); got {err:?}",
                );
            })
        });
        // Anonymous → 401 + NO metric tick. The Gate 0 guard returns
        // before any `emit_discovery_list_versions` call, so the counter
        // must be entirely absent (no result label of any kind).
        assert_eq!(
            snap.iter()
                .filter(|(k, _)| k.key().name() == "hort_discovery_list_versions_total")
                .count(),
            0,
            "anonymous deny must not tick any result label",
        );
    }

    // --- Gate 1: token-kind ----------------------------------------------

    #[test]
    fn token_kind_denied_for_pat_caller() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                h.repos.fail_next_find_by_key(DomainError::Invariant(
                    "repository lookup was reached".into(),
                ));
                let actor = caller_with_token_kind(&["dev"], Some(TokenKind::Pat));
                let err =
                    h.uc.list_versions("any-key", "left-pad", Some(&actor))
                        .await
                        .expect_err("PAT must be rejected");
                assert!(matches!(err, AppError::Domain(DomainError::Forbidden(_))));
                if let AppError::Domain(DomainError::Forbidden(msg)) = err {
                    assert!(msg.contains("CLI session"), "msg: {msg}");
                }
                let admitted = caller_cli_session(&["dev"]);
                let lookup_error =
                    h.uc.list_versions("any-key", "left-pad", Some(&admitted))
                        .await
                        .expect_err("the injected repository lookup must still be pending");
                assert!(matches!(
                    lookup_error,
                    AppError::Domain(DomainError::Invariant(ref msg))
                        if msg == "repository lookup was reached"
                ));
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "token_kind_denied"
            ),
            Some(1)
        );
    }

    // --- Gate 1: the two admitted kinds ----------------------------------
    //
    // The triage caller this endpoint was specified for is a read-only,
    // non-admin service account, so the gate admits `ServiceAccount`
    // alongside `CliSession`. The three tests below share ONE scenario
    // (`assert_full_overlay_for`, which asserts the entire listing) so that
    // "a service account sees exactly what a CLI session sees" is an
    // assertion over every status variant rather than a claim, and the two
    // denial tests share one scenario for the same reason: both gates
    // return different error variants, and the metric identifies which
    // gate refused the caller for operators.

    /// Drive one package carrying **every** [`DiscoveryVersionStatus`]
    /// variant for `actor`, assert the complete `version → status` map, and
    /// assert the call ticked `success` and neither denial label.
    ///
    /// `user_id` is the subject of the single `Permission::Read` grant, so
    /// every admitted kind is authorized through the same row.
    fn assert_full_overlay_for(user_id: Uuid, actor: CallerPrincipal) {
        let snap = capture(move || {
            Box::pin(async move {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(
                    repo,
                    evaluator_with_user_grant(user_id, repo_id, Permission::Read),
                );
                h.mappings
                    .upsert(mapping(repo_id))
                    .await
                    .expect("seed mapping");
                // Upstream advertises one version hort holds (must keep its
                // real status) and one it does not (`Unknown`).
                h.upstream.insert_versions(
                    "npm",
                    "left-pad",
                    Ok(vec!["1.0.0".into(), "9.9.9".into()]),
                );
                // An anchored `Quarantined` row: `anchor + default window` is
                // future-dated, so this is the active-window arm.
                let anchor = Utc::now();
                h.artifacts
                    .seed_artifact(quarantined_artifact(repo_id, "left-pad", "1.2.0", anchor));
                // Anchorless rows. `Quarantined` with no anchor takes the
                // conservative awaiting-release arm.
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "left-pad",
                    vec![
                        ("1.0.0".into(), QuarantineStatus::Released),
                        ("1.1.0".into(), QuarantineStatus::Quarantined),
                        ("0.9.0".into(), QuarantineStatus::Rejected),
                        ("0.8.0".into(), QuarantineStatus::ScanIndeterminate),
                        ("0.7.0".into(), QuarantineStatus::None),
                    ],
                );
                let listing =
                    h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                        .await
                        .expect("an admitted kind holding Permission::Read must get the listing");
                let by_version: HashMap<&str, &DiscoveryVersionStatus> = listing
                    .versions
                    .iter()
                    .map(|v| (v.version.as_str(), &v.status))
                    .collect();
                assert_eq!(
                    by_version.len(),
                    7,
                    "6 held + 1 upstream-only; listing: {:?}",
                    listing.versions,
                );
                assert_eq!(by_version["1.0.0"], &DiscoveryVersionStatus::Released);
                assert_eq!(by_version["0.7.0"], &DiscoveryVersionStatus::Released);
                assert_eq!(
                    by_version["1.2.0"],
                    &DiscoveryVersionStatus::Quarantined {
                        quarantine_until: anchor
                            + Duration::seconds(DefaultPolicy::quarantine_duration_secs()),
                    },
                );
                // The two statuses no other read surface emits — a withheld
                // version is NAMED here, which is the whole reason the
                // triage caller reads this endpoint.
                assert_eq!(
                    by_version["1.1.0"],
                    &DiscoveryVersionStatus::QuarantinedAwaitingRelease,
                );
                assert_eq!(by_version["0.9.0"], &DiscoveryVersionStatus::Rejected);
                assert_eq!(
                    by_version["0.8.0"],
                    &DiscoveryVersionStatus::ScanIndeterminate,
                );
                assert_eq!(by_version["9.9.9"], &DiscoveryVersionStatus::Unknown);
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_discovery_list_versions_total", "success"),
            Some(1),
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "token_kind_denied"
            ),
            None,
            "an admitted kind must not tick the token-kind gate",
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "permission_denied"
            ),
            None,
        );
    }

    #[test]
    fn service_account_with_read_grant_gets_the_full_listing() {
        let user_id = Uuid::new_v4();
        assert_full_overlay_for(
            user_id,
            caller_service_account(user_id, vec![Permission::Read]),
        );
    }

    #[test]
    fn cli_session_gets_the_same_full_listing_as_a_service_account() {
        // Same grant, same package, same seeded rows, same assertions as
        // the service-account case above — only the token kind differs, so
        // this pins that widening the gate changed nothing a CliSession
        // caller sees.
        let user_id = Uuid::new_v4();
        assert_full_overlay_for(user_id, caller_cli_session_for(user_id));
    }

    /// Assert that `actor` is refused by the **RBAC** gate and not by the
    /// token-kind gate: `NotFound` identifies the collapsed Read denial,
    /// `permission_denied` ticks once, and `token_kind_denied` does not tick.
    /// Asserting only a refusal would pass against the wrong gate.
    fn assert_denied_by_rbac_not_by_kind(
        repo: Repository,
        evaluator: RbacEvaluator,
        actor: CallerPrincipal,
    ) {
        let snap = capture(move || {
            Box::pin(async move {
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator);
                let err =
                    h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                        .await
                        .expect_err("a caller without Permission::Read must be denied");
                assert!(
                    matches!(
                        err,
                        AppError::Domain(DomainError::NotFound {
                            entity: "Repository",
                            ..
                        })
                    ),
                    "expected the RBAC gate's NotFound, got {err:?}",
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "permission_denied"
            ),
            Some(1),
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "token_kind_denied"
            ),
            None,
            "the token-kind gate admitted this caller; only RBAC refused it",
        );
    }

    #[test]
    fn service_account_without_a_read_grant_is_permission_denied_not_token_kind_denied() {
        // The grants leg denies. The evaluator holds a grant whose SUBJECT
        // matches — deliberately not an empty grant table — but whose
        // permission is not `Read`, so what refuses the caller is the Read
        // check and nothing else.
        let repo = npm_repo();
        let repo_id = repo.id;
        let user_id = Uuid::new_v4();
        assert_denied_by_rbac_not_by_kind(
            repo,
            evaluator_with_user_grant(user_id, repo_id, Permission::Prefetch),
            caller_service_account(user_id, vec![Permission::Read]),
        );
    }

    #[test]
    fn service_account_whose_cap_omits_read_is_permission_denied_not_token_kind_denied() {
        // The cap leg denies. A service account holding no grants at
        // exchange time mints a bearer with an empty-permissions cap: the
        // token authorizes nothing, and the refusal must still come from
        // RBAC rather than from the kind — otherwise an operator reading
        // the metric would go looking for the wrong credential instead of
        // the missing grant.
        let repo = npm_repo();
        let repo_id = repo.id;
        let user_id = Uuid::new_v4();
        assert_denied_by_rbac_not_by_kind(
            repo,
            evaluator_with_user_grant(user_id, repo_id, Permission::Read),
            caller_service_account(user_id, Vec::new()),
        );
    }

    #[test]
    fn token_kind_denied_for_no_token_kind() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                let actor = caller_with_token_kind(&["dev"], None);
                let err =
                    h.uc.list_versions("any-key", "left-pad", Some(&actor))
                        .await
                        .expect_err("None token-kind must be rejected");
                assert!(matches!(err, AppError::Domain(DomainError::Forbidden(_))));
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "token_kind_denied"
            ),
            Some(1)
        );
    }

    #[test]
    fn read_denial_matches_missing_repository_and_preserves_operator_signal() {
        let (snap, events) = capture_audit_events(|| {
            capture(|| {
                Box::pin(async {
                    let repo = npm_repo();
                    let key = repo.key.clone();
                    let missing_repo = Repository {
                        key: "some-other-repository".into(),
                        ..npm_repo()
                    };
                    let invisible = wire(repo, empty_evaluator());
                    let missing = wire(missing_repo, empty_evaluator());
                    let actor = caller_cli_session(&[]);
                    let missing_err = missing
                        .uc
                        .list_versions(&key, "left-pad", Some(&actor))
                        .await
                        .expect_err("missing repository must be hidden");
                    let invisible_err = invisible
                        .uc
                        .list_versions(&key, "left-pad", Some(&actor))
                        .await
                        .expect_err("invisible repository must be hidden");
                    assert!(matches!(
                        missing_err,
                        AppError::Domain(DomainError::NotFound { .. })
                    ));
                    assert!(matches!(
                        invisible_err,
                        AppError::Domain(DomainError::NotFound { .. })
                    ));
                    assert_eq!(
                        invisible_err.to_string().as_bytes(),
                        missing_err.to_string().as_bytes(),
                        "an existing invisible repository and a missing repository must have identical client errors",
                    );
                })
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "permission_denied"
            ),
            Some(1),
        );
        let denial_logs: Vec<_> = events
            .iter()
            .filter(|event| {
                event.level == tracing::Level::INFO
                    && event.target == module_path!().trim_end_matches("::tests")
                    && event.message()
                        == "discovery list_versions denied: missing Permission::Read on repository"
            })
            .collect();
        assert_eq!(denial_logs.len(), 1, "captured events: {events:#?}");
        assert_eq!(denial_logs[0].field("outcome"), Some("denied"));
    }

    // --- Gate 2: RBAC ----------------------------------------------------

    #[test]
    fn permission_denied_when_caller_lacks_read_on_repo() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let key = repo.key.clone();
                let h = wire(repo, empty_evaluator()); // no grants
                let actor = caller_cli_session(&[]); // CliSession but no claims
                let err =
                    h.uc.list_versions(&key, "left-pad", Some(&actor))
                        .await
                        .expect_err("missing Permission::Read must deny");
                assert!(matches!(
                    err,
                    AppError::Domain(DomainError::NotFound {
                        entity: "Repository",
                        ..
                    })
                ));
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "permission_denied"
            ),
            Some(1)
        );
    }

    // --- repository not found --------------------------------------------

    #[test]
    fn unknown_repository_key_returns_notfound_with_no_tick_for_every_admitted_kind() {
        // Anti-enumeration: a caller who may ask cannot learn which repo
        // keys exist, and the resolution failure ticks nothing — for BOTH
        // admitted kinds, so widening the gate did not hand the newly
        // admitted kind a repo-existence oracle the other one lacks.
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let user_id = Uuid::new_v4();
                let h = wire(
                    repo,
                    evaluator_with_user_grant(user_id, repo_id, Permission::Read),
                );
                for actor in [
                    caller_cli_session_for(user_id),
                    caller_service_account(user_id, vec![Permission::Read]),
                ] {
                    let err =
                        h.uc.list_versions("does-not-exist", "left-pad", Some(&actor))
                            .await
                            .expect_err("unknown repo must NotFound");
                    assert!(
                        matches!(
                            err,
                            AppError::Domain(DomainError::NotFound {
                                entity: "Repository",
                                ..
                            })
                        ),
                        "token kind {:?} got {err:?}",
                        actor.token_kind,
                    );
                }
            })
        });
        assert_eq!(
            snap.iter()
                .filter(|(k, _)| k.key().name() == "hort_discovery_list_versions_total")
                .count(),
            0,
            "the anti-enumeration NotFound must not tick any result label",
        );
    }

    // --- no upstream mapping ---------------------------------------------

    #[test]
    fn no_upstream_mapping_yields_hort_held_only_and_ticks_success() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                // Seed two AK-held versions; no upstream mapping seeded
                // ⇒ unknown set is empty (no upstream mapping).
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "left-pad",
                    vec![
                        ("1.0.0".into(), QuarantineStatus::Released),
                        ("1.1.0".into(), QuarantineStatus::Released),
                    ],
                );
                let actor = caller_cli_session(&["dev"]);
                let listing =
                    h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                        .await
                        .expect("ok");
                assert_eq!(listing.versions.len(), 2);
                assert!(listing
                    .versions
                    .iter()
                    .all(|v| matches!(v.status, DiscoveryVersionStatus::Released)));
                assert!(
                    h.upstream.calls().is_empty(),
                    "no mapping ⇒ port must not be called"
                );
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_discovery_list_versions_total", "success"),
            Some(1)
        );
    }

    // --- deadline computed from anchor + resolved policy duration ---

    /// A `Quarantined` artifact carrying a `quarantine_window_start`
    /// anchor — exercises the `package_version_anchors` → deadline path.
    fn quarantined_artifact(
        repo_id: Uuid,
        pkg: &str,
        version: &str,
        anchor: DateTime<Utc>,
    ) -> hort_domain::entities::artifact::Artifact {
        let now = Utc::now();
        hort_domain::entities::artifact::Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: pkg.to_string(),
            name_as_published: pkg.to_string(),
            version: Some(version.to_string()),
            path: format!("seeded-{pkg}-{version}"),
            size_bytes: 0,
            sha256_checksum: "a".repeat(64).parse().expect("sha"),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".to_string(),
            quarantine_status: QuarantineStatus::Quarantined,
            rejection_reason: None,
            quarantine_window_start: Some(anchor),
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Minimal `ScanPolicyProjection` for the duration-resolution tests.
    fn scan_policy(scope: PolicyScope, quarantine_duration_secs: i64) -> ScanPolicyProjection {
        let now = Utc::now();
        ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: format!("policy-{}", Uuid::new_v4()),
            scope,
            severity_threshold: hort_domain::entities::scan_policy::SeverityThreshold::Critical,
            quarantine_duration_secs,
            require_approval: false,
            provenance_mode: hort_domain::entities::scan_policy::ProvenanceMode::VerifyIfPresent,
            provenance_backends: vec!["cosign".to_string()],
            provenance_identities: Vec::new(),
            max_artifact_age_secs: None,
            license_policy: serde_json::Value::Null,
            archived: false,
            scan_backends: vec!["trivy".to_string()],
            rescan_interval_hours: 24,
            negligible_action: hort_domain::entities::scan_policy::NegligibleAction::Ignore,
            enforcement: hort_domain::entities::scan_policy::ScanEnforcement::Reject,
            stream_version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn quarantined_anchor_no_policy_uses_default_duration() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                let anchor = Utc::now();
                h.artifacts
                    .seed_artifact(quarantined_artifact(repo_id, "left-pad", "1.0.0", anchor));
                let actor = caller_cli_session(&["dev"]);
                let listing =
                    h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                        .await
                        .expect("ok");
                assert_eq!(listing.versions.len(), 1);
                match listing.versions[0].status {
                    DiscoveryVersionStatus::Quarantined { quarantine_until } => {
                        // No policy ⇒ quarantine-by-default duration.
                        let expected =
                            anchor + Duration::seconds(DefaultPolicy::quarantine_duration_secs());
                        assert_eq!(quarantine_until, expected);
                    }
                    ref other => panic!("expected Quarantined, got {other:?}"),
                }
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_discovery_list_versions_total", "success"),
            Some(1)
        );
    }

    #[test]
    fn quarantined_anchor_with_repo_scoped_policy_uses_policy_duration() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                let anchor = Utc::now();
                h.artifacts
                    .seed_artifact(quarantined_artifact(repo_id, "left-pad", "1.0.0", anchor));
                // Repo-scoped policy wins → 1-hour window.
                h.policies
                    .insert(scan_policy(PolicyScope::Repository(repo_id), 3600));
                let actor = caller_cli_session(&["dev"]);
                let listing =
                    h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                        .await
                        .expect("ok");
                match listing.versions[0].status {
                    DiscoveryVersionStatus::Quarantined { quarantine_until } => {
                        assert_eq!(quarantine_until, anchor + Duration::seconds(3600));
                    }
                    ref other => panic!("expected Quarantined, got {other:?}"),
                }
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_discovery_list_versions_total", "success"),
            Some(1)
        );
    }

    #[test]
    fn quarantined_anchor_with_global_policy_when_no_repo_scope() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                let anchor = Utc::now();
                h.artifacts
                    .seed_artifact(quarantined_artifact(repo_id, "left-pad", "1.0.0", anchor));
                // A repo-scoped policy for a DIFFERENT repo must be ignored;
                // two Global rows (same duration) exercise the
                // `Global if global.is_none()` true + false arms
                // deterministically; the Global window (2h) applies.
                h.policies
                    .insert(scan_policy(PolicyScope::Repository(Uuid::new_v4()), 999));
                h.policies.insert(scan_policy(PolicyScope::Global, 7200));
                h.policies.insert(scan_policy(PolicyScope::Global, 7200));
                let actor = caller_cli_session(&["dev"]);
                let listing =
                    h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                        .await
                        .expect("ok");
                match listing.versions[0].status {
                    DiscoveryVersionStatus::Quarantined { quarantine_until } => {
                        assert_eq!(quarantine_until, anchor + Duration::seconds(7200));
                    }
                    ref other => panic!("expected Quarantined, got {other:?}"),
                }
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_discovery_list_versions_total", "success"),
            Some(1)
        );
    }

    #[tokio::test]
    async fn policy_list_active_error_propagates() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
        h.policies
            .fail_next_list_active(DomainError::Invariant("policy DB exploded".into()));
        let actor = caller_cli_session(&["dev"]);
        let err =
            h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                .await
                .expect_err("policy list_active error must propagate");
        assert!(matches!(err, AppError::Domain(DomainError::Invariant(_))));
    }

    // --- status overlay arms ---------------------------------------------

    #[test]
    fn overlay_released_arm() {
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::Released, None)],
            Vec::new(),
            now,
        );
        assert_eq!(listing.versions[0].status, DiscoveryVersionStatus::Released);
    }

    #[test]
    fn overlay_none_arm_collapses_to_released() {
        // A `QuarantineStatus::None` row is an un-quarantined direct
        // upload; surfacing it as `Released` is the operator-faithful
        // shape (the artifact is installable; the policy state is
        // "never had a quarantine window").
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::None, None)],
            Vec::new(),
            now,
        );
        assert_eq!(listing.versions[0].status, DiscoveryVersionStatus::Released);
    }

    #[test]
    fn overlay_quarantined_with_future_deadline_carries_payload() {
        let now = Utc::now();
        let deadline = now + Duration::hours(1);
        let listing = build_listing(
            "p",
            "npm",
            vec![(
                "1.0.0".into(),
                QuarantineStatus::Quarantined,
                Some(deadline),
            )],
            Vec::new(),
            now,
        );
        match listing.versions[0].status {
            DiscoveryVersionStatus::Quarantined { quarantine_until } => {
                assert_eq!(quarantine_until, deadline);
            }
            ref other => panic!("expected Quarantined {{ ... }}, got {other:?}"),
        }
    }

    #[test]
    fn overlay_quarantined_with_elapsed_deadline_becomes_awaiting_release() {
        let now = Utc::now();
        let elapsed = now - Duration::hours(1);
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::Quarantined, Some(elapsed))],
            Vec::new(),
            now,
        );
        assert_eq!(
            listing.versions[0].status,
            DiscoveryVersionStatus::QuarantinedAwaitingRelease
        );
    }

    #[test]
    fn overlay_quarantined_with_deadline_exactly_now_becomes_awaiting_release() {
        // Boundary: `deadline > now` is the active-window predicate;
        // `deadline == now` falls into the awaiting-release bucket
        // (conservative — the window IS over).
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::Quarantined, Some(now))],
            Vec::new(),
            now,
        );
        assert_eq!(
            listing.versions[0].status,
            DiscoveryVersionStatus::QuarantinedAwaitingRelease
        );
    }

    #[test]
    fn overlay_quarantined_with_none_deadline_becomes_awaiting_release_conservative() {
        // Edge case (acceptance #11): `quarantine_until = None` paired
        // with `Quarantined` is unusual but possible (admin-override
        // workflows, gitops resets). Surface the conservative status —
        // operator dashboarding "stuck quarantines" sees it.
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::Quarantined, None)],
            Vec::new(),
            now,
        );
        assert_eq!(
            listing.versions[0].status,
            DiscoveryVersionStatus::QuarantinedAwaitingRelease
        );
    }

    #[test]
    fn overlay_rejected_arm() {
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::Rejected, None)],
            Vec::new(),
            now,
        );
        assert_eq!(listing.versions[0].status, DiscoveryVersionStatus::Rejected);
    }

    #[test]
    fn overlay_scan_indeterminate_arm() {
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::ScanIndeterminate, None)],
            Vec::new(),
            now,
        );
        assert_eq!(
            listing.versions[0].status,
            DiscoveryVersionStatus::ScanIndeterminate
        );
    }

    #[test]
    fn overlay_unknown_for_upstream_only_versions() {
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            Vec::new(),
            vec!["2.0.0".to_string(), "3.0.0".to_string()],
            now,
        );
        assert_eq!(listing.versions.len(), 2);
        assert!(listing
            .versions
            .iter()
            .all(|v| matches!(v.status, DiscoveryVersionStatus::Unknown)));
    }

    #[test]
    fn overlay_hort_held_wins_over_upstream() {
        // HORT rows are not demoted to `Unknown` just because upstream
        // also lists them.
        let now = Utc::now();
        let listing = build_listing(
            "p",
            "npm",
            vec![("1.0.0".into(), QuarantineStatus::Released, None)],
            vec!["1.0.0".to_string()],
            now,
        );
        assert_eq!(listing.versions.len(), 1);
        assert_eq!(listing.versions[0].status, DiscoveryVersionStatus::Released);
    }

    #[test]
    fn overlay_union_with_mixed_sets() {
        let now = Utc::now();
        let deadline = now + Duration::hours(1);
        let listing = build_listing(
            "p",
            "npm",
            vec![
                ("1.0.0".into(), QuarantineStatus::Released, None),
                (
                    "1.1.0".into(),
                    QuarantineStatus::Quarantined,
                    Some(deadline),
                ),
                ("0.9.0".into(), QuarantineStatus::Rejected, None),
            ],
            vec!["2.0.0".to_string(), "1.0.0".to_string()],
            now,
        );
        // 3 HORT + 1 upstream-only = 4 entries (1.0.0 is held; not
        // duplicated as `Unknown`).
        assert_eq!(listing.versions.len(), 4);
        // Find each by version + assert status.
        let by_version: HashMap<&str, &DiscoveryVersionStatus> = listing
            .versions
            .iter()
            .map(|v| (v.version.as_str(), &v.status))
            .collect();
        assert!(matches!(
            by_version["1.0.0"],
            DiscoveryVersionStatus::Released
        ));
        assert!(matches!(
            by_version["1.1.0"],
            DiscoveryVersionStatus::Quarantined { .. }
        ));
        assert!(matches!(
            by_version["0.9.0"],
            DiscoveryVersionStatus::Rejected
        ));
        assert!(matches!(
            by_version["2.0.0"],
            DiscoveryVersionStatus::Unknown
        ));
    }

    // --- a format that lists no versions ---------------------------------

    /// The refusal a format without version discovery gets, for
    /// `repository_key` and `package`: the repository, its format, and the
    /// request the `oci` stub names as its own protocol's listing.
    fn oci_refusal(repository_key: &str, package: &str) -> String {
        format!(
            "repository {repository_key} is format oci, which does not list versions through \
             discovery or self-service prefetch; ask its own protocol instead: \
             GET /v2/{repository_key}/{package}"
        )
    }

    /// Refused whether or not the repository has a catch-all mapping, and
    /// before either half is read: neither the upstream port nor the held
    /// set answers, so a held row cannot turn the refusal into a listing
    /// and a hosted repository cannot answer an empty one.
    #[test]
    fn a_format_without_version_discovery_is_refused_before_either_half_is_read() {
        for with_mapping in [true, false] {
            let snap = capture(move || {
                Box::pin(async move {
                    let repo = oci_repo();
                    let repo_id = repo.id;
                    let repo_key = repo.key.clone();
                    let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                    if with_mapping {
                        h.mappings
                            .upsert(mapping(repo_id))
                            .await
                            .expect("seed mapping");
                    }
                    h.artifacts.seed_package_version_status(
                        repo_id,
                        "library/alpine",
                        vec![("3.19".into(), QuarantineStatus::Released)],
                    );
                    let actor = caller_cli_session(&["dev"]);
                    let err =
                        h.uc.list_versions(&repo_key, "library/alpine", Some(&actor))
                            .await
                            .expect_err("a format that lists no versions is refused");
                    assert_eq!(
                        err.to_string(),
                        format!("validation: {}", oci_refusal(&repo_key, "library/alpine"))
                    );
                    assert!(h.upstream.calls().is_empty(), "the port is never asked");
                })
            });
            assert_eq!(
                counter_value(
                    &snap,
                    "hort_discovery_list_versions_total",
                    "format_unsupported"
                ),
                Some(1),
                "with_mapping={with_mapping}"
            );
            assert_eq!(
                counter_value(&snap, "hort_discovery_list_versions_total", "success"),
                None,
                "with_mapping={with_mapping}"
            );
        }
    }

    /// A format with no registered handler at all is refused the same
    /// way, naming only the repository and the format: there is no handler
    /// to name a listing of its own.
    #[test]
    fn a_format_with_no_handler_is_refused_naming_the_format_alone() {
        let _snap = capture(|| {
            Box::pin(async {
                let mut repo = sample_repository();
                repo.format = hort_domain::entities::repository::RepositoryFormat::Helm;
                repo.is_public = false;
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                let actor = caller_cli_session(&["dev"]);
                let err =
                    h.uc.list_versions(&repo_key, "chart", Some(&actor))
                        .await
                        .expect_err("a format with no handler is refused");
                assert_eq!(
                    err.to_string(),
                    format!(
                        "validation: repository {repo_key} is format helm, which does not list \
                         versions through discovery or self-service prefetch"
                    )
                );
            })
        });
    }

    /// A port built over a different registry than the use case's is the
    /// only way a participating format meets `UnsupportedFormat` there. It
    /// is the same fact, and it gets the same refusal rather than a listing.
    #[test]
    fn the_port_answering_unsupported_format_gets_the_same_refusal() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                h.mappings
                    .upsert(mapping(repo_id))
                    .await
                    .expect("seed mapping");
                h.upstream
                    .insert_versions("npm", "p", Err(UpstreamFetchError::UnsupportedFormat));
                let actor = caller_cli_session(&["dev"]);
                let err =
                    h.uc.list_versions(&repo_key, "p", Some(&actor))
                        .await
                        .expect_err("refused");
                assert_eq!(
                    err.to_string(),
                    format!(
                        "validation: repository {repo_key} is format npm, which does not list \
                         versions through discovery or self-service prefetch"
                    )
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                "format_unsupported"
            ),
            Some(1)
        );
    }

    // --- happy path: success across full overlay -------------------------

    #[test]
    fn happy_path_returns_full_listing_and_ticks_success_once() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.upstream.insert_versions(
                    "npm",
                    "left-pad",
                    Ok(vec!["1.0.0".into(), "1.1.0".into(), "2.0.0".into()]),
                );
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "left-pad",
                    vec![
                        ("1.0.0".into(), QuarantineStatus::Released),
                        ("1.1.0".into(), QuarantineStatus::Released),
                    ],
                );
                let actor = caller_cli_session(&["dev"]);
                let listing =
                    h.uc.list_versions(&repo_key, "left-pad", Some(&actor))
                        .await
                        .expect("ok");
                assert_eq!(listing.package, "left-pad");
                assert_eq!(listing.format, "npm");
                assert_eq!(listing.versions.len(), 3);
                // dispatch went through the port exactly once with
                // (format, package).
                assert_eq!(
                    h.upstream.calls(),
                    vec![("npm".to_string(), "left-pad".to_string())]
                );
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_discovery_list_versions_total", "success"),
            Some(1)
        );
    }

    // --- upstream-fetch error variants ------------------------------------

    fn assert_upstream_fetch_error_maps_to_result(
        seed: UpstreamFetchError,
        expected_result_label: &str,
    ) {
        let snap = capture(move || {
            let seed = seed;
            Box::pin(async move {
                let repo = npm_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.upstream.insert_versions("npm", "p", Err(seed));
                let actor = caller_cli_session(&["dev"]);
                let listing =
                    h.uc.list_versions(&repo_key, "p", Some(&actor))
                        .await
                        .expect("upstream error returns Ok envelope");
                // Empty unknown set when the upstream call failed.
                assert!(listing
                    .versions
                    .iter()
                    .all(|v| !matches!(v.status, DiscoveryVersionStatus::Unknown)));
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_discovery_list_versions_total",
                expected_result_label,
            ),
            Some(1),
            "expected {} tick",
            expected_result_label,
        );
    }

    #[test]
    fn upstream_not_found_ticks_not_found_label() {
        assert_upstream_fetch_error_maps_to_result(UpstreamFetchError::NotFound, "not_found");
    }

    #[test]
    fn upstream_unauthorized_ticks_unauthorized_label() {
        assert_upstream_fetch_error_maps_to_result(
            UpstreamFetchError::Unauthorized,
            "unauthorized",
        );
    }

    #[test]
    fn upstream_rate_limited_ticks_rate_limited_label() {
        assert_upstream_fetch_error_maps_to_result(UpstreamFetchError::RateLimited, "rate_limited");
    }

    #[test]
    fn upstream_4xx_ticks_upstream_4xx_label() {
        assert_upstream_fetch_error_maps_to_result(
            UpstreamFetchError::Upstream4xx { status: 418 },
            "upstream_4xx",
        );
    }

    #[test]
    fn upstream_5xx_ticks_upstream_5xx_label() {
        assert_upstream_fetch_error_maps_to_result(
            UpstreamFetchError::Upstream5xx { status: 503 },
            "upstream_5xx",
        );
    }

    #[test]
    fn upstream_network_error_ticks_network_error_label() {
        assert_upstream_fetch_error_maps_to_result(
            UpstreamFetchError::NetworkError("dns".into()),
            "network_error",
        );
    }

    #[test]
    fn upstream_timeout_ticks_timeout_label() {
        assert_upstream_fetch_error_maps_to_result(UpstreamFetchError::Timeout, "timeout");
    }

    #[test]
    fn upstream_parse_error_ticks_parse_error_label() {
        assert_upstream_fetch_error_maps_to_result(
            UpstreamFetchError::ParseError("packument".into()),
            "parse_error",
        );
    }

    // --- DiscoveryResult helper coverage ---------------------------------

    #[test]
    fn discovery_result_as_str_covers_every_arm() {
        // Pin every label string against the catalog wording.
        let pairs = [
            (DiscoveryResult::Success, "success"),
            (DiscoveryResult::NotFound, "not_found"),
            (DiscoveryResult::Unauthorized, "unauthorized"),
            (DiscoveryResult::RateLimited, "rate_limited"),
            (DiscoveryResult::Upstream4xx, "upstream_4xx"),
            (DiscoveryResult::Upstream5xx, "upstream_5xx"),
            (DiscoveryResult::NetworkError, "network_error"),
            (DiscoveryResult::Timeout, "timeout"),
            (DiscoveryResult::ParseError, "parse_error"),
            (DiscoveryResult::PermissionDenied, "permission_denied"),
            (DiscoveryResult::TokenKindDenied, "token_kind_denied"),
            (DiscoveryResult::FormatUnsupported, "format_unsupported"),
        ];
        for (variant, expected) in pairs {
            assert_eq!(variant.as_str(), expected);
        }
    }

    #[test]
    fn discovery_result_from_upstream_error_kind_covers_taxonomy() {
        use crate::metrics::UpstreamErrorKind;
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::Success),
            DiscoveryResult::Success
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::NotFound),
            DiscoveryResult::NotFound
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::Unauthorized),
            DiscoveryResult::Unauthorized
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::RateLimited),
            DiscoveryResult::RateLimited
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::Upstream4xx),
            DiscoveryResult::Upstream4xx
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::Upstream5xx),
            DiscoveryResult::Upstream5xx
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::NetworkError),
            DiscoveryResult::NetworkError
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::Timeout),
            DiscoveryResult::Timeout
        );
        assert_eq!(
            DiscoveryResult::from_upstream_error_kind(UpstreamErrorKind::ParseError),
            DiscoveryResult::ParseError
        );
        // Defensive fold for the four out-of-band variants — all
        // collapse to `NetworkError` (documented in the helper).
        for kind in [
            UpstreamErrorKind::ChecksumMismatch,
            UpstreamErrorKind::BodyTooLarge,
            UpstreamErrorKind::PinMismatch,
            UpstreamErrorKind::CaUnknown,
        ] {
            assert_eq!(
                DiscoveryResult::from_upstream_error_kind(kind),
                DiscoveryResult::NetworkError
            );
        }
    }

    // --- invariant guard -------------------------------------------------

    /// Smoke-pin the dep-graph invariant at the source level. The pre-merge
    /// verification gate runs `git grep` on the same set of identifiers;
    /// this in-source assertion catches an early stray import or a
    /// future refactor that wires in the unified index pipeline.
    ///
    /// The forbidden identifiers are assembled at runtime from string
    /// fragments — the assertion message itself must NOT spell the
    /// identifier verbatim, otherwise the in-source string scan would
    /// trip on its own panic literal.
    #[test]
    fn discovery_use_case_does_not_import_init49_filter_or_builder() {
        let src = include_str!("discovery_use_case.rs");
        // Build the identifier strings from disjoint fragments so the
        // test source itself contains neither the joined form. Format
        // them per-arm into the panic message via positional args; the
        // formatting expression also avoids the joined form.
        let non_servable = format!("{}{}{}", "NonServ", "ableStatu", "sFilter");
        let index_mode = format!("{}{}", "IndexMod", "eFilter");
        let index_builder = format!("{}{}", "IndexBu", "ilder");
        for forbidden in [non_servable, index_mode, index_builder] {
            assert!(
                !src.contains(&forbidden),
                "index-pipeline isolation invariant violated: {} present in discovery_use_case.rs",
                forbidden,
            );
        }
    }

    // --- defensive: repo-port infrastructure error propagates ------------

    #[tokio::test]
    async fn repo_port_non_notfound_error_propagates() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
        h.repos
            .fail_next_find_by_key(DomainError::Invariant("DB exploded".into()));
        let actor = caller_cli_session(&["dev"]);
        let err =
            h.uc.list_versions(&repo_key, "p", Some(&actor))
                .await
                .expect_err("invariant must propagate");
        assert!(matches!(err, AppError::Domain(DomainError::Invariant(_))));
    }

    // --- defensive: structural — port impl is invoked with format key ----

    #[test]
    fn dispatch_passes_format_key_to_port() {
        let _snap = capture(|| {
            Box::pin(async {
                let repo = {
                    let mut r = sample_repository();
                    r.format = hort_domain::entities::repository::RepositoryFormat::Pypi;
                    r.is_public = false;
                    r
                };
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_grant("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.upstream
                    .insert_versions("pypi", "requests", Ok(vec!["2.31.0".into()]));
                let actor = caller_cli_session(&["dev"]);
                let _listing =
                    h.uc.list_versions(&repo_key, "requests", Some(&actor))
                        .await
                        .expect("ok");
                assert_eq!(
                    h.upstream.calls(),
                    vec![("pypi".to_string(), "requests".to_string())]
                );
            })
        });
    }

    // --- defensive: success across status arms (mixed payload) -----------

    #[test]
    fn success_path_serializes_mixed_arms() {
        // Smoke check that the listing's outer envelope is shaped as
        // expected — `package`, `format`, `versions` — through Serialize.
        // The arm-level coverage lives upstream in
        // `entities/discovery.rs` Serialize tests; this is the
        // use-case-level check.
        let now = Utc::now();
        let deadline = now + Duration::hours(2);
        let listing = build_listing(
            "p",
            "npm",
            vec![
                ("1.0.0".into(), QuarantineStatus::Released, None),
                (
                    "1.1.0".into(),
                    QuarantineStatus::Quarantined,
                    Some(deadline),
                ),
            ],
            vec!["2.0.0".to_string()],
            now,
        );
        let json = serde_json::to_value(&listing).expect("serialize");
        assert_eq!(json["package"], "p");
        assert_eq!(json["format"], "npm");
        assert_eq!(json["versions"].as_array().unwrap().len(), 3);
    }

    // --- defensive: mapping-port infrastructure error propagates ---------

    /// One-shot failing mapping mock: returns an `Invariant` error on
    /// the next `list_for_repository` call. Pinned-local; not added to
    /// `test_support` (one use, one purpose).
    struct FailingMappingRepo {
        next: std::sync::Mutex<Option<DomainError>>,
    }

    impl FailingMappingRepo {
        fn new(err: DomainError) -> Self {
            Self {
                next: std::sync::Mutex::new(Some(err)),
            }
        }
    }

    impl RepositoryUpstreamMappingRepository for FailingMappingRepo {
        fn list_for_repository(
            &self,
            _repository_id: Uuid,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<RepositoryUpstreamMapping>>,
        > {
            let next = self.next.lock().unwrap().take();
            Box::pin(async move {
                match next {
                    Some(e) => Err(e),
                    None => Ok(Vec::new()),
                }
            })
        }
        fn list_all(
            &self,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<RepositoryUpstreamMapping>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn upsert(
            &self,
            _m: RepositoryUpstreamMapping,
        ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
        fn delete(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
        fn list_managed_by_gitops(
            &self,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<RepositoryUpstreamMapping>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn mapping_port_invariant_error_propagates() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo);
        let artifacts = Arc::new(MockArtifactRepository::new());
        let mappings = Arc::new(FailingMappingRepo::new(DomainError::Invariant(
            "mapping DB exploded".into(),
        )));
        let upstream = Arc::new(MockUpstreamMetadataPort::new());
        let rbac = Arc::new(ArcSwap::from_pointee(evaluator_with_read_grant(
            "dev", repo_id,
        )));
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let uc = DiscoveryUseCase::new(
            repos,
            artifacts,
            mappings,
            upstream,
            rbac,
            policies,
            registry(),
        );
        let actor = caller_cli_session(&["dev"]);
        let err = uc
            .list_versions(&repo_key, "p", Some(&actor))
            .await
            .expect_err("mapping invariant must propagate");
        assert!(matches!(err, AppError::Domain(DomainError::Invariant(_))));
    }

    // --- defensive: artifacts-port infrastructure error propagates -------

    /// Failing artifact mock that errors on `package_version_status`.
    struct FailingArtifactsRepo;

    impl ArtifactRepository for FailingArtifactsRepo {
        fn package_file_digests(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                Vec<hort_domain::ports::artifact_repository::PackageFileDigestRow>,
            >,
        > {
            unimplemented!("not used by discovery test")
        }
        fn find_by_id(
            &self,
            _id: Uuid,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<hort_domain::entities::artifact::Artifact>,
        > {
            unimplemented!("not used by discovery test")
        }
        fn find_by_checksum(
            &self,
            _h: &hort_domain::types::ContentHash,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Option<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(None) })
        }
        fn find_by_repo_and_checksum(
            &self,
            _r: Uuid,
            _h: &hort_domain::types::ContentHash,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Option<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(None) })
        }
        fn list_by_repository(
            &self,
            _r: Uuid,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::Page<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn delete(
            &self,
            _id: Uuid,
            _actor: hort_domain::events::Actor,
        ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
        fn find_by_path(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Option<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(None) })
        }
        fn list_distinct_names(
            &self,
            _r: Uuid,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<hort_domain::types::Page<String>>,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn find_by_name_in_repo(
            &self,
            _r: Uuid,
            _n: &str,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::Page<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn find_by_name_as_published(
            &self,
            _r: Uuid,
            _n: &str,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::Page<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn list_active_for_repo(
            &self,
            _r: Uuid,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::LimitedList<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::LimitedList::empty()) })
        }
        fn list_rejected_for_policy(
            &self,
            _p: Uuid,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::LimitedList<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::LimitedList::empty()) })
        }
        fn list_active_for_policy(
            &self,
            _p: Uuid,
            _page: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::Page<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn package_version_status(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)>,
            >,
        > {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "package_version_status exploded".into(),
                ))
            })
        }
        fn package_version_anchors(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)>,
            >,
        > {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "package_version_anchors exploded".into(),
                ))
            })
        }
        fn find_pypi_wheels_without_kind(
            &self,
            _k: &str,
            _l: u32,
            _after: Option<Uuid>,
            _skip_marker_kind: Option<&str>,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn find_oci_image_manifests_without_kind(
            &self,
            _k: &str,
            _l: u32,
            _after: Option<Uuid>,
            _skip_marker_kind: Option<&str>,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn artifacts_port_invariant_error_propagates() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo);
        let artifacts: Arc<dyn ArtifactRepository> = Arc::new(FailingArtifactsRepo);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        let upstream = Arc::new(MockUpstreamMetadataPort::new());
        let rbac = Arc::new(ArcSwap::from_pointee(evaluator_with_read_grant(
            "dev", repo_id,
        )));
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let uc = DiscoveryUseCase::new(
            repos,
            artifacts,
            mappings,
            upstream,
            rbac,
            policies,
            registry(),
        );
        let actor = caller_cli_session(&["dev"]);
        let err = uc
            .list_versions(&repo_key, "p", Some(&actor))
            .await
            .expect_err("artifacts invariant must propagate");
        assert!(matches!(err, AppError::Domain(DomainError::Invariant(_))));
    }
}
