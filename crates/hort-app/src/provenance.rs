//! Provenance-subsystem shared facts (ADR 0027).
//!
//! Two things live here: (a) the **join** that turns the build's verifier
//! claims into the set of repository formats a `provenance-verify` job can
//! be satisfied on, and (b) the `ScanPolicy` wire→domain mappers, shared by
//! the apply path and the offline validator so the two cannot map a field
//! differently.
//!
//! The set's *content* is not stated here. Each verifier states which
//! formats it verifies in its own leaf claim crate
//! (`hort-provenance-claim-<backend>`), which its adapter returns from
//! `ProvenancePort::applies_to`; a composition root joins the claims it
//! links over the format registry it links ([`provenance_capable_formats`])
//! and hands the result to every consumer as a required constructor
//! argument — the apply-time linter's row 7, the ingest-time
//! `provenance-verify` enqueue gate, and the late-joiner clearance. So the
//! offline `hort-server validate-config` gate, the live server and the
//! worker join the same leaf claims through this one function, and a
//! verifier that starts (or stops) covering a format moves all three with
//! no edit here. Which claims a build has is listed in each composition
//! root, as the scanner backends' are; each root's tests pin the list.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use hort_config::scan_policy::SignerIdentitySpec;
use hort_domain::entities::scan_policy::{
    NegligibleAction, ProvenanceMode, ScanEnforcement, SignerIdentityPattern,
};
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::provenance::ProvenanceBackendClaim;

/// The registry keys some verifier in `claims` verifies: every key of
/// `handlers` a claim's [`ProvenanceBackendClaim::applies_to`] answers for.
///
/// **The candidates are the registry's keys, and each claim is asked about
/// the key itself** — never about the handler's `format_key()`. That is
/// the question the orchestrator asks at runtime: it dispatches every port
/// whose `applies_to` matches the repository's declared format, which is
/// the key, alias or not. So the set holds exactly the formats a
/// `provenance-verify` job can reach a verifier for, in both directions:
///
/// - Built from protocol names (each handler's `format_key()`) instead,
///   it would never ask about an alias at all — a `gradle` repository's
///   handler reports `"maven"` — and would refuse every alias a verifier
///   claims.
/// - Asked about the handler's protocol on behalf of an alias, it would
///   admit a `gradle` repository for a verifier that answers only
///   `"maven"`; the apply-time linter would then accept a `Required`
///   policy whose `provenance-verify` jobs the orchestrator skips as
///   "no verifier", leaving every artifact held — the outcome row 7
///   exists to refuse at apply.
///
/// `claims` should be every verifier compiled into the build, not the
/// subset an operator enabled on one worker: the set is a property of the
/// build, which is what lets apply answer it before any worker has
/// registered. Whether the matching verifier is *enabled* is a worker
/// deploy concern the how-to tells operators to pair with `Required`.
///
/// Pure and synchronous — compile-time claims and a handler map, no port.
#[must_use]
pub fn provenance_capable_formats(
    claims: &[ProvenanceBackendClaim],
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
) -> HashSet<String> {
    handlers
        .keys()
        .filter(|key| claims.iter().any(|claim| (claim.applies_to)(key)))
        .cloned()
        .collect()
}

/// Map the validated `provenanceMode` wire string to the
/// domain enum. `hort_config::scan_policy::validate_scan_policy` ran first, so
/// a parse failure is a bypassed-validator programming error.
pub(crate) fn provenance_mode_from_spec(s: &str) -> ProvenanceMode {
    ProvenanceMode::from_str(s).expect("INVARIANT: provenanceMode validated by hort-config")
}

/// Map the validated `negligibleAction` wire string to the domain
/// enum. `hort_config::scan_policy::validate_scan_policy` ran first, so
/// a parse failure is a bypassed-validator programming error.
pub(crate) fn negligible_action_from_spec(s: &str) -> NegligibleAction {
    NegligibleAction::from_str(s).expect("INVARIANT: negligibleAction validated by hort-config")
}

/// Map the validated `enforcement` wire string to the domain enum.
/// `hort_config::scan_policy::validate_scan_policy` ran first, so a parse
/// failure is a bypassed-validator programming error.
pub(crate) fn scan_enforcement_from_spec(s: &str) -> ScanEnforcement {
    ScanEnforcement::from_str(s).expect("INVARIANT: enforcement validated by hort-config")
}

/// Map the validated `provenanceIdentities` wire specs to the
/// domain pattern type. Each entry already passed the per-element constructor
/// validator in `validate_scan_policy`.
pub(crate) fn provenance_identities_from_spec(
    specs: &[SignerIdentitySpec],
) -> Vec<SignerIdentityPattern> {
    specs
        .iter()
        .map(|s| {
            SignerIdentityPattern::new(s.issuer.clone(), s.san.clone())
                .expect("INVARIANT: provenanceIdentities validated by hort-config")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::use_cases::test_support::StubFormatHandler;

    /// A registry shaped like the build's where it matters here: `oci`
    /// under its one key, and a handler reporting `format_key() ==
    /// "maven"` under `maven` and under its `gradle` alias — a stub
    /// registered under some key that reports `protocol` as its own format.
    fn registry() -> HashMap<String, Arc<dyn FormatHandler>> {
        [
            ("oci", "oci"),
            ("maven", "maven"),
            ("gradle", "maven"),
            ("npm", "npm"),
        ]
        .into_iter()
        .map(|(key, protocol)| {
            (
                key.to_owned(),
                Arc::new(StubFormatHandler::new(protocol)) as Arc<dyn FormatHandler>,
            )
        })
        .collect()
    }

    fn set(keys: &[&str]) -> HashSet<String> {
        keys.iter().map(|k| (*k).to_owned()).collect()
    }

    const OCI_ONLY: ProvenanceBackendClaim = ProvenanceBackendClaim {
        name: "oci-only",
        applies_to: |format| format == "oci",
    };

    /// A verifier for what the Maven handler stores, stating every key that
    /// handler is registered under — the shape a claim takes when an alias
    /// repository is to be verified, because the alias's own key is what it
    /// is asked about.
    const MAVEN_AND_ITS_ALIAS: ProvenanceBackendClaim = ProvenanceBackendClaim {
        name: "maven-and-alias",
        applies_to: |format| matches!(format, "maven" | "gradle"),
    };

    #[test]
    fn the_set_is_every_registry_key_some_claim_answers_for() {
        assert_eq!(
            provenance_capable_formats(&[OCI_ONLY], &registry()),
            set(&["oci"])
        );
        assert_eq!(
            provenance_capable_formats(&[OCI_ONLY, MAVEN_AND_ITS_ALIAS], &registry()),
            set(&["oci", "maven", "gradle"])
        );
    }

    /// Two verifiers claiming one format contribute it once — the shipped
    /// build's keyless and keyed cosign both answer `oci`.
    #[test]
    fn overlapping_claims_union_rather_than_repeat() {
        let keyed = ProvenanceBackendClaim {
            name: "keyed",
            ..OCI_ONLY
        };
        assert_eq!(
            provenance_capable_formats(&[OCI_ONLY, keyed], &registry()),
            set(&["oci"])
        );
    }

    /// With no claim nothing is admitted — and a claim naming a format no
    /// handler is registered under admits nothing either: the candidates
    /// are the registry, so the set can never name a format no repository
    /// can declare.
    #[test]
    fn no_claim_or_an_unregistered_format_admits_nothing() {
        assert!(provenance_capable_formats(&[], &registry()).is_empty());
        let unregistered = ProvenanceBackendClaim {
            name: "conda",
            applies_to: |format| format == "conda",
        };
        assert!(provenance_capable_formats(&[unregistered], &registry()).is_empty());
    }

    /// The alias is admitted when its verifier covers it, because every
    /// registry key is asked — the derivation from protocol names (each
    /// handler's `format_key()`) would never have asked about `gradle` and
    /// would have refused it.
    #[test]
    fn an_alias_is_admitted_where_its_verifier_covers_it() {
        let registry = registry();
        let derived = provenance_capable_formats(&[MAVEN_AND_ITS_ALIAS], &registry);
        assert!(derived.contains("gradle"), "{derived:?}");
        assert_eq!(registry["gradle"].format_key(), "maven");

        let protocol_names: HashSet<String> = registry
            .values()
            .map(|handler| handler.format_key().to_owned())
            .filter(|protocol| (MAVEN_AND_ITS_ALIAS.applies_to)(protocol))
            .collect();
        assert!(!protocol_names.contains("gradle"), "{protocol_names:?}");
    }

    /// A claim answering only for the protocol name does not carry its
    /// aliases: the orchestrator would ask that verifier about `gradle`
    /// and dispatch nothing, so admitting `gradle` would let apply accept
    /// a `Required` policy that holds every artifact.
    #[test]
    fn a_claim_for_the_protocol_alone_does_not_admit_its_alias() {
        let maven_only = ProvenanceBackendClaim {
            name: "maven-only",
            applies_to: |format| format == "maven",
        };
        let derived = provenance_capable_formats(&[maven_only], &registry());
        assert_eq!(derived, set(&["maven"]));
    }

    #[test]
    fn provenance_mode_maps_each_validated_string() {
        assert_eq!(provenance_mode_from_spec("off"), ProvenanceMode::Off);
        assert_eq!(
            provenance_mode_from_spec("verify_if_present"),
            ProvenanceMode::VerifyIfPresent
        );
        assert_eq!(
            provenance_mode_from_spec("required"),
            ProvenanceMode::Required
        );
    }

    #[test]
    fn scan_enforcement_maps_each_validated_string() {
        assert_eq!(
            scan_enforcement_from_spec("reject"),
            ScanEnforcement::Reject
        );
        assert_eq!(
            scan_enforcement_from_spec("record"),
            ScanEnforcement::Record
        );
    }

    #[test]
    #[should_panic(expected = "INVARIANT: enforcement validated by hort-config")]
    fn scan_enforcement_panics_on_bypassed_validator() {
        // The mapper trusts `validate_scan_policy` — reaching it with an
        // unvalidated value is a programming error, not operator input.
        let _ = scan_enforcement_from_spec("audit");
    }

    #[test]
    fn negligible_action_maps_each_validated_string() {
        assert_eq!(
            negligible_action_from_spec("ignore"),
            NegligibleAction::Ignore
        );
        assert_eq!(negligible_action_from_spec("warn"), NegligibleAction::Warn);
        assert_eq!(
            negligible_action_from_spec("block"),
            NegligibleAction::Block
        );
    }

    #[test]
    fn provenance_identities_map_to_patterns() {
        let specs = vec![
            SignerIdentitySpec {
                issuer: "https://token.actions.githubusercontent.com".to_string(),
                san: "https://github.com/acme/.+".to_string(),
            },
            SignerIdentitySpec {
                issuer: "https://accounts.google.com".to_string(),
                san: "ci@acme.iam.gserviceaccount.com".to_string(),
            },
        ];
        let patterns = provenance_identities_from_spec(&specs);
        assert_eq!(patterns.len(), 2);
    }

    #[test]
    fn provenance_identities_empty_is_empty() {
        assert!(provenance_identities_from_spec(&[]).is_empty());
    }
}
