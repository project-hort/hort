//! Which repository formats the keyed cosign backend verifies — the
//! pinned-public-key verifier `hort-adapters-provenance-cosign-key` runs
//! (ADR 0039).
//!
//! # Why a crate of its own
//!
//! The adapter executes this claim; it is not the claim's only reader.
//! Whether a `provenanceMode: required` policy can ever be satisfied on a
//! repository is asked at apply, and whether an ingest owes a
//! `provenance-verify` job is asked on the push path — both in the server,
//! which links no verifier, and both before any worker has constructed
//! one. So the claim lives here, stated in the domain's vocabulary and
//! nothing else, and the adapter **consumes** it: [`CLAIM`] is what the
//! adapter's `ProvenancePort` name and `applies_to` return, so the set a
//! composition root derives and the verifier the orchestrator dispatches
//! cannot disagree.
//!
//! # The claim
//!
//! A keyed cosign signature is attached to an OCI manifest or index through
//! the registry's referrers surface — the `simplesigning` payload layer or
//! a keyed Sigstore bundle — which only the `oci` format stores. The OCI
//! handler is registered under its one key, so there is no alias to answer
//! for.

use hort_domain::ports::provenance::ProvenanceBackendClaim;

/// The backend's name — the `ScanPolicy.provenanceBackends` entry that
/// selects it, single-sourced in the domain because the policy's
/// per-backend identity rules read it too. The adapter's
/// `ProvenancePort::name` answers this.
pub const NAME: &str = hort_domain::entities::scan_policy::COSIGN_KEY_BACKEND;

/// Whether keyed cosign verifies a repository of the declared `format` —
/// a format registry key, which is what the orchestrator asks the adapter
/// about. The adapter's `ProvenancePort::applies_to` answers this.
#[must_use]
pub fn applies_to(format: &str) -> bool {
    format == "oci"
}

/// The backend's whole claim, as the one value a consumer that holds no
/// adapter reads — which formats a build can verify is joined from it.
pub const CLAIM: ProvenanceBackendClaim = ProvenanceBackendClaim {
    name: NAME,
    applies_to,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_cosign_verifies_oci_and_nothing_else() {
        assert!(applies_to("oci"));
        for format in [
            "npm", "pypi", "cargo", "maven", "gradle", "generic", "OCI", "",
        ] {
            assert!(!applies_to(format), "{format}");
        }
    }

    /// The claim a consumer without the adapter reads is this crate's own
    /// two answers, and its name is the one the policy rules key on.
    #[test]
    fn the_claim_is_the_name_and_the_predicate() {
        assert_eq!(CLAIM.name, "cosign-key");
        assert_eq!(
            CLAIM.name,
            hort_domain::entities::scan_policy::COSIGN_KEY_BACKEND
        );
        assert!((CLAIM.applies_to)("oci"));
        assert!(!(CLAIM.applies_to)("npm"));
    }
}
