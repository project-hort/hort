//! Which repository formats the keyless cosign backend verifies — the
//! Sigstore bundle verifier `hort-adapters-provenance-sigstore` runs.
//!
//! # Why a crate of its own
//!
//! The adapter executes this claim; it is not the claim's only reader.
//! Whether a `provenanceMode: required` policy can ever be satisfied on a
//! repository is asked at apply, and whether an ingest owes a
//! `provenance-verify` job is asked on the push path — both in the server,
//! which links no verifier, and both before any worker has constructed
//! one. Neither question has any business depending on an adapter that
//! carries a Sigstore trust root and a TLS client, so the claim lives here,
//! stated in the domain's vocabulary and nothing else, and the adapter
//! **consumes** it: [`CLAIM`] is what the adapter's `ProvenancePort` name
//! and `applies_to` return. One definition with two readers, so the set a
//! composition root derives and the verifier the orchestrator dispatches
//! cannot disagree about which repositories cosign verifies.
//!
//! # The claim
//!
//! cosign signs an OCI manifest or index digest and attaches the signature
//! through the registry's referrers surface, which only the `oci` format
//! stores. No other registered format carries a cosign signature, and the
//! OCI handler is registered under its one key, so there is no alias to
//! answer for.

use hort_domain::ports::provenance::ProvenanceBackendClaim;

/// The backend's name — the `ScanPolicy.provenanceBackends` entry that
/// selects it. The adapter's `ProvenancePort::name` answers this.
pub const NAME: &str = "cosign";

/// Whether keyless cosign verifies a repository of the declared `format`
/// — a format registry key, which is what the orchestrator asks the
/// adapter about. The adapter's `ProvenancePort::applies_to` answers this.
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
    fn cosign_verifies_oci_and_nothing_else() {
        assert!(applies_to("oci"));
        for format in [
            "npm", "pypi", "cargo", "maven", "gradle", "generic", "OCI", "",
        ] {
            assert!(!applies_to(format), "{format}");
        }
    }

    /// The claim a consumer without the adapter reads is this crate's own
    /// two answers, not a restatement of them.
    #[test]
    fn the_claim_is_the_name_and_the_predicate() {
        assert_eq!(CLAIM.name, "cosign");
        assert!((CLAIM.applies_to)("oci"));
        assert!(!(CLAIM.applies_to)("npm"));
    }
}
