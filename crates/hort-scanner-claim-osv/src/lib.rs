//! What the OSV-Scanner backend reads its evidence from — and nothing else.
//!
//! OSV-Scanner never opens a row's bytes: it is handed the BOM the row's
//! format handler extracted and matches that against advisories. So its
//! whole capability follows from one declaration, [`EVIDENCE_BASIS`]:
//!
//! - **Which formats it covers** is "the formats whose handler exposes a
//!   BOM" — a fact about the format's handler, answered by whoever holds
//!   the handlers, never restated here as a list of format names.
//! - **Which rows of a covered format it verdicts** is every row but the
//!   composition ([`produces_verdict_for`]): the composite path hands its
//!   backends the assembled filesystem and no BOM, so a backend that reads
//!   only a supplied BOM has nothing to read there.
//!
//! A leaf crate so a consumer can read the declaration without depending on
//! the adapter that executes it — "which backends cover this format?" is
//! joined from [`CLAIM`] where no scanner runs at all — and the adapter
//! consumes it for its own `ScannerPort` name, evidence basis and row
//! claim, so the two cannot disagree.

use hort_domain::ports::scanner::{EvidenceBasis, ScanBackendClaim};
use hort_domain::types::{CompositionRole, RowShape};

/// The backend's name — the `ScanPolicy.scanBackends` entry that selects
/// it. The adapter's `ScannerPort::name` answers this.
pub const NAME: &str = "osv";

/// What OSV-Scanner reads to produce its findings: the supplied BOM, never
/// the payload.
pub const EVIDENCE_BASIS: EvidenceBasis = EvidenceBasis::SuppliedSbom;

/// Every row but the composition — the consequence of [`EVIDENCE_BASIS`]:
/// a row's handler hands this backend the BOM it extracted, and the
/// composite path hands it none, so the composition is the one row it has
/// nothing to read for. Independent of the row's layout, which this
/// backend never consults.
#[must_use]
pub fn produces_verdict_for(shape: &RowShape) -> bool {
    shape.role != CompositionRole::Composition
}

/// OSV-Scanner's whole claim, as the one value a consumer that holds no
/// adapter reads.
pub const CLAIM: ScanBackendClaim = ScanBackendClaim {
    name: NAME,
    evidence_basis: EVIDENCE_BASIS,
    produces_verdict_for,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Every role but the composition, whatever the layout — the layout is
    /// nothing this backend reads.
    #[test]
    fn every_row_but_the_composition_is_claimed() {
        for role in [CompositionRole::Neither, CompositionRole::Constituent] {
            assert!(produces_verdict_for(&RowShape { role, layout: None }));
        }
        assert!(!produces_verdict_for(&RowShape {
            role: CompositionRole::Composition,
            layout: None,
        }));
    }

    #[test]
    fn the_claim_is_the_name_the_basis_and_the_row_claim() {
        assert_eq!(CLAIM.name, "osv");
        assert_eq!(CLAIM.evidence_basis, EvidenceBasis::SuppliedSbom);
        assert!((CLAIM.produces_verdict_for)(&RowShape {
            role: CompositionRole::Neither,
            layout: None,
        }));
        assert!(format!("{CLAIM:?}").contains("osv"));
    }
}
