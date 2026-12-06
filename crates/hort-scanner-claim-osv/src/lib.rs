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
//!   composition: the composite path hands its backends the assembled
//!   filesystem and no BOM, so a backend that reads only a supplied BOM
//!   has nothing to read there. The adapter's `ScannerPort` member states
//!   that consequence beside the basis it follows from.
//!
//! A leaf crate so a consumer can read the declaration without depending on
//! the adapter that executes it; the adapter consumes it for its own
//! `ScannerPort::evidence_basis`, so the two cannot disagree.

use hort_domain::ports::scanner::EvidenceBasis;

/// What OSV-Scanner reads to produce its findings: the supplied BOM, never
/// the payload.
pub const EVIDENCE_BASIS: EvidenceBasis = EvidenceBasis::SuppliedSbom;
