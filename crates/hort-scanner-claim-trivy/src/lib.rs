//! Which stored rows the Trivy backend produces a verdict for — and the one
//! fact about a layout that is Trivy's rather than the format's: the map
//! from what the bytes are read for to the Trivy target that reads them.
//!
//! # Why a crate of its own
//!
//! The adapter executes this claim; it is not the claim's only reader.
//! Whether a backend produces a verdict for the composition is asked before
//! an invocation is spent there, and "which backends cover this format?" —
//! built from the claim over a format's rows — has to be answerable where no
//! scanner runs at all. Neither question has any
//! business depending on an adapter that unpacks archives and spawns
//! processes, so the claim lives here, stated in the domain's vocabulary
//! and nothing else, and the adapter **consumes** it: [`CLAIM`] is what the
//! adapter's `ScannerPort` name, evidence basis and row claim return, and
//! [`targets_of`] is the map its materialisation plans with. One definition
//! with two readers, so the claim and the execution cannot disagree about
//! which rows Trivy reads.
//!
//! # The claim
//!
//! | row | verdict? | why |
//! |-----|----------|-----|
//! | the composition, by role | yes, layout or none | `trivy image` over the assembled composition carries its verdict (ADR 0064 D1, D4) |
//! | a laid-out row whose evidence needs one target | yes | that target's analyzers read it |
//! | a laid-out row whose evidence needs several targets | no | how several reports fold into one verdict is undecided, and the adapter refuses such a plan |
//! | any other row with no layout | no | nothing to materialise: the report could only be empty |
//!
//! The composition is claimed **by role**, never by layout. An OCI image
//! manifest declares no layout — its own bytes carry no package surface —
//! and is still the row the image's only verdict is carried on. A claim
//! keyed on the layout would answer "no" there, the composite scan would be
//! skipped, and every image would be held with nothing able to clear it.
//!
//! "Yes" is a claim about the shape, not a promise about every row of it: a
//! layer that turns out to be no filesystem, or a JSON config blob, still
//! comes back as an abstention from a real run. And "no" is not a skip: a row
//! of a covered format is still handed to the adapter, whose own plan answers
//! it — not applicable before any read for a row with no layout, refused for a
//! layout that needs several targets. What a "no" decides is coverage: a
//! format none of whose rows a target reads is not Trivy's to cover.

use hort_domain::ports::scanner::{EvidenceBasis, ScanBackendClaim};
use hort_domain::types::{
    ArchiveContainer, CompositionRole, EvidenceClass, EvidenceClasses, LayoutKey, RowShape,
    ShapeKey,
};

/// The backend's name — the `ScanPolicy.scanBackends` entry that selects
/// it. The adapter's `ScannerPort::name` answers this.
pub const NAME: &str = "trivy";

/// What Trivy reads to produce its findings: the artifact's own bytes,
/// materialised. The adapter's `ScannerPort::evidence_basis` answers this.
pub const EVIDENCE_BASIS: EvidenceBasis = EvidenceBasis::MaterialisedPayload;

/// Trivy's whole claim, as the one value a consumer that holds no adapter
/// reads — which backends cover a format is joined from it.
pub const CLAIM: ScanBackendClaim = ScanBackendClaim {
    name: NAME,
    evidence_basis: EVIDENCE_BASIS,
    produces_verdict_for,
};

/// Which Trivy target — and so which subcommand — a materialised
/// workspace is meant for.
///
/// Ordered only so a set of targets has one spelling ([`targets_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScanMode {
    /// `trivy fs <dir>` — language-manifest and single-file analyzers.
    Fs,
    /// `trivy rootfs <dir>` — the extracted tree is a root filesystem, so
    /// the OS-package analyzers apply on top of the language ones.
    Rootfs,
    /// `trivy image --input <dir>` — the directory is an OCI image
    /// layout, and the scanner composes the layers itself: it applies
    /// them in manifest order, resolves whiteouts and opaque whiteouts,
    /// and derives the OS identity from the composed tree (ADR 0064 D1).
    ///
    /// The distinction from [`Self::Rootfs`] is not the analyzer set but
    /// *what the analyzers see*: `rootfs` reads one layer as if it were a
    /// whole filesystem, which is how a package database in a layer with
    /// no OS marker of its own goes unassessed.
    Image,
}

impl ScanMode {
    /// The Trivy subcommand literal.
    #[must_use]
    pub fn subcommand(self) -> &'static str {
        match self {
            Self::Fs => "fs",
            Self::Rootfs => "rootfs",
            Self::Image => "image",
        }
    }
}

/// Trivy's map from what bytes are read for to the target that reads it —
/// the one fact about a layout that is Trivy's rather than the format's.
///
/// Trivy's coverage matrix (<https://trivy.dev/docs/latest/coverage/language/>)
/// assigns each analyzer to targets, and the split falls along the
/// pre-build / post-build line: a declaration is read by the Filesystem
/// and Repository targets only, built-package metadata by the Image and
/// Rootfs targets only.
///
/// Exhaustive with no wildcard arm: a new class has to state which target
/// reads it before this compiles, rather than inheriting one.
#[must_use]
pub fn target_of(class: EvidenceClass) -> ScanMode {
    match class {
        // `pom.xml`, `Cargo.lock`, `package-lock.json`, `requirements.txt`
        // and their kin: the Filesystem and Repository targets.
        EvidenceClass::Declaration => ScanMode::Fs,
        // `*.dist-info/METADATA`, an egg's `PKG-INFO`, a `package.json`
        // under `node_modules`, a Java archive, an OS package database:
        // the Image and Rootfs targets.
        EvidenceClass::Installed => ScanMode::Rootfs,
    }
}

/// The targets a layout's evidence classes need — the union of each
/// class's [`target_of`], as a set: in target order, without repeats.
#[must_use]
pub fn targets_of(evidence: EvidenceClasses) -> Vec<ScanMode> {
    let mut targets: Vec<ScanMode> = evidence.iter().map(target_of).collect();
    targets.sort_unstable();
    targets.dedup();
    targets
}

/// The target Trivy reads an assembled composition under, which the
/// adapter's image materialisation hands to the scanner. Its existence is
/// why [`produces_verdict_for`] claims the composition row: a backend with
/// no composition target has no verdict for it.
pub const COMPOSITION_TARGET: ScanMode = ScanMode::Image;

/// Whether Trivy produces a verdict for rows of `shape` — see the module
/// docs for the claim and why the composition is reached by role.
///
/// The composition's answer is [`COMPOSITION_TARGET`]'s: reached by the
/// row's role, never by its layout.
#[must_use]
pub fn produces_verdict_for(shape: &RowShape) -> bool {
    match shape.role {
        // Trivy has a composition target, so the composition is claimed.
        CompositionRole::Composition => true,
        CompositionRole::Constituent | CompositionRole::Neither => shape.layout.is_some_and(reads),
    }
}

/// Whether a laid-out row is one a single target reads.
fn reads(layout: LayoutKey) -> bool {
    materialises(layout.shape) && targets_of(layout.evidence).len() == 1
}

/// Whether the adapter has a materialisation for `shape`. Every shape the
/// domain can state today, spelled out with no wildcard so a new shape or
/// container states its answer here before this compiles.
const fn materialises(shape: ShapeKey) -> bool {
    match shape {
        ShapeKey::SingleFile
        | ShapeKey::Tree {
            container: ArchiveContainer::GzipTar | ArchiveContainer::Zip,
            ..
        }
        | ShapeKey::Opaque => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hort_domain::types::PlacementKey;

    fn only(class: EvidenceClass) -> EvidenceClasses {
        EvidenceClasses::only(class)
    }

    fn both() -> EvidenceClasses {
        only(EvidenceClass::Installed).with(EvidenceClass::Declaration)
    }

    /// Every name-free shape the domain can state.
    fn every_shape() -> Vec<ShapeKey> {
        let mut shapes = vec![ShapeKey::SingleFile, ShapeKey::Opaque];
        for container in [ArchiveContainer::GzipTar, ArchiveContainer::Zip] {
            for placement in [PlacementKey::AtRoot, PlacementKey::Under] {
                shapes.push(ShapeKey::Tree {
                    container,
                    placement,
                });
            }
        }
        shapes
    }

    fn laid_out(role: CompositionRole, shape: ShapeKey, evidence: EvidenceClasses) -> RowShape {
        RowShape {
            role,
            layout: Some(LayoutKey { shape, evidence }),
        }
    }

    /// Trivy's class map, cell by cell: a declaration is read where
    /// declarations are read, installed metadata where it is.
    #[test]
    fn each_evidence_class_maps_to_the_target_the_coverage_matrix_runs_it_under() {
        assert_eq!(target_of(EvidenceClass::Declaration), ScanMode::Fs);
        assert_eq!(target_of(EvidenceClass::Installed), ScanMode::Rootfs);
        assert_eq!(
            targets_of(both()),
            [ScanMode::Fs, ScanMode::Rootfs],
            "the union, in target order"
        );
    }

    #[test]
    fn each_target_names_its_subcommand() {
        assert_eq!(ScanMode::Fs.subcommand(), "fs");
        assert_eq!(ScanMode::Rootfs.subcommand(), "rootfs");
        assert_eq!(ScanMode::Image.subcommand(), "image");
    }

    /// The composition is claimed by role, whatever layout it has or has
    /// not — the answer a materialisation-shaped claim gets wrong.
    #[test]
    fn the_composition_is_claimed_by_role_with_or_without_a_layout() {
        assert_eq!(COMPOSITION_TARGET.subcommand(), "image");
        assert!(produces_verdict_for(&RowShape {
            role: CompositionRole::Composition,
            layout: None,
        }));
        for shape in every_shape() {
            for evidence in [
                only(EvidenceClass::Declaration),
                only(EvidenceClass::Installed),
                both(),
            ] {
                assert!(produces_verdict_for(&laid_out(
                    CompositionRole::Composition,
                    shape,
                    evidence
                )));
            }
        }
    }

    /// Every other row is claimed exactly when it has a layout one target
    /// reads: no layout is nothing to read, and a layout needing several
    /// targets is one the adapter refuses rather than verdicts.
    #[test]
    fn any_other_row_is_claimed_exactly_when_one_target_reads_its_layout() {
        for role in [CompositionRole::Constituent, CompositionRole::Neither] {
            assert!(
                !produces_verdict_for(&RowShape { role, layout: None }),
                "{role:?} with no layout"
            );
            for shape in every_shape() {
                for class in EvidenceClass::ALL {
                    assert!(
                        produces_verdict_for(&laid_out(role, shape, only(class))),
                        "{role:?} {shape:?} {class:?}"
                    );
                }
                assert!(
                    !produces_verdict_for(&laid_out(role, shape, both())),
                    "{role:?} {shape:?} needs two targets"
                );
            }
        }
    }

    #[test]
    fn trivy_reads_the_materialised_payload() {
        assert_eq!(EVIDENCE_BASIS, EvidenceBasis::MaterialisedPayload);
    }

    /// The claim a consumer without the adapter reads is this crate's own
    /// three answers, not a restatement of them.
    #[test]
    fn the_claim_is_the_name_the_basis_and_the_row_claim() {
        assert_eq!(CLAIM.name, "trivy");
        assert_eq!(CLAIM.evidence_basis, EVIDENCE_BASIS);
        let composition = RowShape {
            role: CompositionRole::Composition,
            layout: None,
        };
        let unlaid_out = RowShape {
            role: CompositionRole::Neither,
            layout: None,
        };
        assert!((CLAIM.produces_verdict_for)(&composition));
        assert!(!(CLAIM.produces_verdict_for)(&unlaid_out));
        assert!(format!("{CLAIM:?}").contains("trivy"));
    }
}
