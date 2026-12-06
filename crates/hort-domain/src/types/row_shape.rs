//! The shape of a stored row as a content-scan backend sees it — the key a
//! backend's claim "I produce a verdict for rows like this" is stated over.
//!
//! A [`RowShape`] is two facts, both resolved from the row's own format
//! handler and neither from the row's bytes:
//!
//! - the row's [`CompositionRole`] — whether it is a constituent of a
//!   composition, the composition itself, or neither;
//! - the row's materialisation layout with every **name** erased
//!   ([`LayoutKey`]), or `None` when the format declares no layout for it.
//!
//! # Why names are erased
//!
//! A [`PayloadLayout`] names paths — the leaf a single file is written under,
//! the directory a tree is planted beneath — and those names come from the
//! row: a Maven jar keeps its own file name, an npm tarball is planted under
//! its own package name. That is the only place an artifact enters a layout.
//! A backend's claim never depends on a name (Trivy picks its target from
//! what the bytes are read for, not from what they are called), and the set
//! of shapes a format can produce has to be statable **without** an artifact
//! in hand — the apply path that asks it has none. So the key keeps
//! everything a layout says except its names, and two rows that differ only
//! in what they are called have one shape.
//!
//! # Why the role is part of the key
//!
//! The composition row is verdicted by assembling the composition, not by
//! materialising the row's own bytes: an OCI image manifest has no layout and
//! still carries the only verdict its image gets (ADR 0064 D4). A claim keyed
//! on the layout alone would answer "nothing to read" for it, and a gate
//! reading that answer would skip the one scan able to clear the image —
//! held fail-closed with nothing able to release it. Carrying the role lets a
//! backend claim the composition **by role**, before and independently of
//! any layout a format ships.

use crate::types::payload_layout::{ArchiveContainer, EvidenceClasses, PayloadLayout};
use crate::types::{CompositionRole, PayloadShape, Placement};

/// Where an unpacked tree is planted, with the directory's name erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlacementKey {
    /// [`Placement::AtRoot`].
    AtRoot,
    /// [`Placement::Under`], whatever the directory is called.
    Under,
}

/// How a row's bytes unpack, with every name erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShapeKey {
    /// [`PayloadShape::SingleFile`], whatever the leaf is called.
    SingleFile,
    /// [`PayloadShape::Tree`] — the container and the kind of placement.
    Tree {
        /// What the bytes are packed in.
        container: ArchiveContainer,
        /// Where the unpacked tree goes, unnamed.
        placement: PlacementKey,
    },
    /// [`PayloadShape::Opaque`].
    Opaque,
}

/// A [`PayloadLayout`] with every name erased — see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LayoutKey {
    /// How the bytes unpack.
    pub shape: ShapeKey,
    /// What the bytes are read for — kept whole, because it is what a
    /// backend chooses its invocation by.
    pub evidence: EvidenceClasses,
}

impl LayoutKey {
    /// The key of `layout`: the same statement, without its names.
    #[must_use]
    pub fn of(layout: &PayloadLayout) -> Self {
        let shape = match layout.shape() {
            PayloadShape::SingleFile { .. } => ShapeKey::SingleFile,
            PayloadShape::Tree {
                container,
                placement,
            } => ShapeKey::Tree {
                container: *container,
                placement: match placement {
                    Placement::AtRoot => PlacementKey::AtRoot,
                    Placement::Under(_) => PlacementKey::Under,
                },
            },
            PayloadShape::Opaque => ShapeKey::Opaque,
        };
        Self {
            shape,
            evidence: layout.evidence(),
        }
    }
}

/// A stored row as a content-scan backend sees it — the row's
/// [`CompositionRole`] and its name-free layout. See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowShape {
    /// The row's part in a composition.
    pub role: CompositionRole,
    /// The row's layout without its names; `None` when the row's format
    /// declares no layout for it.
    pub layout: Option<LayoutKey>,
}

impl RowShape {
    /// The shape of a row with `role` whose format declared `layout`.
    #[must_use]
    pub fn new(role: CompositionRole, layout: Option<&PayloadLayout>) -> Self {
        Self {
            role,
            layout: layout.map(LayoutKey::of),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::payload_layout::{EvidenceClass, PathSegment, RelativePath};

    fn installed() -> EvidenceClasses {
        EvidenceClasses::only(EvidenceClass::Installed)
    }

    /// Every arm of the layout maps to the key that names the same
    /// statement, and the evidence set travels unchanged.
    #[test]
    fn a_layout_key_keeps_every_fact_but_the_names() {
        let declaration = EvidenceClasses::only(EvidenceClass::Declaration);
        let cases = [
            (
                PayloadLayout::new(
                    PayloadShape::SingleFile {
                        leaf: PathSegment::literal("pom.xml"),
                    },
                    declaration,
                ),
                LayoutKey {
                    shape: ShapeKey::SingleFile,
                    evidence: declaration,
                },
            ),
            (
                PayloadLayout::new(
                    PayloadShape::Tree {
                        container: ArchiveContainer::Zip,
                        placement: Placement::AtRoot,
                    },
                    installed(),
                ),
                LayoutKey {
                    shape: ShapeKey::Tree {
                        container: ArchiveContainer::Zip,
                        placement: PlacementKey::AtRoot,
                    },
                    evidence: installed(),
                },
            ),
            (
                PayloadLayout::new(
                    PayloadShape::Tree {
                        container: ArchiveContainer::GzipTar,
                        placement: Placement::Under(
                            RelativePath::new(vec![PathSegment::literal("node_modules")])
                                .expect("one segment"),
                        ),
                    },
                    installed(),
                ),
                LayoutKey {
                    shape: ShapeKey::Tree {
                        container: ArchiveContainer::GzipTar,
                        placement: PlacementKey::Under,
                    },
                    evidence: installed(),
                },
            ),
            (
                PayloadLayout::new(PayloadShape::Opaque, installed()),
                LayoutKey {
                    shape: ShapeKey::Opaque,
                    evidence: installed(),
                },
            ),
        ];
        for (layout, key) in cases {
            assert_eq!(LayoutKey::of(&layout), key, "{layout:?}");
        }
    }

    /// Two rows that differ only in what they are called have one shape:
    /// the key is what lets a format's shapes be stated without an artifact.
    #[test]
    fn rows_that_differ_only_in_their_names_have_one_shape() {
        let jar = |leaf: &'static str| {
            PayloadLayout::new(
                PayloadShape::SingleFile {
                    leaf: PathSegment::literal(leaf),
                },
                installed(),
            )
        };
        assert_eq!(
            RowShape::new(CompositionRole::Neither, Some(&jar("a-1.0.jar"))),
            RowShape::new(CompositionRole::Neither, Some(&jar("b-2.0.jar"))),
        );
    }

    /// The role is part of the key, so a composition with no layout is a
    /// shape of its own rather than the same answer as any unlaid-out row.
    #[test]
    fn a_composition_with_no_layout_is_not_any_other_unlaid_out_row() {
        let composition = RowShape::new(CompositionRole::Composition, None);
        assert_eq!(composition.role, CompositionRole::Composition);
        assert_eq!(composition.layout, None);
        assert_ne!(composition, RowShape::new(CompositionRole::Neither, None));
        assert_ne!(
            composition,
            RowShape::new(CompositionRole::Constituent, None)
        );
    }
}
