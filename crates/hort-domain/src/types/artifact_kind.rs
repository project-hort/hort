//! The **shape** a format gives one of its stored rows — the key that
//! format's capabilities answer by.
//!
//! A format handler classifies each row it stores
//! ([`FormatHandler::scan_kind`](crate::ports::format_handler::FormatHandler::scan_kind)),
//! and two questions are then asked of the format **for that shape**:
//!
//! - its **payload layout** — how the bytes are put on disk for a scanner
//!   that reads them, and what they are read for
//!   ([`PayloadMaterialisation`](crate::ports::format_handler::PayloadMaterialisation),
//!   through [`payload_layout_of`](crate::ports::format_handler::payload_layout_of));
//! - its **composition role** — whether the row is a constituent of a
//!   composition assessed as one unit, the composition itself, or neither
//!   ([`CompositeFormat`](crate::ports::format_handler::CompositeFormat),
//!   through [`CompositionRole::of`](crate::types::CompositionRole::of)).
//!
//! The shape names neither answer. It used to carry the first: a scanner
//! adapter matched on it to choose a file name, an extraction and a
//! subcommand, which made the adapter the holder of every format's
//! layout. The layout is now the format's own declaration, and what is
//! left here is the one value both questions are asked about — which is
//! what keeps a row's role and the materialisation its scan is given from
//! being answered for two different readings of the row.
//!
//! [`ArtifactKind::Other`] is the honest default for anything no handler
//! claims, and the shape of every row a handler does not classify. No
//! compiled-in format gives it a layout or a role but *neither*, so a
//! scanner handed such a row reports that it had nothing to analyse rather
//! than an empty — and therefore clean-looking — finding list. The answer
//! is still the format's: a format that distinguishes none of its rows
//! answers for this shape, so it never has to add a variant here to
//! declare how its bytes are laid out.

use std::fmt;

/// The shape of a stored row, as its format handler classifies it.
///
/// Deliberately coarse: one variant per shape a format distinguishes when
/// it is asked how the row's bytes are materialised or what part the row
/// plays in a composition — not one per media type. What each answer *is*
/// lives with the format that produces the shape, beside its handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    /// A Maven Java archive — `.jar`, `.war`, `.ear` or `.par`.
    MavenJar,
    /// A Maven POM — the project's XML dependency declaration.
    MavenPom,
    /// An npm package tarball (gzip-tar, `package/` prefixed).
    NpmTarball,
    /// A cargo `.crate` file (gzip-tar, `<name>-<version>/` prefixed).
    CargoCrate,
    /// A Python wheel — a ZIP carrying `*.dist-info/METADATA`.
    PyWheel,
    /// A Python source distribution — gzip-tar carrying `PKG-INFO`.
    PySdist,
    /// An OCI blob: either an image layer (a tar, possibly compressed)
    /// or an image config (a JSON document).
    ///
    /// The two are **not** distinguishable from a stored row: every blob
    /// is projected at the same path prefix and stored with
    /// `application/octet-stream` regardless of the role the manifest
    /// that names it assigns it, so no handler can tell a layer from a
    /// config without opening the bytes. Its format therefore cannot name
    /// the container and declares the payload opaque: the consumer
    /// recognises the container from the bytes, and whether a tar should
    /// be read as a root filesystem at all is the manifests' statement
    /// rather than the bytes' shape — an OCI artifact's payload layer is a
    /// gzip tar too and is not a filesystem anything runs (ADR 0064 D6).
    /// That statement travels beside this shape on
    /// [`ScanTarget::layer_role`](crate::ports::scanner::ScanTarget::layer_role).
    OciBlob,
    /// An OCI manifest or index — a JSON descriptor that names blobs by
    /// digest and carries no package content of its own.
    OciManifest,
    /// No handler claims these bytes, or the handler that does gives them
    /// no finer shape. No compiled-in format gives this shape a layout.
    Other,
}

impl ArtifactKind {
    /// Every shape, in declaration order — what lets a question asked
    /// **per shape** be answered for a whole format with no row in hand.
    ///
    /// The shapes a format's rows can have are not a list the format keeps:
    /// they are whatever its capabilities answer for each of these
    /// ([`RowShape::range_of`](crate::types::RowShape::range_of)). A shape
    /// a format never gives a row has no layout and no role there, so it
    /// reads as that format's unclassified shape and adds nothing.
    ///
    /// [`Self::Other`] stays the last variant, so a new one is inserted
    /// before it and the length check beside this list fails to compile
    /// until the new shape is listed here.
    pub const ALL: [Self; 9] = [
        Self::MavenJar,
        Self::MavenPom,
        Self::NpmTarball,
        Self::CargoCrate,
        Self::PyWheel,
        Self::PySdist,
        Self::OciBlob,
        Self::OciManifest,
        Self::Other,
    ];

    /// Stable lowercase identifier for logs and metric labels.
    ///
    /// Not a wire format: nothing persists an `ArtifactKind`, so these
    /// strings exist only so an operator reading a `warn!` can see which
    /// kind a scanner was handed.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MavenJar => "maven_jar",
            Self::MavenPom => "maven_pom",
            Self::NpmTarball => "npm_tarball",
            Self::CargoCrate => "cargo_crate",
            Self::PyWheel => "py_wheel",
            Self::PySdist => "py_sdist",
            Self::OciBlob => "oci_blob",
            Self::OciManifest => "oci_manifest",
            Self::Other => "other",
        }
    }
}

// A variant inserted before `Other` moves its discriminant past the end of
// `ALL`, so this stops compiling until the new shape is listed there.
const _: () = assert!(ArtifactKind::Other as usize + 1 == ArtifactKind::ALL.len());

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant has a distinct identifier — a collision would make
    /// two different shapes indistinguishable in a log line.
    #[test]
    fn as_str_is_unique_per_variant() {
        let all = [
            ArtifactKind::MavenJar,
            ArtifactKind::MavenPom,
            ArtifactKind::NpmTarball,
            ArtifactKind::CargoCrate,
            ArtifactKind::PyWheel,
            ArtifactKind::PySdist,
            ArtifactKind::OciBlob,
            ArtifactKind::OciManifest,
            ArtifactKind::Other,
        ];
        let mut seen: Vec<&str> = all.iter().map(ArtifactKind::as_str).collect();
        let total = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), total, "identifiers must be unique: {seen:?}");
    }

    #[test]
    fn as_str_is_snake_case_lowercase() {
        for kind in [
            ArtifactKind::MavenJar,
            ArtifactKind::MavenPom,
            ArtifactKind::NpmTarball,
            ArtifactKind::CargoCrate,
            ArtifactKind::PyWheel,
            ArtifactKind::PySdist,
            ArtifactKind::OciBlob,
            ArtifactKind::OciManifest,
            ArtifactKind::Other,
        ] {
            let s = kind.as_str();
            assert!(
                s.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{s} must be lowercase snake_case"
            );
        }
    }

    /// `ALL` lists every variant once, in declaration order — so a shape
    /// is never enumerated twice and the order is the type's own.
    #[test]
    fn all_lists_every_variant_once_in_declaration_order() {
        for (position, kind) in ArtifactKind::ALL.into_iter().enumerate() {
            assert_eq!(kind as usize, position, "{kind}");
        }
        assert_eq!(ArtifactKind::ALL.last(), Some(&ArtifactKind::Other));
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(ArtifactKind::MavenJar.to_string(), "maven_jar");
        assert_eq!(ArtifactKind::Other.to_string(), "other");
    }

    /// `Copy` + `PartialEq` are load-bearing: the orchestrator computes
    /// the kind once and hands copies to every configured backend, and
    /// tests compare against an expected variant.
    #[test]
    fn kind_is_copy_and_comparable() {
        let a = ArtifactKind::PyWheel;
        let b = a;
        assert_eq!(a, b);
        assert_ne!(a, ArtifactKind::PySdist);
    }
}
