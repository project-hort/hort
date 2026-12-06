//! Derives which compiled-in `FormatHandler`s declare the
//! `VersionDiscovery` capability group (ADR 0005) — the composition-root
//! fact `gitops_boot`'s apply-time linter (row 6b) and the offline
//! `validate-config` CLI both need to reject a `PrefetchPolicy.triggers`
//! entry a repository's format cannot honour.
//!
//! Reads the fact off the same compiled-in handler registry
//! `hort-worker`'s composition wires for the runtime prefetch task
//! handlers — never a maintained format-name list, so a format that
//! starts (or stops) declaring `VersionDiscovery` changes the derived set
//! with no edit at either call site.
//!
//! [`composite_capable_formats`] is the same kind of fact for the
//! composite capability (ADR 0064's 2026-12-05 amendment), which row 18
//! of the same linter needs: the formats whose artifacts are composed
//! before they are assessed, so a scan waiver over one of them removes
//! the assessment of the artifact itself.

use std::collections::HashSet;

/// The registry key of every compiled-in `FormatHandler` whose
/// `version_discovery()` declares the group — today `npm`, `cargo`,
/// `pypi`, `maven`, and the aliases those handlers list: `gradle`, `yarn`,
/// `pnpm`, `poetry`.
///
/// Read off [`hort_formats::compiled_in_format_handlers`], the one place
/// a compiled-in handler is registered, so a format that starts (or
/// stops) declaring the group changes the derived set with no edit here.
/// A hand-written handler list beside the registry would be a second
/// statement of which handlers exist: a format registered there and
/// forgotten here declares the group and is told by row 6b that it does
/// not, about its own capability, with the trigger it asked for refused.
///
/// Keyed by the registry key rather than `format_key()`: the key is what
/// row 6b compares — a repository's declared `format:` is the key its
/// handler is registered under — and the two differ for an alias. A
/// `gradle` repository's handler reports `format_key() == "maven"`, so a
/// set of `format_key()`s would refuse it a trigger its handler honours.
pub fn version_discovery_capable_formats() -> HashSet<String> {
    hort_formats::compiled_in_format_handlers()
        .into_iter()
        .filter(|(_, h)| h.version_discovery().is_some())
        .map(|(key, _)| key)
        .collect()
}

/// The registry key of every compiled-in `FormatHandler` whose
/// `composite_format()` carries the capability — today `oci` alone.
///
/// Read off [`hort_formats::compiled_in_format_handlers`], the registry
/// the scan run and both re-evaluation paths resolve a row's role
/// through, so row 18 rejects a waiver exactly where the scan path would
/// compose. Keyed by the registry key rather than `format_key()` because
/// a repository's declared `format:` IS that key, alias or not.
pub fn composite_capable_formats() -> HashSet<String> {
    hort_formats::compiled_in_format_handlers()
        .into_iter()
        .filter(|(_, h)| h.composite_format().is_some())
        .map(|(key, _)| key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both sets name registry keys and nothing else. A set derived from
    /// a handler list written out beside the registry can hold a key the
    /// registry does not have — a repository format whose capability was
    /// decided by a list no composition root reads — and that is the
    /// failure this catches; the per-set assertions below say what each
    /// one holds today.
    #[test]
    fn both_capability_sets_name_registered_handlers() {
        let registered: HashSet<String> = hort_formats::compiled_in_format_handlers()
            .into_keys()
            .collect();
        for set in [
            version_discovery_capable_formats(),
            composite_capable_formats(),
        ] {
            assert!(!set.is_empty());
            assert!(
                set.is_subset(&registered),
                "{:?} is not registered",
                &set - &registered
            );
        }
    }

    #[test]
    fn oci_is_the_one_composing_format() {
        let set = composite_capable_formats();
        assert!(set.contains("oci"));
        assert_eq!(set.len(), 1, "{set:?}");
    }

    #[test]
    fn npm_cargo_pypi_maven_declare_version_discovery() {
        let set = version_discovery_capable_formats();
        assert!(set.contains("npm"));
        assert!(set.contains("cargo"));
        assert!(set.contains("pypi"));
        assert!(set.contains("maven"));
    }

    #[test]
    fn oci_does_not_declare_version_discovery() {
        assert!(!version_discovery_capable_formats().contains("oci"));
    }

    #[test]
    fn gradle_is_present_because_the_maven_handler_is_registered_under_it() {
        // `MavenFormatHandler` lists `gradle` among the formats whose
        // clients speak its protocol, so the registry holds it under
        // `"gradle"` as well as `"maven"` — a gradle repository resolves
        // it, and its capability applies there. It still reports
        // `format_key() == "maven"`, which is why this set is keyed by the
        // registry key.
        assert!(version_discovery_capable_formats().contains("gradle"));
    }

    #[test]
    fn the_npm_and_pypi_aliases_are_present_and_conda_and_bower_are_not() {
        let set = version_discovery_capable_formats();
        assert!(set.contains("yarn"));
        assert!(set.contains("pnpm"));
        assert!(set.contains("poetry"));
        // `conda` is the native conda format, not PyPI, and no conda
        // handler ships; `bower`'s registry protocol is not npm's.
        assert!(!set.contains("conda"));
        assert!(!set.contains("bower"));
    }

    #[test]
    fn set_has_exactly_the_four_protocols_and_their_four_aliases() {
        assert_eq!(version_discovery_capable_formats().len(), 8);
    }

    #[test]
    fn no_alias_composes() {
        // No composing handler lists an alias, so this set keeps one key.
        for alias in ["gradle", "yarn", "pnpm", "poetry"] {
            assert!(!composite_capable_formats().contains(alias), "{alias}");
        }
    }
}
