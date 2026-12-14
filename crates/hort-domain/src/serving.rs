//! Which repositories a serving protocol answers for.
//!
//! A protocol route addresses a repository by the key in its URL, and a
//! key names a repository of whatever format it was declared with. A
//! route of one protocol answering for a repository of another serves
//! that repository's stored bytes, lists its names in an index, or
//! accepts a write into it, under a protocol the repository's own clients
//! do not speak. So every resolution that hands a [`Repository`] to a
//! serving route carries the set of formats that route's protocol speaks,
//! and a repository outside it resolves exactly as a missing one does.
//!
//! The set is derived, never declared: it is
//! [`registry_keys_speaking`] over the handler registry every lookup by a
//! repository's format goes through, so a protocol serves its own key and
//! each alias its handler lists, and adding an alias to a handler is the
//! whole of making the protocol serve it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::entities::repository::{Repository, RepositoryFormat};
use crate::ports::format_handler::{protocol_format, registry_keys_speaking, FormatHandler};

/// The repository formats one serving protocol answers for: the
/// protocol's own format and every alias its handler declares.
///
/// Held as rendered registry keys and compared against a repository's
/// rendered format, which is the relation the registry itself uses — a
/// repository resolves its handler by `format.to_string()`. Typed
/// containment is a different relation (`Other("conda")` and `Conda`
/// render to one key yet compare unequal), and a served set that
/// disagreed with the registry would admit a repository its protocol's
/// handler is not filed under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedFormats {
    protocol: RepositoryFormat,
    keys: HashSet<String>,
}

impl ServedFormats {
    /// The set `protocol` serves over `registry`: every key whose handler
    /// speaks it ([`registry_keys_speaking`]).
    #[must_use]
    pub fn derive(
        registry: &HashMap<String, Arc<dyn FormatHandler>>,
        protocol: &RepositoryFormat,
    ) -> Self {
        Self {
            protocol: protocol.clone(),
            keys: registry_keys_speaking(registry, protocol),
        }
    }

    /// A set naming `formats` outright.
    ///
    /// Test-harness shape only: `hort-http-core`'s mock context cannot
    /// reach the handler registry, so it states the sets the registry
    /// derives and a serving crate's test pins the two equal. Production
    /// composition uses [`Self::derive`].
    #[must_use]
    pub fn declared(
        protocol: RepositoryFormat,
        formats: impl IntoIterator<Item = RepositoryFormat>,
    ) -> Self {
        Self {
            protocol,
            keys: formats.into_iter().map(|f| f.to_string()).collect(),
        }
    }

    /// The protocol this set is for.
    #[must_use]
    pub fn protocol(&self) -> &RepositoryFormat {
        &self.protocol
    }

    /// Whether this protocol speaks `format` — its own key or an alias its
    /// handler declares.
    #[must_use]
    pub fn speaks(&self, format: &RepositoryFormat) -> bool {
        self.keys.contains(&format.to_string())
    }

    /// Whether a route of this protocol answers for `repository` it
    /// resolved by the key in its URL.
    ///
    /// The route gate: every serving resolution that hands a repository to
    /// a route applies it, and refuses exactly as for a missing key. A
    /// further condition on whether a route may answer for a repository
    /// joins here, and reaches every such resolution without a caller
    /// changing — it takes the whole repository, not only its format, for
    /// that reason.
    ///
    /// The members of a virtual repository are not decided here.
    /// `VirtualResolutionUseCase` classifies each member itself and reads a
    /// verdict per reason, because the reasons a member may not be read
    /// want different verdicts there: a member this protocol does not
    /// speak makes the virtual a configuration the route refuses, while a
    /// member that is merely offline still owns its names. One `bool` cannot
    /// carry both, so the virtual path asks [`Self::speaks`] and never this.
    #[must_use]
    pub fn admits(&self, repository: &Repository) -> bool {
        self.speaks(&repository.format)
    }
}

/// Each serving protocol's [`ServedFormats`], keyed by the protocol.
///
/// # Who states which protocols must be present
///
/// The map holds whatever it was built from and carries no list of
/// protocols of its own. Which protocols need an entry is a fact about
/// which routes are mounted over it, so each route tree asserts its own
/// protocol through [`Self::assert_wired`] while it is built, and a
/// composition that mounts a protocol the registry has no handler for
/// fails at boot, naming the protocol, rather than on its first request.
///
/// # No fallback, by construction
///
/// [`Self::for_protocol`] has no default arm: a protocol without a set has
/// no answer to "may this route serve this repository", and inventing one
/// is the mis-serving this type exists to prevent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedFormatsByProtocol(HashMap<RepositoryFormat, ServedFormats>);

impl ServedFormatsByProtocol {
    /// One entry per protocol a handler in `registry` speaks, each derived
    /// by [`ServedFormats::derive`] from the same registry.
    #[must_use]
    pub fn derive(registry: &HashMap<String, Arc<dyn FormatHandler>>) -> Self {
        Self(
            registry
                .values()
                .map(|handler| protocol_format(handler.as_ref()))
                .map(|protocol| {
                    let served = ServedFormats::derive(registry, &protocol);
                    (protocol, served)
                })
                .collect(),
        )
    }

    /// A map of the stated sets.
    ///
    /// Test-harness shape only, for the reason [`ServedFormats::declared`]
    /// gives. Production composition uses [`Self::derive`].
    #[must_use]
    pub fn declared(sets: impl IntoIterator<Item = ServedFormats>) -> Self {
        Self(
            sets.into_iter()
                .map(|served| (served.protocol.clone(), served))
                .collect(),
        )
    }

    /// Assert that `protocol` has a set — the build-time half of
    /// [`Self::for_protocol`].
    ///
    /// # Panics
    ///
    /// When `protocol` has no set, with a message naming it.
    pub fn assert_wired(&self, protocol: &RepositoryFormat) {
        assert!(
            self.0.contains_key(protocol),
            "routes for protocol {protocol} built with no served-format set for it; the \
             composition root derives one for every protocol a registered handler speaks"
        );
    }

    /// The set `protocol` serves.
    ///
    /// # Panics
    ///
    /// For a protocol with no set. Every route tree asserts its protocol
    /// through [`Self::assert_wired`] while it is built, so this is
    /// unreachable short of a lookup from a route tree that did not.
    #[must_use]
    pub fn for_protocol(&self, protocol: &RepositoryFormat) -> &ServedFormats {
        self.0.get(protocol).unwrap_or_else(|| {
            panic!(
                "no served-format set for protocol {protocol}; a route tree asserts its \
                 protocol while it is built (ServedFormatsByProtocol::assert_wired), so \
                 this lookup comes from one that did not"
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::managed_by::ManagedBy;
    use crate::entities::repository::{
        IndexMode, PrefetchPolicy, ReplicationPriority, RepositoryType,
    };
    use crate::error::DomainResult;
    use crate::types::ArtifactCoords;

    /// A handler declaring `key` and `aliases`, nothing else. Its two
    /// required per-request methods panic: the derivation reads
    /// declarations only, and a test reaching either would be a served set
    /// that depends on request input.
    struct Declares {
        key: &'static str,
        aliases: Vec<RepositoryFormat>,
    }

    impl FormatHandler for Declares {
        fn format_key(&self) -> &str {
            self.key
        }
        fn alias_formats(&self) -> &[RepositoryFormat] {
            &self.aliases
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("a served set never parses a path")
        }
        fn normalize_name(&self, _name: &str) -> String {
            unreachable!("a served set never normalizes a name")
        }
    }

    /// A registry built the way the compiled-in one is: each handler
    /// under its own key and under every alias it declares.
    fn registry(
        handlers: impl IntoIterator<Item = Declares>,
    ) -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut registry: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        for handler in handlers {
            let handler: Arc<dyn FormatHandler> = Arc::new(handler);
            registry.insert(handler.format_key().to_string(), Arc::clone(&handler));
            for alias in handler.alias_formats() {
                registry.insert(alias.to_string(), Arc::clone(&handler));
            }
        }
        registry
    }

    fn shipped_shape() -> HashMap<String, Arc<dyn FormatHandler>> {
        registry([
            Declares {
                key: "npm",
                aliases: vec![RepositoryFormat::Yarn, RepositoryFormat::Pnpm],
            },
            Declares {
                key: "pypi",
                aliases: vec![RepositoryFormat::Poetry],
            },
            Declares {
                key: "cargo",
                aliases: vec![],
            },
        ])
    }

    fn repo(format: RepositoryFormat) -> Repository {
        let at = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH;
        Repository {
            id: uuid::Uuid::from_u128(1),
            key: "probe".into(),
            name: "Probe".into(),
            description: None,
            format,
            repo_type: RepositoryType::Hosted,
            storage_backend: "filesystem".into(),
            storage_path: "/data/repos/probe".into(),
            upstream_url: None,
            index_upstream_url: None,
            is_public: true,
            download_audit_enabled: false,
            replication_priority: ReplicationPriority::OnDemand,
            promotion: None,
            curation_rule_names: Vec::new(),
            index_mode: IndexMode::ReleasedOnly,
            prefetch_policy: PrefetchPolicy::default(),
            created_at: at,
            updated_at: at,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        }
    }

    fn keys(set: &HashSet<String>) -> Vec<&str> {
        let mut keys: Vec<&str> = set.iter().map(String::as_str).collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn a_protocol_speaks_its_own_key_and_every_alias_its_handler_declares() {
        let registry = shipped_shape();
        assert_eq!(
            keys(&registry_keys_speaking(&registry, &RepositoryFormat::Npm)),
            ["npm", "pnpm", "yarn"]
        );
        assert_eq!(
            keys(&registry_keys_speaking(&registry, &RepositoryFormat::Cargo)),
            ["cargo"]
        );
    }

    /// A protocol no registered handler speaks has nothing to serve — and
    /// an alias is not a protocol: `yarn` repositories are served by the
    /// npm protocol, not by a `yarn` one.
    #[test]
    fn a_format_no_handler_speaks_as_its_protocol_speaks_nothing() {
        let registry = shipped_shape();
        assert!(registry_keys_speaking(&registry, &RepositoryFormat::Maven).is_empty());
        assert!(registry_keys_speaking(&registry, &RepositoryFormat::Yarn).is_empty());
    }

    /// The set is the registry's, not a list beside it: declaring an alias
    /// on a handler is the whole of making its protocol serve the alias,
    /// and dropping it is the whole of withdrawing it.
    #[test]
    fn adding_or_removing_an_alias_changes_what_the_protocol_serves() {
        let without = ServedFormats::derive(
            &registry([Declares {
                key: "pypi",
                aliases: vec![],
            }]),
            &RepositoryFormat::Pypi,
        );
        let with = ServedFormats::derive(
            &registry([Declares {
                key: "pypi",
                aliases: vec![RepositoryFormat::Poetry],
            }]),
            &RepositoryFormat::Pypi,
        );
        assert!(!without.admits(&repo(RepositoryFormat::Poetry)));
        assert!(with.admits(&repo(RepositoryFormat::Poetry)));
        assert!(without.admits(&repo(RepositoryFormat::Pypi)));
    }

    #[test]
    fn a_served_set_admits_its_protocols_formats_and_nothing_else() {
        let npm = ServedFormats::derive(&shipped_shape(), &RepositoryFormat::Npm);
        assert_eq!(npm.protocol(), &RepositoryFormat::Npm);
        for admitted in [
            RepositoryFormat::Npm,
            RepositoryFormat::Yarn,
            RepositoryFormat::Pnpm,
        ] {
            assert!(npm.admits(&repo(admitted.clone())), "{admitted}");
        }
        for refused in [
            RepositoryFormat::Pypi,
            RepositoryFormat::Poetry,
            RepositoryFormat::Cargo,
            RepositoryFormat::Bower,
            RepositoryFormat::Generic,
        ] {
            assert!(!npm.admits(&repo(refused.clone())), "{refused}");
        }
    }

    /// The format half of the route gate, on its own: the same keys, asked
    /// of a format rather than of a repository.
    #[test]
    fn a_served_set_speaks_its_protocols_formats_and_nothing_else() {
        let npm = ServedFormats::derive(&shipped_shape(), &RepositoryFormat::Npm);
        for spoken in [
            RepositoryFormat::Npm,
            RepositoryFormat::Yarn,
            RepositoryFormat::Pnpm,
        ] {
            assert!(npm.speaks(&spoken), "{spoken}");
        }
        for unspoken in [RepositoryFormat::Pypi, RepositoryFormat::Bower] {
            assert!(!npm.speaks(&unspoken), "{unspoken}");
        }
        assert!(npm.speaks(&RepositoryFormat::Other("yarn".into())));
    }

    /// The comparison is on the rendered key, the registry's own relation:
    /// an `Other` spelling that renders as a typed variant's key is that
    /// key, exactly as a registry lookup by `to_string()` would find it.
    #[test]
    fn admission_compares_the_rendered_key_as_the_registry_does() {
        let conda = ServedFormats::declared(RepositoryFormat::Conda, [RepositoryFormat::Conda]);
        assert!(conda.admits(&repo(RepositoryFormat::Other("conda".into()))));
    }

    #[test]
    fn a_declared_set_equals_the_derived_one_it_states() {
        assert_eq!(
            ServedFormats::declared(
                RepositoryFormat::Pypi,
                [RepositoryFormat::Pypi, RepositoryFormat::Poetry]
            ),
            ServedFormats::derive(&shipped_shape(), &RepositoryFormat::Pypi)
        );
    }

    /// One entry per protocol a handler speaks — an alias gets none of its
    /// own — each derived from the same registry.
    #[test]
    fn the_map_holds_one_set_per_protocol_a_handler_speaks() {
        let registry = shipped_shape();
        let map = ServedFormatsByProtocol::derive(&registry);
        assert_eq!(
            map,
            ServedFormatsByProtocol::declared(
                [
                    RepositoryFormat::Npm,
                    RepositoryFormat::Pypi,
                    RepositoryFormat::Cargo
                ]
                .map(|protocol| ServedFormats::derive(&registry, &protocol))
            )
        );
        map.assert_wired(&RepositoryFormat::Npm);
        assert_eq!(
            map.for_protocol(&RepositoryFormat::Pypi),
            &ServedFormats::derive(&registry, &RepositoryFormat::Pypi)
        );
    }

    #[test]
    #[should_panic(expected = "routes for protocol yarn built with no served-format set")]
    fn mounting_a_protocol_without_a_set_fails_where_it_is_built() {
        ServedFormatsByProtocol::derive(&shipped_shape()).assert_wired(&RepositoryFormat::Yarn);
    }

    #[test]
    #[should_panic(expected = "no served-format set for protocol maven")]
    fn looking_up_a_protocol_without_a_set_names_it() {
        let _ = ServedFormatsByProtocol::derive(&shipped_shape())
            .for_protocol(&RepositoryFormat::Maven);
    }
}
