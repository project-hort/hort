//! `hort-app`'s statement of the shipped handlers agrees with the handlers
//! this build registers, and the capability sets `hort-app`'s tests judge
//! with agree with the ones this build derives — in both directions.
//!
//! `hort-app` cannot depend on `hort-formats` or the serving crates
//! (ADR 0008), so a double standing in for a shipped handler cannot ask it
//! what it declares, and a linter test cannot ask the composition root which
//! formats a row admits. `hort_app::use_cases::test_support` states both
//! once — `SHIPPED_PROTOCOLS` for each handler's aliases, and the protocol
//! statements the capability sets are expanded from — and every double
//! reads that statement. A stated copy is only one copy while something
//! holds it to the original, and this is that thing: `hort-server` links
//! both sides, so the compiler sees the table and the registry together.
//!
//! **Why both directions.** A double declaring *less* than its handler
//! refuses a write production accepts, and the test standing on it fails —
//! loudly, on its own. A double declaring *more* admits a write production
//! refuses, and the test standing on it passes over a capability the system
//! does not have. A table entry carrying an alias its handler dropped is the
//! second kind; so is a handler gaining an alias the table never hears of,
//! which leaves every double declaring less than production — the stale
//! direction nothing else notices, because no test fails until someone
//! writes one for the new alias.
//!
//! DB-free and network-free: it reads declarations and derived sets only.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use hort_app::use_cases::test_support::{
    provenance_capable_formats, shipped_index_upstream_url_formats,
    shipped_upstream_name_prefix_formats, shipped_virtual_serve_formats, StubFormatHandler,
    SHIPPED_PROTOCOLS,
};
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::format_handler::{protocol_format, FormatHandler};
use hort_server::format_capabilities;

/// A declaration as a comparable value. Sorted by rendered key, because the
/// order a handler lists its aliases in means nothing; compared as
/// `RepositoryFormat`s rather than as their rendering, because
/// `Other("yarn")` renders as `yarn` and is not the `Yarn` a repository
/// declaring `yarn` parses to — a stand-in declaring it would match the
/// registry's keys and none of the repositories it stands in for.
fn declared(formats: &[RepositoryFormat]) -> Vec<RepositoryFormat> {
    let mut formats = formats.to_vec();
    formats.sort_by_key(ToString::to_string);
    formats
}

/// Every handler the shipped registry holds, once, by its own key, with
/// the aliases it declares.
fn registered() -> BTreeMap<String, Vec<RepositoryFormat>> {
    hort_formats::compiled_in_format_handlers()
        .values()
        .map(|handler| {
            (
                handler.format_key().to_owned(),
                declared(handler.alias_formats()),
            )
        })
        .collect()
}

/// Every protocol the table states, by its key, with the aliases the stub
/// built for it declares — what a test standing on the table is handed.
fn stated() -> BTreeMap<String, Vec<RepositoryFormat>> {
    let mut stated = BTreeMap::new();
    for protocol in SHIPPED_PROTOCOLS {
        let stub = StubFormatHandler::shipped(protocol.key);
        let earlier = stated.insert(protocol.key.to_owned(), declared(stub.alias_formats()));
        assert!(
            earlier.is_none(),
            "`{}` is stated twice in SHIPPED_PROTOCOLS",
            protocol.key
        );
    }
    stated
}

/// Table to registry: every stated protocol is registered under its key
/// **as its own** — not as another handler's alias — and the stub built for
/// it declares exactly what that handler declares. An alias stated and not
/// declared is the silent direction: the stub admits a write production
/// refuses.
#[test]
fn every_stated_protocol_is_a_registered_handler_declaring_exactly_its_aliases() {
    let registry = hort_formats::compiled_in_format_handlers();
    let registered = registered();
    for (key, aliases) in stated() {
        let handler = registry.get(&key).unwrap_or_else(|| {
            panic!("SHIPPED_PROTOCOLS states `{key}`, which no handler is registered under")
        });
        assert_eq!(
            handler.format_key(),
            key,
            "SHIPPED_PROTOCOLS states `{key}` as a protocol, but the registry files it as an \
             alias of the `{}` handler",
            handler.format_key()
        );
        assert_eq!(
            aliases, registered[&key],
            "the `{key}` handler declares {:?} and its stand-in declares {aliases:?}: a stand-in \
             declaring more admits writes production refuses, one declaring less refuses writes \
             production admits",
            registered[&key]
        );
    }
}

/// Registry to table: every registered handler has an entry. This is the
/// direction that catches a handler gaining an alias — or a new handler
/// shipping with one — that no `hort-app` double has heard of.
#[test]
fn every_registered_handler_is_stated() {
    let stated = stated();
    for (key, aliases) in registered() {
        assert!(
            stated.contains_key(&key),
            "the `{key}` handler is registered, declaring aliases {aliases:?}, and \
             SHIPPED_PROTOCOLS does not state it; every double standing in for it declares what \
             the table says, which is nothing"
        );
    }
}

/// The two directions above, as one value: a registry built from the
/// table's stubs by the composition root's own builder files exactly the
/// keys the shipped one does, each under the handler of the same protocol.
#[test]
fn the_tables_stubs_build_the_shipped_registry() {
    let from_table = hort_formats::registry_of(SHIPPED_PROTOCOLS.iter().map(|protocol| {
        Arc::new(StubFormatHandler::shipped(protocol.key)) as Arc<dyn FormatHandler>
    }));
    let shipped = hort_formats::compiled_in_format_handlers();
    let by_protocol = |registry: &std::collections::HashMap<String, Arc<dyn FormatHandler>>| {
        registry
            .iter()
            .map(|(key, handler)| (key.clone(), protocol_format(handler.as_ref()).to_string()))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(by_protocol(&from_table), by_protocol(&shipped));
}

fn sorted(set: &HashSet<String>) -> BTreeSet<&str> {
    set.iter().map(String::as_str).collect()
}

/// Row 19's oracle in `hort-app`'s tests is the set this build derives. A
/// stated set larger than the derivation would keep those tests accepting a
/// virtual apply refuses.
#[test]
fn the_stated_virtual_serve_set_is_the_derived_one() {
    assert_eq!(
        sorted(&shipped_virtual_serve_formats()),
        sorted(&format_capabilities::virtual_serve_capable_formats())
    );
}

/// Row 20's oracle.
#[test]
fn the_stated_index_upstream_url_set_is_the_derived_one() {
    assert_eq!(
        sorted(&shipped_index_upstream_url_formats()),
        sorted(&format_capabilities::index_upstream_url_formats())
    );
}

/// Row 21's oracle.
#[test]
fn the_stated_upstream_name_prefix_set_is_the_derived_one() {
    assert_eq!(
        sorted(&shipped_upstream_name_prefix_formats()),
        sorted(&format_capabilities::upstream_name_prefix_formats())
    );
}

/// Row 7's oracle, and the set the push path's `provenance-verify` enqueue
/// gate reads in the tests of its consumers.
#[test]
fn the_stated_provenance_capable_set_is_the_derived_one() {
    assert_eq!(
        sorted(&provenance_capable_formats()),
        sorted(&format_capabilities::provenance_capable_formats())
    );
}
