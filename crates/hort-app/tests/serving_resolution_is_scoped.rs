//! Structural guard: **no `hort-http-<format>` crate names a repository
//! resolution that is not scoped to the formats its protocol serves.**
//!
//! ## The invariant
//!
//! A protocol route answers only for a repository whose format one of that
//! protocol's handlers declares. A repository of any other format answers
//! exactly as a key naming nothing — same status, same headers, same body —
//! so a route never confirms that a key exists under another protocol, and
//! never hands such a repository to its own handler.
//!
//! The set of formats a protocol serves (`hort_domain::serving::ServedFormats`)
//! is a **required argument** of every resolution that returns a repository
//! to a serving route: `RepositoryAccessUseCase::{resolve,
//! resolve_granted_write, resolve_by_id, list_visible, find_by_key_unchecked,
//! find_repo_id_by_key_unchecked}` and `ArtifactUseCase`'s four visible
//! reads. Leaving it out is a compile error. What the compiler cannot refuse
//! is a call to the *unscoped sibling* each repository-access resolution
//! keeps for the callers that serve no protocol — the security score, a
//! manual rescan, the discovery listing, which answer about a repository
//! whatever protocol it speaks. Those siblings are named `…_any_format`, and
//! naming one from a serving crate is the one regression this guard exists
//! to refuse: it compiles, passes every route test that seeds a repository
//! of the route's own format, and reopens the cross-protocol answer.
//!
//! The members of a virtual repository are resolutions too: the virtual
//! path hands each member to a serving crate's own per-member code, which
//! reads it with that crate's handler. So every public
//! `VirtualResolutionUseCase` method that takes `self` — in any inherent
//! impl of the type, in any file — takes the served set as well, and
//! classifies each member against it before any is read. The rule is keyed
//! on the receiver and not on the signature's shape, because every method
//! of that use case resolves members and a signature can hand one out in
//! shapes no token scan reads (a wrapper type, an argument-position
//! closure). It keeps no `…_any_format` sibling: its one non-serving
//! caller, the self-service prefetch, enqueues a fetch the protocol's
//! handler performs and so needs the same verdict, which it reaches by
//! deriving the served set of the handler it resolved.
//!
//! ## Derived, not listed
//!
//! - **The unscoped set** is every `fn` in `hort-app`'s production code
//!   whose name ends `_any_format`. Two counter-assertions keep that
//!   derivation honest: every one of them has a scoped sibling of the bare
//!   name that takes the served set, and every public `RepositoryAccessUseCase`
//!   method returning a repository is one or the other — so an unscoped
//!   resolver added *without* the suffix is a failure here, not a hole.
//!   Every inherent impl of the type is read, in every `hort-app` file. The
//!   same holds for every public `VirtualResolutionUseCase` method taking
//!   `self`, which has no unscoped form at all.
//! - **The scope** is every `crates/hort-http-<name>` whose `<name>` parses to
//!   a named `RepositoryFormat`: the crates the layering (ADR 0008) gives a
//!   protocol. It is cross-checked against the crates whose production code
//!   implements `ServingProtocol`, which is what a serving crate needs to
//!   reach the scoped resolutions at all, so the two derivations must agree.
//!
//! **There is no allow-list.** A serving crate that genuinely needs to
//! answer about a repository of another protocol is a review conversation.
//!
//! The raw repository port is the other way around a scoped resolution, and
//! so is `RepositoryUseCase`, the CRUD use case over it, whose `get_by_key`,
//! `get_by_id` and `list` answer for a repository of any format with no
//! served set and no authorization. Both are shut by visibility rather than
//! by convention: the `AppContext` fields holding them are `pub(crate)` to
//! `hort-http-core` (ADR 0008), where the admin surface — which does answer
//! for every format — reads them. The guard asserts that too, because the
//! statement above is only complete while it holds.
//!
//! ## Hand-stated served sets
//!
//! A served set has one production source, `derive` over the handler
//! registry. `ServedFormats::declared` and `ServedFormatsByProtocol::declared`
//! state one outright for a test harness that cannot reach the registry, and
//! a production call to either is a hand-kept served set — a list that goes
//! stale the day a handler gains an alias. So no production region in
//! `crates/*/src` references a `declared` function through a path, whatever
//! the type before the `::` is called: a `use … as` rename, a `type` alias
//! and a qualified `<path>::` all leave the function's own name, which
//! nothing can rename. That the name is enough is itself asserted: both
//! types' fields are private, and the only functions handing back an owned
//! one are `derive` and `declared`, with no trait implemented for either and
//! no constructing derive. "Production" is decided by how code is compiled,
//! not by a list: an item under `#[cfg(test)]` or under the `test-support`
//! feature gate is test code, and a module declared under either takes every
//! file beneath it with it — found by walking each crate's module tree from
//! its roots. The `test-support` gate is test code only while no shipped
//! build enables the feature, which the guard asserts over the root manifest
//! and every member's, in both the dependency spelling and the `[features]`
//! forward.
//!
//! ## Blind spots
//!
//! A call assembled by a macro; an unscoped resolution added to a use case
//! other than `RepositoryAccessUseCase` and `VirtualResolutionUseCase` under
//! a name without the suffix; a `RepositoryAccessUseCase` method that hands a
//! repository out in a shape the census does not read (a wrapper type, an
//! argument-position closure — the compiler still makes every scoped call
//! pass a served set, so this is a hole in the naming census, not in the
//! scoping); a member resolution reached through a trait implemented for
//! `VirtualResolutionUseCase` rather than an inherent impl; a free function
//! in `virtual_resolution.rs`, outside the use case's impls, that resolves
//! members itself (the one there, `name_owned_by_members`, only reads the
//! members it is handed); and a build that asks for the `test-support`
//! feature on its own command line. The compiler covers the scoped half: a
//! serving call site cannot omit the served set, only pass the wrong
//! protocol's, and the route-level indistinguishability tests in each
//! serving crate are what observe that.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use hort_domain::entities::repository::RepositoryFormat;

mod rust_scan;

use rust_scan::{
    blank_attributed_items, blank_noncode, block_end, in_crate_src_tree, is_ident_byte, line_of,
    parse_fns, preceding_attr_spans, production_region, skip_ws, starts_a_token,
    test_support_enabled_outside_dev_dependencies, test_support_enablements, walk_rust,
    workspace_root,
};

/// The suffix the unscoped resolutions carry.
const UNSCOPED_SUFFIX: &str = "_any_format";

/// The type that carries a protocol's served set.
const SERVED_SET_TYPE: &str = "ServedFormats";

/// One production source file: its path relative to the workspace root, its
/// original text, and its scannable region (comments, literals and
/// `#[cfg(test)]` items blanked, byte offsets preserved).
struct Source {
    rel: String,
    original: String,
    region: String,
}

fn read_sources(root: &Path, dir: &Path) -> Vec<Source> {
    let mut paths = Vec::new();
    walk_rust(dir, &mut |path| {
        if in_crate_src_tree(root, path) {
            paths.push(path.to_path_buf());
        }
    });
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let original = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            Source {
                rel: path
                    .strip_prefix(root)
                    .expect("under the workspace root")
                    .display()
                    .to_string(),
                region: production_region(&original),
                original,
            }
        })
        .collect()
}

/// Whether the `fn` keyword at `fn_at` is declared `pub` on its own line.
fn is_pub(region: &str, fn_at: usize) -> bool {
    let line_start = region[..fn_at].rfind('\n').map_or(0, |at| at + 1);
    region[line_start..fn_at]
        .split_whitespace()
        .any(|word| word == "pub" || word.starts_with("pub("))
}

/// Whether `text` holds `word` as a whole identifier token.
fn has_token(text: &str, word: &str) -> bool {
    !token_offsets(text, word).is_empty()
}

fn token_offsets(text: &str, word: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    text.match_indices(word)
        .map(|(at, _)| at)
        .filter(|&at| {
            starts_a_token(bytes, at)
                && bytes
                    .get(at + word.len())
                    .is_none_or(|&next| !is_ident_byte(next))
        })
        .collect()
}

/// Every unscoped resolution: each `fn` in `hort-app`'s production code
/// whose name carries [`UNSCOPED_SUFFIX`], with the file defining it.
fn unscoped_resolutions(root: &Path) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    for source in read_sources(root, &root.join("crates/hort-app/src")) {
        for item in parse_fns(&source.region) {
            if item.name.ends_with(UNSCOPED_SUFFIX) {
                found.insert(item.name, source.rel.clone());
            }
        }
    }
    found
}

/// Every `hort-http-<name>` crate whose `<name>` is a named repository
/// format, by that name.
fn serving_crates(root: &Path) -> BTreeSet<String> {
    let mut crates = BTreeSet::new();
    for entry in fs::read_dir(root.join("crates"))
        .expect("read crates/")
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(format) = name.strip_prefix("hort-http-") else {
            continue;
        };
        let parsed = RepositoryFormat::from_str(format).expect("format parsing is infallible");
        if !matches!(parsed, RepositoryFormat::Other(_)) {
            crates.insert(format.to_owned());
        }
    }
    crates
}

fn crate_sources(root: &Path, format: &str) -> Vec<Source> {
    read_sources(root, &root.join(format!("crates/hort-http-{format}/src")))
}

/// Every production use of an unscoped resolution in `sources`, as
/// `file:line name`.
fn violations(sources: &[Source], unscoped: &BTreeMap<String, String>) -> Vec<String> {
    let mut found = Vec::new();
    for source in sources {
        for name in unscoped.keys() {
            for at in token_offsets(&source.region, name) {
                found.push(format!(
                    "{}:{} {name}",
                    source.rel,
                    line_of(&source.region, at)
                ));
            }
        }
    }
    found
}

#[test]
fn no_serving_crate_names_an_unscoped_resolution() {
    let root = workspace_root();
    let unscoped = unscoped_resolutions(&root);
    let mut found = Vec::new();
    for format in serving_crates(&root) {
        found.extend(violations(&crate_sources(&root, &format), &unscoped));
    }
    assert!(
        found.is_empty(),
        "a serving crate names a resolution that answers for a repository of any format. A \
         protocol route answers for another protocol's repository as it answers for a missing \
         one; call the scoped resolution with this crate's served set instead:\n  {}",
        found.join("\n  ")
    );
}

/// The unscoped set is real, every member has its scoped sibling, and no
/// public `RepositoryAccessUseCase` resolution escapes the naming that
/// derives the set.
#[test]
fn the_unscoped_set_is_derived_from_the_code_that_exists() {
    let root = workspace_root();
    let unscoped = unscoped_resolutions(&root);
    let names: BTreeSet<&str> = unscoped.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "list_visible_any_format",
            "resolve_any_format",
            "resolve_by_id_any_format",
        ]),
        "the unscoped resolutions moved; re-read this guard's derivation before updating the \
         census"
    );

    let access_rel = "crates/hort-app/src/use_cases/repository_access.rs";
    let methods = public_methods(&app_sources(&root), "RepositoryAccessUseCase");
    assert!(
        methods.iter().any(|(rel, _)| rel == access_rel),
        "the access use case's methods moved out of {access_rel}"
    );
    let methods: Vec<rust_scan::FnItem> = methods.into_iter().map(|(_, item)| item).collect();

    for (name, file) in &unscoped {
        assert_eq!(
            file, access_rel,
            "{name} is defined outside the access use case"
        );
        let scoped = name.trim_end_matches(UNSCOPED_SUFFIX);
        let sibling = methods
            .iter()
            .find(|item| item.name == scoped)
            .unwrap_or_else(|| panic!("{name} has no scoped sibling `{scoped}`"));
        assert!(
            has_token(&sibling.signature, SERVED_SET_TYPE),
            "`{scoped}` does not take the served set: {}",
            sibling.signature
        );
    }

    let returns_repository = handing_out_a_repository(&methods);
    assert!(
        returns_repository.len() >= 5,
        "the scan no longer finds the repository-returning resolutions: {:?}",
        returns_repository
            .iter()
            .map(|m| &m.name)
            .collect::<Vec<_>>()
    );
    for item in returns_repository {
        assert!(
            has_token(&item.signature, SERVED_SET_TYPE) || item.name.ends_with(UNSCOPED_SUFFIX),
            "`RepositoryAccessUseCase::{}` returns a repository without taking the served set \
             and is not named as an unscoped resolution; a serving route could call it and \
             answer for another protocol's repository: {}",
            item.name,
            item.signature
        );
    }
}

/// Every public `VirtualResolutionUseCase` method that takes `self` takes
/// the served set, and none is an unscoped form.
///
/// Keyed on the receiver rather than on what a method hands out. Whether a
/// signature hands out a member is not readable from tokens: a member
/// wrapped in a type of its own (`AppResult<Members>`), handed to an
/// argument-position closure (`impl FnMut(Repository) -> bool`, whose `->`
/// sits in the parameter list) or reached through a type alias names no
/// `Repository` where a reader looks for one. Every method of this use case
/// with a receiver resolves members — that is what the type is for — and
/// its one public function without one is `new`. So the rule is the
/// type's, not the signature's, and a member resolution added in any shape
/// meets it.
#[test]
fn every_virtual_member_resolution_takes_the_served_set() {
    let root = workspace_root();
    let methods = public_methods(&app_sources(&root), VIRTUAL_RESOLUTION);
    let names: BTreeSet<&str> = methods.iter().map(|(_, m)| m.name.as_str()).collect();
    assert!(
        names.is_superset(&BTreeSet::from([
            "aggregate_virtual_index",
            "aggregate_virtual_index_tagged",
            "new",
            "resolve_download",
            "resolve_members",
            "unfiltered_members",
        ])),
        "the scan no longer finds the member resolutions: {names:?}"
    );
    let found = unscoped_member_resolutions(&methods);
    assert!(
        found.is_empty(),
        "a public `VirtualResolutionUseCase` method takes `self` and no served set, or is \
         named as an unscoped form; a serving route could read through it a member its \
         protocol does not speak:\n  {}",
        found.join("\n  ")
    );
}

/// The member guard fails on each shape that reaches a member without the
/// served set, each planted alone into the real use case: an
/// argument-position closure, a wrapped result, a method in a second impl
/// block, and one in an impl block in another file. A function without a
/// receiver and a private method are not member resolutions a route can
/// call, and stay silent.
#[test]
fn the_member_guard_fails_on_every_bypass_shape() {
    let root = workspace_root();
    let rel = "crates/hort-app/src/use_cases/virtual_resolution.rs";
    let sources = app_sources(&root);
    let source = sources
        .iter()
        .find(|source| source.rel == rel)
        .expect("the use case's file");
    let head = format!("impl {VIRTUAL_RESOLUTION} {{");
    assert_eq!(source.original.matches(&head).count(), 1, "the impl moved");
    let into_first_impl = |method: &str| {
        source
            .original
            .replacen(&head, &format!("{head}\n{method}"), 1)
    };
    let second_impl = |method: &str| {
        format!(
            "{}\nimpl crate::use_cases::virtual_resolution::{VIRTUAL_RESOLUTION} {{\n{method}\n}}\n",
            source.original
        )
    };
    let planted = |rel: &str, text: String| -> Vec<String> {
        let mut mutated: Vec<Source> = sources
            .iter()
            .filter(|other| other.rel != rel)
            .map(|other| Source {
                rel: other.rel.clone(),
                original: other.original.clone(),
                region: other.region.clone(),
            })
            .collect();
        mutated.push(Source {
            rel: rel.to_owned(),
            region: production_region(&text),
            original: text,
        });
        unscoped_member_resolutions(&public_methods(&mutated, VIRTUAL_RESOLUTION))
    };

    let closure = "    pub async fn planted_each(&self, v: &Repository, mut each: impl \
                   FnMut(Repository) -> bool) -> AppResult<usize> { todo!() }";
    let wrapped = "    pub async fn planted_wrapped(&self, v: &Repository) -> \
                   AppResult<PlantedMembers> { todo!() }";
    let raw =
        "    pub async fn planted_raw(&self, v: &Repository) -> AppResult<Vec<Repository>> { \
               todo!() }";
    let elsewhere = "crates/hort-app/src/use_cases/planted_members.rs";
    for (what, file, text, name) in [
        (
            "argument-position closure",
            rel,
            into_first_impl(closure),
            "planted_each",
        ),
        (
            "wrapped result",
            rel,
            into_first_impl(wrapped),
            "planted_wrapped",
        ),
        ("second impl block", rel, second_impl(raw), "planted_raw"),
        (
            "impl block in another file",
            elsewhere,
            format!("impl super::virtual_resolution::{VIRTUAL_RESOLUTION} {{\n{raw}\n}}\n"),
            "planted_raw",
        ),
    ] {
        let found = planted(file, text);
        assert_eq!(found.len(), 1, "{what}: {found:?}");
        assert!(
            found[0].starts_with(file) && found[0].ends_with(&format!(" {name}")),
            "{what}: {found:?}"
        );
    }

    let benign = [
        "    pub fn planted_constructor(r: Arc<dyn RepositoryRepository>) -> Self { todo!() }",
        "    async fn planted_private(&self, v: &Repository) -> AppResult<Vec<Repository>> { todo!() }",
        "    pub fn planted_path(&self) -> self::PlantedMembers { todo!() }",
    ];
    for method in benign.iter().take(2) {
        assert_eq!(
            planted(rel, into_first_impl(method)),
            Vec::<String>::new(),
            "{method}"
        );
    }
    assert!(takes_self(benign[2]) && !takes_self("fn f(x: self::Y) -> u8"));
}

/// The type whose every receiver-taking public method resolves members.
const VIRTUAL_RESOLUTION: &str = "VirtualResolutionUseCase";

/// Every production source under `crates/hort-app/src`.
fn app_sources(root: &Path) -> Vec<Source> {
    read_sources(root, &root.join("crates/hort-app/src"))
}

/// Each method among `methods` — `(file, item)` — that takes `self` without
/// taking the served set, or is named as an unscoped form, as
/// `file:line name`.
fn unscoped_member_resolutions(methods: &[(String, rust_scan::FnItem)]) -> Vec<String> {
    methods
        .iter()
        .filter(|(_, item)| takes_self(&item.signature))
        .filter(|(_, item)| {
            !has_token(&item.signature, SERVED_SET_TYPE) || item.name.ends_with(UNSCOPED_SUFFIX)
        })
        .map(|(rel, item)| format!("{rel}:{} {}", item.line, item.name))
        .collect()
}

/// Whether a signature takes a receiver: a `self` token that is not the
/// first segment of a `self::` path.
fn takes_self(signature: &str) -> bool {
    token_offsets(signature, "self").into_iter().any(|at| {
        !signature[at + "self".len()..]
            .trim_start()
            .starts_with("::")
    })
}

/// The public methods of every inherent `impl` of `ty` in `sources`, with
/// the file each is in. An inherent impl may sit in any module of the
/// crate that defines the type, and a type may have any number of them,
/// so every one in every file is read — not the first, and not only the
/// defining file's.
fn public_methods(sources: &[Source], ty: &str) -> Vec<(String, rust_scan::FnItem)> {
    let mut methods = Vec::new();
    for source in sources {
        let impls = inherent_impls(&source.region, ty);
        if impls.is_empty() {
            continue;
        }
        methods.extend(
            parse_fns(&source.region)
                .into_iter()
                .filter(|item| {
                    impls
                        .iter()
                        .any(|&(open, close)| item.span.0 > open && item.span.0 < close)
                })
                .filter(|item| is_pub(&source.region, item.span.0))
                .map(|item| (source.rel.clone(), item)),
        );
    }
    assert!(!methods.is_empty(), "no inherent impl of {ty} was found");
    methods
}

/// The offset past a generic list opening at `open` (a `<`), or `None` when
/// it does not close. `->` inside it (a closure bound) is not a closer.
fn skip_generics(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut at = open;
    while at < bytes.len() {
        match bytes[at] {
            b'-' if bytes.get(at + 1) == Some(&b'>') => at += 1,
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// The `{` and `}` offsets of every inherent `impl` of `ty` in `region`:
/// `impl`, optional generic parameters, a path whose last segment is `ty`,
/// optional generic arguments, then the block. `impl Ty {`, `impl Ty{`,
/// `impl<'a> Ty<'a> {` and `impl crate::path::Ty {` all count; `impl Trait
/// for Ty {` does not, because the path it opens with names the trait.
fn inherent_impls(region: &str, ty: &str) -> Vec<(usize, usize)> {
    let bytes = region.as_bytes();
    let mut found = Vec::new();
    for at in token_offsets(region, "impl") {
        let mut i = skip_ws(bytes, at + "impl".len());
        if bytes.get(i) == Some(&b'<') {
            let Some(past) = skip_generics(bytes, i) else {
                continue;
            };
            i = skip_ws(bytes, past);
        }
        let mut last = "";
        loop {
            let from = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if i == from {
                break;
            }
            last = &region[from..i];
            let next = skip_ws(bytes, i);
            if region[next..].starts_with("::") {
                i = skip_ws(bytes, next + 2);
            } else {
                i = next;
                break;
            }
        }
        if last != ty {
            continue;
        }
        if bytes.get(i) == Some(&b'<') {
            let Some(past) = skip_generics(bytes, i) else {
                continue;
            };
            i = skip_ws(bytes, past);
        }
        if bytes.get(i) == Some(&b'{') {
            if let Some(close) = block_end(bytes, i) {
                found.push((i, close));
            }
        }
    }
    found
}

/// The methods among `methods` that hand out a repository: `Repository`
/// named after the signature's first `->`, which is the result type and
/// every `where` bound.
///
/// Reaches less than every way a signature can hand one out, which is why
/// the member resolutions are not judged by it: a wrapped result type, a
/// type alias, and an argument-position closure whose own `->` comes first
/// all read as handing out nothing. It stays for the access use case, whose
/// public methods are not all resolutions — the census over it is a
/// counter-assertion on the naming that derives the unscoped set, and the
/// compiler is what makes a serving call pass the served set.
fn handing_out_a_repository(methods: &[rust_scan::FnItem]) -> Vec<&rust_scan::FnItem> {
    methods
        .iter()
        .filter(|item| {
            item.signature
                .split_once("->")
                .is_some_and(|(_, ret)| has_token(ret, "Repository"))
        })
        .collect()
}

/// The scope is the protocol crates, both derivations of it agree, and the
/// scan reads real resolution call sites in every one of them.
#[test]
fn the_scope_is_every_protocol_crate() {
    let root = workspace_root();
    let crates = serving_crates(&root);
    assert_eq!(
        crates,
        BTreeSet::from(["cargo", "maven", "npm", "oci", "pypi"].map(str::to_owned)),
        "the protocol crates changed; a new one is in scope by its name alone"
    );

    for format in &crates {
        let sources = crate_sources(&root, format);
        assert!(
            !sources.is_empty(),
            "hort-http-{format} has no production source"
        );
        assert!(
            sources
                .iter()
                .any(|source| implements_serving_protocol(&source.region)),
            "hort-http-{format} does not implement `ServingProtocol`, so the two derivations \
             of the scope disagree"
        );
        assert!(
            sources
                .iter()
                .any(|source| first_scoped_resolve(source).is_some()),
            "hort-http-{format} passes its served set to no `resolve`; the scan is not reading \
             the call sites it guards"
        );
    }

    // No crate outside the scope implements a serving protocol in production.
    for entry in fs::read_dir(root.join("crates"))
        .expect("read crates/")
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("hort-http-") else {
            continue;
        };
        if crates.contains(rest) {
            continue;
        }
        for source in crate_sources(&root, rest) {
            assert!(
                !implements_serving_protocol(&source.region),
                "{} serves a protocol from a crate whose name is not a repository format, so \
                 this guard does not read it",
                source.rel
            );
        }
    }
}

/// Whether `region` holds an `impl … ServingProtocol for …` item, under any
/// path to the trait.
fn implements_serving_protocol(region: &str) -> bool {
    token_offsets(region, "ServingProtocol")
        .into_iter()
        .any(|at| {
            let line_start = region[..at].rfind('\n').map_or(0, |n| n + 1);
            region[line_start..at].trim_start().starts_with("impl ")
                && region[at + "ServingProtocol".len()..]
                    .trim_start()
                    .starts_with("for ")
        })
}

/// The offset of the first `.resolve(` in `source`'s production region whose
/// first argument is the crate's served set.
fn first_scoped_resolve(source: &Source) -> Option<usize> {
    source
        .region
        .match_indices(".resolve(")
        .find_map(|(at, call)| {
            let args = source.region[at + call.len()..].trim_start();
            (args.starts_with("served(") || args.starts_with("crate::served(")).then_some(at)
        })
}

/// The types an `AppContext` field may hold only crate-privately, each with
/// the one field that holds it today: the raw repository port, and the
/// repository use case wrapped around it, whose `get_by_key` / `get_by_id`
/// / `list` answer for a repository of any format with no served set and
/// no authorization.
const UNSCOPED_REPOSITORY_HOLDERS: [(&str, &str); 2] = [
    ("RepositoryRepository", "repositories"),
    ("RepositoryUseCase", "repository_use_case"),
];

/// The field list of `AppContext` in `region` (a production region of
/// `context.rs`), braces excluded.
fn app_context_fields(region: &str) -> &str {
    let open = region
        .find("pub struct AppContext {")
        .map(|at| at + "pub struct AppContext ".len())
        .expect("the AppContext struct");
    let close = block_end(region.as_bytes(), open).expect("balanced struct");
    &region[open + 1..close]
}

/// Every field in `fields` whose type names `ty` as a whole token, as
/// `(field name, visibility)`, the visibility empty for a private field.
///
/// By type rather than by field name, so a second field holding the same
/// thing is read as well, and a renamed one is not lost.
fn fields_holding<'a>(fields: &'a str, ty: &str) -> Vec<(&'a str, &'a str)> {
    token_offsets(fields, ty)
        .into_iter()
        .map(|at| {
            let line_start = fields[..at].rfind('\n').map_or(0, |n| n + 1);
            let (declaration, _) = fields[line_start..at].split_once(':').unwrap_or_else(|| {
                panic!(
                    "an AppContext field of type `{ty}` whose name is not on its type's line: \
                     {}",
                    fields[line_start..at].trim()
                )
            });
            let declaration = declaration.trim();
            declaration
                .rsplit_once(char::is_whitespace)
                .map_or((declaration, ""), |(visibility, name)| {
                    (name, visibility.trim())
                })
        })
        .collect()
}

/// The raw repository port, and the unscoped use case over it, are out of a
/// serving crate's reach — by visibility, so a route rewritten to load a
/// repository through either is a compile error rather than a scan finding.
#[test]
fn the_raw_repository_port_stays_private_to_the_core() {
    let root = workspace_root();
    let context = read_sources(&root, &root.join("crates/hort-http-core/src"))
        .into_iter()
        .find(|source| source.rel == "crates/hort-http-core/src/context.rs")
        .expect("the context module");
    let fields = app_context_fields(&context.region);
    for (ty, field) in UNSCOPED_REPOSITORY_HOLDERS {
        let held = fields_holding(fields, ty);
        for (name, visibility) in &held {
            assert_eq!(
                *visibility, "pub(crate)",
                "AppContext's `{name}: {ty}` is reachable from a serving crate, which can then \
                 load a repository of any protocol without a served set"
            );
        }
        assert_eq!(
            held.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            [field],
            "the AppContext fields holding `{ty}` changed; each one must stay `pub(crate)`"
        );
    }

    // The check can fail: the same struct with the use case made `pub` reads
    // as `pub`, while its doc comment naming the type is not a field.
    let widened = context.original.replacen(
        "pub(crate) repository_use_case:",
        "pub repository_use_case:",
        1,
    );
    assert_ne!(widened, context.original, "the field declaration moved");
    let region = production_region(&widened);
    assert_eq!(
        fields_holding(app_context_fields(&region), "RepositoryUseCase"),
        [("repository_use_case", "pub")]
    );
}

/// The scan can fail: in a real serving file, a scoped `resolve` rewritten
/// to its unscoped sibling is found, while the same name in a comment or a
/// test item is not.
#[test]
fn the_scan_fails_on_the_regression_it_exists_for() {
    let root = workspace_root();
    let unscoped = unscoped_resolutions(&root);
    let mut mutated_crates = 0;
    for format in serving_crates(&root) {
        let sources = crate_sources(&root, &format);
        let Some((source, at)) = sources
            .iter()
            .find_map(|source| first_scoped_resolve(source).map(|at| (source, at)))
        else {
            continue;
        };
        assert!(violations(std::slice::from_ref(source), &unscoped).is_empty());

        let mut mutated = source.original.clone();
        mutated.replace_range(at..at + ".resolve(".len(), ".resolve_any_format(");
        let mutant = Source {
            rel: source.rel.clone(),
            region: production_region(&mutated),
            original: mutated,
        };
        let found = violations(std::slice::from_ref(&mutant), &unscoped);
        assert_eq!(found.len(), 1, "{}: {found:?}", source.rel);
        mutated_crates += 1;

        let prose = format!(
            "{}\n// a route never calls `x.resolve_any_format(..)`\n\
             #[cfg(test)]\nmod probe {{ fn f() {{ x.resolve_any_format(); }} }}\n",
            source.original
        );
        let benign = Source {
            rel: source.rel.clone(),
            region: production_region(&prose),
            original: prose,
        };
        assert!(
            violations(std::slice::from_ref(&benign), &unscoped).is_empty(),
            "a comment or a test item reads as a production call"
        );
    }
    assert_eq!(mutated_crates, serving_crates(&root).len());
}

// ---------------------------------------------------------------------------
// Hand-stated served sets: no shipped code states one.
// ---------------------------------------------------------------------------

/// The constructors that state a served set outright instead of deriving it
/// from the handler registry, as `(type, associated function)`.
/// [`the_stated_set_constructors_are_the_whole_construction_surface`] holds
/// this to the code: beside each type's `derive`, these are the only ways
/// to build one.
const STATED_SET_CONSTRUCTORS: [(&str, &str); 2] = [
    ("ServedFormats", "declared"),
    ("ServedFormatsByProtocol", "declared"),
];

/// The file defining both served-set types.
const SERVED_SET_FILE: &str = "crates/hort-domain/src/serving.rs";

/// The derives a served-set type may carry: none of them builds a set from
/// anything but an existing one.
const NON_CONSTRUCTING_DERIVES: [&str; 4] = ["Clone", "Debug", "Eq", "PartialEq"];

/// The attributes under which this workspace compiles an item for tests
/// only, in the one spelling rustfmt leaves them in. The second is test code
/// because the `test-support` feature is enabled from `[dev-dependencies]`
/// alone, which [`stated_sets_are_read_from_the_compiled_tree`] asserts. Any
/// other spelling reads as shipped code: a false positive at worst, never a
/// hidden call.
const TEST_GATES: [&str; 2] = [
    "#[cfg(test)]",
    "#[cfg(any(test, feature = \"test-support\"))]",
];

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("under the workspace root")
        .to_string_lossy()
        .replace('\\', "/")
}

/// One `mod` item in a source file.
struct ModDecl {
    name: String,
    /// Offset of its first attribute, or of the `mod` keyword without one.
    start: usize,
    /// Whether one of its attributes is a [`TEST_GATES`] entry.
    test_gated: bool,
    /// Its `#[path = "…"]` argument.
    path: Option<String>,
    /// An inline module's body, as the offsets of its `{` and `}`.
    body: Option<(usize, usize)>,
}

/// Every `mod` item in `raw`, whose comments and literals `blanked` has
/// blanked. Attributes are read from `raw`, because the string a `#[path]`
/// or a `feature = …` carries is gone from `blanked`.
fn mod_decls(raw: &str, blanked: &str) -> Vec<ModDecl> {
    let bytes = blanked.as_bytes();
    let mut decls = Vec::new();
    for at in token_offsets(blanked, "mod") {
        if !bytes.get(at + 3).is_some_and(u8::is_ascii_whitespace) {
            continue;
        }
        let name_from = skip_ws(bytes, at + 3);
        let name_to = (name_from..bytes.len())
            .find(|&i| !is_ident_byte(bytes[i]))
            .unwrap_or(bytes.len());
        if name_to == name_from {
            continue;
        }
        let after = skip_ws(bytes, name_to);
        let body = match bytes.get(after) {
            Some(b';') => None,
            Some(b'{') => Some((
                after,
                block_end(bytes, after).expect("balanced module body"),
            )),
            _ => continue,
        };
        let attrs = preceding_attr_spans(blanked, at);
        decls.push(ModDecl {
            name: blanked[name_from..name_to].to_owned(),
            start: attrs.last().map_or(at, |&(from, _)| from),
            test_gated: attrs
                .iter()
                .any(|&(from, to)| TEST_GATES.contains(&&raw[from..to])),
            path: attrs
                .iter()
                .find_map(|&(from, to)| path_attr(&raw[from..to])),
            body,
        });
    }
    decls
}

/// The file a `#[path = "…"]` attribute names; `None` for any other
/// attribute.
fn path_attr(attr: &str) -> Option<String> {
    let value = attr
        .strip_prefix("#[")?
        .strip_suffix(']')?
        .trim()
        .strip_prefix("path")?
        .trim_start()
        .strip_prefix('=')?
        .trim();
    Some(value.strip_prefix('"')?.strip_suffix('"')?.to_owned())
}

/// Every source file each crate's module tree reaches, workspace-relative,
/// with whether a shipped binary compiles it.
///
/// Walked from each crate's roots, so a file's verdict is how it is
/// compiled rather than what it is called: a module declared under a
/// [`TEST_GATES`] attribute is test code, and so is every module beneath
/// it. `read` supplies a file's text, so a test can plant a declaration in a
/// real file.
///
/// # Panics
///
/// On a declaration that resolves to no file, and on an out-of-line module
/// declared inside an inline one, whose path this walk does not compute.
/// Either would otherwise drop files from the corpus without a word.
fn module_tree(root: &Path, read: &dyn Fn(&Path) -> String) -> BTreeMap<String, bool> {
    // (file, shipped, crate root)
    let mut queue: Vec<(PathBuf, bool, bool)> = Vec::new();
    for entry in fs::read_dir(root.join("crates"))
        .expect("read crates/")
        .flatten()
    {
        let src = entry.path().join("src");
        let bins = fs::read_dir(src.join("bin"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|bin| bin.path());
        for file in [src.join("lib.rs"), src.join("main.rs")]
            .into_iter()
            .chain(bins)
        {
            if file.is_file() && file.extension().is_some_and(|ext| ext == "rs") {
                queue.push((file, true, true));
            }
        }
    }

    let mut tree: BTreeMap<String, bool> = BTreeMap::new();
    while let Some((file, shipped, crate_root)) = queue.pop() {
        let rel = relative(root, &file);
        // A file reached again matters only when it is first reached as
        // shipped code: shipped wins, and the modules beneath it follow.
        if tree.get(&rel).is_some_and(|&seen| seen || !shipped) {
            continue;
        }
        tree.insert(rel.clone(), shipped);

        let raw = read(&file);
        let decls = mod_decls(&raw, &blank_noncode(&raw));
        let dir = file.parent().expect("a source file has a directory");
        let mod_rs = crate_root || file.file_name().is_some_and(|name| name == "mod.rs");
        let children = if mod_rs {
            dir.to_path_buf()
        } else {
            dir.join(file.file_stem().expect("a source file has a stem"))
        };
        for decl in decls.iter().filter(|decl| decl.body.is_none()) {
            assert!(
                !decls.iter().any(|outer| outer
                    .body
                    .is_some_and(|(open, close)| open < decl.start && decl.start < close)),
                "{rel}: `mod {};` sits inside an inline module, whose path this walk does \
                 not compute",
                decl.name
            );
            let child = match &decl.path {
                Some(path) => dir.join(path),
                None => {
                    let flat = children.join(format!("{}.rs", decl.name));
                    if flat.is_file() {
                        flat
                    } else {
                        children.join(&decl.name).join("mod.rs")
                    }
                }
            };
            assert!(
                child.is_file(),
                "{rel}: `mod {};` resolves to no file ({})",
                decl.name,
                child.display()
            );
            queue.push((child, shipped && !decl.test_gated, false));
        }
    }
    tree
}

/// The text of `raw` a shipped binary compiles: comments and literals
/// blanked, then every item under a [`TEST_GATES`] attribute — the
/// `#[cfg(test)]` items [`production_region`] blanks, and those under the
/// `test-support` gate the same way. Byte offsets survive.
fn shipped_region(raw: &str) -> String {
    let blanked = blank_noncode(raw);
    let mut gates: Vec<(usize, usize)> = TEST_GATES
        .iter()
        .flat_map(|gate| raw.match_indices(gate))
        // An attribute in code, not one quoted in a comment or a literal.
        .filter(|&(at, _)| blanked.as_bytes()[at] == b'#')
        .map(|(at, gate)| (at, at + gate.len()))
        .collect();
    gates.sort_unstable();
    blank_attributed_items(&blanked, gates)
}

/// Every call in `region` to `ty::function`, by the offset of the type's
/// name — under any path to the type, and with whitespace around the `::`.
fn associated_calls(region: &str, ty: &str, function: &str) -> Vec<usize> {
    token_offsets(region, ty)
        .into_iter()
        .filter(|&at| {
            region[at + ty.len()..]
                .trim_start()
                .strip_prefix("::")
                .and_then(|rest| rest.trim_start().strip_prefix(function))
                .is_some_and(|after| after.bytes().next().is_none_or(|b| !is_ident_byte(b)))
        })
        .collect()
}

/// Every stated-set construction in `region`, as `file:line
/// <segment>::<function>` — `<segment>` being the path segment before the
/// `::` as written, so an aliased or qualified call reports the spelling it
/// used.
///
/// Keyed on the **function's** name reached through a path, never on the
/// type's: a type can be renamed by `use … as`, a `type` alias or a
/// qualified `<path::Type>::` path, and an inherent associated function can
/// be renamed by none of them — `use` cannot import it. Every reference to
/// one is therefore a `::<function>` token pair whatever the type was
/// called, and that is what is matched. The price is precision: a call to
/// an unrelated associated function of the same name reads as a stated set,
/// which is a false positive and a review conversation, never a hidden
/// call. [`the_stated_set_constructors_are_the_whole_construction_surface`]
/// is what makes the name enough.
fn stated_sets_in(rel: &str, region: &str) -> Vec<String> {
    let functions: BTreeSet<&str> = STATED_SET_CONSTRUCTORS.iter().map(|&(_, f)| f).collect();
    let mut found = Vec::new();
    for function in functions {
        for at in path_references(region, function) {
            found.push(format!(
                "{rel}:{} {}::{function}",
                line_of(region, at),
                segment_before(region, at)
            ));
        }
    }
    found
}

/// Offsets of every `function` token in `region` that a `::` precedes.
fn path_references(region: &str, function: &str) -> Vec<usize> {
    token_offsets(region, function)
        .into_iter()
        .filter(|&at| region[..at].trim_end().ends_with("::"))
        .collect()
}

/// The path segment written before the `::` that precedes `at`: an
/// identifier, or `<…>` for a qualified path.
fn segment_before(region: &str, at: usize) -> &str {
    let before = region[..at]
        .trim_end()
        .strip_suffix("::")
        .expect("a path reference")
        .trim_end();
    if before.ends_with('>') {
        return "<…>";
    }
    let from = before
        .bytes()
        .rposition(|b| !is_ident_byte(b))
        .map_or(0, |at| at + 1);
    &before[from..]
}

/// Every stated-set construction in the shipped files of `tree`.
fn stated_set_violations(
    root: &Path,
    tree: &BTreeMap<String, bool>,
    read: &dyn Fn(&Path) -> String,
) -> Vec<String> {
    tree.iter()
        .filter(|(_, shipped)| **shipped)
        .flat_map(|(rel, _)| stated_sets_in(rel, &shipped_region(&read(&root.join(rel)))))
        .collect()
}

#[test]
fn no_shipped_code_states_a_served_set() {
    let root = workspace_root();
    let tree = module_tree(&root, &read_text);
    let found = stated_set_violations(&root, &tree, &read_text);
    assert!(
        found.is_empty(),
        "shipped code states a served set outright instead of deriving it from the handler \
         registry (`ServedFormats::derive`, `ServedFormatsByProtocol::derive`). A stated set is \
         a hand-kept list of the formats a protocol serves, which goes stale the day a handler \
         gains an alias:\n  {}",
        found.join("\n  ")
    );
}

/// The return type of the `fn` whose signature is `signature`, or `""` when
/// it returns `()`: the text after the parameter list's closing `)` and its
/// `->`, up to any `where`. Found by walking the parameter list rather than
/// splitting at the first `->`, which an `impl Fn(…) -> T` parameter owns.
fn return_type(signature: &str) -> &str {
    let bytes = signature.as_bytes();
    let Some(open) = signature.find('(') else {
        return "";
    };
    let mut depth = 0usize;
    let mut close = open;
    for (at, byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close = at;
                    break;
                }
            }
            _ => {}
        }
    }
    let rest = signature[close + 1..].trim_start();
    let Some(ret) = rest.strip_prefix("->") else {
        return "";
    };
    let ret = ret.trim();
    token_offsets(ret, "where")
        .first()
        .map_or(ret, |&at| ret[..at].trim_end())
}

/// Every function of `ty`'s inherent impls in `region` that hands back an
/// owned `ty` — a return type naming `Self` or `ty` other than as a plain
/// borrow — by name. Each is a way to build one.
fn constructors(region: &str, ty: &str) -> BTreeSet<String> {
    let impls = inherent_impls(region, ty);
    parse_fns(region)
        .into_iter()
        .filter(|item| {
            impls
                .iter()
                .any(|&(open, close)| item.span.0 > open && item.span.0 < close)
        })
        .filter(|item| {
            let ret = return_type(&item.signature);
            (has_token(ret, "Self") || has_token(ret, ty)) && !ret.starts_with('&')
        })
        .map(|item| item.name)
        .collect()
}

/// The offset of `struct <ty>` in `region`.
fn struct_at(region: &str, ty: &str) -> usize {
    token_offsets(region, ty)
        .into_iter()
        .find(|&at| region[..at].trim_end().ends_with("struct"))
        .unwrap_or_else(|| panic!("`struct {ty}` is not in {SERVED_SET_FILE}"))
}

/// The derive names on the item whose keyword is at `item_at`.
fn derives(raw: &str, blanked: &str, item_at: usize) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (from, to) in preceding_attr_spans(blanked, item_at) {
        let attr = &raw[from..to];
        let Some(list) = attr
            .strip_prefix("#[derive(")
            .and_then(|rest| rest.strip_suffix(")]"))
        else {
            continue;
        };
        names.extend(list.split(',').map(|name| name.trim().to_owned()));
    }
    names
}

/// Whether the field list of the struct whose name is at `name_at` — its
/// `{ … }` or `( … )` — declares a `pub` field.
fn has_public_field(region: &str, name_at: usize) -> bool {
    let bytes = region.as_bytes();
    let open = (name_at..bytes.len())
        .find(|&at| matches!(bytes[at], b'{' | b'('))
        .expect("a struct with a field list");
    let close = if bytes[open] == b'{' {
        block_end(bytes, open).expect("balanced struct body")
    } else {
        let mut depth = 0usize;
        (open..bytes.len())
            .find(|&at| {
                match bytes[at] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .expect("balanced tuple struct")
    };
    has_token(&region[open..close], "pub")
}

/// Whether `region` implements a trait for `ty`: a `for` token followed by
/// a path whose last segment is `ty`.
fn implements_a_trait_for(region: &str, ty: &str) -> bool {
    token_offsets(region, ty).into_iter().any(|at| {
        let mut before = region[..at].trim_end();
        while let Some(stripped) = before.strip_suffix("::") {
            let stripped = stripped.trim_end();
            let from = stripped
                .bytes()
                .rposition(|b| !is_ident_byte(b))
                .map_or(0, |i| i + 1);
            before = stripped[..from].trim_end();
        }
        before.ends_with("for")
            && before[..before.len() - 3]
                .bytes()
                .last()
                .is_none_or(|b| !is_ident_byte(b))
    })
}

/// The names [`STATED_SET_CONSTRUCTORS`] and the scan key on are the whole of
/// how a served set is built: each type's fields are private, so every
/// construction outside its defining module goes through a function of its
/// own; its inherent impls hand back an owned value from exactly `derive`
/// and the stated constructor; no trait is implemented for it there; and it
/// derives nothing that builds one. A third constructor — a `From`, a
/// `Default`, a `with_format(&self, …) -> Self` — would be a stated set the
/// scan never names, and fails here instead.
#[test]
fn the_stated_set_constructors_are_the_whole_construction_surface() {
    let root = workspace_root();
    let raw = read_text(&root.join(SERVED_SET_FILE));
    let blanked = blank_noncode(&raw);
    let region = shipped_region(&raw);
    let tree = module_tree(&root, &read_text);
    let below: Vec<&String> = tree
        .keys()
        .filter(|rel| rel.starts_with("crates/hort-domain/src/serving/"))
        .collect();
    assert!(
        below.is_empty(),
        "modules beneath `serving` can reach its private fields too, and this census does \
         not read them: {below:?}"
    );

    for (ty, stated) in STATED_SET_CONSTRUCTORS {
        let at = struct_at(&region, ty);
        assert!(
            !has_public_field(&region, at),
            "`{ty}` has a public field, so any code can build one without a constructor"
        );
        let struct_keyword = region[..at].trim_end().len() - "struct".len();
        let derived = derives(&raw, &blanked, struct_keyword);
        let allowed: BTreeSet<String> = NON_CONSTRUCTING_DERIVES.map(str::to_owned).into();
        assert!(
            derived.is_subset(&allowed),
            "`{ty}` derives {:?}, which builds one from something other than an existing set",
            &derived - &allowed
        );
        assert!(
            !derived.is_empty(),
            "the scan no longer reads `{ty}`'s derives"
        );
        assert!(
            !implements_a_trait_for(&region, ty),
            "a trait is implemented for `{ty}` in {SERVED_SET_FILE}; a trait function returning \
             one is a constructor this census does not name"
        );
        assert_eq!(
            constructors(&region, ty),
            BTreeSet::from(["derive".to_owned(), stated.to_owned()]),
            "`{ty}` can be built by a function other than its derivation and `{stated}`; the \
             stated-set scan keys on `{stated}` alone"
        );
    }
}

/// The scan reads the tree that is compiled: every source file is
/// classified, the test-code verdicts are the compile gates, the shipped
/// corpus holds the real derivation, and the matcher finds the real stated
/// sets — in test code, which is the only reason they are not violations.
#[test]
fn stated_sets_are_read_from_the_compiled_tree() {
    let root = workspace_root();
    let tree = module_tree(&root, &read_text);

    let mut on_disk = BTreeSet::new();
    for entry in fs::read_dir(root.join("crates"))
        .expect("read crates/")
        .flatten()
    {
        walk_rust(&entry.path().join("src"), &mut |path| {
            on_disk.insert(relative(&root, path));
        });
    }
    let unreached: Vec<_> = on_disk
        .iter()
        .filter(|rel| !tree.contains_key(*rel))
        .collect();
    assert!(
        unreached.is_empty(),
        "source files no crate's module tree reaches, which the scan would never read: \
         {unreached:?}"
    );

    for (rel, shipped) in [
        ("crates/hort-http-core/src/test_support.rs", false),
        (
            "crates/hort-http-core/src/test_support/protocol_gate.rs",
            false,
        ),
        ("crates/hort-app/src/use_cases/test_support.rs", false),
        ("crates/hort-http-maven/src/tests.rs", false),
        ("crates/hort-http-core/src/lib.rs", true),
        ("crates/hort-domain/src/serving.rs", true),
        ("crates/hort-server/src/composition.rs", true),
    ] {
        assert_eq!(tree.get(rel), Some(&shipped), "{rel} is misclassified");
    }
    let enablements = test_support_enabled_outside_dev_dependencies(&root);
    assert!(
        enablements.is_empty(),
        "the scan reads code under the `test-support` gate as test code, which it is only \
         while no shipped build enables the feature. {} enablement(s) outside \
         `[dev-dependencies]`:\n  {}",
        enablements.len(),
        enablements.join("\n  ")
    );

    let composition = shipped_region(&read_text(
        &root.join("crates/hort-server/src/composition.rs"),
    ));
    assert_eq!(
        associated_calls(&composition, "ServedFormatsByProtocol", "derive").len(),
        1,
        "the composition root no longer derives the served sets where the scan reads it"
    );

    // With only comments and literals blanked, the matcher sees the real
    // stated sets — the sanctioned one in the shared mock context, and the
    // serving crates' own fixtures — and each way code is compiled out keeps
    // at least one of them out of the shipped scan: the `test-support` gate,
    // an out-of-line `#[cfg(test)]` module, and an inline `#[cfg(test)]`
    // item in a shipped file.
    let mut stated: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in tree.keys() {
        let hits = stated_sets_in(rel, &blank_noncode(&read_text(&root.join(rel))));
        if !hits.is_empty() {
            stated.insert(rel.clone(), hits);
        }
    }
    let mock = stated
        .get("crates/hort-http-core/src/test_support.rs")
        .expect("the scan no longer finds `mock_served_formats`, the sanctioned stated set");
    for (ty, function) in STATED_SET_CONSTRUCTORS {
        assert!(
            mock.iter()
                .any(|hit| hit.ends_with(&format!(" {ty}::{function}"))),
            "the scan no longer finds `{ty}::{function}` in `mock_served_formats`: {mock:?}"
        );
    }
    for (rel, compiled_out_by) in [
        (
            "crates/hort-http-core/src/test_support.rs",
            "the test-support gate",
        ),
        (
            "crates/hort-http-maven/src/tests.rs",
            "an out-of-line #[cfg(test)] module",
        ),
        (
            "crates/hort-http-cargo/src/lib.rs",
            "an inline #[cfg(test)] item",
        ),
    ] {
        assert!(
            stated.contains_key(rel),
            "the scan no longer finds a stated set kept out of shipped code by {compiled_out_by} \
             in {rel}; found: {:?}",
            stated.keys().collect::<Vec<_>>()
        );
    }
    assert_eq!(
        tree.get("crates/hort-http-cargo/src/lib.rs"),
        Some(&true),
        "the inline-item case is only that while its file is shipped"
    );
}

/// The scan can fail on both halves of its premise: the production
/// derivation rewritten to a stated set is found, under any spelling of the
/// path, while the same call in a comment, a test item or a test-support
/// item is not; and the test-support module declared without its gate is
/// read as shipped code, so the sanctioned stated set in it becomes a
/// violation.
#[test]
fn the_stated_set_scan_fails_on_a_hand_kept_set() {
    let root = workspace_root();
    let rel = "crates/hort-server/src/composition.rs";
    let original = read_text(&root.join(rel));
    let derived = "ServedFormatsByProtocol::derive(";
    assert_eq!(original.matches(derived).count(), 1, "the derivation moved");
    for (stated, reported) in [
        (
            "ServedFormatsByProtocol::declared(",
            "ServedFormatsByProtocol::declared",
        ),
        (
            "hort_domain::serving::ServedFormatsByProtocol :: declared(",
            "ServedFormatsByProtocol::declared",
        ),
        // A qualified path, a type alias and a renaming import: none
        // names the type where the call is, and each is a stated set.
        (
            "<hort_domain::serving::ServedFormatsByProtocol>::declared(",
            "<…>::declared",
        ),
        ("PlantedSets::declared(", "PlantedSets::declared"),
        ("Sets::declared(", "Sets::declared"),
    ] {
        let mutated = format!(
            "{}\ntype PlantedSets = hort_domain::serving::ServedFormatsByProtocol;\n\
             use hort_domain::serving::ServedFormatsByProtocol as Sets;\n",
            original.replacen(derived, stated, 1)
        );
        let found = stated_sets_in(rel, &shipped_region(&mutated));
        assert_eq!(found.len(), 1, "{stated}: {found:?}");
        assert!(found[0].ends_with(&format!(" {reported}")), "{found:?}");
    }

    // Inside the defining impl, `Self::declared` is a stated set too.
    let serving = read_text(&root.join(SERVED_SET_FILE));
    let derive_body = "keys: registry_keys_speaking(registry, protocol),";
    assert_eq!(
        serving.matches(derive_body).count(),
        1,
        "the derivation moved"
    );
    let self_stated = serving.replacen(
        derive_body,
        "keys: Self::declared(protocol.clone(), []).keys,",
        1,
    );
    let found = stated_sets_in(SERVED_SET_FILE, &shipped_region(&self_stated));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].ends_with(" Self::declared"), "{found:?}");

    let benign = format!(
        "{original}\n// production never calls `ServedFormats::declared(..)`\n\
         #[cfg(test)]\nmod probe {{ fn f() {{ ServedFormats::declared(p, []); }} }}\n\
         #[cfg(any(test, feature = \"test-support\"))]\n\
         pub fn harness() {{ ServedFormatsByProtocol::declared([]); }}\n"
    );
    assert!(
        stated_sets_in(rel, &shipped_region(&benign)).is_empty(),
        "a comment, a test item or a test-support item reads as shipped code"
    );

    let lib = root.join("crates/hort-http-core/src/lib.rs");
    let lib_text = read_text(&lib);
    let gated = "#[cfg(any(test, feature = \"test-support\"))]\npub mod test_support;";
    assert_eq!(
        lib_text.matches(gated).count(),
        1,
        "the test-support module's declaration moved"
    );
    let ungated = lib_text.replacen(gated, "pub mod test_support;", 1);
    let read = |path: &Path| {
        if path == lib {
            ungated.clone()
        } else {
            read_text(path)
        }
    };
    let tree = module_tree(&root, &read);
    assert_eq!(
        tree.get("crates/hort-http-core/src/test_support/protocol_gate.rs"),
        Some(&true),
        "an ungated module's children are shipped code too"
    );
    let found = stated_set_violations(&root, &tree, &read);
    assert!(
        !found.is_empty()
            && found
                .iter()
                .all(|hit| hit.starts_with("crates/hort-http-core/src/test_support.rs:")),
        "the ungated test-support module's stated set is not read as shipped: {found:?}"
    );
}

/// The `test-support` premise fails on each way a shipped build can enable
/// the feature, and on none of the ways the workspace enables it for tests:
/// read from a workspace planted on disk, so the root manifest is shown to
/// be read rather than assumed to be.
#[test]
fn the_feature_premise_fails_on_every_enablement_a_shipped_build_sees() {
    let planted = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("feature_premise_workspace");
    let member = planted.join("crates/member");
    fs::create_dir_all(&member).expect("plant a member");
    let write = |path: &Path, text: &str| fs::write(path, text).expect("plant a manifest");

    // How this workspace enables it for tests, which must stay silent: a
    // dev-dependency, and the feature's own forwards on one line or many.
    write(
        &planted.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
         hort-app = { path = \"crates/hort-app\" }\n",
    );
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\n\n[features]\n\
         test-support = [\n  \"hort-app/test-support\",  # forwards its own\n  \
         \"dep:metrics-util\",\n]\n\n[dependencies]\nhort-app = { workspace = true }\n\n\
         [dev-dependencies]\nhort-app = { path = \"../hort-app\", features = [\"test-support\"] }\n\
         hort-http-core = { path = \"../hort-http-core\", features = [\n  \"test-support\",\n] }\n",
    );
    assert_eq!(
        test_support_enabled_outside_dev_dependencies(&planted),
        Vec::<String>::new()
    );

    // The root's workspace dependency entry, which every inheriting member
    // takes from whichever table it inherits it.
    write(
        &planted.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
         hort-app = { path = \"crates/hort-app\", features = [\"test-support\"] }\n",
    );
    assert_eq!(
        test_support_enabled_outside_dev_dependencies(&planted),
        ["Cargo.toml: hort-app = { path = \"crates/hort-app\", features = [\"test-support\"] }"]
    );

    // A forward from a feature a shipped build turns on, in both spellings.
    for forward in [
        "\"hort-http-core/test-support\"",
        "\"hort-http-core?/test-support\"",
    ] {
        let manifest =
            format!("[package]\nname = \"member\"\n\n[features]\ndefault = [{forward}]\n");
        assert_eq!(
            test_support_enablements("crates/member/Cargo.toml", &manifest),
            [format!("crates/member/Cargo.toml: default = [{forward}]")],
        );
    }
    fs::remove_dir_all(&planted).expect("remove the planted workspace");
}

/// The census fails on a third constructor in each shape it reads: a
/// function returning an owned set, a trait implemented for the type, a
/// constructing derive and a public field.
#[test]
fn the_construction_census_fails_on_a_third_constructor() {
    let root = workspace_root();
    let raw = read_text(&root.join(SERVED_SET_FILE));
    let ty = "ServedFormats";
    let region = shipped_region(&raw);
    assert_eq!(
        constructors(&region, ty),
        BTreeSet::from(["declared".to_owned(), "derive".to_owned()])
    );
    assert!(!implements_a_trait_for(&region, ty));

    let speaks = "    /// The protocol this set is for.\n";
    assert_eq!(raw.matches(speaks).count(), 1, "the planting site moved");
    let widened = raw.replacen(
        speaks,
        "    pub fn widened(&self, f: RepositoryFormat) -> Option<Self> { None }\n\
         pub fn borrowed(&self) -> &ServedFormats { self }\n",
        1,
    );
    assert_eq!(
        constructors(&shipped_region(&widened), ty),
        BTreeSet::from([
            "declared".to_owned(),
            "derive".to_owned(),
            "widened".to_owned()
        ]),
        "an owned return is a constructor and a borrowed one is not"
    );

    let from = format!(
        "{raw}\nimpl From<HashSet<String>> for crate::serving::ServedFormats {{\n    \
         fn from(_: HashSet<String>) -> Self {{ todo!() }}\n}}\n"
    );
    assert!(implements_a_trait_for(&shipped_region(&from), ty));

    let blanked = blank_noncode(&raw);
    let at = struct_at(&region, ty);
    let keyword = region[..at].trim_end().len() - "struct".len();
    assert_eq!(
        derives(&raw, &blanked, keyword),
        NON_CONSTRUCTING_DERIVES.map(str::to_owned).into()
    );
    let derive = "#[derive(Debug, Clone, PartialEq, Eq)]\npub struct ServedFormats {";
    assert_eq!(raw.matches(derive).count(), 1, "the derive moved");
    let defaulted = raw.replacen(
        derive,
        "#[derive(Debug, Clone, PartialEq, Eq, Default)]\npub struct ServedFormats {",
        1,
    );
    let defaulted_at = struct_at(&shipped_region(&defaulted), ty);
    let keyword = defaulted[..defaulted_at].trim_end().len() - "struct".len();
    assert!(derives(&defaulted, &blank_noncode(&defaulted), keyword).contains("Default"));

    assert!(!has_public_field(&region, at));
    let opened = raw.replacen(
        "    keys: HashSet<String>,",
        "    pub keys: HashSet<String>,",
        1,
    );
    let opened_region = shipped_region(&opened);
    assert!(has_public_field(
        &opened_region,
        struct_at(&opened_region, ty)
    ));
}
