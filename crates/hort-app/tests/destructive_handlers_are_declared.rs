//! Structural guard: **a task handler that destroys has said so.**
//!
//! ADR 0067 makes destructive authority a permission and splits it by what
//! is destroyed: `destroy_content` for artifact content, `destroy_record` for
//! the audit record itself. Which kinds need which is declared in
//! `hort_domain::events` — `DESTRUCTIVE_TASK_KINDS` and its two groups
//! `DESTROY_CONTENT_TASK_KINDS` / `DESTROY_RECORD_TASK_KINDS` — and not by the
//! handler, because a handler declaring its own destructiveness is
//! caller-controlled exemption. The authority chain fails closed on
//! everything it can observe: a kind in the set with no authority arm is a
//! refusal. What it cannot observe is a handler whose *behaviour* destroys
//! and whose kind was never entered. That is a fact about code, so this
//! guard reads the code.
//!
//! ## The property
//!
//! For every production `impl TaskHandler for H`, with `K = H::kind()`:
//!
//! - if a production path from `H::run` reaches a **trace** of one object,
//!   `K` is in `DESTRUCTIVE_TASK_KINDS` and in exactly one `DESTROY_*` group —
//!   the group of *that* object;
//! - if it reaches no trace, `K` is in neither the set nor either group;
//! - and every kind in the set belongs to a handler the walk read.
//!
//! **Both directions.** A stale entry tells an operator a kind needs an
//! authority it does not, and costs them a grant they should not have to
//! make; it is as red as a missing one. **No allow-list**: a handler that
//! reaches a trace and should not be destructive is a review conversation
//! about the trace, not an exemption entry.
//!
//! ## The traces — anchored on the object, not the verb
//!
//! A census of `fn delete*` / `fn purge*` over-matches (deleting a gitops
//! repository row is configuration management, not destruction in ADR 0067's
//! sense) and the destroying call is never in the handler anyway. So the
//! anchors are ADR 0067's two objects and what destroying each one leaves:
//!
//! - **record** — a call of `EventStore::delete_stream` or
//!   `EventStore::archive_stream` ([`RECORD_TRACE_METHODS`]), by method or by
//!   path, on any receiver.
//! - **content** — the *construction* of a `DomainEvent::ArtifactPurged`,
//!   `DomainEvent::ArtifactExpired` or `DomainEvent::ArtifactDeleted` (either
//!   the variant or its payload struct literal) in expression position
//!   ([`CONTENT_TRACE_EVENTS`]). The same
//!   token in a `match` arm, an `if let`, a `let … else` or a `matches!` is a
//!   *read* of the event and is not a trace. `ArtifactPurged` is what ADR 0067
//!   names removal as leaving behind. `ArtifactExpired` is there because
//!   `retention-evaluate` destroys nothing else: it is in the content group,
//!   per that group's own declaration, because its execute mode appends the
//!   expiry the purge then acts on — and ADR 0067's scoped-grant amendment
//!   describes that authority as the power to "expire artifact rows". An
//!   anchor on `ArtifactPurged` alone would report it as a stale entry.
//!
//!   `ArtifactDeleted` is the same kind of work item as `ArtifactExpired`, and
//!   the code says so where it is emitted: the event "is itself the
//!   byte-release work item — `PurgeUseCase::process_expired` consumes it
//!   exactly as it consumes an `ArtifactExpired`"
//!   (`ArtifactUseCase::delete`). So a handler that appends it hands the
//!   purge the same authorisation to delete bytes, and the authority that
//!   covers one covers the other. **No handler reaches it today** — it is
//!   constructed by `Artifact::delete` in the domain and reached only from the
//!   Postgres adapter and the admin HTTP route, whose authority is the request
//!   principal's and not a task kind's. The anchor is a trip-wire for the
//!   first handler that deletes artifacts the in-domain way, and it is not
//!   vacuous: the construction site is in the walked corpus, so
//!   [`every_trace_spelling_is_found_in_the_corpus`] holds it to a real
//!   spelling.
//!
//!   `ArtifactRepository::delete` — the *port* route to the same event, whose
//!   Postgres implementation appends it — stays out, and the reason is the one
//!   this guard is built on. Anchoring on the method name would match every
//!   `.delete(` in the corpus: nine distinct receivers over 36 sites, among
//!   them `self.repos.delete(`, which is gitops configuration management and
//!   exactly what ADR 0067 does *not* call destruction. Closing that route
//!   needs the receiver typed at the trace site, which is a different piece of
//!   work from naming an event.
//!
//! The byte deletion (`StoragePort::delete`) is deliberately not a trace: the
//! emission is the decision's record, and the same call is how an ingest
//! rolls back bytes it has just written and nothing references — reached
//! today from `prefetch` and `oci-index-child-ingest`, neither of which
//! destroys artifact content.
//!
//! ## The walk, hop by hop
//!
//! The corpus is the production module tree of `hort-app` and the two
//! workspace crates it depends on, `hort-domain` and `hort-config` — the
//! code a handler can run in-process (ADR 0008: anything else is behind a
//! port). It is read through `format_census`'s module walk and lexer, so a
//! test-only module or item is absent by how it is compiled. Each handler's
//! `run` is the entry, and the walk is a breadth-first search over call
//! edges resolved as follows:
//!
//! 1. `self.m(…)` / `Self::m(…)` — the methods named `m` on the enclosing
//!    impl's self type, inherent or trait, plus the default bodies of the
//!    traits it implements; inside a trait's default method, every
//!    implementation of that trait.
//! 2. `self.field.m(…)` — the field's declared type, with [`WRAPPERS`] and
//!    references stripped and type aliases expanded: a concrete type resolves
//!    to its methods as in (1); `dyn Trait` resolves to the default bodies of
//!    the trait and its supertraits and **every implementation of them in the
//!    corpus**.
//! 3. `x.m(…)` for a parameter or a `let` / `if let Some(x)` binding whose
//!    type the walk can read — a declared type, or a right-hand side that is
//!    itself a chain of the shapes in (1)–(3), including `Arc::clone(&…)`
//!    and a corpus method's declared return type.
//! 4. `Type::m(…)` / `Trait::m(…)` / `module::f(…)` / `f(…)`, and the same
//!    paths passed as values (`.map(Self::to_row)`) — by type, by trait, or
//!    by name among free functions. A struct literal heading a chain is its
//!    type: `CompositeScan { … }.run()` is `CompositeScan::run`.
//! 5. **Any other receiver** — a closure or `for` binding, a value out of a
//!    collection, a chain through a call the walk cannot type — resolves *by
//!    name* to every corpus method called `m`. This over-approximates: it can
//!    report a path that does not exist, and it cannot hide one that is
//!    spelled as a call.
//!
//! A call that resolves to no corpus function — a method on a std or
//! third-party type, a port method implemented only in an adapter — is a
//! leaf. A trace is found wherever its spelling sits in a reached function
//! body, closures and `async` blocks included.
//!
//! ## What this cannot see
//!
//! - **A call a macro generates.** A `macro_rules!` body or a derive that
//!   expands to `self.events.delete_stream(…)` is not in the token stream.
//!   A call written as a macro *argument* (`tokio::join!(self.a.run(), …)`)
//!   is an ordinary token and is followed.
//! - **A trait object whose implementation is not in the corpus.** A call
//!   on `Arc<dyn Port>` reaches every implementation in `hort-domain` /
//!   `hort-app` / `hort-config` and nothing in an adapter crate. So a port
//!   method whose *adapter* destroys is a leaf: `PurgeGcPort::
//!   purge_artifact_refs` deleting `content_references` edges, or
//!   `ArtifactRepository::delete`, whose Postgres implementation appends
//!   `ArtifactDeleted` itself. The same holds for a function pointer or
//!   `Box<dyn Fn>` handed in at construction: `(self.f)(x)` has no name to
//!   follow.
//! - **A destroy reached through a differently-named helper outside the
//!   corpus.** A helper in the corpus is followed whatever its name. A
//!   helper on the far side of a port is not: the Postgres adapter's
//!   `seal_and_remove` deletes a stream and is reached today only through
//!   `delete_stream`, but a port method that called it under another name
//!   would be invisible — as would any further trace spelling (an
//!   `EventStore::truncate_stream`, a content-destroying event other than the
//!   three above) until [`RECORD_TRACE_METHODS`] / [`CONTENT_TRACE_EVENTS`]
//!   name it.
//! - **An effect an adapter executes without a named port method.** Raw SQL
//!   in an adapter, an S3 lifecycle rule, a Kubernetes secret overwrite: none
//!   of these passes a trace, and the handlers that do them
//!   (`*-retention-sweep`, `replay-seen-prune`, `scanner-registry-prune`,
//!   `service-account-rotation`) are not destructive in ADR 0067's sense,
//!   which is about artifact content and the audit record only.
//! - **A receiver the walk types wrongly.** Rules (2)–(3) trust declared
//!   types, and a name bound twice with different types, or once by a
//!   closure parameter or a `for` pattern, falls to rule (5). A name rebound
//!   by a `match` arm is not seen as rebound: `x.m()` inside the arm is
//!   resolved with the type of the earlier `let x`. A generic parameter is
//!   recognised by its shape — one or two characters, uppercase first (`T`,
//!   `S`, `E2`) — and falls to rule (5); a longer one (`Ctx`, `Store`) reads
//!   as a named type with no corpus methods, so a call on it is a leaf. That
//!   is sound only while no such parameter is bounded by a corpus trait.
//!   Rule (5) covers every receiver the walk could not type at all.
//!
//! Two things are out of scope by design rather than blind spots. The
//! verdict is per **kind**, like the set it checks: a `retention-evaluate`
//! dry run reaches the same code as an execution, and the per-invocation
//! refinement is `task_invocation_destructive_authority`'s. And a handler
//! that enqueues a row of another kind does not run that kind's code: the
//! row is re-authorized under its own kind before its handler is invoked
//! (`DestructiveTaskReauthorizer`).
//!
//! ## Counter-assertions
//!
//! Without them the scan passes by finding nothing:
//!
//! - [`the_known_destructive_handlers_are_found`] names the three handlers by
//!   type and the object each must reach, so a renamed handler, hop or trace
//!   cannot leave every handler reading as harmless;
//! - [`the_handler_census_is_complete`] counts `TaskHandler for` in the
//!   corpus independently of the impl parse, and
//!   [`every_production_task_handler_is_in_the_walked_corpus`] looks for one
//!   in every other crate;
//! - [`the_traces_are_still_declared`] pins both `EventStore` methods and both
//!   `DomainEvent` variants at their declarations, and
//!   [`every_trace_spelling_is_found_in_the_corpus`] proves the classifier
//!   still sees each one at a production site;
//! - [`the_authority_sets_are_read_as_compiled`] pins the source this guard
//!   parses to the constants the system enforces;
//! - three mutation checks edit real on-disk source in memory — a kind's
//!   entry stripped from the sets, a hop stripped from a destructive path,
//!   an emission added to `noop` — and watch the verdict go red each time;
//!   [`the_verdict_reports_every_kind_of_disagreement`],
//!   [`the_classifier_tells_construction_from_pattern`] and
//!   [`the_impl_header_reads_the_trait_and_the_self_type`] pin the verdict's
//!   arms, the classifier's shapes and the impl-header parse on fixtures,
//!   including shapes today's corpus does not contain.
//!
//! DB-free; the whole binary, three re-walks included, runs in under a
//! second, so `cargo test --workspace` runs it with no database — same
//! family as `jobs_row_has_one_owner` and `capped_stream_writes`.

#![allow(clippy::expect_used)]

// Each guard binary uses the subset of the census module its own walk
// needs; the rest is the census's, not dead.
#[allow(dead_code)]
mod format_census;
mod rust_scan;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::sync::OnceLock;

use format_census::{
    assert_no_production_path_attribute, ident_end, ident_ending_at, lex, literal_value, next_sig,
    prev_sig, production_sources, relative, SourceFile,
};
use hort_domain::events::{
    DESTROY_CONTENT_TASK_KINDS, DESTROY_RECORD_TASK_KINDS, DESTRUCTIVE_TASK_KINDS, EVENT_TASK_KINDS,
};
use rust_scan::{
    block_end, is_ident_byte, item_delimiter, line_of, match_back, parse_fns, skip_ws, walk_rust,
    workspace_root,
};

// ---------------------------------------------------------------------------
// The anchors
// ---------------------------------------------------------------------------

/// The two objects ADR 0067 splits destructive authority by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Object {
    /// Artifact content — authority `destroy_content`.
    Content,
    /// The audit record — authority `destroy_record`.
    Record,
}

/// The `EventStore` methods that remove an audit stream.
const RECORD_TRACE_METHODS: [&str; 2] = ["delete_stream", "archive_stream"];

/// The `DomainEvent` variants whose emission is the destruction of
/// artifact content (see the module docs for why each).
const CONTENT_TRACE_EVENTS: [&str; 3] = ["ArtifactPurged", "ArtifactExpired", "ArtifactDeleted"];

/// The enum the content traces are variants of.
const EVENT_ENUM: &str = "DomainEvent";

/// The port that declares the record traces.
const EVENT_STORE_TRAIT: &str = "EventStore";
const EVENT_STORE_PORT: &str = "crates/hort-domain/src/ports/event_store.rs";

/// Where the content-trace variants are declared.
const DOMAIN_EVENT_FILE: &str = "crates/hort-domain/src/events/domain_event.rs";

/// Where the authority sets are declared.
const AUTHORITY_FILE: &str = "crates/hort-domain/src/events/authorization_events.rs";
const DESTRUCTIVE_SET: &str = "DESTRUCTIVE_TASK_KINDS";
const CONTENT_GROUP: &str = "DESTROY_CONTENT_TASK_KINDS";
const RECORD_GROUP: &str = "DESTROY_RECORD_TASK_KINDS";

/// The handler port, its entry point, and the method naming the kind.
const HANDLER_TRAIT: &str = "TaskHandler";
const ENTRY_METHOD: &str = "run";
const KIND_METHOD: &str = "kind";

/// The three handlers destructive today, by type, with the object each
/// destroys. Named so that a rename — of a handler, a hop or a trace —
/// cannot leave the walk green by finding nothing.
const KNOWN_DESTRUCTIVE: [(&str, Object); 3] = [
    ("RetentionEvaluateHandler", Object::Content),
    ("RetentionPurgeHandler", Object::Content),
    ("EventStoreArchiveHandler", Object::Record),
];

/// Smart pointers, cells and `Option`: a method call through one of these
/// lands on the type inside.
const WRAPPERS: [&str; 9] = [
    "Arc", "Rc", "Box", "Option", "Mutex", "RwLock", "Pin", "RefCell", "Cell",
];

/// Wrappers a return type is unwrapped through to name the value a caller
/// goes on to call methods on (`foo()?.bar()`, `foo().await.bar()`).
const RESULT_WRAPPERS: [&str; 4] = ["Result", "AppResult", "DomainResult", "BoxFuture"];

/// Methods that hand back the receiver, or a view of it, for the purpose of
/// calling something on the value inside.
const TRANSPARENT_METHODS: [&str; 13] = [
    "clone",
    "as_ref",
    "as_deref",
    "as_mut",
    "borrow",
    "borrow_mut",
    "deref",
    "unwrap",
    "expect",
    "lock",
    "read",
    "write",
    "to_owned",
];

// ---------------------------------------------------------------------------
// The corpus: functions, owners, fields
// ---------------------------------------------------------------------------

/// Where a function is declared.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owner {
    Free,
    Impl {
        self_ty: String,
        trait_: Option<String>,
    },
    Trait(String),
}

/// One function with a body.
struct FnDef {
    file: usize,
    name: String,
    owner: Owner,
    /// Offset of the body's `{` and one past its `}` in the file's `code`.
    body: usize,
    end: usize,
    line: usize,
    params: Vec<(String, String)>,
    ret: String,
    has_self: bool,
}

impl FnDef {
    fn label(&self) -> String {
        match &self.owner {
            Owner::Free => self.name.clone(),
            Owner::Impl { self_ty, .. } => format!("{self_ty}::{}", self.name),
            Owner::Trait(t) => format!("{t}::{}", self.name),
        }
    }
}

/// The resolved type of a receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ty {
    /// A named type: a corpus struct or enum, or a type from another crate
    /// (which then has no corpus methods unless a corpus trait is
    /// implemented for it).
    Named(String),
    /// `dyn Trait` / `impl Trait` over a corpus trait.
    Trait(String),
    /// The walk cannot say — rule (5), by name.
    Unknown,
}

/// How a call edge was resolved — reported on failure so a path built on
/// rule (5) reads as what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    Typed,
    ByName,
}

struct Edge {
    to: usize,
    /// Offset of the call in the caller's file.
    at: usize,
    how: How,
}

/// One call on a path: `(caller, offset of the call in its file, how it
/// was resolved)`.
type Hop = (usize, usize, How);

/// A trace a walk reached, with the shortest path to the function holding
/// it.
struct Reached {
    trace: Trace,
    path: Vec<Hop>,
    holder: usize,
}

/// One trace site inside a function body.
#[derive(Clone, Debug)]
struct Trace {
    object: Object,
    spelling: String,
    at: usize,
}

struct Corpus {
    files: Vec<SourceFile>,
    fns: Vec<FnDef>,
    by_name: HashMap<String, Vec<usize>>,
    /// `(self type, method)` → inherent and trait-impl methods.
    methods: HashMap<(String, String), Vec<usize>>,
    /// `(trait, method)` → the trait's default body and every corpus impl.
    trait_methods: HashMap<(String, String), Vec<usize>>,
    /// self type → corpus traits it implements.
    impls_of: HashMap<String, BTreeSet<String>>,
    /// struct → field → declared type.
    fields: HashMap<String, HashMap<String, String>>,
    /// type alias → right-hand side.
    aliases: HashMap<String, String>,
    /// trait → the traits named in its supertrait bound.
    supertraits: HashMap<String, Vec<String>>,
    traits: BTreeSet<String>,
    edges: Vec<Vec<Edge>>,
    traces: Vec<Vec<Trace>>,
}

impl Corpus {
    fn build(files: Vec<SourceFile>) -> Self {
        let mut corpus = Corpus {
            files,
            fns: Vec::new(),
            by_name: HashMap::new(),
            methods: HashMap::new(),
            trait_methods: HashMap::new(),
            impls_of: HashMap::new(),
            fields: HashMap::new(),
            aliases: HashMap::new(),
            supertraits: HashMap::new(),
            traits: BTreeSet::new(),
            edges: Vec::new(),
            traces: Vec::new(),
        };
        for file in 0..corpus.files.len() {
            corpus.index_file(file);
        }
        for (id, f) in corpus.fns.iter().enumerate() {
            corpus.by_name.entry(f.name.clone()).or_default().push(id);
            match &f.owner {
                Owner::Free => {}
                Owner::Impl { self_ty, trait_ } => {
                    corpus
                        .methods
                        .entry((self_ty.clone(), f.name.clone()))
                        .or_default()
                        .push(id);
                    if let Some(t) = trait_ {
                        corpus
                            .trait_methods
                            .entry((t.clone(), f.name.clone()))
                            .or_default()
                            .push(id);
                    }
                }
                Owner::Trait(t) => corpus
                    .trait_methods
                    .entry((t.clone(), f.name.clone()))
                    .or_default()
                    .push(id),
            }
        }
        let mut edges = Vec::with_capacity(corpus.fns.len());
        let mut traces = Vec::with_capacity(corpus.fns.len());
        for id in 0..corpus.fns.len() {
            edges.push(corpus.calls_of(id));
            traces.push(corpus.traces_of(id));
        }
        corpus.edges = edges;
        corpus.traces = traces;
        corpus
    }

    fn code(&self, id: usize) -> &str {
        &self.files[self.fns[id].file].code
    }

    fn rel(&self, id: usize) -> &str {
        &self.files[self.fns[id].file].rel
    }

    fn index_file(&mut self, file: usize) {
        let src = &self.files[file];
        let code = src.code.as_str();
        let bytes = code.as_bytes();

        // Containers a function can sit in: impls (with their trait), traits,
        // and other functions' bodies (a nested `fn` is a local free fn).
        let mut impls: Vec<(usize, usize, Option<String>, String)> = Vec::new();
        for region in &src.index.impls {
            if let Some((trait_, self_ty)) = impl_header(code, region.start) {
                impls.push((region.start, region.end, trait_, self_ty));
            }
        }
        for (_, _, trait_, self_ty) in &impls {
            if let Some(t) = trait_ {
                self.impls_of
                    .entry(self_ty.clone())
                    .or_default()
                    .insert(t.clone());
            }
        }
        for region in &src.index.traits {
            self.traits.insert(region.name.clone());
            // `trait Sub: Super + Send {` — a call on `dyn Sub` may land on
            // a method `Super` declares.
            let header_end = code[region.start..region.end]
                .find('{')
                .map_or(region.end, |o| region.start + o);
            let header = &code[region.start..header_end];
            let header = find_word(header, "where").map_or(header, |w| &header[..w]);
            if let Some(colon) = header.find(':') {
                let supers: Vec<String> = header[colon + 1..]
                    .split('+')
                    .map(base_name)
                    .filter(|n| !n.is_empty())
                    .collect();
                self.supertraits.insert(region.name.clone(), supers);
            }
        }

        let items = parse_fns(code);
        let bodies: Vec<(usize, usize)> = items
            .iter()
            .filter(|f| !f.body.is_empty())
            .map(|f| (f.span.1 - f.body.len(), f.span.1))
            .collect();
        for item in &items {
            if item.body.is_empty() {
                continue;
            }
            let at = item.span.0;
            let body = item.span.1 - item.body.len();
            // The innermost container wins.
            let mut owner = Owner::Free;
            let mut best = 0usize;
            let mut found = false;
            for (start, end, trait_, self_ty) in &impls {
                if *start <= at && at < *end && (!found || *start > best) {
                    best = *start;
                    found = true;
                    owner = Owner::Impl {
                        self_ty: self_ty.clone(),
                        trait_: trait_.clone(),
                    };
                }
            }
            for region in &src.index.traits {
                if region.start <= at && at < region.end && (!found || region.start > best) {
                    best = region.start;
                    found = true;
                    owner = Owner::Trait(region.name.clone());
                }
            }
            for (start, end) in &bodies {
                if *start < at && at < *end && (!found || *start > best) {
                    best = *start;
                    found = true;
                    owner = Owner::Free;
                }
            }
            let (params, ret, has_self) = parse_signature(&item.signature);
            self.fns.push(FnDef {
                file,
                name: item.name.clone(),
                owner,
                body,
                end: item.span.1,
                line: item.line,
                params,
                ret,
                has_self,
            });
        }

        // Struct fields.
        for &at in src.offsets("struct") {
            let name_at = skip_ws(bytes, at + "struct".len());
            let name_end = ident_end(bytes, name_at);
            if name_end == name_at {
                continue;
            }
            let Some((open, b'{')) = item_delimiter(bytes, name_end) else {
                continue;
            };
            let Some(close) = block_end(bytes, open) else {
                continue;
            };
            let entry = self
                .fields
                .entry(code[name_at..name_end].to_owned())
                .or_default();
            for field in split_top(&code[open + 1..close]) {
                if let Some((name, ty)) = named_entry(&field) {
                    entry.insert(name, ty);
                }
            }
        }

        // Type aliases — module-level only: an associated `type Error = …;`
        // inside an impl binds a name for that impl alone.
        for &at in src.offsets("type") {
            if src
                .index
                .impls
                .iter()
                .chain(&src.index.traits)
                .any(|r| r.start <= at && at < r.end)
            {
                continue;
            }
            let name_at = skip_ws(bytes, at + "type".len());
            let name_end = ident_end(bytes, name_at);
            if name_end == name_at {
                continue;
            }
            let rest = &code[name_end..];
            let Some(semi) = rest.find(';') else {
                continue;
            };
            let decl = &rest[..semi];
            // `type Output = …;` inside a trait impl is an associated type,
            // not an alias; an associated type in a trait has no `=`.
            if let Some(eq) = top_level_eq(decl) {
                self.aliases.insert(
                    code[name_at..name_end].to_owned(),
                    decl[eq + 1..].trim().to_owned(),
                );
            }
        }
    }

    // -- types --------------------------------------------------------------

    fn normalize(&self, ty: &str, self_ty: &Owner, depth: usize) -> Ty {
        if depth > 8 {
            return Ty::Unknown;
        }
        let stripped = strip_refs(ty);
        let is_dyn = stripped.starts_with("dyn ") || stripped.starts_with("impl ");
        let name = base_name(ty);
        if name.is_empty() {
            return Ty::Unknown;
        }
        if name == "Self" {
            return match self_ty {
                Owner::Impl { self_ty, .. } => Ty::Named(self_ty.clone()),
                Owner::Trait(t) => Ty::Trait(t.clone()),
                Owner::Free => Ty::Unknown,
            };
        }
        if WRAPPERS.contains(&name.as_str()) {
            return match generic_args(stripped).first() {
                Some(inner) => self.normalize(inner, self_ty, depth + 1),
                None => Ty::Unknown,
            };
        }
        if RESULT_WRAPPERS.contains(&name.as_str()) {
            let args = generic_args(stripped);
            // `BoxFuture<'a, T>` carries its output last; the results carry
            // theirs first.
            let pick = if name == "BoxFuture" {
                args.last()
            } else {
                args.first()
            };
            return match pick {
                Some(inner) => self.normalize(inner, self_ty, depth + 1),
                None => Ty::Unknown,
            };
        }
        if let Some(rhs) = self.aliases.get(&name) {
            return self.normalize(rhs, self_ty, depth + 1);
        }
        if self.traits.contains(&name) && (is_dyn || !self.fields.contains_key(&name)) {
            return Ty::Trait(name);
        }
        // A generic parameter (`T`, `S`, `E2`) or an inferred `_` names no
        // type the walk can follow; anything else — a corpus type, a
        // primitive, a type from another crate — is named, and has whatever
        // corpus methods it has.
        if name == "_" || (name.len() <= 2 && name.starts_with(|c: char| c.is_ascii_uppercase())) {
            return Ty::Unknown;
        }
        Ty::Named(name)
    }

    /// The methods named `m` a value of type `ty` dispatches to, or `None`
    /// when the type is unknown.
    fn methods_for(&self, ty: &Ty, m: &str) -> Option<Vec<usize>> {
        match ty {
            Ty::Unknown => None,
            Ty::Named(t) => {
                let mut out: Vec<usize> = self
                    .methods
                    .get(&(t.clone(), m.to_owned()))
                    .cloned()
                    .unwrap_or_default();
                for tr in self.impls_of.get(t).into_iter().flatten() {
                    for sup in self.with_supertraits(tr) {
                        out.extend(
                            self.trait_methods
                                .get(&(sup.clone(), m.to_owned()))
                                .into_iter()
                                .flatten()
                                .copied()
                                .filter(|id| self.fns[*id].owner == Owner::Trait(sup.clone())),
                        );
                    }
                }
                Some(out)
            }
            Ty::Trait(t) => Some(
                self.with_supertraits(t)
                    .iter()
                    .flat_map(|tr| {
                        self.trait_methods
                            .get(&(tr.clone(), m.to_owned()))
                            .into_iter()
                            .flatten()
                            .copied()
                    })
                    .collect(),
            ),
        }
    }

    /// `tr` and every trait in its supertrait closure.
    fn with_supertraits(&self, tr: &str) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![tr.to_owned()];
        while let Some(next) = pending.pop() {
            if seen.insert(next.clone()) {
                pending.extend(self.supertraits.get(&next).into_iter().flatten().cloned());
            }
        }
        seen
    }

    /// The declared return type of `ids`, when they agree.
    fn return_type(&self, ids: &[usize]) -> Ty {
        let mut out: Option<Ty> = None;
        for id in ids {
            let f = &self.fns[*id];
            let ty = self.normalize(&f.ret, &f.owner, 0);
            match &out {
                None => out = Some(ty),
                Some(prev) if *prev == ty => {}
                Some(_) => return Ty::Unknown,
            }
        }
        out.unwrap_or(Ty::Unknown)
    }

    // -- the receiver chain ---------------------------------------------------

    /// Type of the receiver chain ending just before `end` (the `.` of the
    /// call being resolved), within function `id`.
    fn chain_type(&self, id: usize, locals: &Locals, end: usize) -> Ty {
        let code = self.code(id).as_bytes();
        let segs = chain_back(code, end);
        self.type_segs(id, locals, &segs)
    }

    fn type_segs(&self, id: usize, locals: &Locals, segs: &[Seg]) -> Ty {
        let f = &self.fns[id];
        let code = self.code(id);
        let Some(head) = segs.first() else {
            return Ty::Unknown;
        };
        let mut ty = match head {
            Seg::Ident(x) if x == "self" => match &f.owner {
                Owner::Impl { self_ty, .. } => Ty::Named(self_ty.clone()),
                Owner::Trait(t) => Ty::Trait(t.clone()),
                Owner::Free => Ty::Unknown,
            },
            Seg::Ident(x) => locals.get(x),
            Seg::Call { name } => {
                let ids: Vec<usize> = self
                    .by_name
                    .get(name)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|i| self.fns[*i].owner == Owner::Free)
                    .collect();
                if ids.is_empty() {
                    Ty::Unknown
                } else {
                    self.return_type(&ids)
                }
            }
            Seg::PathCall { qual, name, args } => {
                if WRAPPERS.contains(&qual.as_str())
                    && matches!(name.as_str(), "clone" | "new" | "from" | "pin")
                {
                    // `Arc::clone(&self.x)` is `self.x`.
                    let arg_end = args.1;
                    let inner = chain_back(code.as_bytes(), arg_end);
                    self.type_segs(id, locals, &inner)
                } else {
                    let ty = if qual == "Self" {
                        self.normalize("Self", &f.owner, 0)
                    } else {
                        self.normalize(qual, &f.owner, 0)
                    };
                    // `Self` in the callee's signature normalizes against
                    // the callee's own impl, i.e. the qualifier's type.
                    match self.methods_for(&ty, name) {
                        Some(ids) if !ids.is_empty() => self.return_type(&ids),
                        _ => Ty::Unknown,
                    }
                }
            }
            Seg::StructLit(ty) => self.normalize(ty, &f.owner, 0),
            Seg::Transparent | Seg::Opaque => Ty::Unknown,
        };
        for seg in &segs[1..] {
            ty = match seg {
                Seg::Transparent => ty,
                Seg::Ident(field) => match &ty {
                    Ty::Named(t) => match self.fields.get(t).and_then(|fs| fs.get(field)) {
                        Some(decl) => self.normalize(decl, &Owner::Free, 0),
                        None => Ty::Unknown,
                    },
                    _ => Ty::Unknown,
                },
                Seg::Call { name } if TRANSPARENT_METHODS.contains(&name.as_str()) => ty,
                Seg::Call { name } => match self.methods_for(&ty, name) {
                    Some(ids) if !ids.is_empty() => self.return_type(&ids),
                    _ => Ty::Unknown,
                },
                Seg::PathCall { .. } | Seg::StructLit(_) | Seg::Opaque => Ty::Unknown,
            };
            if ty == Ty::Unknown {
                break;
            }
        }
        ty
    }

    /// The local bindings of function `id` the walk can type.
    fn locals_of(&self, id: usize) -> Locals {
        let f = &self.fns[id];
        let file = &self.files[f.file];
        let code = file.code.as_str();
        let bytes = code.as_bytes();
        let mut locals = Locals::default();
        for (name, ty) in &f.params {
            locals.bind(name, self.normalize(ty, &f.owner, 0));
        }
        // Bindings the walk cannot type shadow a name: a closure parameter,
        // a `for` pattern, a `match` arm binding.
        for &at in file.offsets("for") {
            if at < f.body || at >= f.end {
                continue;
            }
            let pat_start = skip_ws(bytes, at + 3);
            let Some(in_at) = code[pat_start..f.end].find(" in ") else {
                continue;
            };
            let pattern = &code[pat_start..pat_start + in_at];
            if pattern.contains(['{', ';']) {
                continue;
            }
            for name in idents_in(pattern) {
                locals.bind(&name, Ty::Unknown);
            }
        }
        let body = &code[f.body..f.end];
        let bb = body.as_bytes();
        let mut i = 0usize;
        while i < bb.len() {
            let prev = if i > 0 { bb[i - 1] } else { b' ' };
            let next = bb.get(i + 1).copied().unwrap_or(b' ');
            if bb[i] != b'|' || prev == b'|' || next == b'|' || next == b'=' {
                i += 1;
                continue;
            }
            // A closure's parameter list closes at the next `|`; a list
            // holding a block or a statement was not one.
            match body[i + 1..].find('|') {
                Some(close) => {
                    let list = &body[i + 1..i + 1 + close];
                    if close <= 160 && !list.contains(['{', '}', ';']) {
                        for part in split_top(list) {
                            let pattern = part.split(':').next().unwrap_or("");
                            for name in idents_in(pattern) {
                                locals.bind(&name, Ty::Unknown);
                            }
                        }
                        i += close + 2;
                    } else {
                        i += 1;
                    }
                }
                None => break,
            }
        }
        // `let` bindings, in order, so a later binding can be typed from an
        // earlier one.
        let mut lets: Vec<usize> = file
            .offsets("let")
            .iter()
            .copied()
            .filter(|at| *at >= f.body && *at < f.end)
            .collect();
        lets.sort_unstable();
        for at in lets {
            self.bind_let(id, &mut locals, at);
        }
        locals
    }

    fn bind_let(&self, id: usize, locals: &mut Locals, at: usize) {
        let f = &self.fns[id];
        let code = self.code(id);
        let bytes = code.as_bytes();
        let mut p = skip_ws(bytes, at + 3);
        let mut unwrap_option = false;
        for wrapper in ["Some(", "Ok("] {
            if code[p..].starts_with(wrapper) {
                unwrap_option = true;
                p = skip_ws(bytes, p + wrapper.len());
            }
        }
        if code[p..].starts_with("mut ") {
            p = skip_ws(bytes, p + 4);
        }
        if code[p..].starts_with("ref ") {
            p = skip_ws(bytes, p + 4);
        }
        let name_end = ident_end(bytes, p);
        if name_end == p {
            // A tuple or struct pattern: every name it binds is untyped.
            let end = code[p..f.end].find('=').map_or(p, |o| p + o);
            for name in idents_in(&code[p..end]) {
                locals.bind(&name, Ty::Unknown);
            }
            return;
        }
        let name = code[p..name_end].to_owned();
        let mut q = skip_ws(bytes, name_end);
        if unwrap_option && bytes.get(q) == Some(&b')') {
            q = skip_ws(bytes, q + 1);
        }
        // `let x: T = …`
        if bytes.get(q) == Some(&b':') && bytes.get(q + 1) != Some(&b':') {
            let rest = &code[q + 1..f.end];
            let ty_end = top_level_eq(rest)
                .or_else(|| rest.find(';'))
                .unwrap_or(rest.len());
            locals.bind(&name, self.normalize(&rest[..ty_end], &f.owner, 0));
            return;
        }
        if bytes.get(q) != Some(&b'=') || bytes.get(q + 1) == Some(&b'=') {
            locals.bind(&name, Ty::Unknown);
            return;
        }
        // `let x = <chain>;` / `if let Some(x) = <chain> {` /
        // `let Some(x) = <chain> else {`.
        let rhs_start = skip_ws(bytes, q + 1);
        let Some(rhs_end) = rhs_end(bytes, rhs_start, f.end) else {
            locals.bind(&name, Ty::Unknown);
            return;
        };
        let mut start = rhs_start;
        while matches!(bytes.get(start), Some(b'&' | b'*')) {
            start = skip_ws(bytes, start + 1);
        }
        if code[start..].starts_with("mut ") {
            start = skip_ws(bytes, start + 4);
        }
        let segs = chain_back(bytes, rhs_end);
        let covers = segs_start(bytes, rhs_end) == start;
        let ty = if covers {
            self.type_segs(id, locals, &segs)
        } else {
            Ty::Unknown
        };
        locals.bind(&name, ty);
    }

    // -- call edges -----------------------------------------------------------

    fn calls_of(&self, id: usize) -> Vec<Edge> {
        let f = &self.fns[id];
        let code = self.code(id);
        let bytes = code.as_bytes();
        let mut locals: Option<Locals> = None;
        let mut out = Vec::new();
        let mut i = f.body;
        while i < f.end {
            if !is_ident_byte(bytes[i]) || (i > 0 && is_ident_byte(bytes[i - 1])) {
                i += 1;
                continue;
            }
            let end = ident_end(bytes, i);
            if bytes[i].is_ascii_digit() {
                i = end;
                continue;
            }
            let name = &code[i..end];
            let Some(candidates) = self.by_name.get(name) else {
                i = end;
                continue;
            };
            let after = skip_turbofish(bytes, end);
            let called = bytes.get(after) == Some(&b'(');
            let before = prev_sig(bytes, i);
            let via_dot = before.is_some_and(|b| bytes[b] == b'.');
            let via_path =
                before.is_some_and(|b| b > 0 && bytes[b] == b':' && bytes[b - 1] == b':');
            let after_fn = before.is_some_and(|b| ident_ending_at(bytes, b).1 == "fn");
            if after_fn {
                i = end;
                continue;
            }
            let resolved: Option<(Vec<usize>, How)> = if via_dot {
                if !called {
                    // A field access that shares a method's name.
                    None
                } else {
                    let dot = before.expect("via_dot");
                    let locals = locals.get_or_insert_with(|| self.locals_of(id));
                    let ty = self.chain_type(id, locals, dot);
                    match self.methods_for(&ty, name) {
                        Some(ids) => Some((ids, How::Typed)),
                        None => Some((
                            candidates
                                .iter()
                                .copied()
                                .filter(|c| self.fns[*c].has_self)
                                .collect(),
                            How::ByName,
                        )),
                    }
                }
            } else if via_path {
                let colon = before.expect("via_path") - 1;
                let qual = prev_sig(bytes, colon).map(|q| {
                    if is_ident_byte(bytes[q]) {
                        ident_ending_at(bytes, q).1.to_owned()
                    } else {
                        String::new()
                    }
                });
                match qual.as_deref() {
                    Some("") | None => Some((candidates.clone(), How::ByName)),
                    Some(q) if q.starts_with(|c: char| c.is_ascii_lowercase()) => {
                        // `module::f` — `self::`, `super::`, `crate::` and
                        // every module path name a free function.
                        Some((
                            candidates
                                .iter()
                                .copied()
                                .filter(|c| self.fns[*c].owner == Owner::Free)
                                .collect(),
                            How::Typed,
                        ))
                    }
                    // `Arc::new`, `Box::pin`, `Result::ok`: std, a leaf.
                    Some(q) if WRAPPERS.contains(&q) || RESULT_WRAPPERS.contains(&q) => None,
                    Some(q) => {
                        let ty = self.normalize(q, &f.owner, 0);
                        match self.methods_for(&ty, name) {
                            Some(ids) => Some((ids, How::Typed)),
                            // `T::m` over a generic parameter: by name.
                            None => Some((
                                candidates
                                    .iter()
                                    .copied()
                                    .filter(|c| self.fns[*c].owner != Owner::Free)
                                    .collect(),
                                How::ByName,
                            )),
                        }
                    }
                }
            } else if called {
                Some((
                    candidates
                        .iter()
                        .copied()
                        .filter(|c| self.fns[*c].owner == Owner::Free)
                        .collect(),
                    How::Typed,
                ))
            } else if matches!(next_sig(bytes, end).map(|n| bytes[n]), Some(b')' | b','))
                && before.is_some_and(|b| matches!(bytes[b], b'(' | b','))
            {
                // A free function passed as a value: `.map(truncate_hash)`.
                Some((
                    candidates
                        .iter()
                        .copied()
                        .filter(|c| self.fns[*c].owner == Owner::Free)
                        .collect(),
                    How::Typed,
                ))
            } else {
                None
            };
            if let Some((ids, how)) = resolved {
                for to in ids {
                    out.push(Edge { to, at: i, how });
                }
            }
            i = end;
        }
        out
    }

    // -- traces ---------------------------------------------------------------

    fn traces_of(&self, id: usize) -> Vec<Trace> {
        let f = &self.fns[id];
        let file = &self.files[f.file];
        let code = file.code.as_str();
        let bytes = code.as_bytes();
        let mut out = Vec::new();
        for method in RECORD_TRACE_METHODS {
            for &at in file.offsets(method) {
                if at < f.body || at >= f.end {
                    continue;
                }
                let end = at + method.len();
                let before = prev_sig(bytes, at);
                let via_dot = before.is_some_and(|b| bytes[b] == b'.');
                let via_path =
                    before.is_some_and(|b| b > 0 && bytes[b] == b':' && bytes[b - 1] == b':');
                let called = bytes.get(skip_turbofish(bytes, end)) == Some(&b'(');
                // `.delete_stream(…)`, `EventStore::delete_stream(…)`, and the
                // path handed on as a value (`.map(EventStore::delete_stream)`).
                if (via_dot && called) || via_path {
                    out.push(Trace {
                        object: Object::Record,
                        spelling: format!("{EVENT_STORE_TRAIT}::{method}"),
                        at,
                    });
                }
            }
        }
        for event in CONTENT_TRACE_EVENTS {
            for &at in file.offsets(event) {
                if at < f.body || at >= f.end {
                    continue;
                }
                if let Some(spelling) = content_construction(code, at, event, &f.owner) {
                    out.push(Trace {
                        object: Object::Content,
                        spelling,
                        at,
                    });
                }
            }
        }
        out
    }

    // -- reachability ---------------------------------------------------------

    /// Breadth-first from `entry`: every reached trace, with the shortest
    /// path to its function.
    fn reach(&self, entry: usize) -> Vec<Reached> {
        let mut pred: HashMap<usize, Hop> = HashMap::new();
        let mut seen: HashSet<usize> = HashSet::from([entry]);
        let mut queue = VecDeque::from([entry]);
        let mut found = Vec::new();
        while let Some(at) = queue.pop_front() {
            for trace in &self.traces[at] {
                let mut path = Vec::new();
                let mut cursor = at;
                while let Some(&(from, call, how)) = pred.get(&cursor) {
                    path.push((from, call, how));
                    cursor = from;
                }
                path.reverse();
                found.push(Reached {
                    trace: trace.clone(),
                    path,
                    holder: at,
                });
            }
            for edge in &self.edges[at] {
                if seen.insert(edge.to) {
                    pred.insert(edge.to, (at, edge.at, edge.how));
                    queue.push_back(edge.to);
                }
            }
        }
        found
    }

    /// Render a path for a failure message.
    fn render(&self, reached: &Reached) -> String {
        let mut out = String::new();
        for (from, call, how) in &reached.path {
            let f = &self.fns[*from];
            let file = &self.files[f.file];
            out.push_str(&format!(
                "{} ({}:{}) —{}→ ",
                f.label(),
                file.rel,
                line_of(&file.code, *call),
                match how {
                    How::Typed => "",
                    How::ByName => " by name ",
                }
            ));
        }
        let f = &self.fns[reached.holder];
        let file = &self.files[f.file];
        out.push_str(&format!(
            "{} ({}:{}) — `{}` at line {}",
            f.label(),
            file.rel,
            f.line,
            reached.trace.spelling,
            line_of(&file.code, reached.trace.at)
        ));
        out
    }
}

/// The typed local bindings of one function. A name bound more than once
/// with different types — or once by something the walk cannot type — is
/// unknown.
#[derive(Default)]
struct Locals(HashMap<String, Ty>);

impl Locals {
    fn bind(&mut self, name: &str, ty: Ty) {
        match self.0.get(name) {
            Some(prev) if *prev != ty => {
                self.0.insert(name.to_owned(), Ty::Unknown);
            }
            Some(_) => {}
            None => {
                self.0.insert(name.to_owned(), ty);
            }
        }
    }

    fn get(&self, name: &str) -> Ty {
        self.0.get(name).cloned().unwrap_or(Ty::Unknown)
    }
}

// ---------------------------------------------------------------------------
// Token-level helpers over blanked code
// ---------------------------------------------------------------------------

/// One step of a receiver chain, read backwards from a call's `.`.
#[derive(Debug)]
enum Seg {
    Ident(String),
    /// `name(…)` — a method call when preceded by `.`, else a free call
    /// heading the chain.
    Call {
        name: String,
    },
    /// `Qual::name(args)` heading the chain.
    PathCall {
        qual: String,
        name: String,
        args: (usize, usize),
    },
    /// `Type { … }` heading the chain — a struct literal.
    StructLit(String),
    /// `?` or `.await`.
    Transparent,
    /// Anything else: a parenthesised expression, an index, a literal.
    Opaque,
}

/// The receiver chain ending just before `end`, head first.
fn chain_back(code: &[u8], end: usize) -> Vec<Seg> {
    chain_back_with_start(code, end).0
}

/// Where the chain ending at `end` starts.
fn segs_start(code: &[u8], end: usize) -> usize {
    chain_back_with_start(code, end).1
}

fn chain_back_with_start(code: &[u8], end: usize) -> (Vec<Seg>, usize) {
    let mut segs = Vec::new();
    let mut cursor = end;
    let mut start = end;
    while let Some(q) = prev_sig(code, cursor) {
        match code[q] {
            b'?' => {
                segs.push(Seg::Transparent);
                cursor = q;
                start = q;
                continue;
            }
            b')' => {
                let Some(open) = match_back(code, q, b'(', b')') else {
                    segs.push(Seg::Opaque);
                    break;
                };
                let name_end = prev_sig(code, open).filter(|b| is_ident_byte(code[*b]));
                let Some(name_end) = name_end else {
                    segs.push(Seg::Opaque);
                    start = open;
                    break;
                };
                let (name_start, name) = ident_ending_at(code, name_end);
                let name = name.to_owned();
                let args = (open + 1, q);
                match prev_sig(code, name_start) {
                    Some(d) if code[d] == b'.' => {
                        segs.push(Seg::Call { name });
                        cursor = d;
                        start = name_start;
                    }
                    Some(d) if d > 0 && code[d] == b':' && code[d - 1] == b':' => {
                        let qual = prev_sig(code, d - 1)
                            .filter(|b| is_ident_byte(code[*b]))
                            .map(|b| ident_ending_at(code, b));
                        match qual {
                            Some((qs, qual)) => {
                                segs.push(Seg::PathCall {
                                    qual: qual.to_owned(),
                                    name,
                                    args,
                                });
                                start = qs;
                            }
                            None => {
                                segs.push(Seg::Opaque);
                                start = name_start;
                            }
                        }
                        break;
                    }
                    _ => {
                        segs.push(Seg::Call { name });
                        start = name_start;
                        break;
                    }
                }
            }
            b'}' => {
                // A struct literal heads a chain: `Type { … }.m()`. A block
                // (`match x { … }`, `async { … }`) is opaque — its opener is
                // not preceded by a type name.
                let Some(open) = match_back(code, q, b'{', b'}') else {
                    segs.push(Seg::Opaque);
                    break;
                };
                match prev_sig(code, open).filter(|b| is_ident_byte(code[*b])) {
                    Some(b) => {
                        let (ts, ty) = ident_ending_at(code, b);
                        if ty.starts_with(|c: char| c.is_ascii_uppercase()) {
                            segs.push(Seg::StructLit(ty.to_owned()));
                        } else {
                            segs.push(Seg::Opaque);
                        }
                        start = ts;
                    }
                    None => {
                        segs.push(Seg::Opaque);
                        start = open;
                    }
                }
                break;
            }
            byte if is_ident_byte(byte) => {
                let (s, word) = ident_ending_at(code, q);
                let word = word.to_owned();
                match prev_sig(code, s) {
                    Some(d) if code[d] == b'.' => {
                        if word == "await" {
                            segs.push(Seg::Transparent);
                        } else {
                            segs.push(Seg::Ident(word));
                        }
                        cursor = d;
                        start = s;
                    }
                    _ => {
                        segs.push(Seg::Ident(word));
                        start = s;
                        break;
                    }
                }
            }
            _ => {
                segs.push(Seg::Opaque);
                break;
            }
        }
    }
    segs.reverse();
    (segs, start)
}

/// Step over a turbofish (`::<T>`) after a name, returning the offset of
/// the next significant byte.
fn skip_turbofish(bytes: &[u8], end: usize) -> usize {
    let at = skip_ws(bytes, end);
    if bytes.get(at) == Some(&b':') && bytes.get(at + 1) == Some(&b':') {
        let lt = skip_ws(bytes, at + 2);
        if bytes.get(lt) == Some(&b'<') {
            let mut depth = 0i32;
            for (i, byte) in bytes.iter().enumerate().skip(lt) {
                match byte {
                    b'<' => depth += 1,
                    b'>' if bytes[i - 1] != b'-' => {
                        depth -= 1;
                        if depth == 0 {
                            return skip_ws(bytes, i + 1);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    at
}

/// The end of a `let` right-hand side: the `;` of a statement, the `{` of
/// an `if let` / `while let`, or the `else` of a `let … else`, at depth
/// zero.
fn rhs_end(bytes: &[u8], from: usize, limit: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = from;
    while i < limit {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'{' if depth == 0 => {
                // A struct literal `T { … }` in a `let` is not the end; an
                // `if let` body is. Only the chain shape matters here, and a
                // struct literal is no chain, so either reading is safe.
                return Some(i);
            }
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b';' if depth == 0 => return Some(i),
            b'e' if depth == 0
                && bytes[i..].starts_with(b"else")
                && !is_ident_byte(bytes[i - 1])
                && bytes.get(i + 4).is_some_and(|b| !is_ident_byte(*b)) =>
            {
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The offset of a top-level single `=` in `text` (not `==`, `=>`, `<=`,
/// `>=`, `!=`).
fn top_level_eq(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    for (i, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'<' => depth += 1,
            b'>' if i > 0 && !matches!(bytes[i - 1], b'-' | b'=') => depth -= 1,
            b'=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { b' ' };
                let next = bytes.get(i + 1).copied().unwrap_or(b' ');
                if !matches!(prev, b'=' | b'!' | b'<' | b'>') && !matches!(next, b'=' | b'>') {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Split on top-level commas, nesting over `()`, `[]`, `{}` and `<>` — a
/// `>` closing `->` is not an angle bracket.
fn split_top(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut from = 0usize;
    for (i, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'>' if i == 0 || bytes[i - 1] != b'-' => depth -= 1,
            b',' if depth == 0 => {
                out.push(text[from..i].trim().to_owned());
                from = i + 1;
            }
            _ => {}
        }
    }
    let last = text[from..].trim();
    if !last.is_empty() {
        out.push(last.to_owned());
    }
    out
}

/// `name: Type` out of a struct field or a parameter, attributes and
/// visibility stripped. `None` for `self` receivers and patterns.
fn named_entry(entry: &str) -> Option<(String, String)> {
    let mut text = entry.trim();
    while text.starts_with("#[") {
        let close = text.find(']')?;
        text = text[close + 1..].trim_start();
    }
    if let Some(rest) = text.strip_prefix("pub") {
        let rest = rest.trim_start();
        text = match rest.strip_prefix('(') {
            Some(inner) => inner[inner.find(')')? + 1..].trim_start(),
            None => rest,
        };
    }
    let text = text.strip_prefix("mut ").unwrap_or(text).trim_start();
    let bytes = text.as_bytes();
    let name_end = ident_end(bytes, 0);
    if name_end == 0 {
        return None;
    }
    let colon = skip_ws(bytes, name_end);
    if bytes.get(colon) != Some(&b':') || bytes.get(colon + 1) == Some(&b':') {
        return None;
    }
    Some((
        text[..name_end].to_owned(),
        text[colon + 1..].trim().to_owned(),
    ))
}

/// `(params, return type, has a self receiver)` out of a signature that runs
/// from the `fn` keyword to just before the body.
fn parse_signature(sig: &str) -> (Vec<(String, String)>, String, bool) {
    let bytes = sig.as_bytes();
    let name_at = skip_ws(bytes, 2);
    let mut i = ident_end(bytes, name_at);
    i = skip_ws(bytes, i);
    if bytes.get(i) == Some(&b'<') {
        let mut depth = 0i32;
        while i < bytes.len() {
            match bytes[i] {
                b'<' => depth += 1,
                b'>' if bytes[i - 1] != b'-' => {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        i = skip_ws(bytes, i);
    }
    if bytes.get(i) != Some(&b'(') {
        return (Vec::new(), String::new(), false);
    }
    let mut depth = 0i32;
    let mut close = bytes.len();
    for (j, byte) in bytes.iter().enumerate().skip(i) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close = j;
                    break;
                }
            }
            _ => {}
        }
    }
    let params_text = &sig[i + 1..close.min(sig.len())];
    let mut params = Vec::new();
    let mut has_self = false;
    for param in split_top(params_text) {
        // `self`, `&self`, `&'a mut self`, `mut self`, `self: Arc<Self>`.
        let bare = strip_refs(&param);
        if bare == "self" || bare.starts_with("self:") || bare.starts_with("self ") {
            has_self = true;
            continue;
        }
        if let Some(entry) = named_entry(&param) {
            params.push(entry);
        }
    }
    let rest = &sig[(close + 1).min(sig.len())..];
    let ret = rest
        .trim_start()
        .strip_prefix("->")
        .map(|r| r.split(" where ").next().unwrap_or(r).trim().to_owned())
        .unwrap_or_default();
    (params, ret, has_self)
}

/// `(trait, self type)` of the `impl` header starting at `start`.
fn impl_header(code: &str, start: usize) -> Option<(Option<String>, String)> {
    let bytes = code.as_bytes();
    let Some((open, b'{')) = item_delimiter(bytes, start + 4) else {
        return None;
    };
    let mut header = &code[start + 4..open];
    if let Some(w) = find_word(header, "where") {
        header = &header[..w];
    }
    let hb = header.as_bytes();
    let mut from = skip_ws(hb, 0);
    if hb.get(from) == Some(&b'<') {
        let mut depth = 0i32;
        while from < hb.len() {
            match hb[from] {
                b'<' => depth += 1,
                b'>' if hb[from - 1] != b'-' => {
                    depth -= 1;
                    if depth == 0 {
                        from += 1;
                        break;
                    }
                }
                _ => {}
            }
            from += 1;
        }
    }
    let rest = &header[from..];
    let mut depth = 0i32;
    let rb = rest.as_bytes();
    let mut split = None;
    for (i, byte) in rb.iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' if i == 0 || rb[i - 1] != b'-' => depth -= 1,
            b'f' if depth == 0
                && rest[i..].starts_with("for")
                && (i == 0 || !is_ident_byte(rb[i - 1]))
                && rb.get(i + 3).is_some_and(u8::is_ascii_whitespace) =>
            {
                split = Some(i);
            }
            _ => {}
        }
    }
    match split {
        Some(at) => Some((Some(base_name(&rest[..at])), base_name(&rest[at + 3..]))),
        None => Some((None, base_name(rest))),
    }
}

fn find_word(text: &str, word: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut from = 0usize;
    while let Some(o) = text[from..].find(word) {
        let at = from + o;
        let end = at + word.len();
        if (at == 0 || !is_ident_byte(bytes[at - 1]))
            && bytes.get(end).is_none_or(|b| !is_ident_byte(*b))
        {
            return Some(at);
        }
        from = end;
    }
    None
}

/// References, lifetimes, `mut`, `dyn` and `impl` stripped from the front
/// of a type.
fn strip_refs(ty: &str) -> &str {
    let mut t = ty.trim();
    loop {
        let before = t;
        t = t.trim_start_matches('&').trim_start();
        if let Some(rest) = t.strip_prefix('\'') {
            t = rest
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
                .trim_start();
        }
        if let Some(rest) = t.strip_prefix("mut ") {
            t = rest.trim_start();
        }
        if t == before {
            return t;
        }
    }
}

/// The last path segment of a type, generics dropped: `Arc<dyn X>` →
/// `Arc`, `&'a crate::a::B<T>` → `B`, `dyn X + Send` → `X`.
fn base_name(ty: &str) -> String {
    let mut t = strip_refs(ty);
    for kw in ["dyn ", "impl "] {
        if let Some(rest) = t.strip_prefix(kw) {
            t = rest.trim_start();
        }
    }
    let end = t
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(t.len());
    t[..end].rsplit("::").next().unwrap_or("").to_owned()
}

/// The top-level generic arguments of a type: `Arc<dyn X>` → `["dyn X"]`.
fn generic_args(ty: &str) -> Vec<String> {
    let Some(open) = ty.find('<') else {
        return Vec::new();
    };
    let bytes = ty.as_bytes();
    let mut depth = 0i32;
    for (i, byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'<' => depth += 1,
            b'>' if bytes[i - 1] != b'-' => {
                depth -= 1;
                if depth == 0 {
                    return split_top(&ty[open + 1..i])
                        .into_iter()
                        .filter(|a| !a.starts_with('\''))
                        .collect();
                }
            }
            _ => {}
        }
    }
    Vec::new()
}

/// Every identifier in a pattern fragment, keywords excluded.
fn idents_in(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| {
            !w.is_empty()
                && !w.starts_with(|c: char| c.is_ascii_digit() || c.is_ascii_uppercase())
                && !matches!(*w, "mut" | "ref" | "_")
        })
        .map(str::to_owned)
        .collect()
}

// ---------------------------------------------------------------------------
// The content-trace classifier
// ---------------------------------------------------------------------------

/// The spelling of a content trace when the token at `at` constructs the
/// event in expression position, else `None`.
///
/// Two shapes construct: the variant `DomainEvent::<event>(…)` (or
/// `Self::<event>(…)` inside `impl DomainEvent`), and the payload struct
/// literal `<event> { … }` (or `Self { … }` inside the payload's own impl,
/// which this corpus does not have). Both are refused in pattern position.
fn content_construction(code: &str, at: usize, event: &str, owner: &Owner) -> Option<String> {
    let bytes = code.as_bytes();
    let end = at + event.len();
    let next = next_sig(bytes, end)?;
    let before = prev_sig(bytes, at);
    let qualifier = before
        .filter(|b| *b > 0 && bytes[*b] == b':' && bytes[*b - 1] == b':')
        .and_then(|b| prev_sig(bytes, b - 1))
        .filter(|q| is_ident_byte(bytes[*q]))
        .map(|q| ident_ending_at(bytes, q));
    let (path_start, spelling, group_end) = match bytes[next] {
        b'(' => {
            let is_variant = match &qualifier {
                Some((_, q)) if *q == EVENT_ENUM => true,
                Some((_, "Self")) => {
                    matches!(owner, Owner::Impl { self_ty, .. } if self_ty == EVENT_ENUM)
                }
                _ => false,
            };
            if !is_variant {
                return None;
            }
            let close = paren_end(bytes, next)?;
            (
                qualifier.map_or(at, |(s, _)| s),
                format!("{EVENT_ENUM}::{event}(…)"),
                close + 1,
            )
        }
        b'{' => {
            // Declarations and type positions are not constructions:
            // `struct E {`, `impl E {`, `for E {`, `-> E {`.
            if let Some(b) = before {
                let word = ident_ending_at(bytes, b).1;
                if matches!(word, "struct" | "impl" | "enum" | "for" | "trait")
                    || (bytes[b] == b'>' && b > 0 && bytes[b - 1] == b'-')
                {
                    return None;
                }
            }
            // A variant qualifier (`DomainEvent::E {`) does not exist for a
            // tuple variant; any other qualifier is a module path to the
            // payload type.
            if matches!(&qualifier, Some((_, q)) if *q == EVENT_ENUM) {
                return None;
            }
            let close = block_end(bytes, next)?;
            let mut start = at;
            // Extend the start over a module path (`events::E {`).
            while let Some(b) = prev_sig(bytes, start) {
                if b > 0 && bytes[b] == b':' && bytes[b - 1] == b':' {
                    match prev_sig(bytes, b - 1).filter(|q| is_ident_byte(bytes[*q])) {
                        Some(q) => start = ident_ending_at(bytes, q).0,
                        None => break,
                    }
                } else {
                    break;
                }
            }
            (start, format!("{event} {{ … }}"), close + 1)
        }
        _ => return None,
    };
    if in_pattern_position(bytes, path_start, group_end) {
        return None;
    }
    Some(spelling)
}

fn paren_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// True when the expression-or-pattern spanning `[start, end)` is a
/// pattern: bound by `let`, followed by `=>` / a guard / `|` / a single
/// `=`, or inside the pattern argument of `matches!` — climbing out
/// through any parentheses or brackets that wrap it (`Some(E(x)) =>`,
/// `(E(_), S::Live) =>`).
fn in_pattern_position(bytes: &[u8], start: usize, end: usize) -> bool {
    let (mut s, mut e) = (start, end);
    for _ in 0..16 {
        if bound_by_let(bytes, s) || followed_by_pattern_delimiter(bytes, e) {
            return true;
        }
        // Climb to the innermost unmatched `(` or `[` before `s`.
        let Some(open) = enclosing_group(bytes, s) else {
            return false;
        };
        let close_byte = if bytes[open] == b'(' { b')' } else { b']' };
        let Some(close) = group_end(bytes, open, bytes[open], close_byte) else {
            return false;
        };
        if is_matches_macro_group(bytes, open) {
            return true;
        }
        s = group_head(bytes, open);
        e = close + 1;
    }
    false
}

/// `let PATTERN` — the keyword immediately before the span.
fn bound_by_let(bytes: &[u8], s: usize) -> bool {
    prev_sig(bytes, s)
        .is_some_and(|p| is_ident_byte(bytes[p]) && ident_ending_at(bytes, p).1 == "let")
}

/// A token that can only follow a pattern: a match arm's `=>`, an arm
/// guard's `if`, an or-pattern's `|` (never `||`), or a single `=` (a
/// destructuring assignment, never `==` or `=>`).
fn followed_by_pattern_delimiter(bytes: &[u8], e: usize) -> bool {
    let Some(n) = next_sig(bytes, e) else {
        return false;
    };
    let rest = &bytes[n..];
    rest.starts_with(b"=>")
        || (rest.starts_with(b"if") && rest.get(2).is_some_and(|b| !is_ident_byte(*b)))
        || (rest[0] == b'|' && rest.get(1) != Some(&b'|'))
        || (rest[0] == b'=' && !matches!(rest.get(1), Some(b'=' | b'>')))
}

/// The group opened at `open` is `matches!(…)`'s argument list, whose
/// second argument is a pattern.
fn is_matches_macro_group(bytes: &[u8], open: usize) -> bool {
    if bytes[open] != b'(' {
        return false;
    }
    let Some(bang) = prev_sig(bytes, open).filter(|b| bytes[*b] == b'!') else {
        return false;
    };
    prev_sig(bytes, bang)
        .is_some_and(|m| is_ident_byte(bytes[m]) && ident_ending_at(bytes, m).1 == "matches")
}

/// The start of the group's own head — the call or variant name in front
/// of it, with any `::`-qualified prefix folded in — or `open` itself
/// when the group has no head. Climbing to the head is what lets the
/// caller ask about `Some(E(x))` after asking about `E(x)`.
fn group_head(bytes: &[u8], open: usize) -> usize {
    let Some(h) = prev_sig(bytes, open).filter(|h| is_ident_byte(bytes[*h])) else {
        return open;
    };
    let mut head = ident_ending_at(bytes, h).0;
    while let Some(b) = prev_sig(bytes, head) {
        if !(b > 0 && bytes[b] == b':' && bytes[b - 1] == b':') {
            break;
        }
        match prev_sig(bytes, b - 1).filter(|q| is_ident_byte(bytes[*q])) {
            Some(q) => head = ident_ending_at(bytes, q).0,
            None => break,
        }
    }
    head
}

/// The innermost unmatched `(` or `[` before `at`, stopping at an
/// unmatched `{` (a block boundary) or a `;`.
fn enclosing_group(bytes: &[u8], at: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = at;
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            b'{' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b';' if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

fn group_end(bytes: &[u8], open: usize, open_byte: u8, close_byte: u8) -> Option<usize> {
    let mut depth = 0i32;
    for (i, byte) in bytes.iter().enumerate().skip(open) {
        if *byte == open_byte {
            depth += 1;
        } else if *byte == close_byte {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Handlers, kinds, and the authority sets
// ---------------------------------------------------------------------------

/// One production `TaskHandler` and what its `run` reaches.
struct HandlerReach {
    handler: String,
    kind: String,
    /// The first path found to each object, rendered.
    reached: BTreeMap<Object, String>,
}

fn handlers(corpus: &Corpus) -> Vec<HandlerReach> {
    let mut out = Vec::new();
    for (id, f) in corpus.fns.iter().enumerate() {
        let Owner::Impl {
            self_ty,
            trait_: Some(t),
        } = &f.owner
        else {
            continue;
        };
        if t != HANDLER_TRAIT || f.name != ENTRY_METHOD {
            continue;
        }
        let kind = handler_kind(corpus, self_ty).unwrap_or_else(|| {
            panic!(
                "{}: cannot read `{self_ty}::{KIND_METHOD}()` as a string literal or a const \
                 holding one — the guard cannot say which authority this handler needs",
                corpus.rel(id)
            )
        });
        let mut reached = BTreeMap::new();
        for found in corpus.reach(id) {
            reached
                .entry(found.trace.object)
                .or_insert_with(|| corpus.render(&found));
        }
        out.push(HandlerReach {
            handler: self_ty.clone(),
            kind,
            reached,
        });
    }
    out.sort_by(|a, b| a.handler.cmp(&b.handler));
    out
}

/// The string `H::kind()` returns: a literal in its body, or a `const`
/// holding one.
fn handler_kind(corpus: &Corpus, handler: &str) -> Option<String> {
    let id = corpus.fns.iter().position(|f| {
        f.name == KIND_METHOD
            && matches!(&f.owner, Owner::Impl { self_ty, trait_: Some(t) }
                if self_ty == handler && t == HANDLER_TRAIT)
    })?;
    let f = &corpus.fns[id];
    let file = &corpus.files[f.file];
    let literal = file
        .literals
        .iter()
        .find(|(s, _)| *s >= f.body && *s < f.end)
        .map(|(s, e)| literal_value(&file.raw, *s, *e).to_owned());
    if literal.is_some() {
        return literal;
    }
    let body = &file.code[f.body..f.end];
    let name = body
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|w| !w.is_empty() && w.starts_with(|c: char| c.is_ascii_uppercase()))?;
    let own = f.file;
    std::iter::once(&corpus.files[own])
        .chain(corpus.files.iter())
        .find_map(|file| {
            file.index
                .consts
                .iter()
                .find(|c| c.name == name)
                .and_then(|c| {
                    file.literals
                        .iter()
                        .find(|(s, _)| *s >= c.init.0 && *s < c.init.1)
                        .map(|(s, e)| literal_value(&file.raw, *s, *e).to_owned())
                })
        })
}

/// The three declared sets, as read from source.
#[derive(Debug, PartialEq, Eq)]
struct AuthoritySets {
    destructive: BTreeSet<String>,
    content: BTreeSet<String>,
    record: BTreeSet<String>,
}

fn authority_sets(file: &SourceFile) -> AuthoritySets {
    let read = |name: &str| -> BTreeSet<String> {
        let item = file
            .index
            .consts
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{} no longer declares `{name}`", file.rel));
        file.literals
            .iter()
            .filter(|(s, _)| *s >= item.init.0 && *s < item.init.1)
            .map(|(s, e)| literal_value(&file.raw, *s, *e).to_owned())
            .collect()
    };
    AuthoritySets {
        destructive: read(DESTRUCTIVE_SET),
        content: read(CONTENT_GROUP),
        record: read(RECORD_GROUP),
    }
}

/// Every disagreement between what the handlers reach and what the sets
/// declare.
fn verdict(reach: &[HandlerReach], sets: &AuthoritySets) -> Vec<String> {
    let mut out = Vec::new();
    for h in reach {
        let k = h.kind.as_str();
        let in_set = sets.destructive.contains(k);
        let groups: Vec<Object> = [
            (Object::Content, sets.content.contains(k)),
            (Object::Record, sets.record.contains(k)),
        ]
        .into_iter()
        .filter_map(|(o, member)| member.then_some(o))
        .collect();
        let objects: Vec<Object> = h.reached.keys().copied().collect();
        if objects.is_empty() {
            if in_set || !groups.is_empty() {
                out.push(format!(
                    "{} (kind `{k}`) reaches no destructive trace, but `{k}` is declared in \
                     {}{}. A stale entry tells an operator this kind needs an authority it does \
                     not, and costs them a grant they should not have to make. Remove the entry \
                     — or, if the handler destroys through a path this walk cannot see, name \
                     that path in this guard's traces",
                    h.handler,
                    if in_set { DESTRUCTIVE_SET } else { "" },
                    groups
                        .iter()
                        .map(|o| format!(" {}", group_name(*o)))
                        .collect::<String>(),
                ));
            }
            continue;
        }
        let mut paths = h
            .reached
            .iter()
            .map(|(o, p)| format!("\n      {o:?}: {p}"))
            .collect::<String>();
        if paths.contains(" by name ") {
            paths.push_str(
                "\n      A hop marked `by name` is the walk's fallback for a receiver it \
                 could not type, and over-approximates. If that hop is not a real call, give \
                 the receiver a type the walk reads (a field, a typed `let`) — never an \
                 exemption.",
            );
        }
        if objects.len() > 1 {
            out.push(format!(
                "{} (kind `{k}`) destroys both artifact content and the audit record. A kind \
                 is paired with exactly one authority (ADR 0067 splits them by reversibility), \
                 so no declaration can cover this handler — that is a design conversation, not \
                 a set edit:{paths}",
                h.handler
            ));
            continue;
        }
        let object = objects[0];
        if !in_set || groups != [object] {
            out.push(format!(
                "{} (kind `{k}`) destroys {} but `{k}` is {}. Declare it in {} and {} — the \
                 authority sets are the authorization model's (ADR 0067), and a handler that \
                 destroys without being declared runs under `AdminTaskInvoke` alone:{paths}",
                h.handler,
                match object {
                    Object::Content => "artifact content",
                    Object::Record => "the audit record",
                },
                match (in_set, groups.as_slice()) {
                    (false, []) =>
                        "in neither the destructive set nor an authority group".to_owned(),
                    (_, gs) => format!(
                        "declared as {}{}",
                        if in_set {
                            "destructive"
                        } else {
                            "not destructive"
                        },
                        gs.iter()
                            .map(|o| format!(", in {}", group_name(*o)))
                            .collect::<String>()
                    ),
                },
                DESTRUCTIVE_SET,
                group_name(object),
            ));
        }
    }
    let kinds: BTreeSet<&str> = reach.iter().map(|h| h.kind.as_str()).collect();
    for k in sets
        .destructive
        .iter()
        .chain(&sets.content)
        .chain(&sets.record)
        .collect::<BTreeSet<_>>()
    {
        if !kinds.contains(k.as_str()) {
            out.push(format!(
                "`{k}` is declared destructive but no production `TaskHandler` in the walked \
                 corpus has that kind — either the handler moved somewhere the walk does not \
                 read, or the entry is stale"
            ));
        }
    }
    out
}

fn group_name(object: Object) -> &'static str {
    match object {
        Object::Content => CONTENT_GROUP,
        Object::Record => RECORD_GROUP,
    }
}

// ---------------------------------------------------------------------------
// The shared walk
// ---------------------------------------------------------------------------

struct Walk {
    corpus: Corpus,
    reach: Vec<HandlerReach>,
}

fn walk() -> &'static Walk {
    static WALK: OnceLock<Walk> = OnceLock::new();
    WALK.get_or_init(|| {
        let files = production_sources(&workspace_root());
        assert_no_production_path_attribute(&files);
        let corpus = Corpus::build(files);
        let reach = handlers(&corpus);
        Walk { corpus, reach }
    })
}

fn file<'a>(corpus: &'a Corpus, rel: &str) -> &'a SourceFile {
    corpus
        .files
        .iter()
        .find(|f| f.rel == rel)
        .unwrap_or_else(|| panic!("{rel} is not in the walked corpus"))
}

/// The corpus with one file's raw source replaced, re-lexed.
fn mutated(rel: &str, edit: impl FnOnce(&str) -> String) -> Corpus {
    let mut files = walk().corpus.files.clone();
    let at = files
        .iter()
        .position(|f| f.rel == rel)
        .unwrap_or_else(|| panic!("{rel} is not in the walked corpus"));
    let raw = files[at].raw.clone();
    let edited = edit(&raw);
    assert_ne!(edited, raw, "the mutation of {rel} changed nothing");
    files[at] = lex(rel, edited);
    Corpus::build(files)
}

// ---------------------------------------------------------------------------
// The guard
// ---------------------------------------------------------------------------

#[test]
fn a_handler_that_destroys_is_declared_and_only_such_a_handler_is() {
    let walk = walk();
    let sets = authority_sets(file(&walk.corpus, AUTHORITY_FILE));
    let violations = verdict(&walk.reach, &sets);
    assert!(
        violations.is_empty(),
        "destructive-authority declarations disagree with what the handlers do ({} found):\n  \
         {}",
        violations.len(),
        violations.join("\n  ")
    );
}

#[test]
fn the_known_destructive_handlers_are_found() {
    let walk = walk();
    for (handler, object) in KNOWN_DESTRUCTIVE {
        let h = walk
            .reach
            .iter()
            .find(|h| h.handler == handler)
            .unwrap_or_else(|| {
                panic!(
                    "the walk no longer finds a production `impl {HANDLER_TRAIT} for {handler}`. \
                     A renamed handler must be renamed here, or every handler can read as \
                     reaching nothing and this guard checks nothing"
                )
            });
        let objects: Vec<Object> = h.reached.keys().copied().collect();
        assert_eq!(
            objects,
            vec![object],
            "{handler} must reach the {object:?} trace and only it; it reaches {:?}. If a hop \
             on its path was renamed or the trace moved, the walk lost it — fix the walk, not \
             this expectation",
            h.reached
        );
    }
}

#[test]
fn the_handler_census_is_complete() {
    // An independent count of the same thing: every `TaskHandler for` token
    // pair in the corpus's production code is an impl the walk must have
    // parsed. A header the impl parse cannot read would otherwise drop a
    // handler from the verdict silently.
    let walk = walk();
    let mut spelled = 0usize;
    for file in &walk.corpus.files {
        let bytes = file.code.as_bytes();
        for &at in file.offsets(HANDLER_TRAIT) {
            let next = skip_ws(bytes, at + HANDLER_TRAIT.len());
            if file.code[next..].starts_with("for")
                && bytes.get(next + 3).is_some_and(|b| !is_ident_byte(*b))
            {
                spelled += 1;
            }
        }
    }
    assert_eq!(
        walk.reach.len(),
        spelled,
        "the corpus spells `{HANDLER_TRAIT} for` {spelled} times but the walk parsed {} \
         handlers: {:?}",
        walk.reach.len(),
        walk.reach.iter().map(|h| &h.handler).collect::<Vec<_>>()
    );
    // Every kind read is a real one, once.
    let kinds: BTreeSet<&str> = walk.reach.iter().map(|h| h.kind.as_str()).collect();
    assert_eq!(
        kinds.len(),
        walk.reach.len(),
        "two handlers read the same kind"
    );
    for kind in &kinds {
        assert!(
            EVENT_TASK_KINDS.contains(kind),
            "a handler's kind was read as `{kind}`, which is not a `jobs.kind` — the kind \
             reader is reading the wrong literal"
        );
    }
}

#[test]
fn every_declared_kind_is_an_existing_handler_kind() {
    // The verdict covers this direction; asserting it on the compiled
    // constants too means a drift between the parsed source and the
    // compiled set cannot hide it.
    let walk = walk();
    let kinds: BTreeSet<&str> = walk.reach.iter().map(|h| h.kind.as_str()).collect();
    for k in DESTRUCTIVE_TASK_KINDS {
        assert!(
            kinds.contains(k),
            "`{k}` is in DESTRUCTIVE_TASK_KINDS but no walked `TaskHandler` has that kind"
        );
    }
}

#[test]
fn the_authority_sets_are_read_as_compiled() {
    let walk = walk();
    let parsed = authority_sets(file(&walk.corpus, AUTHORITY_FILE));
    let compiled = AuthoritySets {
        destructive: DESTRUCTIVE_TASK_KINDS
            .iter()
            .map(|k| (*k).to_owned())
            .collect(),
        content: DESTROY_CONTENT_TASK_KINDS
            .iter()
            .map(|k| (*k).to_owned())
            .collect(),
        record: DESTROY_RECORD_TASK_KINDS
            .iter()
            .map(|k| (*k).to_owned())
            .collect(),
    };
    assert_eq!(
        parsed, compiled,
        "the authority sets this guard parses out of {AUTHORITY_FILE} differ from the compiled \
         constants — the verdict and the mutation check would be about a set the system does \
         not enforce. Teach `authority_sets` the new declaration shape"
    );
    assert!(!compiled.destructive.is_empty() && !compiled.content.is_empty());
}

#[test]
fn the_traces_are_still_declared() {
    let walk = walk();
    let port = file(&walk.corpus, EVENT_STORE_PORT);
    let region = port
        .index
        .traits
        .iter()
        .find(|t| t.name == EVENT_STORE_TRAIT)
        .unwrap_or_else(|| panic!("{EVENT_STORE_PORT} no longer declares `{EVENT_STORE_TRAIT}`"));
    for method in RECORD_TRACE_METHODS {
        let declared = parse_fns(&port.code)
            .into_iter()
            .any(|f| f.name == method && region.start <= f.span.0 && f.span.0 < region.end);
        assert!(
            declared,
            "`{EVENT_STORE_TRAIT}::{method}` is no longer declared in {EVENT_STORE_PORT}. The \
             record trace is spelled by that name, so a rename makes every handler read as \
             destroying no record: rename it in RECORD_TRACE_METHODS in the same change"
        );
    }
    let events = file(&walk.corpus, DOMAIN_EVENT_FILE);
    let event_enum = events
        .index
        .enums
        .iter()
        .find(|e| e.name == EVENT_ENUM)
        .unwrap_or_else(|| panic!("{DOMAIN_EVENT_FILE} no longer declares `{EVENT_ENUM}`"));
    for event in CONTENT_TRACE_EVENTS {
        assert!(
            event_enum.variants.iter().any(|v| v == event),
            "`{EVENT_ENUM}::{event}` is no longer a variant. The content trace is spelled by \
             that name: rename it in CONTENT_TRACE_EVENTS in the same change"
        );
    }
}

#[test]
fn every_trace_spelling_is_found_in_the_corpus() {
    let walk = walk();
    let corpus = &walk.corpus;
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, traces) in corpus.traces.iter().enumerate() {
        for t in traces {
            found
                .entry(t.spelling.clone())
                .or_default()
                .push(corpus.fns[id].label());
        }
    }
    for method in RECORD_TRACE_METHODS {
        let spelling = format!("{EVENT_STORE_TRAIT}::{method}");
        assert!(
            found.contains_key(&spelling),
            "no production call of `{spelling}` found in the corpus; found {found:?}"
        );
    }
    // Either spelling counts, and one is enough for what this assertion is
    // for: that the classifier still sees the event built at a real
    // production site. A payload literal disproves both failures the message
    // names just as the variant does. Requiring the variant specifically
    // would be an accident of the two events that happen to be wrapped
    // inside the corpus — `ArtifactDeleted` is built as a bare payload by
    // `Artifact::delete` and wrapped into `DomainEvent` by the adapter, one
    // layer out.
    for event in CONTENT_TRACE_EVENTS {
        let variant = format!("{EVENT_ENUM}::{event}(…)");
        let payload = format!("{event} {{ … }}");
        assert!(
            found.contains_key(&variant) || found.contains_key(&payload),
            "no production construction of `{variant}` or `{payload}` found in the corpus — \
             either the emission moved somewhere the corpus does not reach or the classifier \
             reads it as a pattern; found {found:?}"
        );
    }
}

#[test]
fn every_production_task_handler_is_in_the_walked_corpus() {
    // A handler implemented in a crate the walk does not read would be
    // checked by nothing. Outside the corpus, any production file naming the
    // trait is lexed and its impl headers read.
    let root = workspace_root();
    let corpus_files: BTreeSet<String> =
        walk().corpus.files.iter().map(|f| f.rel.clone()).collect();
    let mut outside = Vec::new();
    walk_rust(&root.join("crates"), &mut |path| {
        let rel = relative(&root, path);
        if !rel.contains("/src/") || corpus_files.contains(&rel) {
            return;
        }
        if format_census::SCOPE_CRATES
            .iter()
            .any(|c| rel.starts_with(&format!("{c}/")))
        {
            // In a walked crate but not in its production module tree: a
            // test-only module.
            return;
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        if !raw.contains(HANDLER_TRAIT) {
            return;
        }
        let lexed = lex(&rel, raw);
        for region in &lexed.index.impls {
            if let Some((Some(t), self_ty)) = impl_header(&lexed.code, region.start) {
                if t == HANDLER_TRAIT {
                    outside.push(format!("{rel}: impl {HANDLER_TRAIT} for {self_ty}"));
                }
            }
        }
    });
    assert!(
        outside.is_empty(),
        "production `TaskHandler` implementations outside the walked corpus ({}):\n  {}\n\
         Move them into `hort-app`, or widen the corpus to the crate they live in",
        outside.len(),
        outside.join("\n  ")
    );
}

// ---------------------------------------------------------------------------
// Mutation checks: real on-disk source, edited in memory, verdict red
// ---------------------------------------------------------------------------

#[test]
fn mutation_a_kind_stripped_from_the_sets_goes_red() {
    // Strip `retention-purge` out of both sets it is declared in, in the
    // real authorization source, and re-read the sets.
    let walk = walk();
    let raw = &file(&walk.corpus, AUTHORITY_FILE).raw;
    let mut edited = raw.clone();
    for set in [DESTRUCTIVE_SET, CONTENT_GROUP] {
        let decl = edited
            .find(&format!("pub const {set}"))
            .unwrap_or_else(|| panic!("{AUTHORITY_FILE} declares {set}"));
        let semi = decl + edited[decl..].find("];").expect("the set closes");
        let body = edited[decl..semi].replacen("\"retention-purge\"", "", 1);
        assert_ne!(body, edited[decl..semi], "{set} names retention-purge");
        edited.replace_range(decl..semi, &body);
    }
    let sets = authority_sets(&lex(AUTHORITY_FILE, edited));
    assert!(!sets.destructive.contains("retention-purge"));
    let violations = verdict(&walk.reach, &sets);
    assert!(
        violations
            .iter()
            .any(|v| v.starts_with("RetentionPurgeHandler (kind `retention-purge`) destroys")),
        "stripping `retention-purge` from the sets must turn the verdict red for \
         RetentionPurgeHandler; got {violations:#?}"
    );
}

#[test]
fn mutation_a_hop_stripped_from_the_path_goes_red() {
    // Remove the one hop between `PurgeUseCase::process_expired` and the
    // function that emits `ArtifactPurged`. The handler is still declared,
    // now reaches nothing, and the stale direction must fire — which also
    // proves the walk follows that hop rather than finding the trace some
    // other way.
    const PURGE: &str = "crates/hort-app/src/use_cases/purge_use_case.rs";
    const HOP: &str = "self.process_one(now, item, &mut summary).await;";
    let corpus = mutated(PURGE, |raw| {
        assert!(raw.contains(HOP), "{PURGE} must still call `{HOP}`");
        raw.replacen(HOP, "", 1)
    });
    let reach = handlers(&corpus);
    let sets = authority_sets(file(&corpus, AUTHORITY_FILE));
    let violations = verdict(&reach, &sets);
    assert!(
        violations
            .iter()
            .any(|v| v.starts_with("RetentionPurgeHandler (kind `retention-purge`) reaches no")),
        "with the hop to the `ArtifactPurged` emission stripped, RetentionPurgeHandler must \
         read as a stale entry; got {violations:#?}"
    );
}

#[test]
fn mutation_a_handler_that_starts_destroying_goes_red() {
    // Make `noop` construct each content trace in turn, as a fourth
    // destructive handler would, without touching the sets. Over **every**
    // declared spelling rather than one of them: an entry that no longer
    // trips the verdict is an anchor that reads as coverage and is not, and
    // a list is where that hides.
    const NOOP: &str = "crates/hort-app/src/task_handlers/noop.rs";
    const ANCHOR: &str = "let body = params.to_string();";
    for event in CONTENT_TRACE_EVENTS {
        let corpus = mutated(NOOP, |raw| {
            assert!(raw.contains(ANCHOR), "{NOOP} must still contain `{ANCHOR}`");
            raw.replacen(
                ANCHOR,
                &format!(
                    "let _destroyed = hort_domain::events::DomainEvent::{event}(payload);\n            \
                     let body = params.to_string();"
                ),
                1,
            )
        });
        let reach = handlers(&corpus);
        let sets = authority_sets(file(&corpus, AUTHORITY_FILE));
        let violations = verdict(&reach, &sets);
        assert!(
            violations
                .iter()
                .any(|v| v.starts_with("NoopTaskHandler (kind `noop`) destroys artifact content")),
            "a `noop` that emits `{event}` must turn the verdict red; got {violations:#?}"
        );
    }
}

#[test]
fn the_verdict_reports_every_kind_of_disagreement() {
    let reach = |handler: &str, kind: &str, objects: &[Object]| HandlerReach {
        handler: handler.to_owned(),
        kind: kind.to_owned(),
        reached: objects.iter().map(|o| (*o, "path".to_owned())).collect(),
    };
    let set = |kinds: &[&str]| kinds.iter().map(|k| (*k).to_owned()).collect();
    let sets = AuthoritySets {
        destructive: set(&["purge", "archive", "stale", "orphan", "loose"]),
        content: set(&["purge", "stale", "orphan", "guess"]),
        record: set(&["archive"]),
    };
    let handlers = [
        // Agree: content in the content group, record in the record group,
        // nothing in neither.
        reach("Purge", "purge", &[Object::Content]),
        reach("Archive", "archive", &[Object::Record]),
        reach("Tick", "tick", &[]),
        // Disagree.
        reach("Stale", "stale", &[]),
        reach("Both", "both", &[Object::Content, Object::Record]),
        reach("Undeclared", "undeclared", &[Object::Content]),
        reach("Loose", "loose", &[Object::Record]),
        // In a group but not in the set, on a path with a by-name hop.
        HandlerReach {
            handler: "Guess".to_owned(),
            kind: "guess".to_owned(),
            reached: BTreeMap::from([(
                Object::Content,
                "A::run (a.rs:1) — by name → B::f (b.rs:2) — `ArtifactPurged { … }`".to_owned(),
            )]),
        },
    ];
    let got = verdict(&handlers, &sets);
    let expect = [
        "Stale (kind `stale`) reaches no destructive trace",
        "Both (kind `both`) destroys both",
        "Undeclared (kind `undeclared`) destroys artifact content but `undeclared` is in \
         neither",
        "Loose (kind `loose`) destroys the audit record but `loose` is declared as \
         destructive.",
        "`orphan` is declared destructive but no production `TaskHandler`",
        "Guess (kind `guess`) destroys artifact content but `guess` is declared as not \
         destructive, in DESTROY_CONTENT_TASK_KINDS.",
    ];
    for prefix in expect {
        assert!(
            got.iter().any(|v| v.starts_with(prefix)),
            "missing `{prefix}…` in {got:#?}"
        );
    }
    assert_eq!(
        got.len(),
        expect.len(),
        "unexpected verdict lines: {got:#?}"
    );
    let guess = got
        .iter()
        .find(|v| v.starts_with("Guess "))
        .expect("the by-name case is reported");
    assert!(
        guess.contains("A hop marked `by name`"),
        "a path with a by-name hop carries the over-approximation note: {guess}"
    );
}

// ---------------------------------------------------------------------------
// The classifier, on the shapes it has to tell apart
// ---------------------------------------------------------------------------

fn classify(snippet: &str) -> Vec<bool> {
    classify_in(snippet, &Owner::Free)
}

fn classify_in(snippet: &str, owner: &Owner) -> Vec<bool> {
    let lexed = lex("snippet.rs", format!("fn f() {{\n{snippet}\n}}\n"));
    lexed
        .offsets("ArtifactPurged")
        .iter()
        .map(|at| content_construction(&lexed.code, *at, "ArtifactPurged", owner).is_some())
        .collect()
}

#[test]
fn the_classifier_tells_construction_from_pattern() {
    for construction in [
        "let e = EventToAppend::new(DomainEvent::ArtifactPurged(p));",
        "xs.map(|p| DomainEvent::ArtifactPurged(p)).collect::<Vec<_>>();",
        "vec![DomainEvent::ArtifactPurged(p)];",
        "let e = hort_domain::events::DomainEvent::ArtifactPurged(p);",
        "store.append(DomainEvent::ArtifactPurged(p), 1)?;",
        // A balanced group before the trace inside the same call.
        "emit(now(), DomainEvent::ArtifactPurged(p));",
        // A balanced block before the trace inside the same call.
        "run(|| { tick(); }, DomainEvent::ArtifactPurged(p));",
        // A macro call that is not `matches!`.
        "vec!(DomainEvent::ArtifactPurged(p));",
    ] {
        assert_eq!(
            classify(construction),
            vec![true],
            "construction: {construction}"
        );
    }
    for pattern in [
        "match e { DomainEvent::ArtifactPurged(p) => p, _ => q };",
        "match e { A(_) | DomainEvent::ArtifactPurged(_) => 1, _ => 2 };",
        "if let DomainEvent::ArtifactPurged(p) = &e.event { p }",
        "let DomainEvent::ArtifactPurged(p) = &e.event else { return };",
        "matches!(e, DomainEvent::ArtifactPurged(_));",
        // The climb to `matches!(` passes a balanced block on the way.
        "matches!({ e }, DomainEvent::ArtifactPurged(_));",
        "match e { Some(DomainEvent::ArtifactPurged(p)) => p, _ => q };",
        "match (e, s) { (DomainEvent::ArtifactPurged(_), S::Live) => 1, _ => 2 };",
        "match e { DomainEvent::ArtifactPurged(p) if p.n == 0 => 1, _ => 2 };",
        "match e { DomainEvent::ArtifactPurged(ArtifactPurged { n, .. }) => n, _ => 0 };",
        "let x = EventTypeKind::ArtifactPurged;",
        // A destructuring assignment binds, as a `let` does.
        "DomainEvent::ArtifactPurged(p) = e;",
        // A call of something else that happens to share the name.
        "other::ArtifactPurged(p);",
        "ArtifactPurged(p);",
        // `DomainEvent::ArtifactPurged` is a tuple variant: a brace after it
        // is not a construction of the event.
        "DomainEvent::ArtifactPurged { a: 1 };",
        // Declarations and type positions.
        "struct ArtifactPurged { a: u8 }",
        "impl ArtifactPurged { }",
        "impl Emit for ArtifactPurged { }",
        "fn g() -> ArtifactPurged { todo!() }",
    ] {
        assert!(
            classify(pattern).iter().all(|c| !c),
            "pattern or non-construction read as a trace: {pattern}"
        );
    }
    // The payload struct literal is a construction too (the declaration and
    // return-type shapes above are not).
    assert_eq!(classify("let p = ArtifactPurged { a: 1 };"), vec![true]);
    assert_eq!(
        classify("let p = events::ArtifactPurged { a: 1 };"),
        vec![true]
    );
    // `Self::ArtifactPurged(…)` is the event only inside `impl DomainEvent`.
    let in_event_enum = Owner::Impl {
        self_ty: EVENT_ENUM.to_owned(),
        trait_: None,
    };
    let elsewhere = Owner::Impl {
        self_ty: "Other".to_owned(),
        trait_: None,
    };
    assert_eq!(
        classify_in("let e = Self::ArtifactPurged(p);", &in_event_enum),
        vec![true]
    );
    assert_eq!(
        classify_in("let e = Self::ArtifactPurged(p);", &elsewhere),
        vec![false]
    );
}

#[test]
fn the_impl_header_reads_the_trait_and_the_self_type() {
    // A `where` clause is cut off before the header is split on `for`, so a
    // higher-ranked bound in it spelled with a space (`for <'a>`) cannot be
    // read as the trait/self separator; the `->` of an `Fn` bound in the
    // generics does not close them.
    for (header, trait_, self_ty) in [
        ("impl Foo {", None, "Foo"),
        ("impl<T> Foo<T> {", None, "Foo"),
        (
            "impl<S: EventStore> TaskHandler for Handler<S> where S: for <'a> Fn(&'a u8) {",
            Some("TaskHandler"),
            "Handler",
        ),
        ("impl<F: Fn() -> u8> Bar for Baz<F> {", Some("Bar"), "Baz"),
        ("impl ports::Port for Adapter {", Some("Port"), "Adapter"),
    ] {
        let lexed = lex("snippet.rs", format!("{header} }}\n"));
        assert_eq!(
            impl_header(&lexed.code, 0),
            Some((trait_.map(str::to_owned), self_ty.to_owned())),
            "{header}"
        );
    }
}

#[test]
fn a_path_hop_is_labelled_by_its_owner() {
    let at = |owner: Owner| FnDef {
        file: 0,
        name: "m".to_owned(),
        owner,
        body: 0,
        end: 0,
        line: 1,
        params: Vec::new(),
        ret: String::new(),
        has_self: false,
    };
    assert_eq!(at(Owner::Free).label(), "m");
    assert_eq!(at(Owner::Trait("Port".to_owned())).label(), "Port::m");
    assert_eq!(
        at(Owner::Impl {
            self_ty: "UseCase".to_owned(),
            trait_: None
        })
        .label(),
        "UseCase::m"
    );
}
