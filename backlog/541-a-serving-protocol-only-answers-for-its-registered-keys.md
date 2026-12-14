# 541 — A serving protocol only answers for its registered repository keys

**Issue:** #469 · **Sequence:** first implementation item; this is the isolation
precondition for admitting arbitrary registered format keys.

**Governing decisions.** ADR 0008 keeps format HTTP crates behind application
ports. ADR 0031 requires virtual name ownership to stay fail-closed. A format
handler's `format_key()` plus `alias_formats()` is the one statement of the
repository keys its protocol speaks; a serving crate states its own protocol,
and the composition root joins the two. This item adds no operator setting,
new protocol route, or handler crate split.

## What is actually broken

Maven checks the resolved repository's format against `SERVED_FORMATS` before
serving (`crates/hort-http-maven/src/lib.rs:95-100`, `:179-203`). No production
`repo.format` comparison exists under `crates/hort-http-{pypi,npm,cargo,oci}/src`.
Those mounts already answer for a registered repository key whose format
speaks a different protocol when the requested artifact exists. With open
format admission, `/pypi/<key>/…`, `/npm/…`, `/cargo/…`, and OCI reads would
answer for further newly registered keys unless this gate lands first. The
same defect exists on writes: ingest currently catches a
format mismatch only after the wrong serving route has resolved the repository,
and the validation text discloses its real format
(`crates/hort-app/src/use_cases/ingest_use_case.rs:2664-2690`).

There is no one per-crate resolver to patch. A serving route obtains a
`Repository` through **two** paths. The access-use-case census has npm 5,
PyPI 6, cargo 6, OCI 11, and Maven 1 production sites. PyPI's sixth is
`resolve_by_id(Read)` for a virtual member's PEP 658 metadata
(`crates/hort-http-pypi/src/metadata_endpoint.rs:383-399`). The second path is
`ArtifactUseCase::{find_visible_by_path, find_visible_by_id,
list_by_raw_name_visible, list_distinct_names_visible}`: each resolves a
repository internally and returns it (`crates/hort-app/src/use_cases/artifact_use_case.rs:909-929`,
`:1240-1270`, `:1530-1545`, `:1556-1575`). Those methods have **24 further
production call sites** in the serving crates: npm 5, PyPI 6, cargo 4, OCI 4,
Maven 5. Their production callers outside those crates consist only of
`WheelMetadataUseCase`, itself reached from PyPI serving, so a required served-set
parameter on all four signatures can be compile-enforced without a non-serving
exception.

The main read routes use the second path as their **first** repository
resolution: PyPI root index `GET /{repo}/simple/`
(`hort-http-pypi/src/lib.rs:529-532`), PyPI file download (`:700-703`), cargo
download (`hort-http-cargo/src/lib.rs:421-424`), scoped and unscoped npm tarball
(`hort-http-npm/src/lib.rs:415-418`), and OCI blob `GET`/`HEAD`
(`hort-http-oci/src/blobs.rs:433-437`). On an artifact hit, the download
routes do no access-use-case resolution; PyPI's root index never does one.
On a miss, the download routes call the access use case inside the
`NotFound { entity: "Artifact" }` arm to decide pull-through (PyPI `:700-718`,
cargo `:421-439`). A gate covering only the first census can therefore answer
404 on a wrong-format miss yet serve **200 with bytes on a hit**; a wrong-format
PyPI root index can answer 200 with another format's package names. Both were
observed by a reviewer driving the real routers. Cargo `config.json` also
uses `find_by_key_unchecked` (`hort-http-cargo/src/lib.rs:240-242`) and answers
200 for a PyPI repository today.

OCI uploads, manifest writes and deletes obtain a repository through
`WriteRepoAccess` and `DeleteRepoAccess`: both have production users only in
OCI; `ReadRepoAccess` has no production user. Their shared resolver uses
`state.repositories.find_by_key` (`crates/hort-http-core/src/authz/extractors.rs:573-600`).
Filtering only access-use-case calls leaves that write surface open. OCI's
global catalog calls `list_visible` and must not list repositories the OCI
protocol cannot serve (`crates/hort-http-oci/src/catalog.rs:141-160`).

There is also a live ingest defect for aliases. PyPI stamps
`RepositoryFormat::Pypi` at `crates/hort-http-pypi/src/lib.rs:429`, and npm
stamps `Npm` at `crates/hort-http-npm/src/lib.rs:940`. Their handlers register
`poetry` and `yarn`/`pnpm`, respectively
(`crates/hort-formats/src/pypi.rs:738-749`,
`crates/hort-formats/src/npm.rs:515-525`). Ingest refuses
`coords.format != repo.format` (`ingest_use_case.rs:2682-2686`), so a publish
through the matching protocol into one of those alias repositories is refused
with a format mismatch. A reviewer's router probes observed the publish
refusal for all three aliases. Prefetch stamps `repo.format`
(`crates/hort-app/src/task_handlers/prefetch_ingest.rs:839`), but pull-through
has the same mismatch: PyPI and npm stamp protocol constants in
`upstream_pull.rs:230` and `:311`; a `poetry` proxy returned 500 on a verified
pull. Maven's hosted `PUT` stamps `repo.format.clone()`
(`crates/hort-http-maven/src/lib.rs:748`), but its download path takes
coordinates from `MavenFormatHandler::parse_download_path`, which stamps
`RepositoryFormat::Maven` (`crates/hort-formats/src/maven/coords.rs:423`,
`:456`, `:473`), and sends them unchanged to verified ingest
(`crates/hort-http-maven/src/upstream_pull.rs:284-305`). A `gradle` proxy
therefore returned **500 ingest failed**, with `format mismatch: repository
mirror is gradle, coords declare maven`, in the same probes. This shipped
Gradle defect has the same root cause and fix and belongs in this item.
Cargo also stamps a constant (`crates/hort-http-cargo/src/lib.rs:797`). OCI's
real coordinate stamps are `oci_blob_coords`, `oci_manifest_coords`, and
`oci_group_coords` (`crates/hort-http-oci/src/coords.rs:62`, `:82`, `:110`);
`uploads.rs:449-453` redundantly re-stamps the blob coordinates. Cargo and
OCI have no registered aliases today, so their mismatch is latent.

### Re-runnable source census

Run these at the implementation revision, separate production code from
`#[cfg(test)]` bodies, and record any changed counts before editing:

```bash
rg -n 'repo\.format|SERVED_FORMATS|VIRTUAL_SERVE_FORMATS|UPSTREAM_PROXY_FORMAT' \
  crates/hort-http-{maven,pypi,npm,cargo,oci}/src
rg -n 'repository_access_use_case' \
  crates/hort-http-{maven,npm,pypi,cargo,oci}/src
rg -n '\.(find_visible_by_path|find_visible_by_id|list_by_raw_name_visible|list_distinct_names_visible)\(' \
  crates/hort-http-{maven,npm,pypi,cargo,oci}/src
rg -n 'content_reference_use_case|virtual_resolution_use_case|wheel_metadata_use_case' \
  crates/hort-http-{maven,npm,pypi,cargo,oci}/src
rg -n 'resolve_repository\(|find_by_key\(' \
  crates/hort-http-core/src/authz/extractors.rs
rg -n 'repo_access\b|find_repo_id_by_key_unchecked|exchange_anonymous' \
  crates/hort-app/src/use_cases/oci_token_exchange_use_case.rs
rg -n 'format: RepositoryFormat::|\.format = RepositoryFormat::|repo\.format\.clone\(\)' \
  crates/hort-http-{pypi,npm,cargo,oci,maven}/src crates/hort-formats/src \
  crates/hort-app/src/task_handlers/prefetch_ingest.rs
```

The source count includes calls returning a page or a metric label; inspect
their purpose instead of treating every call as an artifact resolution. In
particular, `metric_label` is not a serving decision, while the OCI catalog
page is. Keep the explicit by-id PyPI member lookup in the inventory. Trace
`ContentReferenceUseCase`, `VirtualResolutionUseCase`, and
`WheelMetadataUseCase` per route to prove whether a gated resolution precedes
their repository use; their 17 production references are not proof of such an
order. Inspect handler-side coordinate construction as well as HTTP crate
stamps, including the three Maven download coordinate shapes.

### What is NOT broken

- The registry already places aliases under the same handler `Arc`
  (`crates/hort-formats/src/lib.rs:95-100`, `:145-163`). Registration itself
  does not need another alias list.
- Maven's key gate already collapses wrong-format and missing repositories to
  `Repository NotFound` (`crates/hort-http-maven/src/lib.rs:179-203`). Its coverage
  must be retained while its hand-written `SERVED_FORMATS` is removed.
- Ingest's format-equality check is valid as a storage invariant; it prevents
  cross-format bytes from landing. This item moves the serving refusal before
  ingest and makes the serving crate stamp the repository identity that ingest
  requires. **It does relax ingest's check, and the correction is this item's
  own — see "The check carried two invariants" below.** (The sentence that
  stood here said it did not. The stamping half was implemented against it and
  the implementation review measured the consequence.)
- `hort-http-oci` serves no virtual repositories today. Its virtual-serving
  answer stays empty even though its normal read/write routes gain the gate.

## Target form

Each mounted serving crate already declares the protocol it implements as
`UPSTREAM_PROXY_FORMAT` (`crates/hort-http-pypi/src/lib.rs:83`,
`crates/hort-http-npm/src/lib.rs:70`, `crates/hort-http-cargo/src/lib.rs:57`,
`crates/hort-http-oci/src/lib.rs:44`, `crates/hort-http-maven/src/lib.rs:93`). At composition,
derive `registry_keys_speaking(protocol)` from the registry's keys and each
resolved handler's protocol (`protocol_format` is defined at
`crates/hort-domain/src/ports/format_handler.rs:1155-1169`). Hand that set to
the mounted serving crate as a **required** value. The Maven, npm, PyPI and
Cargo `VIRTUAL_SERVE_FORMATS` answer is derived from the same join, rather than
remaining a parallel hand-kept declaration. Maven's `SERVED_FORMATS` also
collapses into this derivation. Leave `registry_keys_speaking` a pure function
over `(&handler map, &protocol)` so the next item can re-type its input without
moving the join. Expose each crate's protocol to the composition root as needed;
`hort_http_cargo::INDEX_UPSTREAM_URL_PROTOCOL` is an existing public precedent.
No production per-crate `SERVED_FORMATS` or new alias list may repeat
`alias_formats()`. A literal served set in `hort-http-core::test_support::build_mock_ctx`
is permissible: that crate does not depend on `hort-formats` and cannot derive
one; the serving crates' in-crate router fixtures supply their derived sets.

Deriving the virtual-serving sets makes `yarn`, `pnpm`, and `poetry` virtual
repositories apply-admissible for the first time. This is the intended
operator-visible consequence: each alias resolves to the same handler `Arc`
and the same mounted protocol whose crate runs the virtual name-pinning walk;
apply still requires member and virtual formats to be equal. It reverses the
hand-kept-declaration position argued at
`crates/hort-server/src/format_capabilities.rs:98-106` and pinned by
`the_virtual_serve_set_is_what_the_serving_crates_declare` and
`gradle_is_virtual_capable_because_the_maven_crate_serves_it` (`:339-366`).
Replace that comment and both tests with the derived-set contract, and replace
each of the four `every_declared_virtual_format_is_served_through_a_virtual`
tests with the same served-through-a-virtual loop over its **derived** set.
Keep OCI's virtual-serving set empty. The old row-12 message in
`crates/hort-config/src/desired.rs:1355-1362` says no serve-time format check
exists; revise it to say that serve-time resolution checks whether the member's
format belongs to the mounted protocol but does not compare the member's
format for equality with the virtual's. Keep the apply-time equality refusal.

The served set is required **at every resolution that returns a `Repository` to
a serving route**, including the four `ArtifactUseCase` methods, access-use-case
key/id lookups, virtual-member resolution, and the `WriteRepoAccess` /
`DeleteRepoAccess` extractor path. Structure the serving API so omitting it is
a compile error. `AppContext`'s use-case fields are public and non-serving
callers legitimately need unscoped resolution, so a separate **DB-free source
guard**, with no allow-list, must also reject every unscoped resolution method
named by an `hort-http-<format>` crate. Required signatures **and** this guard
are mandatory; an optional builder field, a route-local afterthought check,
or a new gate beside an ungated serving resolver does not meet the requirement.
Ensure a cached `Extension<Arc<Repository>>` cannot bypass the check on a
second extraction (`crates/hort-http-core/src/authz/extractors.rs:577-591`):
gate before insertion and make the cache gate-only if it otherwise exposes a
raw repository. Keep non-serving admin and system lookups available for their
own purposes. OCI catalog enumeration filters to keys the OCI mount serves.
This is the repository-resolution placement of the active-operation predicate:
when active/detached state is added later, the same required resolution
boundary will carry both the served-set and active checks. At virtual-member
resolution, a served-set refusal means **resolution failed**, not "member
absent". `resolve_members` currently skips `NotFound` members before the
non-proxy name-ownership phase (`virtual_resolution.rs:111-120`, `:206-222`);
collapsing a protocol refusal into that skip could let a lower-priority proxy
serve a name a non-proxy member owns. Preserve the visibility-denial skip, but
propagate a distinct protocol refusal and stop the virtual walk. Apply's
same-format rule makes this specific mismatch unreachable through normal
configuration today; the later detached check reuses this boundary where a
refusal is reachable.

**The OCI token exchange is part of this protocol surface and has two grant
sites.** The credentialed path resolves an id by key through
`find_repo_id_by_key_unchecked` without a format
(`crates/hort-app/src/use_cases/oci_token_exchange_use_case.rs:615-642`).
`exchange_anonymous` resolves a full `Repository` and grants `pull` for any
public repository (`:364-382`); its comment calls this the "IDENTICAL
predicate the consume side applies". Give the exchange a required OCI served
set and enforce it on **both** grant paths, so the mint and consume predicates
remain identical and neither grants a scope for a non-OCI repository.

Two things that decision rests on, so neither is re-derived:

- **It is hygiene, not a vulnerability.** There is no existence oracle to close:
  `GrantedActions::empty()`, returned for a missing repository, *is*
  `GrantedActions::Nothing` (`:967-979`), which is also what a principal with no
  authorized action receives — the enum's own doc says so. A missing
  repository and a denied one are already indistinguishable on the wire, and
  this item must keep them so.
- **Without it the token is inert.** Once this item lands, an OCI route answers
  404 for a non-OCI repository, so a scope minted for one can never be
  exercised. A credential for a protocol that cannot serve the resource is
  exactly the accepted-but-inert surface ADR 0015 forbids one level up. The fix
  costs one required parameter, the same shape as every other placement here.

A wrong-protocol key is **indistinguishable from a missing key for the same
caller on the same route**. An anonymous OCI read of a missing repository
answers `401` with a challenge; an authenticated one answers `NAME_UNKNOWN`
`404` (`hort-http-oci/src/middleware/oci_auth.rs:503-531`). Neither path may
reveal the repository's real format, including on publish and OCI write/delete
routes. Do not rely on ingest's format-mismatch error as the public gate.

**Stamping rule, once:** every caller that submits coordinates to ingest
stamps them with the **resolved repository's** `format`, on publish and on
pull-through. This includes PyPI, npm, cargo, OCI upload and manifest writes,
and Maven's download coordinates; it does not change the repository's declared
identity. Preserve raw-byte, path and digest semantics while changing the
format stamp. Replace the stale comment at
`crates/hort-http-oci/src/uploads.rs:449-451` with a statement of the actual
invariant, for example:

```rust
// Ingest requires coordinates to carry the resolved repository's format.
```

The existing comment's claimed generic-format migration window is impossible
under ingest's equality check. No issue or backlog reference belongs in that
or any other code comment.

**Two stamping sites this item's list did not name**, both found while the
serving half was implemented, and both the same fact rather than a second one:

- `crates/hort-http-cargo/src/upstream_pull.rs:219` submits
  `CargoFormatHandler::parse_download_path`'s coordinates — stamped `Cargo` at
  `crates/hort-formats/src/cargo.rs:351` — to ingest unchanged, the same shape
  as Maven's download path. The census does list `cargo.rs:351` under
  "inspect handler-side coordinate construction"; the submission site is what
  was missing. Latent, because cargo registers no alias key.
- `crates/hort-app/src/task_handlers/oci_index_child_ingest.rs:531,557`
  (`child_manifest_coords`, `child_blob_coords`) build coordinates with
  `format: RepositoryFormat::Oci` and submit them to `ingest_verified` at
  `:1093` and `:1465`. `repo` is in scope at both call sites. This one is not
  in a serving crate, which is why the serving-crate wording missed it — and
  is the reason the rule above is stated over *callers of ingest* rather than
  over serving crates. The fact is still the resolved repository's and not the
  protocol's (ADR 0069 D1). Latent, because OCI registers no alias key.

  The census classifies both literals under the `composition` decision
  (`crates/hort-app/tests/format_decision_census.rs:802-825`, disposition
  `Exclusion`, "which part a row plays in a composition"). The coordinate
  stamp is not a composition fact: it answers which repository the
  coordinates belong to. Move those two site entries to the stamping
  decision and leave the composition row the facts it actually owns
  (`OciArtifactRole`, the media types, `ChildOutcome`).

  Two sibling constant stamps in the same family do **not** reach ingest and
  are therefore out of scope: `oci_membership_edge_backfill.rs:330` and
  `wheel_metadata_backfill.rs:308` build coordinates only to call a handler.

**One consequence this item records and does not change.** A curation rule's
format predicate is equality on the declared key (`format_matches`,
`crates/hort-domain/src/policy/curation.rs:246`), so a rule written
`format: pypi` does not evaluate a publish or pull-through into a `poetry`
repository; covering it needs `format: poetry` or `any`, both of which parse
today. Before this item those writes were refused outright, so the question did
not arise on these paths, and prefetch has always stored alias rows under the
alias key and matched them the same way. Whether a format-scoped rule should
instead match by *handler* is a product call, not this item's: it widens
`Block` in the safe direction and `Allow` in the unsafe one. It is queued as
design §6.10. Do not change `format_matches` here, and do not add a
documentation sentence that presumes either answer.

**The stamping half must not reach the integration trunk without the
served-set gate.** Maven is the one crate that already gates:
`resolve_maven_repo` (`crates/hort-http-maven/src/lib.rs:186-206`) refuses a
format outside `SERVED_FORMATS` with the same `NotFound` 404 envelope a
missing repository gets, and both the download and the upload path go through
it (`:241`, `:689`). That is the as-built precedent for the whole of §4.5, and
the reason the target form collapses `SERVED_FORMATS` into the derivation
rather than inventing a mechanism.

The other four crates have no such gate — `rg 'SERVED_FORMATS|repo\.format *==
|== *RepositoryFormat::|contains\(&repo\.format\)'` over the five
`hort-http-<format>` crates' production sources finds the Maven gate and
nothing else. So for PyPI, npm, cargo and OCI, ingest's
`coords.format != repo.format` refusal is today the only thing that answers a
cross-protocol *write*: a PyPI publish addressed to an `npm` repository, or an
OCI monolithic blob upload addressed to a `generic` one, is refused only
because the constant stamp disagreed with the repository. Stamping from the
resolved repository makes that comparison hold and the write succeed. Both
halves therefore belong to the same merge request; a release that carries the
stamp without the gate accepts cross-protocol writes on four protocols that
the one before it refused.

(An earlier revision of this paragraph claimed no serving crate gates at all.
That census used an equality-only regex and missed Maven's `.contains`.)

## The check carried two invariants — unit A2

`if coords.format != repo.format` is written three times
(`crates/hort-app/src/use_cases/ingest_use_case.rs:2682` in
`verify_repository_and_format`, `:5024` in `register_by_hash_inner`, reached by
`ingest_signature_manifest` through the first). One comparison, two independent
facts riding on it:

- **Consistency** — these coordinates describe this repository. Both sides come
  from the caller, so the check catches a caller that built them from something
  else.
- **Admission** — a protocol may only write into a repository its handler
  serves. That worked only because `coords.format` was a *protocol constant*: a
  second, independently sourced value that the repository could disagree with.

The stamping rule takes the second input away. For all 22 serving-crate ingest
call sites `coords.format` is now a copy of the repository ingest then loads by
the same id, so the comparison cannot be false and **admission is no longer
checked anywhere**. Measured, five crafted router probes on the committed tree
against the same probes with only that path's stamp reverted:

| Input | Stamp reverted | With the stamp |
|---|---|---|
| PyPI publish into an `npm` hosted repository | `400 format mismatch`, no row | `200`, row committed, metadata format `Npm` |
| PyPI anonymous download from an `npm` proxy, cache miss | `500`, no row | `200`, upstream bytes served, row committed |
| OCI monolithic blob upload into a `generic` repository | `500`, no row | `201`, row committed |
| cosign signature manifest into a `podman` repository | `500`, no row | `201`, manifest row committed |
| npm publish into a `bower` repository — a key **no handler registers** | `400 format mismatch`, no row | `200`, row committed, metadata format `Bower` |

The last row is a state three places in the tree call unreachable and rely on:

- `crates/hort-app/src/use_cases/ingest_use_case.rs:7315-7335`, the guard test
  `a_repository_no_handler_serves_cannot_hold_an_artifact`, whose doc names
  ingest's check as the mechanism — and which still passes, because it sets
  `coords.format = route_format` by hand (`:7350`, `:7362`, `:7375`), a
  submission no route makes any more. It now pins a refusal no producer can
  trigger: *"a test standing on one proves a behaviour production cannot show"*
  (CLAUDE.md).
- `crates/hort-app/src/use_cases/upstream_index_cache_invalidator.rs:28-36`:
  *"`bower` / `conda`, which no handler claims. The latter is unreachable in
  practice … ingest refuses coords whose format differs from the repository's,
  so a repository whose format no handler serves holds no artifact to reject."*
  Its no-handler arm returns `Ok(0)` (`:114-116`), so such a row's rejection
  leaves the cached upstream index live until TTL with nothing naming it.
- `docs/plans/format-core-boundary.md:540-543`, the argument that refusing the
  43 handler-less names "loses no data".

And it reverses #472 inside the same `[Unreleased]` window
(`CHANGELOG.md:137-139`; the comment that fix added is
`ingest_use_case.rs:1714-1721`).

### The decision: separate the two, do not relocate one

**Keep the equality check, and add an admission check the handler answers.**
The gate of §4.5 is not a substitute for either: it decides what a *route*
answers for, at the HTTP boundary, and is enforced partly by a source guard
whose own stated blind spot is a resolution reached through a helper or a
macro. A storage-boundary invariant that no missed call site can bypass
belongs behind it.

The admission fact is the format's own declaration, not a list — and it is
**the registry's own relation over that declaration, not a second one**:

```rust
// in `verify_repository_and_format`, which gains `handler: &dyn FormatHandler`.
// The comparison is on the rendered key, both halves, because that is the
// relation `registry_of` builds: it inserts `format_key()` and every alias's
// `to_string()` as map keys, and a repository resolves its handler by
// `repo.format.to_string()`. A typed `alias_formats().contains(&repo.format)`
// is a different relation and can disagree — see below.
let key = repo.format.to_string();
handler.format_key() == key
    || handler.alias_formats().iter().any(|a| a.to_string() == key)
```

`FormatHandler::alias_formats` is defined as *"the repository formats, other
than `format_key`'s own, whose clients speak this handler's protocol — so a
repository declared with one of them is served by this handler"*
(`crates/hort-domain/src/ports/format_handler.rs:1183-1203`); the five shipped
handlers declare `[Gradle]`, `[Yarn, Pnpm]`, `[Poetry]` and twice none
(`crates/hort-formats/src/maven/mod.rs:511`, `npm.rs:523`, `pypi.rs:747`).

**Why not typed containment.** `registry_of` renders both the primary and every
alias into string keys (`crates/hort-formats/src/lib.rs:150-152`), while
`RepositoryFormat` carries both named variants and `Other(String)` for the same
name — `Display` writes `Other(name)` verbatim
(`crates/hort-domain/src/entities/repository.rs:235`), `Deserialize` is derived
(`:23`) so `Other("conda")` is constructible without `FromStr`, and
`("conda", || Conda)` is a known format (`:145`). A handler declaring
`alias_formats() == &[Other("conda")]` therefore registers the key `"conda"`,
a repository declared `conda` is `Conda`, the registry resolves that handler
for it — and typed containment says no. Mixing a string comparison for the
primary with a typed one for the aliases makes the storage check and the route
gate two *inequivalent* derivations of one declaration, which is the drift
this initiative exists to remove. No shipped handler declares such a pair; this
is a contract defect, not a shipped regression.

So A2 also **pins the declaration canonical where it is consumed**: `registry_of`
refuses a handler whose `format_key()` or any `alias_formats()` entry does not
render to a key that parses back to the same value. A handler declaring
`Other("conda")` is a bug in that handler, and the composition root is where it
must fail loudly rather than register a key that means something else to the
next consumer. `registry_of` already panics on a key two handlers claim
(`crates/hort-formats/src/lib.rs:153-159`), so the refusal has a precedent and
a place. With that pin, the two relations are equivalent by construction and
§4.0's validated key newtype later subsumes both.

With that correction this is ADR 0069 D1 applied, not amended: one author, and
`registry_keys_speaking` derives §4.5's served set from the same declarations
through the same relation.

**What the check proves, stated precisely:** *the handler the caller passed
declares this repository's format.* Not "a registered handler serves it" — the
use case does not receive the registry and cannot prove the instance it was
handed is in it. Every one of the 26 production callers passes either a
built-in handler or one it selected from the registry, so the weaker statement
is the true one and is sufficient; closing the gap would need a registry or
identity check at this layer, which ADR 0008's layering does not want.

Every ingest entry point already holds `handler: &dyn FormatHandler`
(`ingest_inner:4099`, `register_by_hash_inner:4977`,
`ingest_signature_manifest:1714`), so the parameter costs no threading.
`register_by_hash_inner` re-types the comparison at `:5024`; it calls
`verify_repository_and_format` instead, so the rule has one site.

Consequences this unit must carry:

1. **The three texts above are re-pointed** at the admission check, and the
   guard test is rewritten to drive a submission a route actually makes — the
   five probes above with their expected values inverted back to refusals,
   one per protocol. A probe that sets `coords.format` by hand is the thing
   being removed, not the replacement.
2. **Test doubles that pair a handler with an alias repository must declare
   that alias.** Eight `hort-app` tests fail under the check as measured; three
   are triaged — `crates/hort-app/src/task_handlers/prefetch_ingest.rs:2745-2747`
   pairs `RepositoryFormat::Gradle` with `MavenDispatchStub`, which declares no
   alias while the real `MavenFormatHandler` declares `[Gradle]`. That is the
   double-disagrees-with-production hazard CLAUDE.md describes, and the fix is
   the stub declaring what the handler declares — never relaxing the check.
   Triage the remaining five.
3. **The two `Other("future-…-alias")` pins** (`finalize_ingests_under_the_
   resolved_repositorys_format`, cargo `pull_is_stored_under_the_resolved_
   repositorys_format`) need a handler stub that declares the future alias.
   That is a stronger pin than the present one: it exercises the alias
   admission path rather than only the stamp.
4. **The stamp becomes safe to land without §4.5's gate**, so the
   same-merge-request constraint recorded above is discharged by this unit
   rather than by merge discipline. Keep the units in one merge request anyway
   — the reason is now the changelog, not correctness.
5. **#472's changelog entry was not true, and has been corrected on the
   0.20.0 promotion branch** (`794051257`). It said the push *"now returns a
   validation error, as every other push already did"*; the refusal is a
   `DomainError::Validation` internally, but the OCI manifest-write handler
   maps every non-`Conflict` ingest error to `OciError::Internal`
   (`crates/hort-http-oci/src/manifests_write.rs:1033-1039`), so a client sees
   `500 INTERNAL` — and an OCI blob push answered `500` too
   (`uploads.rs:509-511`), which is what made the comparison wrong as well. The
   entry now states the behaviour and the remedy and names no response shape.
   Unit B changes the *wire* answer for a wrong-protocol key to the missing-key
   response; that is its own entry, and it no longer contradicts the one beside
   it.

### Also in unit A2

- **The Maven follower leg has no isolating test.** `crates/hort-http-maven/src/upstream_pull.rs:292`
  (`let follower_coords = ingest_coords.clone();`) reverted alone **survives**
  the whole crate suite, 110 passed. `try_upstream_maven_pull` is under
  `#[tracing::instrument]`, where `lcov` has no line records, so by this item's
  own acceptance the line is unproven. The failing case is a `gradle` proxy
  coalescing as a follower behind a `maven` leader for the same jar — the
  shipped defect on its second leg. A test exists and was shown to fail under
  the mutant; model it on `sha256_still_coalesces_across_upstream_origins`.

- **Seed import is a third ingest caller and a deliberate exception.**
  `crates/hort-app/src/use_cases/seed_import_use_case.rs:357` stamps
  `item.format` — column 2 of the operator's TSV
  (`crates/hort-server/src/cli/seed_import.rs:252-258`) — and dispatches the
  handler from the same value (`:341-346`). It is the one caller for which the
  equality check still compares two independently sourced values, which is the
  second reason not to delete it. The stamping rule's wording above is
  therefore "every caller that submits coordinates to ingest stamps them with
  the resolved repository's format, **except seed import, where the operator
  declares the format and ingest's equality check is what holds the
  declaration to the repository**". Record this disposition in the census
  alongside the two site entries unit B moves.

### A review-practice note this unit does not have to act on

Seven of the eight router-level stamp tests observe the stamp only *through*
ingest's refusal. The committed row's `format` is written from `repo.format`
(`ingest_use_case.rs:4361`, *"The repository's `format` is the authority
here"*), not from the coordinates, so `metadata.format == Poetry` holds
whatever the route stamped once ingest accepts. Measured: with both equality
checks neutralised **and** every publish and pull stamp reverted, exactly one
of the five serving suites fails — Maven's
`alias_proxy_cache_miss_pulls_through_under_the_repositorys_format`, on
*"the jar's group is keyed under the proxy's format"*. A stamp test that must
survive a change to where the check lives asserts the group key or the
coordinate directly.

## A stub's alias list is a seventh copy of a format's own fact — unit D

Unit A2's review measured it: **seven hand copies** of the three shipped alias
declarations live in `hort-app`'s test code — the three prefetch dispatch stubs
(`crates/hort-app/src/task_handlers/prefetch_ingest.rs:1424`, `:1567`, `:1750`),
the no-handler guard's protocol table
(`crates/hort-app/src/use_cases/ingest_use_case.rs:7398`, `:7402`, `:7406`) and
the seed-import harness (`seed_import_use_case.rs:544`). All seven agree with
`crates/hort-formats/src/{npm.rs:523,pypi.rs:747,maven/mod.rs:511}` today, and
nothing holds them there: ADR 0008 forbids `hort-app` from depending on
`hort-formats`, so the compiler cannot compare them.

**The silent direction is a stub that declares MORE than its handler.** The
guard then admits a write production refuses and stays green — a test standing
on a capability the system does not have, which is the round-tripping-double
rule from CLAUDE.md one step out: a double must refuse what production refuses.
A stub that declares *less* fails loudly, as all eight A2 fixtures did.

**Not a source-scan guard.** This one would have to compare declaration
*values* across three spellings — a `&[…]` literal in a trait impl, a `vec![…]`
builder argument, a struct field — and decide which stub stands for which
shipped handler. That is a small type checker written against token streams,
with a blind spot at every new spelling, which is the failure mode this
repository's own guards document. The reviewer's shape is better and is the
one to build:

1. **One table in `hort_app::use_cases::test_support`** — already
   `test-support`-gated and already the home of `StubFormatHandler` — holding
   key and aliases per shipped protocol, plus one constructor that builds a
   stub from it. The guard's table, the seed-import harness and the three
   dispatch stubs take their aliases from it: one copy instead of seven.
2. **One typed agreement test in `crates/hort-server/tests/`**, asserting in
   both directions that the table equals what `compiled_in_format_handlers()`
   declares. `hort-server` depends on `hort-formats` and dev-depends on
   `hort-app` with `test-support` (`crates/hort-server/Cargo.toml:138`,
   `:297`), so both sides are visible to the compiler there, and
   `tests/upstream_index_projection_key_agreement.rs` is the precedent for
   exactly this shape. It runs under `cargo test --workspace` by being a
   `tests/` target.

Not `hort-formats`' own tests: that crate depends on `hort-app` today
(`crates/hort-formats/Cargo.toml:18`), a dependency this initiative removes.

**Order: after units B and C.** It touches no production code and blocks
nothing; it is the last of the four.

## Acceptance

- Red-before-green router tests show the current wrong-format **hit** path:
  seed a released artifact at the exact protocol path each download computes,
  and seed an indexed package at the path/name each index or listing computes.
  Show the bytes or package name leak before the fix, then the refusal after it.
  An empty repository or absent artifact alone cannot satisfy this criterion.
  Cover at least PyPI root index and file download, cargo download and
  `config.json`, npm tarball, and OCI blob `GET`/`HEAD`. Record the red output;
  the reviewer already observed 200 on PyPI/cargo hits and the PyPI index.
  Also reproduce the `poetry`, `yarn`, and `pnpm` publish mismatch before
  changing the stamp; the reviewer's probes observed all three.
- For every mounted protocol, its own key and every registered alias are
  admitted, while a wrong-protocol key is **indistinguishable from a missing
  key for the same caller on the same route**. Exercise anonymous and private
  visibility, hit and miss reads, publish and OCI writes; compare actual
  status, headers and bodies. Anonymous OCI missing-key reads may answer 401
  with a challenge, so this is not a blanket 404 assertion. No response
  exposes the repository's real format.
- The OCI token exchange grants nothing for a repository of another registered
  protocol in **both** credentialed and `exchange_anonymous` paths; anonymous
  public non-OCI repositories mint no `pull` scope. A missing repository and
  a denied one stay byte-identical on the wire.
- OCI GET/HEAD, blob upload, manifest write, and manifest delete/cancel
  paths go through the required served-set gate, including both authz
  extractors. A wrong-format repository is refused before body ingestion or
  deletion. The OCI catalog excludes it. The cached-repository extractor
  path cannot bypass the check.
- Required serving signatures **and** a DB-free, no-allow-list source guard in
  the `crates/hort-app/tests/` family establish that every serving resolution
  supplies its served set and no serving crate calls an unscoped method. Cover
  the four `ArtifactUseCase` methods, access-use-case siblings (including
  `find_by_key_unchecked`), extractors and raw repository-port lookups. A
  route cannot recover an ungated `Repository` through a sibling method.
  Re-run **both** resolution censuses, trace the three other use cases per
  route, and account for every production serving call, including PyPI's
  by-id metadata path. Mutate a representative bypass into a serving source
  and show the guard fails.
- A virtual-member test makes a non-proxy owner fail the served-set check while
  a lower-priority proxy could serve the same name: resolution fails closed
  and the proxy is not probed. A separate visibility-denied member still takes
  the existing skip path. The served-set refusal must not be encoded as the
  `NotFound` that means a member is absent or unreadable.
- Maven's old list and the four hand-kept `VIRTUAL_SERVE_FORMATS` declarations
  are gone. Derivation tests cover `gradle`, `poetry`, `yarn`, and `pnpm`, and
  a caller-built registry demonstrates that adding or removing an alias
  changes served and virtual sets without editing a serving crate. Replace
  each of the four `every_declared_virtual_format_is_served_through_a_virtual`
  tests with its existing HTTP virtual-serving loop over the **derived** set;
  a set-only assertion does not prove apply-admitted keys are served. Prove
  `yarn`, `pnpm`, and `poetry` virtuals are apply-admissible and can read from
  hosted and pull-through proxy members; OCI still contributes no virtual set.
- Publish into `poetry`, `yarn`, and `pnpm` repositories succeeds with
  coordinates stamped from `repo.format`; publish into a repository of a
  different protocol remains indistinguishable from a missing key. Verified
  pull-through into **`gradle`, `poetry`, `yarn`, and `pnpm` proxies succeeds**,
  including through an alias virtual's proxy member. Pin the stamp for cargo
  and OCI coordinate construction so a future alias works without an HTTP-crate
  edit. The OCI migration-window comment is corrected.
- The two sites named above carry the stamp too: cargo pull-through, and the
  OCI index-child ingest handler's `child_manifest_coords` /
  `child_blob_coords`. Both are latent, so neither can be shown red through a
  router; pin each with a format key no handler registers and prove the pin by
  reverting the stamp and watching the test fail. The census's two site entries
  move out of the `composition` row. No format literal remains in
  `crates/hort-app/src/task_handlers/oci_index_child_ingest.rs`'s coordinate
  builders.
- Add one concise `CHANGELOG.md` entry under `[Unreleased]` for the observable
  behavior: wrong-protocol reads and writes take the missing-key response
  (404 where a missing key answers 404, with OCI's anonymous challenge retained);
  alias publish and pull-through work; alias virtuals become apply-admissible;
  non-OCI repositories leave the OCI catalog and token grants. Update
  `docs/adr/0031-virtual-repository-aggregation.md:132-134`,
  `docs/architecture/how-to/declare-gitops-config.md:162-170`, and
  `docs/architecture/reference/apply-time-linter-rows.md:59` to describe the
  derived virtual set, and correct the stale `format_capabilities.rs` comment,
  its two tests and the `desired.rs:1355-1362` message.
- Tests for this item use mock ports and do not require a database. Any test
  added that actually opens Postgres carries `#[serial(hort_pg_db)]`. For each
  changed function, the change adds no uncovered lines: inspect the whole
  function with `cargo llvm-cov --show-missing-lines`, and use a killed mutation
  where instrumentation leaves no line records.
- Preserve the existing repository-404 lookup signal with the non-disclosing
  `format="unknown"` label. New public application methods carry
  `#[tracing::instrument(skip(self))]` without `err`; privilege denials retain
  their explicit `info!` audit signal. No URL or repository key becomes a new
  metric label.
- **Unit A2.** Admission is checked from the handler's own declaration at a
  single site, and the equality check survives beside it. The five cross-protocol
  probes above are refused again — PyPI into `npm` hosted and `npm` proxy, OCI
  monolithic into `generic`, a cosign manifest into `podman`, npm into `bower`
  — each shown passing on the committed tree and failing with the admission
  check removed. `a_repository_no_handler_serves_cannot_hold_an_artifact` drives
  a submission a serving route actually makes; no test in it sets
  `coords.format` by hand. The three texts that name the equality check as the
  no-handler mechanism are re-pointed. Every test double that pairs a handler
  with an alias repository declares that alias, and no refusal was relaxed to
  make a fixture pass; all eight failing `hort-app` tests are triaged with the
  reason each failed. The Maven follower leg at `upstream_pull.rs:292` has a
  test that fails when that line alone is reverted.
- **Each of the two invariants is isolated by a test that only it can satisfy.**
  Admission: the five probes, which fail when the admission check is removed.
  Consistency: a seed-import test with a **`Poetry` repository and TSV item
  format `Pypi`** — seed import selects the PyPI handler and stamps `Pypi`
  (`crates/hort-app/src/use_cases/seed_import_use_case.rs:340-357`), PyPI
  declares `Poetry` as an alias, so **admission passes** and only the equality
  check refuses. Removing the equality check alone must make that test fail. A
  `Pypi` item into an `Npm` repository does not isolate it, because admission
  refuses that too. Without this test, "seed import's disposition is recorded"
  is prose and the surviving check is unexercised dead code.
- **The registry refuses a non-canonical declaration.** `registry_of` rejects a
  handler whose `format_key()` or any `alias_formats()` entry does not render
  to a key that parses back to the same value, with a test that a handler
  declaring `Other("conda")` fails to build and one that the five shipped
  handlers still do. This is what makes the admission relation and
  `registry_keys_speaking` equivalent rather than merely similar.
- **Unit B's cargo and OCI call-site pins: dropped — and the first recorded
  reason was false.** Ten call-site stamps survive mutation today (cargo
  `publish`'s call to `publish_coords`,
  `crates/hort-http-cargo/src/lib.rs:810`, and the nine OCI constructor calls
  other than `finalize_core`). This item first called them *equivalent mutants
  by construction* on the grounds that cargo and OCI declare no aliases, that a
  pin would need a handler-injection seam, and that the **required parameter**
  unit A introduced holds the sites. All three are wrong, measured:

  - They are equivalent in **outcome** and not in **observation**. Reverting a
    stamp to the protocol constant moves the refusal from admission to
    consistency, and the two say different things: `which the cargo handler
    does not serve` against `coords declare cargo`. Two probes written against
    the real router, with each crate's handler constructed inline exactly as
    production does it, fail under the reverted stamp — so no seam is needed.
  - The response body is not the only channel. `hort_ingest_total`'s `format`
    label *is* the coordinate (`ingest_use_case.rs:1018`, `:2302`, `:4781`), so
    the stamp is observable even where the route maps the refusal to a generic
    `500` — which is the OCI half of these ten sites.
  - A required parameter is satisfied by a constant. `publish_coords(&handler,
    &RepositoryFormat::Cargo, …)` compiles and the whole cargo suite passes.
    The parameter prevents an omission, never a wrong value.

  **The drop stands, for a different reason:** unit B answers a wrong-protocol
  key with the missing-key response before ingest is reached, so every
  observation above is a refusal that unit B removes from the route. Ten pins
  written now would be deleted by unit B, and after it the stamps at an
  alias-less handler's sites are genuinely unobservable through a router.
  **The obligation this defers is unchanged and is the right holder:** adding
  an alias to the cargo or OCI handler makes these ten mutants non-equivalent
  again — through the stored metadata format, which an alias repository makes
  visible — and that change carries a call-site test for each affected path.
- Run the full local gate: `cargo fmt --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, `cargo audit --deny warnings`,
  `cargo deny check`, and `bash scripts/run-shell-guards.sh`. Code comments
  state invariants without issue, MR, or backlog references.
