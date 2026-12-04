# OCI namespace and identity

Information-oriented reference for **what identifies an OCI artifact in hort,
and which namespace that identity lives in**. Kept in lockstep with
`crates/hort-http-oci/src/coords.rs`, `crates/hort-http-oci/src/manifests.rs`,
`crates/hort-http-oci/src/manifests_write.rs` and
`crates/hort-domain/src/entities/mutable_ref.rs`.

> **Scope.** This page records a decision and its conformance state. The
> protocol-authority rule applies ([ADR
> 0011](../../adr/0011-authority-hierarchy-and-api-versioning.md)): where this page, the
> code and the OCI Distribution Specification disagree, the specification wins
> and the divergence is a bug in one of the other two. The §Conformance
> section says which parts of the model the code holds today.

## Why the word "repository" is the whole problem

The specification uses **"repository"** and **`<name>`** synonymously. Its
manifest rule reads *"If the manifest is not found in the repository, the
response code MUST be `404 Not Found`"*, and blob pulls use the same namespace.
A manifest's `subject` is a digest reference that may name content the
repository does not yet hold — *"A registry MUST initially accept an otherwise
valid manifest with a `subject` field that references a manifest that does not
exist in the repository"* — and the referrers list is scoped by the **referring**
manifests' `<name>`: *"Each descriptor is of an image manifest or index in the
same `<name>` namespace with a `subject` field that specifies the value of
`<digest>`."* So the list's namespace rule is the spec's own, and the subject's
namespace is not part of it. For a client, the repository is the full string it
writes into the path.

hort splits that string in two. The URL is

```
/v2/private-repo/library/nginx/referrers/sha256:…
    └ repo_key ┘ └──── name ────┘
```

where `repo_key` selects hort's configured `Repository` aggregate — the thing
that carries the upstream mapping, the policies and the visibility rules — and
`name` is the rest. So a client's one repository is two things here, and the
pair `repo_key/name` is what the specification means by "repository".

## The decision

**The OCI wire `<name>` — in hort, `repo_key` plus `name` — is the namespace
for artifact identity.** A hort `Repository` is a *container of namespaces*,
not a namespace itself.

The namespace scopes the **whole** OCI surface: manifest identity, blob
identity, the resolution of a tag's target, the referrers list, and the `from`
parameter of a cross-repository blob mount. It is drawn at one place rather
than at some, because the specification draws it the same way for manifests,
for blobs and for `subject` references, and because *cross-repository blob
mount exists as an explicit mechanism precisely so that blobs do not travel
between namespaces on their own*. A boundary enforced for manifests and not for
blobs leaves the same class of defect one level down.

This is not a new rule in hort. It is the rule the rest of the system already
follows, applied to the one format that does not:

- The namespace concept is **domain-level, not OCI-level**.
  `MutableRef` (`crates/hort-domain/src/entities/mutable_ref.rs`) is keyed
  `(repository_id, namespace, ref_name)` and states that a repository has many
  namespaces and a ref lives in exactly one. Its own convention table binds
  `namespace` to the image name for OCI, the package name for npm and
  `<group>:<artifact>` for Maven.
- Four of the five compiled-in format handlers already put the name **in the
  identity path**: cargo `crates/{name}/{version}/{name}-{version}.crate`, npm
  `{name}/-/{filename}`, PyPI `{name}/{filename}`, Maven the GAV path. OCI is
  the only one whose identity path omits it.

## Identity per surface

The resolution key for an artifact row is `(repository_id, path)`
(`ArtifactRepository::find_by_path`). The table is about what goes into `path`
and into the namespace column beside it.

| Surface | Before this model | Under this model |
|---|---|---|
| Manifest | `manifests/sha256:<hex>`, the name absent from the key | `manifests/<name>/sha256:<hex>` — identity is scoped to the name |
| Blob | `blobs/sha256:<hex>`, the name only on the row | `blobs/<name>/sha256:<hex>` — identity is scoped to the name |
| Tag | `mutable_refs (repository_id, namespace, ref_name)`, `namespace` = the name — **already scoped at the key** | unchanged at the key; its content-hash **target** must resolve inside that name |
| Referrers | the list is assembled from `oci_subject` edges, which carry no namespace of their own | the list belongs to the name that was asked, read off each referrer's own identity path |
| Mount `from=` | read as a hort repository key | an OCI namespace |

Two consequences of the name-free shape are what the model corrects, and they
are worth stating because they are the reason it exists: a digest-addressed
manifest `GET` — and the digest-addressed `DELETE` — resolved across every name
in one hort repository, and multi-naming of one artifact was unrepresentable,
because an artifact row carried exactly one name (the one from the first push).
Under this model the same bytes under two names are two artifact rows, and the
role segment comes first so a row's role stays readable without parsing the
name: `blobs` and `manifests` are both legal OCI image names.

## CAS is untouched — the bytes are not duplicated

Namespace scoping is an **identity** decision, not a storage one. Content stays
addressed by hash ([ADR 0003](../../adr/0003-streaming-enforced-cas.md)), so two
names over the same bytes are **two rows and one blob**. Membership in a
namespace is a row; it is not a copy. This is exactly what content-addressed
storage is for, and it is why the decision costs no storage.

## The name is recorded at write time or it is lost — and it is recorded once

The name is derivable from **no** payload: the bytes do not record which OCI
name they were pushed under. That is what makes the identity path the place it
lives, and the reason it lives there **only**.

It distinguishes the name from every value the referrers projection carries. A
referring manifest's config `mediaType`, its annotations and its own
`mediaType` are all derivable from the manifest bytes, so CAS stays their source
of truth and storing them is a **cache**: `projection_version` declares that an
absent key is genuinely absent, and without that marker the reader reads through
to the payload. A name has no such fallback, so a copy of it on the edge would
not be a cache — it would be a second source of truth for one fact, and the only
one of the two that can disagree with where the row actually lives. So the edge
records no name and the read takes it from the source artifact's identity path.

The referring manifest's **own** `mediaType` is derivable too, and it is taken
from the document rather than from the push's `Content-Type`: a consumer
dispatches on a descriptor's `mediaType` and `artifactType` to decide what a
referrer is before fetching it, so a header-derived value there tells
verification tooling to parse bytes one way when the bytes say another. A
declaration is carried verbatim, including one hort does not recognise;
otherwise the type the structure implies. A row written before this key existed
has no declaration to serve, and the read falls back to the OCI single-image
type.

## Legacy data has been rewritten

Rows written before this model were name-independent: the name was on the row,
in `artifacts.name`, but not in the key.
`migrations/047_oci_artifact_paths_carry_the_name.sql` moved it into the key.
The rewrite is a pure function of `(name, old path)` — the role and the digest
are the old path's two halves and the name is the row's own column — so it is a
single `UPDATE` with no lookups, and it is idempotent because a rewritten path
no longer matches the name-free shape.

One consequence is not lossless and belongs in the release notes rather than in
a fix: an artifact that two names pushed exists as **one** row under the name of
the first push, because the name-free key admitted only one. After the rewrite
it is reachable under that name alone, so a client that had been pulling a
digest under a name it never pushed starts getting `404`. That cross-name
reachability is the defect this model closes, not a feature being withdrawn.

Two populations keep a name-free path, by a stated rule rather than by
omission, and a reader has to know which:

- **A name the path grammar cannot carry.** `artifacts.name` is `NOT NULL`, so
  an absent name is unrepresentable and an empty one is the case the rule
  answers. The rewrite would give it `manifests//sha256:<hex>`, a path neither
  the parser nor any writer can produce — and the same holds for any name
  outside the OCI wire grammar or past hort's 256-byte / 8-component caps. Such
  a row keeps the identity it has. It is not producible in the first place:
  every `/v2/` handler runs `validate_oci_name` before the name reaches
  `Artifact.name`, over the same grammar and the same caps.
- **A duplicate whose name-carrying twin already holds the target path.**
  During the release in which both shapes were readable, a re-push of the same
  digest under the same name minted a new row at the name-carrying path, so a
  repository can hold both. Rewriting the first onto the second would violate
  `artifacts_repository_id_path_live_key` — the partial unique index on
  `(repository_id, path) WHERE deleted_at IS NULL` — and fail the upgrade.
  Nothing a client sees changes: the twin holds the same bytes under the same
  name and is the row every read resolves. Removing the duplicate is not a
  migration's call; an artifact's removal is an event on its stream.

What a row left behind still gets is its **role**: `scan_kind` and
`is_provenance_constituent` read the role out of a name-free path and keep
classifying it, because a blob is a blob whichever release wrote its path. What
it no longer gets is reachability under a name it does not carry.

## Conformance

The decision is recorded here and the code holds it; this section is the honest
difference, and it is the part to update as the model changes.

**Held today:** every manifest and blob row carries the name in the identity
path (`manifests/<name>/sha256:<hex>` and `blobs/<name>/sha256:<hex>`). Digest
GET/HEAD and digest DELETE resolve inside that name. A tag's key carries the
name (`mutable_refs`), and its target resolves through the named manifest path.
The referrers list includes only referrers whose identity path carries the asked
name. The subject's own namespace is deliberately not consulted: the
`oci_subject` edge targets a content hash, not a namespaced artifact row, and a
referrer may be pushed before its subject exists here.

The edge records **no** name. The source artifact's identity path is the
authority and the only one; a projected copy would be a second source of truth
for one fact, and the copy is the half that can disagree with where the row
actually lives. `projection_version` is `2` — version `1` without that copy —
and both declare the cache keys, so the read side's read-through still turns on
the marker being present rather than on its value.

A blob mount's `from` is read as an OCI namespace, `<repository>/<name>`: a
`from` with no `/`, or whose name half fails the wire grammar, falls through to
an ordinary upload rather than mounting, and a blob held only under a different
name in the source repository is not mounted. Manifest admission resolves a
child manifest, and a single-image manifest's config and layer blobs, inside
the pushing name. A pull-through resolves the row for the bytes it just fetched
inside the asked name, so it mints that name's own row rather than serving
another name's.

Every one of those reads is one lookup at the asked name's own path. There is no
fallback behind any of them: a row whose namespace is unknown is not a row in
the asked name, and reading it as one is the cross-name reachability this model
exists to close.

**Held in full.** The rewrite shipped one release after the expand half (ADR
0030), so no rolling upgrade ever had the previous release's code building
name-free paths against rewritten rows.

## What this model asks of other records

- **[ADR 0043](../../adr/0043-oci-image-index-support.md)** requires an index's
  children to resolve through a *"same-repo existence check"*. In OCI terms
  "same repository" is "same `<name>`", so that check narrows under this model.
  The ADR's own wording is amended separately; this page is not that amendment.
- **The format-handler contract** states that OCI has no logical-path
  projection, which is why `FormatHandler::build_artifact_logical_path` has a
  fail-loud default (`crates/hort-domain/src/ports/format_handler.rs`, and the
  interface table in
  [add-a-format-handler.md](../how-to/add-a-format-handler.md)). A name-scoped
  OCI identity **is** such a projection, so OCI gains the override the other
  four handlers already have. The trait's method set does not change.
- **OCI's role classifier reads the path.** `scan_kind` and
  `is_provenance_constituent` (`crates/hort-formats/src/oci.rs`) distinguish a
  blob from a manifest by the path's role. The role leads the path for exactly
  this reason — `blobs` and `manifests` are both legal OCI image names, so a
  name-first layout would make a row's role unreadable without parsing the
  name — and it is also what lets the classifier keep answering for the
  name-free rows the rewrite left behind.
