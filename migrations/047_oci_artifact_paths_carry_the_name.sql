-- Migration 047 — give every name-free OCI identity path its name.
--
-- An OCI artifact row's identity is `(repository_id, path)`, and the path
-- now carries the OCI image name: `blobs/<name>/sha256:<hex>` and
-- `manifests/<name>/sha256:<hex>`. Rows written before that layout carry
-- the name-free shape `blobs/sha256:<hex>` / `manifests/sha256:<hex>` —
-- the name is on the row, in `artifacts.name`, but not in the key. This
-- statement moves it into the key.
--
-- The previous release reads both shapes: it builds the name-carrying
-- path, and on a miss retries the name-free one. That fallback is removed
-- by the code this migration ships with, which is why the two halves are
-- a release apart (ADR 0030): a rolling upgrade that rewrote the rows and
-- removed the fallback at once would leave the still-running previous
-- release building name-free paths against rewritten rows, missing, and
-- minting a second artifact row for the same bytes.
--
-- ## Why the rewrite is a pure function, with no lookups
--
-- The new path is `role || '/' || name || '/' || digest`, where the role
-- and the digest are the two halves of the old path and the name is the
-- row's own column. Every OCI row carries it: all four coords builders
-- have always set `name` from the request's validated `<name>`, including
-- in the releases that wrote the name-free path. So the statement reads
-- nothing but the row it writes.
--
-- ## Why it cannot collide — and the one case where it can
--
-- Within one repository the map from old path to new path is injective:
-- two name-free paths differ in their role prefix or in their digest,
-- both of which survive into the new path, and the role prefixes are
-- disjoint. So no two rewritten rows can land on each other.
--
-- The target shape is not empty, though. During the release in which both
-- shapes were readable, a re-push of the same digest under the same name
-- minted a NEW row at the name-carrying path (ingest deduplicates on the
-- path it builds, and that is the name-carrying one), so a repository can
-- hold a name-free row and a name-carrying row for the same bytes under
-- the same name. Rewriting the first onto the second's path would violate
-- `artifacts_repository_id_path_live_key`, the partial UNIQUE index on
-- `(repository_id, path) WHERE deleted_at IS NULL`, and fail the upgrade.
--
-- The `NOT EXISTS` arm leaves such a row where it is. That costs nothing
-- a client can see: its name-carrying twin holds the same bytes under the
-- same name and is the row every read already resolves first, so the row
-- left behind is a duplicate that was already unreachable by the time the
-- fallback went. Deleting it is not an option here — an artifact's
-- removal is an event on its stream (ADR 0007), which a migration cannot
-- append.
--
-- The guard is scoped to live rows on both sides, because that is the
-- scope of the uniqueness rule: a soft-deleted row is outside the partial
-- index, so neither rewriting one nor rewriting past one can violate it.
--
-- ## The rule for a name that cannot be spelled into a path
--
-- `artifacts.name` is `NOT NULL`, so an absent name is not representable;
-- an EMPTY one is. The path grammar the read paths parse
-- (`hort_domain::oci::parse_oci_artifact_path`) admits exactly the OCI
-- wire name grammar plus hort's two caps — 256 bytes, 8 slash-separated
-- components — so an empty name would produce `manifests//sha256:<hex>`,
-- a path neither that parser nor any writer can produce, and the same is
-- true of any other name outside the grammar.
--
-- So the predicate rewrites a row only when its name is a name the new
-- path's own grammar admits, and leaves the rest at the shape they have.
-- The rows this excludes are not producible: every `/v2/` handler runs
-- `validate_oci_name` before the name reaches `Artifact.name`, and that
-- validator is the same grammar and the same two caps. Stating the rule
-- rather than asserting the set is empty is the point — the alternative
-- readings are both worse. Writing an empty segment would mint an
-- identity nothing can resolve, and failing the migration would block an
-- upgrade on a row an operator has no instrument to repair.
--
-- The role classifiers read a role out of a name-free path and keep
-- working on anything left behind (`OciFormatHandler::scan_kind`,
-- `is_provenance_constituent`); what such a row no longer gets is
-- reachability under a name it does not carry.
--
-- ## Idempotence
--
-- The migration runs once via the `_sqlx_migrations` ledger, and the
-- statement is idempotent regardless. A rewritten path is
-- `role/<name>/sha256:<hex>`, and the name segment is non-empty, so the
-- result carries a second `/` before the digest and no longer matches the
-- anchored name-free pattern. A second run therefore matches no row and
-- leaves every path exactly as the first run left it.
--
-- ## What it is not
--
-- No schema change, no constraint change, no identifier removed,
-- renamed or narrowed — a data `UPDATE` only. So it is not a contraction
-- under the expand/contract policy and `migrations/CONTRACTIONS.toml`
-- owes it no entry.
--
-- GRANTs / role wiring: none — this touches no privileges and adds no
-- object (post-004 default-privileges convention, ADR 0009).
--
-- Reversal (sqlx::migrate! is UP-only; no paired *.down.sql): none is
-- needed to recover the pre-state — the old path is the new one with its
-- name segment removed — but none is offered either, because the previous
-- release is the only consumer that wanted the old shape and it reads
-- both.

UPDATE public.artifacts AS a
   SET path = split_part(a.path, '/', 1) || '/' || a.name || '/'
              || split_part(a.path, '/', 2)
 WHERE a.path ~ '^(blobs|manifests)/sha256:[0-9a-f]{64}$'
   AND a.name ~ '^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$'
   AND octet_length(a.name) <= 256
   AND array_length(string_to_array(a.name, '/'), 1) <= 8
   AND (
        a.deleted_at IS NOT NULL
        OR NOT EXISTS (
            SELECT 1
              FROM public.artifacts AS twin
             WHERE twin.repository_id = a.repository_id
               AND twin.deleted_at IS NULL
               AND twin.id <> a.id
               AND twin.path = split_part(a.path, '/', 1) || '/' || a.name || '/'
                               || split_part(a.path, '/', 2)
        )
   );
