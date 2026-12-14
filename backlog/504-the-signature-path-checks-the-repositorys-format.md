# 504 — The signature path checks the repository's format

Issue: **#472**. 0.19.0 cycle. One unit.

## Why — what the check is for, and who relies on it

`IngestUseCase` refuses an artifact whose coordinates declare a different
format from the repository they are being written into. The comparison is
trivial; what rests on it is not.

Every inbound HTTP route stamps **its own protocol's** format on the
coordinates it builds — `RepositoryFormat::Oci` in
`crates/hort-http-oci/src/coords.rs:62`, and the same shape in the npm, PyPI
and cargo crates. None of the repository-access extractors filters by format:
`WriteRepoAccess` resolves a repository by key and nothing else
(`crates/hort-http-core/src/authz/extractors.rs`). So a repository declared
with one format is reachable over another protocol's route, and the **only**
thing that keeps the write out is the ingest's format-equality check.

That is the mechanism behind a property the format-contract initiative leans
on in several places: a repository format that resolves no handler is **inert**
— it can serve an index but cannot acquire an artifact. Binding a new protocol
alias is then additive and safe, and leaving one unbound costs nothing.

## What is wrong, exactly

`IngestUseCase::ingest_signature_manifest`
(`crates/hort-app/src/use_cases/ingest_use_case.rs:1699-1962`) creates an
artifact and runs **no** format check. It does not load the repository at all.

Its siblings all do:

| entry point | route to the check |
|---|---|
| `ingest_direct` (`:971`) | → `ingest_inner` (`:1294`) → `verify_repository_and_format` (`:2657`) |
| `ingest_verified` (`:1455`) | → `ingest_verified_sha{256,512,1}` → `ingest_with_verification` (`:2222`) → `ingest_inner` (`:2373`) → the same |
| `register_by_hash_inner` (`:4958`) | its own copy inline (`:5013`) |
| **`ingest_signature_manifest` (`:1699`)** | **none** |

`verify_repository_and_format` has exactly **one** caller, and
`register_by_hash_inner` holds the only other copy of the comparison. Those are
the two; the third entry point has neither.

**The asymmetry is inside one route.** `crates/hort-http-oci/src/manifests_write.rs:979`
branches: a pure signature manifest goes to `ingest_signature_manifest`,
everything else to `ingest_verified`. Only the second branch checks. It also
passes a hard-coded `&OciFormatHandler` (`:1001`) rather than a handler
resolved from the registry, so handler resolution is not a gate either.

So: **a repository declared `podman` refuses a normal OCI manifest and accepts
a pure signature manifest.** Same route, same repository, two branches, one
check.

## How much this is, and how much it is not

The path is ADR 0027's narrow create and commits at
`quarantine_status = None` (`:1775`) **by design** — a signature is not a
payload and was never inside the scan/quarantine lifecycle. Therefore:

- **not** an unscanned payload reaching a serving path;
- **not** a scan-gate bypass;
- **not** a privilege escalation — `WriteRepoAccess` is enforced before it.

What it is: an artifact row whose repository's declared format contradicts its
own content type, and a hole in the one mechanism that makes an unbound format
inert. Any future statement that an unbound alias is inert has to name which
entry points it means while this is open.

## What to do

Call `verify_repository_and_format(repository_id, &coords)` at the head of
`ingest_signature_manifest`, **before** `storage.put`. The same primitive the
other three entry points use; the orphan-prevention property — no `storage.put`
on a mismatch — comes with it.

**Nothing is lost.** The only behaviour this refuses is writing a signature
into a repository that cannot hold the image it signs. A `podman`-declared
repository becomes **consistently** inert instead of inert in one branch and
not the other, which is the property the initiative already claims.

## Acceptance

- `ingest_signature_manifest` runs the format-equality check before any
  `storage.put`, through `verify_repository_and_format` rather than a fourth
  copy of the comparison.
- A DB-free test on the use case, in the shape of the existing
  `a_repository_no_handler_serves_cannot_hold_an_artifact`, asserting on this
  entry point: the call fails with `Validation` containing `format mismatch`;
  `storage.put` was called **0** times; no lifecycle commit happened. **Write it
  first and watch it fail**, then add the check.
- That existing test's premise is widened so it names **all three** artifact-
  creating entry points rather than two, and its doc comment says why the third
  was missing.
- Every pre-existing test passes unchanged. If one needs editing, say which and
  why before editing it — a test that asserted a signature manifest lands in a
  mismatched repository was asserting this defect.
- `CHANGELOG.md`: one or two lines under `### Fixed`. An operator can observe
  the change — a push that used to succeed now returns a validation error — so
  the entry says which push and what the operator does about it (declare the
  repository with the format whose protocol it is served over).
- No new uncovered lines, per touched file, with the authoritative run named
  per file.
- No issue, MR or backlog reference in any code comment, test or YAML.

## Out of scope

- **Binding the OCI-family aliases** (`podman`, `buildx`, `oras`, `wasm_oci`,
  `helm_oci`), which do speak the OCI distribution protocol and which the
  alias rule would bind. That is a separate decision; this unit makes the gap
  consistent, it does not close it.
- **Making the coordinate builders stamp `repo.format`** instead of their own
  protocol's format, which is what binding an alias would additionally
  require, in all four inbound crates. Also separate, and this unit does not
  pre-empt it: it adds a fourth uniform call site, which is what makes that
  work smaller rather than larger.

## Governing decisions

- **ADR 0027** — the narrow signature create and its `quarantine_status = None`.
  Unchanged here; this unit adds the one check the path lacks.
- **ADR 0008** — why the check lives in `hort-app` and not in the inbound crate.
