# 532 — A plaintext upstream request happens only where the operator opted in, on every hop

**Issue:** #501 (one item, four ordered parts)

**Status.** This item has been through one full-scope codex spec review, and that
review **changed its shape**. The first draft closed the defect at one consumer
(`pull_leg`). That is not a closure of the rule it states: the same bypass sits
on the client-driven Cargo pull, an explicitly configured HTTP index override is
an *unconsented credential* path the first draft did not see, and a redirect can
downgrade a consented HTTPS request to plaintext. Every claim below was
re-verified at the source. Where the first draft asserted something and was
wrong, this item says so, because its severity framing was one of the wrong
things.

**Governing decisions.** ADR 0010 (TLS builders, no insecure knobs) — the only
switch is the existing per-mapping `insecureUpstreamUrl`, and this item adds no
second one. ADR 0006 (mandatory upstream verification) — the checksum gate stays
exactly as it is; this item does not weaken it and must not be sold as fixing
it. ADR 0008 — the domain port must not learn about mappings. The rule that
**exemption authority must never be caller-controlled** is what the target form
turns on.

## What is actually broken

### The documented control

A mapping whose `upstreamUrl` is `http://` is refused at apply unless it carries
`insecureUpstreamUrl: true`, with the reason stated to the operator — *"Plaintext
upstream is a credential-leak surface"*
(`crates/hort-config/src/upstream_mapping.rs:539-558`; re-checked in the value
object's constructor,
`crates/hort-domain/src/ports/repository_upstream_mapping_repository.rs:490-526`).
Attached to it is an observability promise: `emit_insecure_if_opted_in` is called
from every public fetch entry point — blob, manifest, artifact, metadata,
referrers, existence probe (`crates/hort-adapters-upstream-http/src/lib.rs:540-564`,
`:3894`, `:3940`, `:3970`, `:4000`, `:4030`, `:4061`) — *"so the posture cannot
drift past the operator without a counter ticking"*.

### Hole 1 — the configured HTTP index override, and it carries the credential

**This is the severe one, and the first draft of this item missed it.**

- `proxy.indexUpstreamUrl` is validated only as "an http **or** https URL with a
  host" (`crates/hort-config/src/repository.rs:748-763`, `:807-809`;
  `is_http_url_with_host` at `:850-860` accepts both schemes). **No opt-in is
  required for it anywhere.** The test named
  `proxy_index_upstream_url_rejected_when_not_https` (`:1707`) does not test
  that: it rejects `ftp://`. The name is misleading and is part of why this
  looked covered.
- Both the client-driven Cargo pull and prefetch **clone the mapping and
  overwrite the field**: `let mut m = mapping.clone(); m.upstream_url = idx.to_string();`
  (`crates/hort-http-cargo/src/upstream_pull.rs:167-187`;
  `crates/hort-app/src/task_handlers/prefetch_ingest.rs:578-586`, `:632-642`).
  A field assignment bypasses the constructor that re-checks the invariant.
- The cloned mapping's `upstream_url` **is** the HTTP override, so
  `credential_scope` — which compares scheme, host and port
  (`crates/hort-adapters-upstream-http/src/lib.rs:2013-2033`) — answers
  `MappingOrigin`, and the adapter attaches the operator's `Authorization`
  header to a **plaintext** request (`:2204-2212`, `:2915-2951`).
- The insecure emitter returns early because the mapping's flag is false
  (`:551-564`), so there is no WARN and no counter tick.

So an operator with a Basic-auth mapping and `insecureUpstreamUrl: false` can
have their upstream credential sent in the clear, by a configuration apply
accepts today. The index itself is plaintext too, and hort reads the Cargo
checksum **out of that index** — an attacker who can replace it supplies the
checksum *and* the bytes, so verified ingest still runs but no longer attests to
the HTTPS index the operator configured.

### Hole 2 — the same `dl` bypass on the client-driven path

`try_upstream_crate_pull` serves proxy and virtual-member downloads
(`crates/hort-http-cargo/src/lib.rs:440-445`, `:655-662`) and composes the `dl`
URL itself (`crates/hort-http-cargo/src/upstream_pull.rs:324-388`), then hands
the absolute URL to `fetch_artifact`. Fixing only `pull_leg` leaves an ordinary
downstream crate download fetching plaintext bytes from an SSRF-safe public host
under an HTTPS mapping, with no signal.

### Hole 3 — redirects

The adapter's redirect policy **explicitly retired** the scheme-downgrade
refusal (`crates/hort-adapters-upstream-http/src/lib.rs:1765-1777`), and for a
client without mTLS identity or a pin `HopBinding::AnyOrigin` permits an
off-origin hop (`:1711-1719`, `:1823-1864`); what remains is hop count and
routability. So an HTTPS request — artifact *or* index — can follow a plaintext
`Location` with no consent, and a guard placed on the initially resolved URL
(`:3277-3322`) cannot see it. This also bounds what npm's and PyPI's strict
initial-URL checks actually guarantee
(`crates/hort-http-npm/src/upstream_pull.rs:701-708`;
`crates/hort-http-pypi/src/upstream_pull.rs:714-721`).

### Hole 4 — the prefetch consumer, which is where this item started

`pull_leg` matches `UrlSchemeRule::PlaintextTolerated { .. } => Ok(())`
unconditionally with the mapping in scope
(`crates/hort-app/src/task_handlers/prefetch_ingest.rs:700-712`), then fetches
(`:753-757`). Real, and the narrowest of the four.

### What is NOT broken — corrected from the first draft

- A **foreign** `dl` host gets **no** credential: `credential_scope` returns
  `ForeignOrigin` for a different scheme/host/port and the header is withheld
  (`lib.rs:2013-2033`, `:2204-2211`). That part of the first draft holds.
- The checksum gate is intact on both paths
  (`prefetch_ingest.rs:786-815`; `upstream_pull.rs:400-424`). ADR 0006 is not
  violated. **But** the first draft's unqualified *"integrity is unaffected"* is
  wrong where the index itself arrives over plaintext (hole 1) or after a
  downgrade (hole 3): the mechanism still runs, the trust premise does not hold.
- **Age:** all four holes are pre-existing. `v0.19.1`'s prefetch path already
  allowed a cargo `dl` over HTTP
  (`v0.19.1:crates/hort-app/src/task_handlers/prefetch_ingest.rs:30-32`, `:595`).

## Target form — one rule, enforced where every request passes

**Transport consent belongs in the adapter, applied per hop, with the
application layer preflighting only for its own accounting.** The adapter is the
only layer that sees the mapping, the resolved URL *and* every redirect hop
(`send_with_challenge`, `lib.rs:2909-2952`; redirect policy `:1808-1920`), and it
is the layer that attaches credentials. A consumer-side check cannot cover holes
1–3, and a second copy of the rule per format is the shape this project
forbids.

### R1 — apply refuses what apply can know

- `proxy.indexUpstreamUrl` with an `http://` value requires the effective
  mapping's `insecureUpstreamUrl`. The value is known at apply, so this is a
  cross-object linter row beside the existing
  `validate_index_upstream_url_requires_consumer`; the per-envelope shape check
  stays where it is.
- The override must stop being applied by field assignment. The clone sites
  (`upstream_pull.rs:167-187`, `prefetch_ingest.rs:578-586`, `:632-642`) go
  through a checked constructor — `RepositoryUpstreamMapping::with_upstream_url`
  or equivalent — that re-runs the invariant and returns an error. A field
  assignment that can defeat an invariant the constructor guards is the defect
  class, not an instance.
- Rename the misleading test at `repository.rs:1707` to what it asserts.

### R2 — the adapter decides before it sends

- One predicate, one place: a plaintext outbound request is sent only if the
  effective mapping carries `insecure_upstream_url`. Otherwise it is refused
  with a classified `DomainError` whose message names the remedy
  (`insecureUpstreamUrl: true` on that mapping).
- A plaintext request the gate **admits** puts the WARN and the counter on its
  logical fetch — see *The metric's meaning* below for what "admits" can and
  cannot know. The six flag-only emitter calls are **replaced** by this, not
  supplemented — the same metric must not get two definitions.
- `UrlSchemeRule` stays a format-protocol declaration and never an exemption
  credential; `reason: &'static str` stays documentation. npm's `Https` arm
  stays strict.

### R3 — every hop, not only the first

- The redirect policy applies the same consent predicate to each hop's target. A
  refused hop fails the request with the same classified error; an allowed
  plaintext hop emits the signal, so the counter means *"a plaintext hop
  happened"* rather than *"a flag was set"*.
- Note at the site that this restores, in a narrower and consented form, the
  scheme-downgrade refusal that `:1765-1777` retired, and say why the earlier
  removal was not enough.

### R4 — the prefetch preflight stays, for accounting only

- `pull_leg` keeps refusing early so its per-leg contract survives: WARN with
  the remedy, `urls_attempted`/`urls_failed` bumped, nothing fetched, cohort
  continues. The adapter's refusal is the authority; this is the summary.
- The counter must **not** tick for a leg this preflight refuses: it never
  reaches the adapter, so no consent was exercised.

### The metric's meaning, decided here

One increment means **one logical fetch in which the consent gate admitted a
plaintext request, and every gate the admitting frame owns let it through**.
Labels stay `format,reason` with the existing `scheme_http` reason; no host or
URL label (cardinality). The catalog's current per-flag promise and the
`scheme_http` description are updated with it
(`docs/metrics-catalog.md:2627-2635`, `:2738-2754`).

**Why not "a plaintext byte left the process"** — amended 2026-12-12, after the
implementation review measured both directions. That promise is not knowable
where it would have to be made. The connect-time DNS/SSRF guard lives inside the
connector, so the frame that admits a request cannot evaluate it before handing
the request over; a request admitted and then refused there ticks, having sent
nothing. Going the other way, a fetch dropped mid-flight has sent its request
and cannot report anything after the drop unless the emission is a drop guard.
So each site records what its own frame can establish: the redirect policy holds
every leg it judges and marks after all of them, the request leg marks before
`send()` and does not unmark, because the flag is shared across the fetch and
unmarking would clobber a sibling request's honest mark. What the counter then
states is that **the operator's opt-in was exercised** — which is the fact an
operator is watching for — and not a byte count. Both mark sites say this where
they stand, and the catalog says it once.

## Acceptance

- **Apply**: `indexUpstreamUrl: http://…` with a mapping that lacks the opt-in is
  refused at apply, naming both fields. With the opt-in it applies.
- **The invariant cannot be bypassed**: no production site assigns
  `mapping.upstream_url` directly — a guard test in the family of the existing
  source-scan guards, or the field made unreachable. Whichever is chosen, say at
  the site why the other was not needed.
- **Adapter refusal, both paths**: a plaintext absolute URL under a
  non-consenting mapping is refused (a) on the prefetch leg and (b) on the
  client-driven Cargo pull. Both tests fail today.
- **Redirects**: an HTTPS request that is redirected to `http://` is refused
  without consent, and proceeds **with** the signal under consent. Both cases
  tested.
- **The credential is never sent in the clear without consent**: a test that an
  HTTP index override under a Basic-auth mapping without the opt-in carries no
  `Authorization` header — and, with R1 in place, never reaches a request at all.
- **Signal semantics**: one increment per logical fetch with a plaintext hop; no
  tick for a refused request; the six old emitter sites are gone rather than
  doubled.
- **The prefetch leaf's operator signal is pinned**: the job still reports
  `Completed` when its only leg was refused
  (`prefetch_ingest.rs:199-211`, `:388-394`), so the test pins the WARN, the
  ERROR completion line and the `result_summary` figures as the signal an
  operator reads. A watcher on job status alone will not see it, and the
  acceptance says so rather than pretending otherwise.
- **Docs** updated where they currently promise what the code did not do:
  `docs/architecture/how-to/deploy/security-hardening-checklist.md:181-199`,
  `docs/architecture/explanation/prefetch-pipeline.md:172-184`,
  `docs/metrics-catalog.md:2738-2754`.
- `CHANGELOG.md` under `### Security`: one or two lines — a plaintext upstream
  request now requires the mapping's opt-in, on every hop. **Operator-visible
  behaviour change**: a deployment proxying a cargo registry whose `config.json`
  names an `http://` download host, or one using an `http://` index override,
  sees refusals until it sets the flag.
- The full local gate; no issue reference in any code comment.
