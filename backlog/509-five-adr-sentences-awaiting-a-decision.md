# 509 — Five ADR sentences awaiting the maintainer's yes/no

**Issue:** #469 (and #471 for item 5's neighbour)
**Status:** drafted in full, so each decision is a yes/no rather than a drafting
task. They land as one commit when cleared.

**Why this file exists.** These were staged in `docs/plans/469-format-contract.md`
on the long-lived #469 feature branch. That branch is no longer the working base
(see `backlog/508`'s note: it accumulated a parallel history of changes develop
already carries squashed, so merging develop in conflicts on every commonly
touched file). A decision queue on an abandoned branch rots silently, so it moves
here, where it reaches develop.

**The rule they all respect:** a unit corrects a shipped-state sentence it
falsifies at the code, in the same commit, with old and new quoted. An ADR's
**decision, rationale or judgement** is a conversation instead. Five units
reported these and correctly left them.


**1. ADR 0069, the "three definitions" paragraph — tense it, do not delete it.**

This one is a special case worth naming: the paragraph is the ADR's **evidence**,
not a description of today's tree. It is what justified the decision. Deleting
it because the tree moved would remove the reason the decision exists, which is
why "correct a falsified shipped-state sentence" does **not** straightforwardly
apply. The minimal honest change is to tense it:

- old: *"The scanner capability map — 'can backend B produce a verdict for
  format F' — **has three definitions**: two maintained lists in `hort-app` …"*
- new: *"The scanner capability map — 'can backend B produce a verdict for
  format F' — **had three definitions when this decision was taken**: two
  maintained lists in `hort-app` …"*, with one closing clause: *"All three are
  now one derivation; the lists were deleted and the map is joined from each
  backend's own claim."*

Nothing is removed. The measurement that justified the decision stays readable
as a measurement of its day.

**2. ADR 0069, the Consequences bullet — the principle holds, the prediction was
wrong, and what happened is a stronger statement of it.**

- old: *"**A parity guard between two copies of one statement becomes a finding
  rather than a practice.** The scanner capability map's guard **is the first to
  go, and its deletion is the unit's evidence** that the fact has one home."*
- new: the same first sentence, then: *"The scanner capability map's guard was
  **kept and re-aimed**: with the copies gone it is no longer a parity guard at
  all, but an assertion of the derivation against reality — each backend's claim
  against its adapter's own answer, each handler's declared row range against
  the shapes its rows actually have, and the full backend × row cell table. A
  parity guard ends by **ceasing to be one**, which is the evidence the fact has
  one home; deleting the file would have thrown away the measurement."*

This is the correction I owe rather than a unit: my keep-the-guard decision
contradicted the ADR's predicted *evidence*, not its decision.

**3. ADR 0032, the open-integrity judgement sentence — re-aim it and keep the
item open, with its discharge condition named.**

- old: *"That asymmetry — **one format's dispatch arm shaped differently from its
  three siblings** — is exactly what the hard-block exists to prevent, and it is
  live in the tree today. It is tracked as an open item."*
- new: *"That asymmetry has **inverted** and is still live. There is no longer a
  Maven-shaped arm; instead three protocol-named arms (npm, PyPI, cargo) sit
  beside one format-parametric branch every other participant takes. The rule
  behind them is a **property** — does the serve path cache a typed projection
  of the version document? — but the code still spells it as a match on three
  protocol names, and that gap is what keeps the item open. It discharges when
  the cache choice is read from a declared property rather than a protocol
  match, not when the count of odd arms changes."*

**My verdict on the question Item 7 left me: the item is not discharged.** The
hard-block exists to stop a format being special-cased in dispatch, and three
protocols are still named in a match. That the rule behind the match is a
property is what makes it tolerable, not what makes it absent — and Item 7's own
doc states the rule, so the next reader has the property and the match side by
side. The discharge condition above is the honest one.

**Two non-ADR items in the same queue**, for the same yes/no:

- **Recording `FormatHandler::native_version_listing` in the contract.** Its
  home is ADR 0069 (D2 is the decision it instantiates), not ADR 0005, whose
  realisation notes inventory the capability groups' members rather than every
  `FormatHandler` member. Proposal: one line in 0069's applications list.
- **The backend set stated three times** — `KNOWN_SCAN_BACKENDS` in `hort-app`
  plus a `scan_backend_claims()` in each composition root, held equal by tests.
  One home needs a crate both roots link that may depend on the **unpublished**
  leaf claim crates, which published `hort-app` cannot be. Proposal: an
  unpublished aggregator crate — but a new crate is a structural decision, so it
  waits for the word.

#### Item 10 landed, and it refused to let my answer stand as written

**Landed 2026-12-06**, one commit. `MetadataUrlSubject` is a newtype over
`&'static str` with a **private** field and a `const fn new`, each format's
clause is a `pub const` in its own `hort-formats` module, and
`require_https_metadata_url` is untouched as the single definition of the
verdict. The two clause strings are byte-identical — proved three ways,
including SHA-256 of five refusals rendered through production code before and
after.

**My answer to the enum's objection was not true of the type, and the unit said
so.** My directive wrote that a clause "defined exactly once … so no site spells
it and no site may vary it". That is not a property of a `pub const`: nothing
stops a site writing `MetadataUrlSubject::new("…")` inline or naming another
format's constant. The enum's closedness was a **compile-time** guarantee and a
newtype cannot carry it. **The backlog's own starter prompt said exactly this**
("weaker than it looks … a review rule plus the guard's call-site census") — so
the design doc was right and my directive weakened it.

The unit made the sentence true where it can be held: in
`https_rule_is_single_sourced`, which gains a **per-call subject pin**, a
**leg-declaration pin**, an `EXPECTED_SUBJECTS` corpus pinning each constant's
single literal, and a permanent in-memory mutation self-test
(`every_check_fails_on_the_regression_it_exists_for`) so the mutation evidence
lives in the tree rather than in a report. Still no allow-list. Ten on-disk
mutations were run and each failed on the check that exists for it, with two
deliberate controls staying green — a path-qualified **own** constant at a call
site and in a leg declaration, added after a mutation exposed that the first
version would have flagged them as violations.

**Three further corrections it measured:**

- **The enum doc's own premise was false.** It claimed the wording is part of
  what "the wire mapping … read[s]". Neither 502 mapping reads it: npm's
  `TarballUrlInvalid` and PyPI's `ParseError` both answer a fixed body with a
  fixed `X-Hort-Reason`. The clause reaches `Display`, npm's `cause` field and
  the `warn!` lines only. §7.3 had this right.
- **The old guard did not check what it claimed.** "Every call site takes its
  subject from the format" was implemented as "the file names some variant
  somewhere", so an npm file passing `PypiFileUrl` would have passed. No such
  site existed, so it was not a live defect — but the check was vacuous in the
  one dimension it named.
- **The starter prompt's stop condition was the wrong test.** It said the item
  cannot land unless Item 6's member hands `hort-app` a validated URL. For PyPI
  it does not — `download_legs` returns `urls[].url` unvalidated and `hort-app`
  validates at the forwarding site. The item lands anyway, because what it needs
  is that `hort-app` name no **format's clause**, which forwarding the declared
  subject achieves. A literal reading would have stopped the unit for nothing.

---

**5. ADR 0031 — two sentences that were already false, and that Item 5 did not
falsify.** Reported by Item 5's unit, which correctly did not edit them: they
describe the **reach** of the decision, not a mechanism.

- Status, lines 3–5: *"OCI/Maven and other formats remain apply-rejected."*
- Consequences, lines 116–118: *"OCI/Maven and other formats remain rejected at
  apply until separately specced."*

Maven and Gradle virtuals were lifted **before** Item 5, so both sentences have
misdescribed shipped behaviour since then. Item 5 only changed *where* the set
comes from.

The unit's proposed wording, which I endorse in substance: *"OCI and every format
no serving crate declares in `VIRTUAL_SERVE_FORMATS` remain apply-rejected."* It
states the reach as a derivation rather than a list, so it cannot go stale the same
way again. **Corrected since:** `VIRTUAL_SERVE_FORMATS` no longer exists — the
virtual-serve set is derived (each serving crate's `ServingProtocol::SERVES_VIRTUAL`
statement, expanded over every handler-registry key whose handler speaks that
protocol, aliases included; `hort-server`'s `virtual_serve_capable_formats`). The
wording ADR 0031 now carries says the same thing against the derivation: *"OCI, and
every format no virtual-serving protocol's handler is registered under, remain
apply-rejected."*

Two neighbouring sentences are **still true in substance** and need no edit —
line 7 and rule 7 (lines 104–107) describe an apply-time linter whose supported
set grows per format. They now describe a permanent derived row rather than a
Phase-0 stopgap, so whether to restate them is a style call, not a correction.

---

## One residual this queue does not cover

`docs/plans/469-format-contract.md` itself never merges, and the architect-skill
workflow (D7) requires its durable decisions distilled into ADRs and Diátaxis
pages before the initiative closes. With the feature branch abandoned, nothing
pushes that along any more: **it has to be scheduled, not assumed.** The
distillation is a larger piece of work than this queue and belongs in its own
item.

---

# Added 2026-12-07 from Item 9 — one ADR sentence and three decisions

## 6. ADR 0069, line 62 — tense it, like item 1

Reported by Item 9's unit, which correctly did not edit it: it is the ADR's
**evidence**, the same paragraph family as item 1 above.

- old: *"The same shape recurs at `TIER1_PROVENANCE_CAPABLE_FORMATS` (one
  definition in the wrong crate, wired through an optional builder beside a
  required one), at three per-format field-effectivity tuples …"*
- proposed: *"The same shape **recurred, when this decision was taken,** at
  `TIER1_PROVENANCE_CAPABLE_FORMATS` (…)"*, plus a closing clause for that
  instance: *"the provenance set is now joined from each verifier's leaf claim
  and wired as a required parameter."*

**Deliberately not tensed as a whole**, and this restraint is the unit's, not an
oversight: the sentence lists three further instances — the per-format
field-effectivity tuples, the OCI auth carve-out, `layer_media_type_is_openable`
— whose state no one has checked. Tensing the whole sentence on one instance's
evidence would assert three things nobody measured. Items 11 and 16 cover two of
them; the sentence can be tensed fully when they land.

## 7. **Decision taken: the capability question should be asked about the protocol, not the key — and both sides must move together**

**My verdict: do it, as its own unit, before the first Tier-2 verifier. Not
urgent, and not a defect.**

Today the join and the orchestrator both ask `applies_to(repo.format)` — the
**declared key**. Item 9's unit chose this deliberately and it is *correct*,
because it makes the capability set equal runtime dispatch **by construction**.
The alternative — `applies_to(handler.format_key())` in **both** the join and
the dispatch — changes `ProvenancePort::applies_to`'s contract from "the
repository format" to "the protocol".

**Why the alternative is better:** under today's contract, every verifier must
know the alias set. A Tier-2 PGP verifier for Maven would have to answer `true`
for `"maven"` **and** `"gradle"`; an npm verifier for `"npm"`, `"yarn"` and
`"pnpm"`; a PyPI one for `"pypi"` and `"poetry"`. That is a format-registry fact
leaking into every verifier — precisely the leak this initiative exists to
remove, and the same shape as Item 5's finding that a format's serving crate,
not a central list, owns what it serves.

**Why it is not urgent:** behaviour-neutral today, because OCI has no alias.

**The one hard constraint, which is why this is a unit and not a tweak:**
changing only the join is a **fail-open**. Item 9's unit measured the
consequence — row 7 would accept a `Required` gradle policy whose
`provenance-verify` jobs the orchestrator skips as `SkippedNoVerifier`, holding
every artifact forever, the exact outcome row 7 exists to refuse. Join and
dispatch move in one commit or not at all.

## 8. **Decision taken: row 7's operator message must render the derived set**

**My verdict: do it. It is operator-observable, so it owes a `CHANGELOG` line.**

`static_validate.rs` ~1372–1378 still hand-states the content of the set this
item just derived: *"…static backend→format capability map; Tier 1 covers `oci`
via cosign … npm/PyPI/cargo/Maven verifiers are not yet implemented."*

It is now **the last restatement of the derived set**, and the first Tier-2
verifier makes it lie — while the set itself stays correct, so nothing fails and
nobody notices. A hand-written claim standing beside a derived fact is "one
fact, two definitions", which is the defect this whole initiative removes. Row
19 already renders its set from the derivation (Item 5); row 7 should do the
same.

Item 9's unit correctly left it: changing operator-visible text would have made
a refactor operator-observable, which its own changelog verdict ruled out.

## 9. For the maintainer — a finding in the ADR 0015 family, **not** a decision of mine

Item 9's unit observed, and I confirmed the shape: **the provenance orchestrator
dispatches by `applies_to` and never reads a policy's `provenanceBackends`
names.** Those names feed only `validate_provenance_config`'s keyed/identity
rules, and apply does **not** check them against the build's verifiers —
scanners have `KNOWN_SCAN_BACKENDS` for exactly that check.

**Consequence:** an operator who writes `provenanceBackends: ["pgp"]` has the
value accepted at apply and then ignored at dispatch. They do not get PGP
verification; they get whatever `applies_to` says for that format, or nothing.
A threat-model decision an operator expressed in config is silently not the one
that runs.

That is the shape CLAUDE.md calls a hard block — *a policy field accepted at
apply and not enforced by the consuming use case* (ADR 0015). It is **not** the
"inert" variant exactly, since the names are validated for shape; it is the
sharper one, because the field reads as selecting a verifier and selects
nothing.

Each verifier now carries a claim with a `name`, so the missing apply-time check
has a natural source for the first time. **Whether this becomes a ticket is
yours** — I am recording it rather than opening one.

---

# Updated 2026-12-07 after Item 16 landed

## Entry 6, revised — ADR 0069 line 62 is now one instance from fully tensable

Item 16 landed, so the sentence's *"at the OCI auth carve-out spelled twice as
a path prefix"* clause is falsified as a description of today's tree. Its
closing clause, from Item 16's unit:

> *"the OCI auth carve-out is now defined once, by `hort-http-oci` as
> `AUTH_CARVE_OUT`, and supplied by the composition root to the shared auth
> layer, which holds a parameter and no path."*

**Still open, and the reason the sentence is not yet tensed whole:** the three
per-format field-effectivity tuples (**Item 11**) and
`layer_media_type_is_openable` (**Item 15** — its acceptance is precisely that
the function leaves `hort-domain` for the Trivy leaf crate). Two of the four
instances are closed, and both remaining ones have an item, so the sentence can
be tensed in one edit once they land.

Measured on `origin/develop` while writing this, so the next reader gets the
shape rather than a guess: `layer_media_type_is_openable` is **private**, with
**one** production caller (`oci.rs:1603`, inside
`ManifestNomination::complete_with_config`) and three `hort-app` call sites of
that method.

## Two questions Item 16 raised and I have closed — recorded so they are not re-asked

**The metrics listener's `Basic realm="hort"` answer on unmatched `/v2…` paths:
leave it.** The unit measured that `build_admin_router`'s directly-attached
`require_principal` sees those paths through axum's fallback wrapping, preserved
the behaviour exactly, and asked whether that listener should answer that way at
all. **It should not be changed.** The difference is which challenge header
accompanies a 401 on an unmatched path on the metrics listener: no credential is
accepted either way, nothing is enumerable through it, and no client consumes
it. Changing it would be an operator-observable change bought for nothing. The
honest long-term shape is that a listener mounting no OCI route should not
consult the carve-out at all — but that is Item 14's composition-root question,
not a posture fix.

**The census admission rule and the two re-aimed entries: they earn their
place.** The rule says a relocated statement earns an entry "only when nothing
else holds its invariant", and the unit flagged that tests now hold both. The
rule's exclusion is for facts the **compiler** holds — its own worked example is
a trait member with no default. `AUTH_CARVE_OUT`'s *value* is not compiler-held:
the parameter is required, so the compiler demands *a* carve-out, and
`AuthCarveOut::new(|_| false)` compiles. **Clarified in the rule itself** rather
than answered only here, because an ambiguity one unit read is one the next will
read too.
