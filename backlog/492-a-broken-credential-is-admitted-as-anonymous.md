# 492 — a broken credential is admitted as anonymous, and on one surface it is handed a token

**Issue:** #383 (audit #332, finding **F12b-5**, residual half) · **Branch:**
`agent/383-malformed-credential-401`

The casing half of F12b-5 landed in `!1000` with its guard in `!1003`. The
residual half — *"a malformed-but-present credential reads as no credential"* —
was recorded as a declared posture. **The declaration is unsupported and the
behaviour contradicts a decision hort has already taken.** Measured against
`develop 9d598d6b`.

## The rule

**Collapsing "malformed" into "absent" is only safe where "absent" means
refusal.** Where absent means *admission*, the collapse does not degrade a
decision — it inverts it: a broken credential becomes a successful one.

## Three sites, three consequences

| site | distinguishes? | what `absent` means there | consequence |
|---|---|---|---|
| `hort-http-core/src/middleware/auth.rs:758-772` | **yes** — `BasicCredentialsResult::{Absent, MalformedBase64, MissingColon}`, warn-logged with a reason | refusal (`require_principal` demands a principal) | outcome already correct — but **by accident**: the comment says it collapses *"so the rest of the pipeline treats them as 'no credentials' → 401"* |
| `hort-http-oci/src/middleware/oci_auth.rs::extract_token` (`:327-351`) | **no** — every mode returns `None` | **admission** (public reads are anonymous, ADR 0021) | a broken credential is served as an anonymous read, `200` |
| `hort-http-oci/src/v2_auth.rs::extract_basic_password` (`:319-330`) | **no** | **admission** — `None` ⇒ `exchange_anonymous` (`:251-257`) | the client is **handed a minted anonymous token, `200`** and told nothing |

The third is the worst: the caller asked for a token, presented a broken
credential, and receives a token. Everything it does afterwards carries
anonymous scope while it believes it authenticated.

## This is already decided — it is a defect against ADR 0045, not an amendment

ADR 0045's table: **`| invalid credential | any | 401 (middleware) | unchanged |`**.
And its D2 rests on that as a stated assumption:

> `actor.is_none()` (**no credential was ever presented** — an *invalid* one
> **already 401s at the middleware**) selects the challenge

A malformed credential yields `actor = None` as well, so the ADR's proxy for
"nothing was presented" is wrong for exactly these modes, and the parenthetical
it relies on is false today. **Landing this fix makes the ADR's own sentence
true. Do not amend the ADR and do not open a decision for it.**

## The split — five modes, two answers

**No credential material was presented → anonymous, unchanged:**
- the `Authorization` header is absent;
- `Bearer` with an empty or whitespace-only credential;
- `Basic` with valid base64 whose decoded password is empty.

**Material was presented and is unusable → `401` + the challenge:**
- `Basic` with invalid base64;
- `Basic` whose decoded bytes are not UTF-8, or carry no `:`;
- a header value that is not visible-ASCII (`to_str()` fails);
- a scheme that is neither `Bearer` nor `Basic` (`Digest`, `Negotiate`, …).

**`401`, not `400`.** A `401` carries `WWW-Authenticate`, and the challenge is
the *actionable* information: it names the accepted schemes and the token
realm, and in the OCI handshake receiving it is the **first step** rather than
a failure — a conformant client fetches a token and retries. A `400` is
defensible on syntax grounds and gives the client nothing to act on, turning a
recoverable step into a hard abort. For an unknown scheme the challenge is the
only useful answer there is.

## Shape — reuse, do not invent

The classification already exists in `hort-http-core` as
`BasicCredentialsResult`. The single home for the shared rule is
`hort-http-core::auth_scheme`, beside `strip_auth_scheme` — which is already
the one definition of the RFC 7235 §2.1 rule for every inbound consumer, with
a guard holding it there. Put the classification next to it and have all three
sites map its outcome **explicitly**:

- the core path keeps its present **outcome** (401) but reaches it by mapping,
  not by collapsing, so it no longer depends on "absent happens to mean
  refusal here";
- both OCI sites map `Absent` → their existing anonymous path and the
  unusable modes → `401` + the challenge each already builds for an
  unauthenticated caller. **No new challenge construction** — the OCI read path
  and `/v2/auth` each have one; use it.

## Anti-enumeration — the ordering is load-bearing

The refusal is a statement about the **credential**, so it must happen before
any repository resolution and must not depend on the target. A test must assert
that the `401` for a malformed credential is **byte-identical** for an existing
private repository, an existing public one and a nonexistent one — ADR 0045's
rows 85/86 shape, which this must not weaken.

## The comment that has to go

`oci_auth.rs:1482-1485` justifies today's behaviour with *"Skopeo / docker emit
weird Authorization headers on probe requests"*. **Measured and not
reproduced**: across a full probe-and-pull handshake, with and without
credentials, podman sends **no** `Authorization` on `GET /v2/`, a well-formed
`Basic` on the token request and a well-formed `Bearer` on the manifest
request. The real client oddity is a **well-formed** `Basic <b64(user:jwt)>`
with the IdP JWT in the password slot, which hort deliberately accepts
(`oci_auth.rs:314-319`) and which this change does not touch. Replace the
claim with what is true; state no provenance beyond the code.

`malformed_basic_header_treated_as_anonymous` (`:1487`) inverts: it asserts
`200` today and must assert the `401` + challenge.

## Acceptance

- One classification, in `hort-http-core::auth_scheme`, consumed by all three
  sites; none of them re-states the modes.
- The three "no material" modes still reach the anonymous path on both OCI
  surfaces; the unusable modes answer `401` + the existing challenge.
- `/v2/auth` **no longer mints an anonymous token** for a broken credential.
- The malformed-credential `401` is byte-identical across existing-private,
  existing-public and nonexistent targets.
- `docs/auth-catalog.md` is updated — it is the canonical inbound-auth control
  spec and every inbound-auth change owes it an entry.
- The warn-level log keeps naming the reason (`malformed_base64` /
  `missing_colon` / unknown scheme) on every site, so "broken" stays
  distinguishable from "none" in operations even though both are refusals now.
- No issue, MR or backlog reference in any added comment.
- The change adds no uncovered lines.

## Not in scope

- The core path's **outcome** (already 401) and the `AuthContext::Disabled`
  carve-out, which ADR 0045 settles separately.
- The accepted `Basic <b64(user:jwt)>` shape.
- Any other inbound format's absence handling beyond routing it through the
  shared classification.

## Governing decisions

ADR 0045 (the row and the D2 assumption this implements), ADR 0021
(anonymous-by-default reads — why `absent` means admission on the OCI read
path), `docs/auth-catalog.md` (the obligation).
