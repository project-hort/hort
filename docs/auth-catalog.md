# Authentication Means Catalog

| | |
|---|---|
| **Status** | Canonical reference — architect-enforced (see §4) |
| **Scope** | Inbound authentication mechanisms + inbound-gating trust anchors. Outbound credential handling (webhook HMAC, NATS, upstream creds) is out of scope. |
| **Authority** | official protocol/registry spec > **this catalog** > any other design document > implementation. On any inbound-auth conflict, this catalog wins (reconciled cross-cutting view) — `docs/adr/0018-auth-catalog-canonical.md`. |
| **Companion** | `docs/adr/0018-auth-catalog-canonical.md` (the canonical-catalog rule), `docs/architecture/explanation/security.md` (the surrounding security model) |

## §1 — Threat model (the spine)

This catalog defends, for every inbound credential and inbound-gating
trust decision: credential capture/replay; confused-deputy /
token-redirection; privilege persistence beyond a session; IdP
impersonation via trust anchors; public-by-requirement surfaces with no
network backstop; and secure-by-default (no security control that
requires an operator opt-in). Every entry's guardrails in §3 trace to
one of these.

### §1.1 — What this catalog does NOT establish (hard boundary)

- **Out of catalog scope (non-auth control families):** supply-chain &
  vulnerability handling (the scanning pipeline and provenance
  verification — ADR 0007 / ADR 0027), audit-log integrity,
  availability/DoS, injection, SSRF, network segmentation. These are
  covered by `docs/architecture/explanation/security.md` and the
  open-items register (`docs/adr/0000-historical-decisions-index.md`).
- **Not satisfiable by any code/doc artifact:** risk-management
  governance, coordinated-vulnerability-disclosure policy, NIS2 Art. 23
  incident-reporting procedures & timelines, training, the EU CRA
  conformity-assessment + technical-documentation regime.
- **Hard rule:** no compliance attestation may cite this catalog as
  evidence of conformity. It is an engineering control spec +
  traceability mapping. This rule exists because a control inventory is
  not an attestation: an earlier conformity claim leaned on the
  then-unchained event log exactly this way, and the catalog must never
  be misusable as that kind of evidence.

## §2 — Per-entry schema

Every entry in §3 carries exactly these fields:

| Field | Meaning |
|---|---|
| **Mechanism** | e.g. `Native token — CliSession` |
| **Credential form** | wire shape (CliSession JWT, `hort_pat_*` bearer, OIDC JWT, Basic carrier, …) |
| **Purpose / allowed use** | what it is for; which principals legitimately use it |
| **Restrictions & caps** | lifetime/admin caps, under-privilege rules, scoping |
| **Protection** | at rest · in transit · blast-radius bound |
| **Allowed call paths / surfaces** | which routers/tiers may accept it; public-by-requirement marked |
| **Enforcement owner** | `Hort-enforced` · `Operator-obligation` · `Shared` |
| **Status** | `Active` · `Partial` · `Planned` · `Deprecated` (the entry names its replacement) · `Retired` (catalogued, considered, deliberately **not** built — the entry is kept so the decision and its reasoning stay findable) · `Forbidden-in-release` |
| **Mandatory guardrails** | enforced rules, each clause-tagged per §6; "ship gate (not yet met)" called out |

**Enforcement owner values.** `Hort-enforced` = code / dep-graph /
architect-review. `Operator-obligation` = outside Hort code; named and
mandated here but not satisfiable by Hort (IdP MFA, IdP session policy,
`HORT_EXTRA_CA_BUNDLE`/ClusterTrustBundle RBAC, public token-gen
rate-limit infra). `Shared` = Hort provides the hook, the operator must
configure it correctly.

**Status definition-of-done.** A guardrail is `Active` only with
implementation **+ test + telemetry** all present. "Coded but
unverified" is `Partial`. This wires NIS2 Art. 21(2)(f) / CRA Annex I
Part II(3) effectiveness into the catalog's done-criteria.

## §3 — Catalog entries

### Entry 1 — OIDC bearer (interactive human)

- **Credential form:** IdP-issued OIDC access-token JWT.
- **Purpose / allowed use:** interactive human authentication; the only mechanism that resolves `claim_mappings` → RBAC claims (ADR 0012).
- **Restrictions & caps:** session-fresh authority; `is_admin` recomputed from IdP groups and persisted per login (`crates/hort-app/src/use_cases/authenticate_use_case.rs`).
- **Protection:** at rest — none persisted (bearer); in transit — TLS evidence enforced for any presented credential on non-OCI read and write paths by `credential_transport_verdict` in `hort-http-core` — `426 Upgrade Required` without it. Plaintext is accepted only under a named operator waiver: `HORT_TLS_NOT_REQUIRED_FROM` (a declared peer range, direct and unrelayed) or the unscoped `HORT_BEARER_ALLOW_OVER_HTTP`; neither asserts that TLS happened. OCI consume/mint and token exchange carry their own inbound boundaries; JWKS verified (Entry 12); blast-radius — bounded by token lifetime + live RBAC re-intersection.
- **Allowed call paths / surfaces:** all API surfaces; not a token-mint path.
- **Enforcement owner:** `Hort-enforced` + `Operator-obligation` (MFA at IdP — NIS2 21(2)(j)).
- **Status:** `Active`.
- **Mandatory guardrails:** [OWASP A07 · NIS2 21(2)(i) · CRA I(2)(a) · BSI ORP.4] `is_admin`-transition audit event + `hort_is_admin_transition_total{result}` metric **delivered** (`AdminStatusChanged` on the per-user stream — `crates/hort-domain/src/events/auth_events.rs`, emitted from `authenticate_use_case.rs`); for `HORT_TOKEN_ALLOW_ADMIN` deployments prefer a durable `User`-subject Admin grant over the purely-IdP-derived bit — operator guidance in `docs/architecture/how-to/operate/claim-based-rbac.md` §3.1.

### Entry 2 — Native token — Pat

- **Credential form:** `hort_pat_*` bearer; Argon2id-hashed at rest.
- **Purpose / allowed use:** long-lived static automation credential for human-owned tooling.
- **Restrictions & caps:** under-privileged — never consults `claim_mappings` (ADR 0012); admin only under `HORT_TOKEN_ALLOW_ADMIN=true` + global Admin grant + ≤30 d clamp (`crates/hort-app/src/use_cases/api_token_use_case.rs`); effective authority = `user_grants AND cap`. Excluded from amplification surfaces — see the CliSession `Restrictions` row below. **Exception — the reserved `bootstrap-admin` identity is outside this entry entirely.** The ≤30 d window above is for a steady-state human-owned credential; the break-glass identity is not one. No request-path route issues a token owned by `bootstrap-admin`: the shared issuance gates refuse it (`run_issuance_gates` → `ApiTokenError::BootstrapAdminMintForbidden`, `403 bootstrap_admin_mint_forbidden`), so self-mint cannot turn the ≤1 h break-glass PAT into a 1–30 day standing full-admin PAT. Its only mint path is the DSN-gated `admin bootstrap-session` CLI (see the bootstrap-session note under Entry 9), which clamps to ≤1 h and revokes **every** live token of that principal on the next run. Decided 2026-10-03 (Tom): ADR 0038 governs a bootstrap-derived PAT. The composition is registered on the credential-authority axis of the cross-opt-in interaction matrix (ADR 0016).
- **Protection:** at rest — Argon2id, plaintext shown once; in transit — TLS evidence enforced for any presented credential on non-OCI read and write paths by `credential_transport_verdict` in `hort-http-core` — `426 Upgrade Required` without it. Plaintext is accepted only under a named operator waiver: `HORT_TLS_NOT_REQUIRED_FROM` (a declared peer range, direct and unrelayed) or the unscoped `HORT_BEARER_ALLOW_OVER_HTTP`; neither asserts that TLS happened. OCI consume/mint and token exchange carry their own inbound boundaries; blast-radius — cap-leg AND; no `users.claims`/`api_tokens.claims`.
- **Allowed call paths / surfaces:** all API surfaces via `Authorization: Bearer` or as a Basic carrier (Entry 8). The `Bearer` scheme token is matched ASCII-case-insensitively with `1*SP` before the credential per RFC 7235 §2.1, by the single inbound predicate `hort_http_core::auth_scheme::strip_auth_scheme` (every inbound surface's `Authorization` parse routes through it).
- **Enforcement owner:** `Hort-enforced`.
- **Status:** `Active`.
- **Mandatory guardrails:** [OWASP A07/A01 · NIS2 21(2)(i) · CRA I(2)(a) · BSI ORP.4] cap-leg AND preserved; no persisted claim set on the token row (ADR 0012).

### Entry 3 — Native token — CliSession

- **Credential form:** **Hort-signed Ed25519 JWT** (minted and verified in `crates/hort-app/src/cli_session_signing.rs`; session model: ADR 0013). Carries the human's IdP-resolved claim set + `sub` + a CliSession-specific `aud` (`urn:hort:cli-session`) + `token_kind="cli_session"` + `exp` + `iat` + `jti`. `iat` is set at mint (never a caller parameter) and is the comparand the subject-scoped revocation cutoff is evaluated against; it is `Option` on the parse side only so pre-`iat` tokens survive the upgrade, and such a token is denied while a cutoff is active (see *Revocability*). Signed with the SAME Ed25519 key as the OCI `/v2/auth` token (Entry 7) — the two families are separated by `aud` + `token_kind`, never by issuer/signature. **Claims ride in the token, never in a DB column** (the "no `api_tokens.claims`/`users.claims`" hard-block of ADR 0012 is untouched — there is no CliSession `api_tokens` row at all).
- **Purpose / allowed use:** short-lived interactive CLI session, optionally admin-capable. **The only native-token kind that carries non-admin claims** (ADR 0012's claimless invariant scopes to long-lived static tokens; CliSession is ≤15 min and IdP-backed — ADR 0013); PAT and SA principals stay claimless (there is no Refresh kind — Entry 5 was retired, not built). This is what lets a `GrantSubject::Claims` grant authorize the discovery endpoint below for a human, where a service-account caller on the same endpoint has to be authorized by a `GrantSubject::User` grant instead.
- **Restrictions & caps:** default **15 min (900 s)**; admin-capable bounded by the SAME **≤15 min (900 s)** hard cap (`crates/hort-app/src/use_cases/api_token_use_case.rs` clamp + `cli_session_signing.rs`) — a signed JWT is non-revocable-until-`exp` by construction, so the TTL is the revocation floor. Minted via mediated login over **either** of two OIDC flows, both finishing with an RFC 8693 token exchange against `POST /api/v1/auth/exchange`: the **RFC 8252 loopback redirect, PKCE-protected with RFC 7636 S256** (`crates/hort-cli/src/auth/loopback.rs` — the desktop default), **or** the **RFC 8628 device flow** (`crates/hort-cli/src/auth/oidc.rs` — the headless / `--no-browser` path). **The device flow carries no PKCE**, and that is not a weakness in it: RFC 8628 defines no `code_challenge`, binding the device code to the polling client instead. So "CliSession" does not imply "PKCE-protected" — `grep -cE 'S256|code_challenge'` is **9** in `loopback.rs` and **0** in `oidc.rs`. `hort-cli auth login --flow={loopback,device,paste}` selects explicitly; bare `--oidc` restricts auto-detection to these two. The third flow, `--flow=paste`, is **not a mint path** — the human pastes a credential they already hold and the CLI validates it against `GET /api/v1/auth/whoami`; whatever is pasted keeps its own entry's properties. Endpoint `GET /api/v1/repositories/{repo_key}/discovery/versions/{package}` accepts CliSession, but is **not** CliSession-exclusive: it admits `TokenKind::ServiceAccount` too (token-kind gate in `crates/hort-app/src/use_cases/discovery_use_case.rs`), as does `POST /api/v1/repositories/{repo_key}/prefetch` — see Entry 4's discovery + prefetch note (issue #80 for the POST, issue #358 for the GET; `docs/ci/hort-quarantine-integration.md` designs one non-admin `ServiceAccount` as the caller of both).
- **Protection:** at rest — **none persisted** (the JWT is stateless; no row, no hash — claims live in the signed token); in transit — TLS evidence enforced for **any presented credential** on non-OCI read and write paths by `credential_transport_verdict` in `hort-http-core` (`426 Upgrade Required` absent evidence or waiver). `HORT_TLS_NOT_REQUIRED_FROM` waives direct, unrelayed peers in a declared range only when evidence is `Unknown`; `HORT_BEARER_ALLOW_OVER_HTTP=true` remains an unscoped waiver. Neither waiver asserts TLS. The unscoped flag with an `https://` `HORT_PUBLIC_BASE_URL` remains a boot hard-fail (`ConfigError::BearerOverHttpContradictsTls`). OCI consume/mint carry their own inbound boundary — the same predicate, answering in the Distribution-Spec error envelope (Entry 7) — and so does the token endpoint that mints this JWT, which additionally does **not** consult the unscoped flag (Entry 6). Blast-radius — ≤15 min cap **+ Hort-side emergency-revocation denylist, per-session and per-subject** (see Revocability below).
- **Revocability:** **two bounded denylist entries, both operator-reachable, both fail-closed.** A signed JWT is non-revocable-until-`exp` by construction, so emergency revocation is a durable `EphemeralStore` write the validate path consults on every CliSession-JWT request (keyspaces registered in `crates/hort-app/src/ephemeral_keyspace.rs`; both `Durable` — loss re-permits a revoked-but-unexpired session). Either lookup being unreadable is a **denial**, not an admission: a revocation check that cannot be made is not a revocation that does not exist.
  - **One session — `cli-session-revoked:{jti}`.** Self-expires at that token's `exp`. Written by `ApiTokenUseCase::revoke_cli_session`, exposed as `POST /api/v1/admin/cli-sessions/revoke` (`{jti, expires_at}`; the TTL is capped at `max_cli_session_lifetime` because `expires_at` is caller-supplied and no mint path produces an `exp` beyond it) and `hort-cli admin cli-session revoke`. Reachable whenever the **token itself** is in hand — pasted into a ticket, found in a log — because `jti` and `exp` are readable out of its base64url payload; the CLI's `--token` / `--token -` reads them **locally** and sends the two claims, never the credential. Use when one token leaked and the human's device did not.
  - **One subject — `cli-session-cutoff:{user_id}`.** Holds the cutoff instant; every CliSession token for that subject whose `iat` is **at or before** it is refused, as is any token carrying **no `iat`** (it cannot prove it postdates the cutoff — the pre-`iat` token shape, which no longer exists one lifetime cap after upgrade). Self-expires one CliSession lifetime cap after the cutoff (derived from the `MAX_{ADMIN,NON_ADMIN}_CLI_SESSION_LIFETIME_SECS` ceilings by `max_cli_session_lifetime`, never a literal), by which point no session issued before it can still be live. Written by `ApiTokenUseCase::revoke_cli_sessions_for_user`, exposed as `POST /api/v1/admin/users/{user_id}/cli-sessions/revoke` and `hort-cli admin cli-session revoke-user`. **This is the one an operator can actually reach in the emergency the denylist exists for** — "the device is gone, cut this person off now" — because nothing persists a live CliSession (see *Protection* above: no row, no hash), so there is no listing and no `jti` to look up. It is **not** an account lockout: the human re-runs mediated login and the new session, issued after the cutoff, is admitted. Deactivating the user is the separate, deliberate action.
  - **Authority: `AdminPrincipal` on both routes, deliberately.** Service accounts are strictly non-admin (ADR 0038), so neither surface can be driven from a pipeline — a human with an IdP-assumed admin session runs it. The curator gate is authority over *artifacts* and is not an identity authority.
  - **Out of scope by design: no session registry.** A denylist stores only revoked sessions, briefly. A registry of live sessions would be a record of everyone's activity, and short-lived-token practice is a short TTL *instead of* revocation infrastructure, not alongside it.
- **Allowed call paths / surfaces:** all API surfaces; minted via the mediated-login flow only. Validated on the shared `AuthenticateUseCase::authenticate_bearer` bearer path (NOT the OCI-path middleware); a non-CliSession Hort-JWT (an OCI `/v2/auth` token) presented here is rejected by the `aud`+`token_kind` discriminator → 401.
- **Enforcement owner:** `Hort-enforced`.
- **Status:** `Active`.
- **Mandatory guardrails:** [OWASP A07 · NIS2 21(2)(i),(j) · CRA I(2)(a) · BSI ORP.4] the ≤15 min admin cap and the denylist revocation control are an inseparable pair — neither may be relaxed independently (a signed JWT without the denylist regresses immediate revocation; a long TTL without revocation widens the unrevocable window). **Each half of the denylist must stay operator-reachable**: a revocation control with no caller is the same regression as no control, and the `jti` half alone is not reachable in the emergency it exists for, because nothing persists a live CliSession to read a `jti` out of. The subject cutoff's TTL is **derived** from the lifetime cap, never a literal — a cutoff that lapsed before the sessions it cut off would silently un-revoke them. The `aud`+`token_kind` discriminator MUST gate verification (issuer/signature alone do not separate the CliSession and OCI token families — `cli_session_signing.rs::verify` + `OciTokenExchangeUseCase::verify_inbound`).

### Entry 4 — Native token — ServiceAccount

- **Credential form:** `hort_svc_*` bearer; Argon2id-hashed at rest.
- **Purpose / allowed use:** admin-minted machine identity for non-human consumers.
- **Restrictions & caps:** the `kind: ServiceAccount` envelope is **identity + federation binding only** (`metadata.name`, `federatedIdentities`, `fallbackRotation` — no `role`, no `repositories`; an envelope still carrying those fields fails apply at parse via `deny_unknown_fields`, `crates/hort-config/src/service_account.rs`); authority exclusively via explicit `GrantSubject::User(backing_user_id)` grants (ADR 0012) — scoped `Read`/`Write`/`Curate`/global `AdminTaskInvoke`/global `DestroyContent` expressed as gitops `serviceAccount`-subject `PermissionGrant`s that resolve to `GrantSubject::User(backing_user_id)` at apply (ADR 0037). **Two permissions no service account may hold**, declared once as `hort_domain::entities::rbac::SERVICE_ACCOUNT_FORBIDDEN_PERMISSIONS` (membership + the operator-facing reason, read by every point below through `Permission::service_account_refusal`): **`Admin`** — service accounts are strictly non-admin (ADR 0038) — and **`DestroyRecord`** — `eventstore-archive` seals audit streams and nothing reconstructs a sealed one, so no unattended identity is given standing authority over it. Both are forbidden at **five independent points**: `validate_permission_grant` hard-rejects a `serviceAccount` subject carrying either at apply-parse (`crates/hort-config/src/permission_grant.rs`), the apply linter denies the SA-provenance exemption for either (`direct_user_sa_owned_admin_is_rejected` / `direct_user_sa_owned_destroy_record_is_rejected` pin them), `issue-svc-token` rejects either as a `--permission` (ADR 0038), and — because the first three refuse a *form of declaration* rather than an *identity*, and a hand-written `subject: { kind: user }` naming the SA's backing user is syntactically ordinary, materialises unchanged at apply and is only `Reject`ed by a linter rule an operator may downgrade to `Pass` — **both runtime authority checks refuse a service-account caller whatever the grant set says**: `TaskUseCase::authorize_kind` on the caller's `TokenKind::ServiceAccount` credential, and `DestructiveTaskReauthorizer` on the requester's persisted `users.is_service_account` row before a queued row reaches its handler (a `jobs` row carries no credential, so each layer keys on the only discriminator it has). `DestroyContent` is deliberately **not** in that set: an artifact's removal leaves `ArtifactPurged` on the stream, so scheduled storage reclamation is authority a machine identity may hold, and the shipped `cronjob-tasks` SA holds it. `ReadMetrics` is likewise holdable — admin-orthogonality (ADR 0052) and machine-identity refusal are independent questions and the two declared sets are not nested. Self-mint forbidden. **Issuance caps:** the fallback-rotation reconciler (`crates/hort-app/src/task_handlers/service_account_rotation.rs`) mints with `declared_permissions` = a snapshot of the SA's effective grants at issuance (`RbacEvaluator::service_account_cap_permissions`; empty for a zero-grant SA — the token holds no authority; staleness bounded by `rotationInterval`, the next tick re-snapshots) and `repository_ids` unset (repo scoping is enforced by the live grants leg); `issue-svc-token` mints with the operator-declared `--permission` cap (both forbidden permissions rejected). **The cap is frozen at mint on every path**, so a grant applied afterwards is inert for an already-issued token: the reconciler closes that within one `rotationInterval`, but a **PAT-only SA has no `fallbackRotation` block and is never visited by it** (the shipped `cronjob-tasks` is one), so there the only closure is an explicit re-mint. `GET /api/v1/auth/whoami` answers which it is — `permissions` is the frozen cap, `effective_grants` is `grants ∩ claims ∩ cap` — and the deny hint on a `DeniedCap` verdict for a ServiceAccount principal says so in words: *"a grant added afterwards only enters the cap on the next exchange or rotation"* — a deliberately different trust posture: an interactive admin declaring intent vs. the unattended snapshot; the federation exchange's cap is Entry 6's.
- **Protection:** at rest — Argon2id; in transit — TLS evidence enforced for any presented credential on non-OCI read and write paths by `credential_transport_verdict` in `hort-http-core` — `426 Upgrade Required` without it. Plaintext is accepted only under a named operator waiver: `HORT_TLS_NOT_REQUIRED_FROM` (a declared peer range, direct and unrelayed) or the unscoped `HORT_BEARER_ALLOW_OVER_HTTP`; neither asserts that TLS happened. OCI consume/mint and token exchange carry their own inbound boundaries; blast-radius — User-subject grants only, never claim-mapped.
- **Allowed call paths / surfaces:** all API surfaces; issuance via the admin `issue-svc-token` mint, the fallback-rotation reconciler's system mint, and the federation exchange (Entry 6). The `Bearer` scheme token is matched ASCII-case-insensitively with `1*SP` before the credential per RFC 7235 §2.1, by the single inbound predicate `hort_http_core::auth_scheme::strip_auth_scheme` (every inbound surface's `Authorization` parse routes through it).
- **Enforcement owner:** `Hort-enforced`.
- **Status:** `Active`.
- **Mandatory guardrails:** [OWASP A07/A01 · NIS2 21(2)(i) · CRA I(2)(a) · BSI ORP.4] no `claims:[…]` ever; SA self-mint is a hard reject. **The `claims:[…]` prohibition is unchanged by the destructive-authority grant above, and is the reason that authority arrives as a grant at all.** A service account resolves no `claim_mappings` and carries `claims: []`, so there is no claim for a `GrantSubject::Claims` grant to match and no envelope field to declare one — which leaves `GrantSubject::User(backing_user_id)` as the only expression of a machine identity's authority, destructive or otherwise. Weakening the prohibition to carry a destructive capability on the token would reintroduce exactly the runtime-invented-claim-name footgun ADR 0012 closed, and the `federatedIdentities[].claims` map is a *different* field (the federation binding, where an empty map is a documented privilege-escalation footgun rejected at apply) — not a place authority is declared. A future proposal to persist a claim set on a long-lived static token re-opens ADR 0012.
- **`issue-svc-token` conformance note:** the `hort-server admin issue-svc-token` CLI now conforms to this entry — it rejects `--permission=admin` and requires a **pre-existing** gitops `ServiceAccount` (it no longer fabricates an `is_admin` user when the SA is absent). Service accounts are strictly non-admin (ADR 0038); scoped authority flows through the audited gitops apply path as `serviceAccount`-subject grants (ADR 0037 / ADR 0012). The one admin-identity creation moved to the `bootstrap-session` note below.
- **Discovery + self-service prefetch note (issues #80, #358):** `POST /api/v1/repositories/{repo_key}/prefetch` and `GET /api/v1/repositories/{repo_key}/discovery/versions/{package}` (Entry 3's amplification surfaces) admit a ServiceAccount bearer — not previously true of either — **iff** its resolved grants include `Permission::Read ∧ Permission::Prefetch` (prefetch) or `Permission::Read` (discovery) on the target repository (Gate 1 + Gate 2 of `crates/hort-app/src/use_cases/self_service_prefetch_use_case.rs` and `discovery_use_case.rs`). This corrects an implementation-drift bug on both: `docs/ci/hort-quarantine-integration.md` designs ONE caller for both halves of the CI job — a read+prefetch-only, non-admin ServiceAccount bearer, its cap ADR-0044-snapshotted at federation exchange (Entry 6), prefetching through the POST and classifying the result through the GET's `DiscoveryVersionStatus` — but each endpoint's token-kind gate rejected every non-CliSession caller regardless of grants, a spec/implementation mismatch (prod evidence: issue #80, `self-service prefetch denied: token kind is not CliSession` on every same-repo CI run). The GET was left behind when #80 corrected the POST, so the triage job was refused *with* the grants the same document prescribes (issue #358). PATs stay rejected on both — widening them is a question about ADR 0013's token-kind hierarchy that has to be answered for both routes at once; no other endpoint's token-kind gate changed.

### Entry 5 — Native token — Refresh — **RETIRED, not built**

- **Status:** `Retired` (2026-10-28). This entry described a credential hort
  decided **not** to issue. It is kept rather than deleted so the decision is
  findable from the catalogue, and so a future proposal starts from the
  reasoning instead of re-deriving it. Authorised by the maintainer; recorded
  in the ADR 0013 amendment of the same date.
- **Credential form:** would have been a hort-signed refresh token, the second
  half of the ADR 0013 session model. Never shipped — no endpoint, no token
  kind, nothing on disk.
- **Why it is not built.** The usability problem it existed to solve is
  largely absent: the mediated login's authorize request sends no `prompt`
  parameter, so where the IdP session is live a repeat login is
  credential-silent and costs a browser round-trip, not a password. The
  mechanism a browser-based OIDC client uses for silent renewal leans on the
  **IdP's own session**, held by the user agent — the relying party issues no
  second long-lived credential, and that is exactly why it has no
  reconciliation lag.
- **What issuing one would have cost.** A rotation re-mints from a claim set
  frozen at login: claims resolve from IdP groups and `idp_groups` is
  persisted nowhere, so a withdrawn group membership would have survived the
  whole refresh window. The 15-minute access cap had been doubling as the
  IdP-reconciliation interval; refresh would have widened it to the session's
  absolute deadline. Plus a long-lived credential at rest on the client, and a
  rotation path on which a cleared `users.is_admin` would not have taken
  effect until the window expired.
- **The remaining gap, stated rather than hidden.** A human over SSH with no
  browser keeps the RFC 8628 device-code flow at each re-login. Accepted. If
  that cost becomes real, the answer is renewal **re-authorized against the
  IdP** — claims re-resolved each time, no reconciliation interval — not a
  registry-held refresh token. Re-proposing one re-opens the ADR 0013
  amendment.

### Entry 6 — OIDC federation exchange

- **Credential form:** foreign workload JWT (k8s SA / GitHub Actions / GitLab CI OIDC) exchanged at `/api/v1/auth/exchange` for a short-lived `ServiceAccount` bearer.
- **Purpose / allowed use:** keyless machine identity for OIDC-capable workloads (`crates/hort-http-core/src/handlers/exchange.rs`).
- **Restrictions & caps:** short-lived minted bearer; SA selected by `issuer_name` + non-empty `FederatedIdentity.claims` subset match. **Cap:** the minted bearer's `declared_permissions` is a snapshot of the SA's effective grants at exchange time — the distinct permission set of the backing user's `PermissionGrant`s from the live evaluator (`RbacEvaluator::service_account_cap_permissions`, the same enumeration the request-time gate walks) — intersected with the RFC 8693 `scope` parameter when present (a requested scope of which the SA holds nothing is denied `403 access_denied` / `cap_exceeds_authority`, mirroring the CliSession branch; an absent scope applies no narrowing). `repository_ids` stays unset — repo scoping is enforced by the live grants leg at request time. A zero-grant SA mints a bearer with an empty-permissions cap: the token authorizes nothing (fail-closed by intersection, not an issuance error). Freshness: grants added after mint enter the next exchange's cap (CI exchanges per job); revocations bite outstanding tokens immediately through the live grants leg. **Anti-replay:** every accepted JWT is atomically claimed in the durable `jwt_replay_seen` seen-set **before** any token is minted (`ReplayGuardPort` — `crates/hort-domain/src/ports/replay_guard.rs`, Postgres impl `crates/hort-adapters-postgres/src/replay_guard_repo.rs`); a second presentation of the same `jti` (or `(iss,sub,iat,exp)` composite) within its TTL window is denied — no bearer is minted on a replay. **That window is the source JWT's own `exp`** — the seen-set row is claimed with `expires_at` = the presented JWT's `exp` NumericDate (`crates/hort-app/src/use_cases/api_token_use_case.rs`, the federation branch of `issue_for_service_account_system`), so the TTL-prune's `DELETE … WHERE expires_at < now()` can only remove a row once the JWT it records can no longer be presented at all. It is deliberately **not** the minted bearer's lifetime: `min(jwt_remaining, FEDERATION_MAX_LIFETIME_SECS)` caps the bearer at 1 h, and a row on that horizon would forget a 24 h CI identity 23 h early and re-permit the replay it had recorded. The window being the subject JWT's own validity is what makes the *sole control on this surface* claim below true. Named price: the table retains one row per distinct exchange per **JWT lifetime** (≈24× an hourly horizon for 24 h CI identities) rather than per hour — finite, measured, and exactly the quantity an anti-replay set must retain to keep its promise. Per-`OidcIssuer` `require_jti` trust knob (**default `true`** — secure-by-default; a field-less issuer config means `require_jti=true`, so jti-less JWTs from it are rejected). Setting `require_jti=false` opts an issuer into the weaker `(iss,sub,iat,exp)` composite fallback, which mis-classifies as a replay any two genuinely-distinct JWTs the IdP mints for the same `sub` within the same `iat` second *and* `exp` (documented false-positive cost of the opt-down).
- **Protection:** at rest — none (exchange); in transit — **TLS evidence enforced, and on this endpoint the obligation is the server's rather than the operator's.** RFC 6749 §3.2 requires the authorization server to require TLS on the token endpoint, and an RFC 8693 exchange is a token-endpoint request, so `credential_transport_verdict` runs as the first step after form parsing in `crates/hort-http-core/src/handlers/exchange.rs` — before `grant_type`, before the token-type checks, before the PAT-shape gate, before the IdP call, before the federated validator, and therefore before **both** mints (the CliSession JWT of Entry 3 and the `ServiceAccount` bearer of Entry 4). A request without evidence is refused `426 Upgrade Required` in this endpoint's own `{"error":"invalid_request","error_description":…}` envelope, with `Upgrade: TLS/1.2, HTTP/1.1`, `Cache-Control: no-store` and no `WWW-Authenticate`; nothing is validated and nothing is minted, so here the refusal protects a secret that does not exist yet. **Plaintext is accepted under exactly one named operator waiver**: `HORT_TLS_NOT_REQUIRED_FROM` (a declared peer range, direct and unrelayed, and only where the evidence is `Unknown`), which never asserts that TLS happened — a waived request still reports `evidence=unknown` and is counted apart as `hort_credential_transport_waived_total{entry_point="exchange",scope="declared"}`, and RFC 6749 §3.2 conformance is **not claimed** for a request inside a waived scope. **The unscoped `HORT_BEARER_ALLOW_OVER_HTTP` does NOT reach this endpoint** — it is the only surface in the census where that flag changes nothing, because a transport setting that accepts a credential from any peer must not silently extend to minting one onto an unknown wire; a deployment that wants plaintext token exchange declares the scope it is talking to. **anti-replay — durable `jwt_replay_seen` Postgres seen-set (DURABLE class, explicitly NOT evictable/ephemeral — an evicted row would silently re-permit the replay it recorded)**; blast-radius — minted bearer is a `ServiceAccount` (Entry 4), User-subject grants only.
- **Allowed call paths / surfaces:** `/api/v1/auth/exchange` — **public-by-requirement**; no network backstop — anti-replay is the *sole* control on this surface, hence a hard ship gate, not defense-in-depth.
- **Enforcement owner:** `Hort-enforced` + `Operator-obligation` (issuer/claims hygiene).
- **Fail-mode:** **fail-CLOSED** — if the replay guard cannot be evaluated (seen-set backing store unreachable) the exchange is denied `503 temporarily_unavailable`; there is no path where a guard outage falls through to minting. A JWT whose `exp` is not a representable `DateTime<Utc>` yields no derivable TTL horizon and takes the same answer — denied (`500 server_error` / `result=mint_failed`, an unreachable-by-construction malformed claim rather than a security deny), guard never consulted, no token row, no event; never a clamped or defaulted horizon, which would record a claim the prune could remove early. A *cleanup*-task outage (the default-enabled `replay-seen-prune` worker task stops) degrades **safe**: the seen-set never forgets within TTL, only storage grows.
- **Status:** `Active` per §2 definition-of-done — all three ship-gate guardrails below (anti-replay, `aud`→SA binding, empty-claims fail-closed) are met.
- **Enablement invariant (amended):** Federation exchange is **independent of interactive-OIDC config**. `HORT_TOKEN_EXCHANGE_ENABLED=true` + `HORT_AUTH_PROVIDER=disabled` + `HORT_NATIVE_TOKENS_ENABLED=true` enables the federated-JWT branch of `/exchange` without configuring an interactive IdP (`HORT_OIDC_ISSUER_URL`, `HORT_OIDC_CLI_CLIENT_ID`, `HORT_PUBLIC_BASE_URL` are not required under `Disabled`). In this mode the `/.well-known/hort-client-config` discovery doc is not served and the interactive `access_token` branch of `/exchange` returns `400 invalid_request` with a clear message. The three ship-gate guardrails (anti-replay, `aud`→SA binding, empty-claims fail-closed) are **UNCHANGED** by this enablement-invariant relaxation — they live in the handler and are not conditioned on `AuthConfig`.
  > **Invariant:** Federation-exchange is enablement-independent of interactive OIDC; the three ship-gates live in the handler and are not affected by the auth-mode split.
- **Mandatory guardrails (ship gates — all met):** [OWASP A07/A01 · NIS2 21(2)(i),(j),(d) · CRA I(1),(2)(a) · BSI ORP.4] **JWT replay seen-set — MET** (`ReplayGuardPort` + durable `jwt_replay_seen` + per-issuer `require_jti` on `crates/hort-domain/src/entities/oidc_issuer.rs`, checked before mint, fail-closed); **`aud`→SA binding — MET** (per-`FederatedIdentity` explicit `audience` bound to `claims.audience`/required `aud`, consulted in SA selection — `collect_sa_matches` in `crates/hort-http-core/src/handlers/exchange.rs` — and `hort_fed_sa_match_total{result="denied_audience"}`; a repo/project-scoped FI that pins no further discriminator additionally triggers a non-blocking apply-time under-constrained-issuer WARNING, a separate advisory control, not this ship gate); **claims fail-closed on cardinality AND content — MET** (apply-time hard reject in `validate_service_account`, `crates/hort-config/src/service_account.rs`, for BOTH an empty `claims` map — "any JWT from this issuer can assume me" — and a non-empty map with no subject-identifying claim (`sub`/`repository`/`project_path`; `aud`/`ref`/`environment`/`workflow` refine a subject but never identify one, so a map built only from those is equally a privilege-escalation footgun on a shared issuer); layered with a runtime defense-in-depth check in `evaluate_fi`, `crates/hort-http-core/src/handlers/exchange.rs`, which returns `NoMatch` for either shape on a stored row that slipped past apply; the cardinality half is additionally enforced at the storage boundary — DB `CHECK (jsonb_typeof(claims)='object' AND claims <> '{}')` in `migrations/011_gitops_machine_identity.sql`, `TryFrom<FederatedIdentityRow>` reject in `crates/hort-adapters-postgres/src/mappers.rs`; `hort_fed_sa_match_total{result="denied_empty_claims"}`). No ship gate remains open on this path.

### Entry 7 — OCI `/v2/auth` token

- **Credential form:** OCI registry bearer; server-config `aud`; `sub` = validated PAT's user.
- **Purpose / allowed use:** Docker/OCI client auth against the registry endpoints. **Per-identity capability token** (ADR 0036): it authorises exactly the repository actions the caller's authority permits — admin is **not** an OCI scope and the token never carries it.
- **Restrictions & caps:** authority = the caller's **`User`-subject grants ∩ token cap** — the same basis the consume side re-evaluates, with **no admin/registry/catalog ambient authority** on either the mint or consume side. The mint principal carries `claims: []` (the admin short-circuit cannot fire on this surface — ADR 0036); `aud` is server-config (not attacker-controlled). **B1 fail-closed cap backstop:** a cap-bound native token (`TokenKind::Pat` / `TokenKind::ServiceAccount`) carrying the `admin` claim but a `None` cap is **denied** (`RbacEvaluator::user_grants_authorize`, `crates/hort-app/src/rbac.rs`) — OIDC (`token_kind:None`) and CliSession (`token_kind:Some(CliSession)`) are deliberately untouched, since they legitimately carry a `None` cap (ADR 0012/0013). **Bounded cap-intersection exception (ADR 0039 §10):** the OCI withheld-read exemption predicates — held-manifest HEAD/GET (`crates/hort-http-oci/src/manifests.rs`), the blob HEAD existence probe (`crates/hort-http-oci/src/blobs.rs`), and the `head`-bound terminal-verdict existence probe on each of those two routes (ADR 0055's 2026-10-21 amendment) — key *held-visibility* on the grants leg alone (`RepositoryAccessUseCase::resolve_granted_write` → `RbacEvaluator::authorize_granted`, B1 preserved inside it), because standard clients scope a subject read as `pull` and the pull-scoped cap would otherwise veto the signer's preflight of a held image; the read itself stays cap-gated through the ordinary `resolve(Read)` path, and every other decision keeps the two-leg AND. **Per-resource cap — the consumed cap is NOT flat across `access[]`.** The authority for this is the Distribution token-authentication specification, not an ADR: `access` is "an array of access entry objects" whose `actions` are "an array of strings which give the actions authorized on **this resource**", and the registry's stated verification duty is to "check the `access` claim value and use the **identified resources** and the list of actions authorized to determine whether the token grants the required level of access for the operation the client is attempting to perform" ([Token Authentication Implementation](https://distribution.github.io/distribution/spec/auth/jwt/)). Folding the array into one permission set uses the actions without the resources they were authorized on, which is a different claim rather than a lossy encoding of that one. The minted token carries the grant twice: the Distribution-Spec `access[]` array (spec-shaped, spec-named, what the client reads) and a private `hort_repo_scope` claim binding each granted action to the **hort repository id** the mint authorised it against — the id is already in hand at mint (`evaluate_scope` resolves it before it authorises), so carrying it costs no extra read on either side. Consume reconstitutes `TokenCap.per_repository_permissions` from that claim (`synthesize_principal_from_jwt`) and the cap leg (`cap_allows_optional_repo`, `crates/hort-domain/src/entities/api_token.rs`) requires the requested permission to be bound to **that** repository: a token minted for `repository:A:push` + `repository:B:pull` authorises the write on A and the read on B and **not** a write on B. `TokenCap.repository_ids` is unchanged in meaning and stays `None` here — `permissions × repository_ids` is a cross product and cannot express that asymmetric grant, and restating the repository bound in a second field would be a second place to keep correct. Both views are projected from one structure by one function (`project_granted_scopes`), so the mint cannot extend one and leave the other behind. **Granularity:** the binding key is the repository id, the finest unit every consume-side gate decides against (`authorize(…, Some(repo_id))`) — two `access[]` entries whose `resource_name`s share a first path segment (`proxy/library/alpine`, `proxy/library/nginx`) are one repository and bind to the **union** of their actions. That is the granularity of the authorization model, not a gap this binding opens. **Absent claim ⇒ fail-closed:** a correctly-signed, right-`aud` token with no `hort_repo_scope` claim can only be one minted before the claim existed; it is **rejected** (`OciVerifyRejection::MissingResourceScope` → 401 + the `/v2/auth` challenge, `hort_oci_auth_verify_total{result="denied"}`), never `NotOurToken` (which would fall a token we issued through to the IdP validator) and never honoured as a flat union. The client re-mints — the Distribution-Spec challenge flow working as designed, and a mint TTL is minutes. Named price: during a mixed-version rollout a client challenged by an upgraded replica can be re-minted by one that is not yet upgraded, and retries until the rollout completes. A repository deleted and recreated under the same key takes a new id, so an in-flight token's binding stops matching and the request is denied — the fail-closed direction, and the client re-mints. **Reaches the cross-mount source check.** `POST /v2/<dst>/blobs/uploads/?mount=<digest>&from=<src>` resolves the SOURCE repo with `AccessLevel::Read` on the presented principal (`handle_cross_mount`, `crates/hort-http-oci/src/uploads.rs`), so the source must now be named in the token's own scope and not merely readable by its subject — which is the same finding on a second path: a `dst`-scoped token could previously clone a blob out of any repository its *user* could read. A token that did not request `repository:<src>:pull` falls through to a normal upload initiate (`202`, per OCI §2.3's mandated fallback), never an error, so a client simply uploads the blob instead of mounting it. Spec-conformant clients request both scopes on a cross-mount and are unaffected. **A future change that re-flattens the consumed cap across `access[]` entries — one permission set spanning more than one resource, or honouring a token whose `hort_repo_scope` claim is absent — is a hard block.**
- **Protection:** at rest — none (bearer); in transit — TLS evidence enforced on **both** OCI surfaces by `credential_transport_verdict` in `hort-http-core`, the same predicate the non-OCI paths use: the consume middleware (`crates/hort-http-oci/src/middleware/oci_auth.rs`) refuses a presented Bearer or Basic-carried token before the verify entrypoint, and the `/v2/auth` mint (`crates/hort-http-oci/src/v2_auth.rs`) refuses before the PAT is validated and before anything is minted. The refusal is `426 Upgrade Required` in the Distribution-Spec `errors` envelope (code `DENIED`) with `Upgrade: TLS/1.2, HTTP/1.1` and deliberately **no** `WWW-Authenticate` — no credential the client could present would change the answer. **Plaintext is accepted only under a named operator waiver**: `HORT_TLS_NOT_REQUIRED_FROM` (a declared peer range, direct and unrelayed) or the unscoped `HORT_BEARER_ALLOW_OVER_HTTP`; neither asserts that TLS happened — the evidence stays whatever was derived, which a declared waiver can only ever leave at `unknown` (a scope waives nothing else) and the unscoped flag may leave at `plaintext` — and a waived request is counted apart as `hort_credential_transport_waived_total`. **The anonymous mint carries the same rule with no exception** — it is still a bearer issuance, so an anonymous `/v2/auth` request on a hop with neither evidence nor a waiver is refused, and a challenge-following anonymous pull of a public repository cannot complete its token handshake there; the direct anonymous read of that repository is unaffected (ADR 0021), because it neither presents nor receives a credential. Blast-radius — bounded by `User`-subject grants ∩ cap (no admin short-circuit); forged token requires signing-key compromise.
- **Allowed call paths / surfaces:** OCI `/v2/*` + `/v2/auth` — **public-by-requirement** (push clients / CI).
- **Enforcement owner:** `Hort-enforced`.
- **Status:** `Active`. **Capability model (ADR 0036):** the mint principal carries `claims: []` and authority is computed as `User`-subject grants ∩ cap on **both** mint and consume — there is no admin short-circuit on the OCI surface and mint/consume no longer diverge. Consume-side validation is **unified** behind the single `hort-app` entrypoint `OciTokenExchangeUseCase::verify_inbound → OciVerifyOutcome` (`crates/hort-app/src/use_cases/oci_token_exchange_use_case.rs`) — no bespoke verification logic lives in the inbound crate; the mint half delegates PAT validation to the shared `PatValidationUseCase`. The Ed25519 sign/verify primitive *is* the OCI Distribution-Spec issuer mechanism, not bespoke-by-choice (one key shared with the CliSession family, verify-time `aud`+`token_kind` separation — open-items register CRYP-1). The **`service=`-vs-configured-`aud` 400-on-mismatch gate** is enforced as an unbypassable Step-0 inside `OciTokenExchangeUseCase::exchange` (before scope parse + PAT validate; HTTP 400 `UNSUPPORTED` envelope, message constant `"service mismatch"`, requested value goes to the structured audit log only). Consume-side `aud` is centralised on `config.jwt_audience` (no mint/consume aud-derivation drift). The **mint endpoint `/v2/auth` is exempt from the consume-side `oci_bearer_auth` `route_layer`** (path-skip at the top of `crates/hort-http-oci/src/middleware/oci_auth.rs`): it validates the inbound `Basic <PAT>` itself, so a native PAT (or federated CI token) — which verifies as `NotOurToken` against the OCI signing key — must NOT be intercepted by the bearer middleware (under `HORT_AUTH_PROVIDER=disabled` that interception `401`'d every credentialed mint request before the handler ran, breaking the `Basic <PAT> → OCI JWT` exchange; regression-pinned by `v2_auth_basic_credential_skips_middleware_and_reaches_handler`). The `/v2/*` consume paths stay behind the middleware.
- **Mandatory guardrails:** [OWASP A07/A01 · NIS2 21(2)(i) · CRA I(2)(a)] `service=` validated-or-rejected — **met** by the unbypassable Step-0 gate in `exchange`; the verifier stays unified onto the single `hort-app` `verify_inbound` entrypoint; **no admin/ambient authority on the OCI surface** — the mint carries `claims: []` and the B1 fail-closed Pat/SA cap backstop denies an admin-claim native token with a `None` cap (ADR 0036). A future change reintroducing an admin claim onto the OCI mint, or relaxing B1 to admit a `None`-cap Pat/SA admin, is a hard block.
- **Inbound boundary — the `/v2` carve-out.** The shared hosted-format auth layer does not run on the OCI surface. `hort-http-oci` declares that path space, as the single definition, `hort_http_oci::AUTH_CARVE_OUT`: `/v2` exactly, and every path under `/v2/` (`/v2x`, `/v20/` and `/api/v2/...` are not in it). The composition root (`crates/hort-server/src/http.rs`) supplies that declaration to the shared router's method-based auth dispatch (`hort_http_core::router::wrap_with_middleware`) on both the main and the control listener, which passes the space through untouched — neither `require_principal` nor `extract_optional_principal` runs, so `oci_bearer_auth` (and, for `/v2/auth`, the mint handler) is the only gate on it, and a `/v2` path that no OCI route matches (all of them on the control listener) falls through to the unmatched-route `404` unchallenged. It supplies the same declaration to `require_principal` where that layer is attached directly — the metrics listener, whose unmatched paths reach it — and there a path in the space is answered `401` with `Basic realm="hort"` alone rather than the Bearer + Basic pair. `hort-http-core` holds the parameter (`AuthCarveOut`) and no `/v2` path, and depends on no format crate. Because the shared auth layer is absent from everything the declaration covers, changing the declared space changes this entry's surface and is an inbound-auth change under §4. **A future change that widens the declared carve-out space — any path outside `/v2` exactly and `/v2/*`, or a second self-authenticating crate folded into the same declaration without its own entry here — is a hard block.** The space is the one place the shared inbound auth pipeline is bypassed by design, so widening it removes authentication from a path range rather than changing how a request is challenged; it is enforced by `hort-http-oci`'s own 25-row classification table, which pins every neighbour (`/v2x`, `/v20/`, `/V2/`, `//v2/`, `/api/v2/...`) as outside.
- **Challenge posture on `/v2/*` (ADR 0045).** A repo-level read denial now depends on whether a credential was ever presented, not only on the caller's authority: **anonymous** (no usable credential material presented — a malformed or unsupported presented credential already 401s at the middleware) gets a **uniform 401 + `WWW-Authenticate`** challenge (Bearer + this entry's `/v2/auth` realm when the OCI signing key is wired, legacy `Basic realm="hort"` otherwise) over both {private-existing, nonexistent} — byte-identical modulo the `scope=` echo of the caller's own path, preserving ADR 0021's anti-enumeration guarantee under the new representation; **authenticated** callers keep the unchanged `NAME_UNKNOWN` 404 anti-enum envelope over the same set. Anonymous non-safe-method (`POST`/`PUT`/`PATCH`/`DELETE`) requests on `/v2/*` are challenged the same mode-aware way. Under `AuthContext::Disabled` every denial — anonymous or not — collapses to the 404 (the `/v2/auth` realm is unsatisfiable there; no unsatisfiable challenge is ever emitted). This is a representation change only: the authority computation this entry describes (grants ∩ cap, no admin short-circuit) is unaffected.
- **Anonymous mint posture on `/v2/auth` (#48).** The `/v2/auth` MINT endpoint (distinct from the `/v2/*` consume-path challenge above) no longer 401s when **no** `Authorization: Basic` credential is presented — it mints an **anonymous** token via `OciTokenExchangeUseCase::exchange_anonymous`, so a challenge-driven anonymous `docker pull` of a **public** pull-through repo completes its token handshake instead of dead-ending at the mint. Authority bound: for each requested `repository:<name>:pull` scope, `pull` is granted **iff the repo is PUBLIC** — precisely when an anonymous (`actor = None`) `RepositoryAccessUseCase::resolve(Read)` succeeds; the mint-side predicate is **byte-identical to the consume-side read gate**, so a repo the anonymous caller could not read is never echoed as grantable. **Private repos, non-`pull` actions (`push`/`delete`), and `registry:catalog` are NEVER anonymously granted** — silently omitted from `access[]`. The minted JWT carries **`sub = Uuid::nil()`** (the anonymous sentinel): it owns no `GrantSubject::User` grants, so on consume its effective authority is `is_public`-read only (the token `access[]` is the ADR 0036 upper-bound cap intersected with the subject's grants — an empty grants leg confers **no ambient authority**). The anonymous token carries the same per-resource `hort_repo_scope` binding as the credentialed one (the `resolve(Read)` that granted the scope returns the repository row, so its id is already in hand) — the anonymous path is not the one left with a flat cap. An all-private / all-`push` request still mints a valid **200** token with an empty `access[]` (the Distribution-Spec "anonymous ping" token), never a 401; the read gate for private repos stays at the resource endpoint (the `/v2/*` challenge posture above, unchanged). Only a missing header, an empty `Bearer` credential, or a Basic header with an empty password takes the anonymous mint path. Everything else that was presented — invalid base64, a non-UTF-8 or colonless Basic payload, a non-visible-ASCII header value, an unsupported scheme, and a `Bearer` credential, which this endpoint cannot exchange — receives 401 with the existing challenge and **no minted token**: handing one back would give a caller that presented a credential a public-`pull`-only bearer it would mistake for the authority that credential earned (Entry 8, *Malformed credential handling*). The Step-0 `service=`/`aud` gate, the `MAX_SCOPES` bound, and scope parsing are the **same** shared request-shape checks as the credentialed path (`validate_service_and_parse_scopes`), so the anonymous path cannot bypass them. **A future change that grants an anonymous token authority beyond public-repo `pull` — any private-repo grant, any `push`/`delete`/`admin`, or a non-nil `sub` — is a hard block.**

### Entry 8 — HTTP Basic

- **Credential form:** `Authorization: Basic` carrying `__token__:<hort_pat_*>` (token-as-password). The `Basic` scheme token is matched ASCII-case-insensitively with `1*SP` before the credential per RFC 7235 §2.1 (RFC 7617 for the payload), by the single inbound predicate `hort_http_core::auth_scheme::strip_auth_scheme` — the same predicate the Bearer surfaces of Entry 2 / Entry 4 use.
- **Purpose / allowed use:** carrier transport for a native token on package-manager tooling (npm/pip/cargo/maven/gradle).
- **Restrictions & caps:** Basic is **not** an identity source — it only carries a native token, which is then validated as Entry 2/4. The username field is **ignored** on the artifact plane (it is decorative carrier metadata, not an identity claim).
- **Protection:** inherits the carried token's protections (Entry 2/4); in transit — TLS evidence enforced for any presented credential on non-OCI read and write paths by `credential_transport_verdict` in `hort-http-core` — `426 Upgrade Required` without it. Plaintext is accepted only under a named operator waiver: `HORT_TLS_NOT_REQUIRED_FROM` (a declared peer range, direct and unrelayed) or the unscoped `HORT_BEARER_ALLOW_OVER_HTTP`; neither asserts that TLS happened. OCI consume/mint and token exchange carry their own inbound boundaries.
- **Allowed call paths / surfaces:** package-manager artifact surfaces — npm/pip/cargo and **maven/gradle** (`mvn deploy` / `gradle publish` deploy `PUT`s authenticate here via `Authorization: Basic base64(<anything>:<hort_pat_*>)`, username ignored, password = PAT validated as Entry 2; the Maven handler serves both `RepositoryFormat::Maven` and `RepositoryFormat::Gradle` repos on one wire protocol). Maven/Gradle introduce **no new auth mechanism** — they reuse this carrier unchanged. **OCI `/v2/*` consume surface:** the OCI bearer middleware (`crates/hort-http-oci/src/middleware/oci_auth.rs`) also accepts `Authorization: Basic <b64(user:token)>` as a carrier — the password is treated as the bearer token and validated the same two-stage way as an actual `Bearer` header (native `hort_pat_*`/`hort_svc_*` as Entry 2/4, or an IdP JWT in the password slot); the username is ignored, same as every other surface this entry covers. Active under **both** `AuthContext::Enabled` and `AuthContext::BearerOnly` (ADR 0045) — a `BearerOnly` deployment (no IdP, native tokens on) validates a directly-presented native token on `/v2/*` identically to `Enabled`. Basic stays a carrier, never an identity source, on this surface too.
- **Malformed credential handling.** `hort_http_core::auth_scheme::classify_authorization` is the single inbound classification, consumed by the hosted-format middleware, the OCI `/v2/*` consume middleware and the `/v2/auth` mint; no surface re-derives it, and the structural guard `authorization_scheme_is_single_sourced` holds the only production read of the inbound header in that one file. It separates two cases, because collapsing them is only safe where "no credential" means refusal — on the OCI surfaces it means admission, so the collapse inverted the decision instead of degrading it.
  - **No credential material → unchanged, anonymous where that surface admits anonymous callers:** no `Authorization` header; a `Bearer` or `Basic` scheme with an empty or whitespace-only credential; a Basic payload whose decoded password is empty.
  - **Material presented and unusable → refused:** invalid base64; decoded bytes that are not UTF-8 or carry no `:`; a header value that is not visible ASCII; a scheme that is neither `Bearer` nor `Basic`. On `/v2/*` consume this is **401 + the existing mode-aware challenge**, emitted before any repository is resolved and therefore identical for public, private and nonexistent targets (ADR 0045's anti-enumeration rows). On `/v2/auth` it is **401 + the existing challenge with no token minted** — and a `Bearer` credential is in this case there too, since that endpoint exchanges a Basic-carried PAT and has no use for one. On the hosted-format plane the outcome is unchanged in both directions: `require_principal` 401s as before, and the optional-principal read path still forwards with no principal (a broken credential is served the anonymous read a credential-less request would have had — recorded here as a residual, not as a control).
  - Every refusal carries its reason (`malformed_base64` / `missing_colon` / `invalid_header` / `unknown_scheme` / `bearer_credential`) on a `warn`, so "broken" stays distinguishable from "none" in operations now that both are refusals on the OCI surfaces.
- **Challenge on protected package-manager writes:** when authentication is enabled, a 401 emits one scheme per `WWW-Authenticate` field: `Bearer realm="<issuer>"` (the OIDC issuer realm when configured) followed by `Basic realm="hort"`. Without an OIDC issuer, the Bearer realm is `hort`. A client that reads only the first challenge in a field can still discover a usable Basic carrier because it occupies its own field.
- **Enforcement owner:** `Hort-enforced`.
- **Status:** Basic-as-token-carrier is `Active`. Basic carrying a raw username+password as an identity source is **`Forbidden-in-release`**: there is no DB password-check-per-request identity path in the unified auth middleware (`crates/hort-http-core/src/middleware/auth.rs::require_principal`) — it was removed with no compat shim. Native tokens fully cover the tooling; this keeps a password-brute-force surface off the public artifact plane. A raw username+password reaches the bearer validator (token not valid) → `401`, with no DB password check. The password-hash producer chain is gone end-to-end (no `admin bootstrap` subcommand, no `UserUseCase::create_or_rotate_admin`, no `users.password_hash` column, no `AdminBootstrapped`/`AdminPasswordRotated` events) — see the Entry 9 tombstone.
- **Mandatory guardrails:** [OWASP A07/A01 · NIS2 21(2)(i) · CRA I(1),(2)(a) · BSI ORP.4] no new call site may treat Basic username+password as an identity source (architect anti-pattern, §4) — a `Deprecated` / `Forbidden-in-release` mechanism gaining a new call site is a hard block.

### Entry 9 — Admin bootstrap — **REMOVED**

The bootstrap mechanism was an `is_admin=true` Local user provisioned
from `HORT_ADMIN_*` env + minted via an `admin bootstrap` CLI. It
stopped being an inbound auth surface when the Basic password-identity
consumer was removed (Entry 8), and the producer chain
(CLI + `UserUseCase::create_or_rotate_admin` + the
`AdminBootstrapped` / `AdminPasswordRotated` events +
`users.password_hash`) was subsequently removed end-to-end. The
minimal-setup bring-up path is now the `admin issue-svc-token` recipe
(`crates/hort-server/src/cli/admin.rs`; documented on Entry 8 and in
the Helm chart's `values.yaml` `auth.provider` doc-comment). Entry
number retained as a tombstone so future audit sweeps grepping
`Entry 9` land on this explanation rather than silence; subsequent
entry numbers are **not** renumbered (external references in
`docs/metrics-catalog.md` and
`docs/architecture/how-to/deploy/security-hardening-checklist.md`
stay stable).

**Bootstrap-session note (not the removed Entry-9 mechanism).** A
narrow `hort-server admin bootstrap-session` CLI exists as the
DSN-gated **first-admin / break-glass** path
(`crates/hort-server/src/cli/admin.rs`). It is **doubly gated**: it
requires operator-level Postgres (DSN) access **and**
`HORT_TOKEN_ALLOW_ADMIN=true` (refuses otherwise). It mints a
**short-lived (≤ 1 h)**, **full-cap** admin `Pat` for the reserved
**non-service-account** user `bootstrap-admin` (`is_admin=true`,
`is_service_account=false`), revoking any prior bootstrap token first
(single active token). The explicit full cap is required because the B1
fail-closed backstop denies an admin-claim `Pat` carrying a
`None`/admin-less cap (Entry 7 / ADR 0036). It is **bootstrap /
break-glass only** — used once to wire the IdP (Dex / SSO) + the
group→`admin` `ClaimMapping`, or when the IdP is down; steady-state
human admin is IdP-backed (OIDC → CliSession, Entries 1/3). It is the
**only** no-IdP / first-admin admin path; service accounts are strictly
non-admin (Entry 4). Canonical decision: **ADR 0038** (admin-identity
model).

Two properties of this path are **load-bearing together**, and neither
may be relaxed on its own — the ≤1 h clamp only bounds anything if it
bounds what the credential can *reach*:

1. **The break-glass identity cannot be issued a request-path token.**
   The shared issuance gates
   (`ApiTokenUseCase::run_issuance_gates`) refuse any issuance whose
   token owner is the reserved `bootstrap-admin` user —
   `ApiTokenError::BootstrapAdminMintForbidden` → `403
   bootstrap_admin_mint_forbidden`. Without it, `HORT_TOKEN_ALLOW_ADMIN`
   on this CLI plus the same variable on the server process composed into
   a 30-day standing full-admin PAT minted from a one-hour break-glass
   credential (Entry 2's exception; ADR 0016's credential-authority
   axis). The refusal is anchored on the token's **owner**, not on the
   route, so a future issuance route inherits it. The gate keys on
   `users.username` — `UNIQUE`, and not writable by any application
   surface — via
   `hort_app::use_cases::api_token_use_case::BOOTSTRAP_ADMIN_USERNAME`,
   the same constant this CLI reserves.
2. **Rotation revokes by principal, across every page.** Each run
   revokes *every* live token owned by `bootstrap-admin`, not the one
   matching the reserved name `bootstrap-session`. A token name is
   operator-chosen and says nothing about ownership, so the earlier
   name-and-first-page match left any differently-named token of the same
   principal live through every subsequent rotation.

This is the only admin-identity *creation* in the CLI; it is
deliberately not a full Entry of its own (it is not a steady-state
inbound mechanism but a DSN-gated provisioning/break-glass primitive),
catalogued here so an audit sweep finds it.

### Entry 10 — Test-clock bypass

- **Credential form:** `POST /test/clock/advance` — deliberate expiry-control auth-bypass primitive.
- **Purpose / allowed use:** test harness only; never production.
- **Restrictions & caps:** double-gated `#[cfg(feature="test-clock")]` + `HORT_TEST_CLOCK_ENABLED=true`.
- **Protection:** blast-radius — must be unreachable in any release build.
- **Allowed call paths / surfaces:** test-feature builds only.
- **Enforcement owner:** `Hort-enforced`.
- **Status:** `Forbidden-in-release`.
- **Mandatory guardrails:** [OWASP A05 · CRA I(1),(2)(g)] startup hard-fail if enabled in a release/non-feature build (`crates/hort-server/src/composition.rs` boot gate); `hort_unsafe_config_active{kind=test_clock}=1` gauge.

### Entry 11 — Trust anchor — `HORT_EXTRA_CA_BUNDLE`

- **Credential form:** operator-supplied CA bundle, additive across all TLS surfaces incl. OIDC discovery + JWKS (ADR 0010).
- **Purpose / allowed use:** trust internal/private CAs for upstream/OIDC/webhook/S3 TLS.
- **Restrictions & caps:** process-wide; no scoping knob; no `*_INSECURE_TLS` alternative.
- **Protection:** blast-radius — **auth-critical**: an unconstrained CA here can impersonate the IdP (the single-additive-bundle posture is a recorded accepted risk — see the open-items register, `docs/adr/0000-historical-decisions-index.md`), amplified where admin is purely IdP-derived (see Entry 1's durable-Admin-grant guidance).
- **Allowed call paths / surfaces:** all outbound TLS the server opens.
- **Enforcement owner:** `Shared` (Hort consumes it fail-closed; operator owns the bundle's integrity & RBAC).
- **Status:** `Active`, auth-critical asset.
- **Mandatory guardrails:** [OWASP A02/A05 · NIS2 21(2)(h) · CRA I(2)(a),(b) · BSI CON.1] operator-obligation: ClusterTrustBundle over namespace ConfigMap, RBAC ≥ OIDC-client-secret, name-constrained intermediates (`docs/architecture/how-to/deploy/security-hardening-checklist.md`); no `*_INSECURE_TLS` knob anywhere (ADR 0010).

### Entry 12 — Trust anchor — JWKS verification

- **Credential form:** IdP JWKS fetched via the shared TLS-hardened client (`internal::build_http_client` in `crates/hort-adapters-oidc/src/internal.rs`).
- **Purpose / allowed use:** verify OIDC bearer + federation JWT signatures.
- **Restrictions & caps:** `exp/nbf/iss/alg` validated, 30 s leeway; no `insecure_jwks_url` knob. Before the fetch, `internal::check_jwks_uri_bound` binds the discovery-supplied `jwks_uri` to the issuer origin on two legs: same HOST (case-insensitive; the load-bearing SSRF control — a compromised/MITM'd discovery document cannot redirect the fetch off-origin) and same SCHEME (equality, not an HTTPS-only floor — rejects an HTTPS issuer whose `jwks_uri` downgrades to plain HTTP on the same host, while the in-cluster http-issuer/http-jwks Keycloak deployment keeps working). Both legs are additive to the TLS-version pin and to the shared client's **redirect policy, which binds each hop to the requested origin — same host (case-insensitive) AND same scheme — on top of the hop-count cap** (`same_origin_redirect_policy` / `check_hop_bound_to_origin`, `crates/hort-adapters-oidc/src/internal.rs`). The pre-fetch binding runs before the request, so without the per-hop scheme leg a `302` from `https://<issuer>/…` to `http://<issuer>/…` stayed on the bound host and was followed, reading the signing keys in cleartext. Scheme is compared by equality in both directions, not as an HTTPS-only floor, so the in-cluster plain-HTTP issuer the pre-fetch binding deliberately permits keeps working; the **port stays unbound** (an IdP's own rewrite legitimately moves between ports on one host). A rejection on any of these legs collapses to the same JWKS-fetch error classification as any other fetch failure on that path — no new wire error or metric. JWKS refetch is single-flight (single-issuer: one refresh in flight process-wide; federation: one refresh in flight per issuer — a different issuer's refresh proceeds independently) and the cache lock is never held across the network fetch, so cached-kid validation stays uncontended while a refresh (up to ~20 s worst case) is in flight. **A federation cache entry is bound to the issuer identity it was fetched under** — both `OidcIssuer.id` and `issuer_url`, recorded on the entry and compared on every validation — and a mismatch forces a refetch unconditionally, independently of `jwks_refresh_interval`: the cache is keyed by issuer *name*, and the signature check binds the JWT's `iss` to the **current** `issuer_url`, so an issuer repointed at a different IdP, or deleted and recreated under the same name, stops validating against the previous endpoint's keys at once rather than after up to one refresh interval. An identity-forced refresh is a refresh: same deny reasons, same `hort_jwks_refresh_total{issuer,result}` label set, and it is never withheld by the kid-miss cooldown below. A fresh-cache unknown-kid refetch is throttled by a cooldown — single-issuer: the `HORT_JWKS_EVICTION_BACKOFF_SECS` window (default 10 s, dual-role with the existing per-kid signature-mismatch eviction backoff); federation: a fixed 10 s constant (no config-surface knob). TTL/interval-stale refreshes are never gated by the cooldown; a genuinely rotated key is accepted within at most one cooldown window. **A kid evicted since the last completed refresh is owed exactly one cooldown-exempt refresh** (`JwksCache::refresh_owed`, `crates/hort-adapters-oidc/src/lib.rs`): the exemption is **per kid**, a completed refresh discharges it, only a non-throttled eviction can set it, and it is bounded at the same cap as the eviction map by **withholding** the exemption rather than granting it. An eviction leaves the document's `fetched_at` standing — clearing it made one forged signature on a known kid read every other kid as stale, moving their next miss out of the throttled class into the unthrottled one, which is the amplification the cooldown exists to close.
- **Protection:** in transit — TLS verified against system trust + `HORT_EXTRA_CA_BUNDLE`; blast-radius — bounded by Entry 11's trust posture; availability — bounded refetch rate closes the unauthenticated forged/random-kid-flood IdP-amplification vector (issue #114).
- **Allowed call paths / surfaces:** OIDC + federation validation paths.
- **Enforcement owner:** `Hort-enforced`.
- **Status:** `Active`.
- **Mandatory guardrails:** [OWASP A02/A07 · NIS2 21(2)(h),(i) · CRA I(2)(a)] no `insecure_jwks_url`; mirrors the no-insecure-TLS reqwest-builder rule (ADR 0010).

### Cross-cutting guardrail — read-authz is not method-dispatched

Not a mechanism. Every read use case MUST enforce caller visibility;
method-based anonymous-by-default dispatch is **not** a defense layer
(ADR 0021). **Enforcement owner:** `Hort-enforced` (architect
read-authz review checklist). [OWASP A01/A04 · NIS2 21(2)(i) ·
CRA I(2)(a)]

### Cross-cutting note — cargo `config.json` bootstrap exception (ADR 0035)

Not a mechanism. The cargo `GET /{repo_key}/config.json` endpoint is
**intentionally anonymous-readable** for all repos, including private ones.
This is a bounded anti-enumeration give-up required by RFC 3231: cargo reads
`config.json` anonymously to learn `auth-required`, and will not retry with a
token after a 404/401. The leak is limited to repo existence + `dl`/`api` URLs
+ auth-shape (`auth-required: true/false`). **Content endpoints (sparse index,
download) remain fully gated through `resolve(.., AccessLevel::Read)` and are
unaffected.** npm and PyPI do not have this conditional-token bootstrap gap and
are not affected. See ADR 0035.

### Cross-cutting note — deployment / IdP model (admin identity, Dex) (ADR 0038)

Not a mechanism — a deployment-modeling note that constrains how the Entry 1
(OIDC) / Entry 3 (CliSession) / Entry 4 (ServiceAccount) mechanisms compose in
practice.

- **Human admin is IdP-assumed: OIDC → CliSession.** Hort derives `is_admin` and
  all claim-mapped grants from the IdP **`groups`** claim via a group→`admin`
  `ClaimMapping`. The IdP must therefore be **group-capable** — the org's real
  SSO, or **Dex fronting a group-capable connector** (LDAP / GitHub / upstream
  OIDC).
- **Accuracy correction — Dex `staticPasswords` emit NO `groups` claim**
  (verified across Dex v2.41–2.44; only LDAP / a real group-capable connector
  emits `groups`). A Dex `staticPasswords`-only deployment therefore yields
  **non-admin** OIDC humans — the static admin completes the OIDC → CliSession
  exchange but resolves to no `admin` claim. **Do not read this catalog as "a
  static Dex admin is a Hort admin" — it is not.**
- **No-IdP / first-admin / break-glass admin = the DSN-gated `bootstrap-session`**
  (see the "Bootstrap-session note" above — explicitly NOT the removed Entry-9
  mechanism): short-lived (≤1 h), non-SA, full-cap,
  `HORT_TOKEN_ALLOW_ADMIN`-gated. Used once to wire the IdP + the `admin`
  `ClaimMapping`, or when the IdP is down.
- **Tested-path note:** the compose E2E uses **Keycloak** (which emits `groups`);
  the k8s no-IdP tier moves to the chart's **Dex** sidecar for the OIDC →
  CliSession path. Dex is the recommended *minimal* IdP **for deployments with a
  group-capable connector**; the dogfood Dex sidecar ships `staticPasswords`
  only, so its static admin is documented as non-admin (admin via the
  bootstrap-session or a real connector — ADR 0038 follow-on 3).

See ADR 0038.

### Cross-cutting note — inbound rate-limit posture (issue #66)

Not a mechanism — a defense-in-depth control layered in front of the
mechanisms above, documented here because its posture materially
affects how much credential-stuffing resistance Entry 1's write paths
and Entry 6 (`/auth/exchange`) actually get.

`hort-http-core::middleware::rate_limit` attaches two per-IP layers:
`write_rate_limit_layer` (unconditional, bounds mutation throughput
regardless of auth outcome — `HORT_RATELIMIT_WRITE_PER_MIN`, default
300/min) and `auth_rate_limit_layer` (attached wherever
`require_principal` runs, and over the anonymous `POST
/api/v1/auth/exchange` route — `HORT_RATELIMIT_AUTH_PER_MIN`, default
60/min).

**Corrected posture (was: counted every attempt; now: counts
FAILURES only).** Before this fix, `auth_rate_limit_layer` consumed a
token on every write — success or failure — so a valid, authenticated
client's effective throughput ceiling was `min(auth_per_min,
write_per_min)`, typically the tighter `auth_per_min` (60/min). A bulk
authenticated push (e.g. `cosign copy` mirroring many blobs/manifests
in one release job) hit that ceiling and was rejected even though
every credential presented was valid — the auth scope's own threat
model (credential-stuffing: repeated presentation of a BAD credential)
never justified penalizing a stream of GOOD credentials for being
numerous. `auth_rate_limit_layer` now counts only `401` responses
(invalid, missing, or replayed credential) toward its per-IP budget; a
successful write, and a downstream `403` on an already-accepted
credential (an authorization decision, not a credential failure),
never draw the bucket down. A valid-principal client's throughput is
now bounded by `write_per_min` alone — the control the doc always
described as the mutation-throughput backstop.

**The pre-validation throttle is preserved.** The entry check (is this
IP already over its failure budget?) still runs, and still rejects,
BEFORE `require_principal` performs JWKS validation or `/auth/exchange`
performs its own credential-exchange work — an attacker cannot burn
that validation path past the cap. The change is WHAT counts toward
the budget (failures, not attempts), not WHEN the pre-validation
reject fires once the budget is exhausted.

**Enforcement owner:** `Hort-enforced`. See
`crates/hort-http-core/src/middleware/rate_limit.rs` module docstring
for the full mechanic (why `governor`'s keyed limiter — coupled
check+consume, no peek, no refund — could not express this and a
bespoke per-IP failure-window counter was used instead) and
`docs/metrics-catalog.md`'s `hort_rate_limit_rejects_total` entry for
the metric-level detail.

## §4 — How this catalog is enforced

`.claude/commands/hort-architect.md` adds this doc to its
authority hierarchy and an "Authentication Guardrails" anti-pattern
subsection: a not-in-catalog inbound mechanism is a hard block; any PR
altering an auth path/token kind/credential form/cap/trust anchor must
update this catalog in the same change; a `Forbidden-in-release`
mechanism reachable in a release build is a hard block; a `Deprecated`
mechanism gaining new call sites is a hard block; a federation path not
meeting its catalogued ship-gate guardrails is a hard block.

Enforcement is **architect-skill-only**, exactly as the analogous
`docs/metrics-catalog.md` rule is enforced. It is deliberately **not**
mirrored into the project `CLAUDE.md`: that file's Anti-Patterns
Checklist mirrors only rules whose enforcement is *structural*
(compile-error / dep-graph), whereas the not-in-catalog rule is
convention/review-enforced. The metrics-catalog rule is absent from
`CLAUDE.md` for exactly this reason; this catalog follows the same
convention.

## §5 — Consolidation state

The auth-means consolidation this catalog once scoped is **complete**:
no entry carries a `Deprecated` status, and **no catalogued ship gate is
open at all** — Entry 5's was the last one, and it closed by the mechanism
being retired rather than shipped (2026-10-28). The
formerly-open remediation scope — removing Basic username+password as
an identity source (Entry 8), unifying the OCI `/v2/auth` verifier and
its `service=`-vs-`aud` gate (Entry 7), the three federation ship gates
(anti-replay seen-set, `aud`→SA binding, empty-claims fail-closed —
Entry 6), and the `is_admin`-transition audit event (Entry 1) — is
delivered, and each entry above describes the live state with its
enforcing code, tests, and telemetry. The §4 "federation ship-gate" and
`Deprecated` enforcement bullets are state-descriptive rules and apply
to any future entry that enters those states.

## §6 — Regulatory traceability (mapping, NOT conformity)

This section maps **auth-relevant clauses only**. The remaining
clauses belong to the non-auth control families §1.1 marks out of
scope. **The §1.1 hard rule applies: this is a mapping, not a
conformity assessment — no attestation may cite it.**

**Forward traceability:** every Entry's "Mandatory guardrails" line in
§3 carries `[OWASP · NIS2 · CRA · BSI]` clause tags. That is the
forward map; this section is the reverse rollup.

**Reverse rollup** (Covered = verified control present; Partial = open
ship-gate / unverified; Operator-obligation = IdP/operator-side;
OOS = out of scope of this catalog):

| Clause | Status | Evidence |
|---|---|---|
| OWASP A01 Broken Access Control | Partial | Entries 2/4/8 cap+grant model ✔; Entry 6 federation ship-gates met (anti-replay, audience binding, empty-claims) ✔; cross-cutting read-authz remains review-enforced, not structural (ADR 0021) |
| OWASP A02 Cryptographic Failures | Partial | Entry 12 JWKS ✔; Entry 11 `HORT_EXTRA_CA_BUNDLE` IdP-impersonation residual (accepted posture) |
| OWASP A07 Identification & Auth Failures | Partial | Entries 1–4 ✔; Entry 6 ship-gates met (anti-replay, audience binding, empty-claims) ✔; Entry 5 retired, not built (2026-10-28) — no refresh credential exists to protect |
| NIS2 21(2)(h) Cryptography | Partial | Entries 11/12; CA-bundle impersonation residual (Entry 11) |
| NIS2 21(2)(i) Access control | Partial | Entries 1–4/9 ✔; Entry 6 federation ship-gates met ✔; cross-cutting read-authz remains review-enforced (ADR 0021) |
| NIS2 21(2)(j) MFA / secured comms | Operator-obligation | MFA delegated to IdP (Entry 1); Hort must not provide an MFA end-run beyond catalogued PAT rules |
| NIS2 Art. 23 (auth-evidence slice) | Partial | `is_admin`-transition audit event (Entry 1); broader log integrity is a non-auth control family (OOS — §1.1) |
| CRA Annex I (1) secure-by-default | Covered | Entry 10 forbidden-in-release ✔; Entry 6 federation ship-gates met (anti-replay, audience binding, empty-claims) ✔ |
| CRA Annex I (2)(a) unauthorised access | Covered | Entries 1–4/6/7/8/9 ✔ (Entry 6 federation ship-gates met) |
| CRA Annex I (2)(b) confidentiality (token-at-rest slice) | Covered | Entries 2/3/4 Argon2id-at-rest |
| BSI ORP.4 Identitäts-/Berechtigungsmgmt | Covered | Entries 1–4/6/8/9 ✔ (Entry 6 federation ship-gates met) |
| BSI CON.1 Kryptokonzept (auth-crypto slice) | Partial | Entries 11/12 |

This table deliberately does **not** present a full NIS2/CRA matrix —
doing so would re-invite the "complete = compliant" misread §1.1
forbids.
