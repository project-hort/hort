# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `POST /api/v1/admin/tasks/policy-reevaluation` (`hort-cli admin task invoke
  policy-reevaluation`, params `{"policy_id": "<uuid>"}`) runs a scan policy's
  re-evaluation pass without changing the policy, recorded under the invoking
  operator; use it to recover a pass that never ran (#485).
- A `type: virtual` repository can now be declared `yarn`, `pnpm` or `poetry`,
  over members of that same format; apply previously refused it (#469).

### Changed

- Outbound TLS 1.3 handshakes now send a P-384 key share beside the post-quantum
  one, in place of X25519, at a small per-handshake cost (#500).

- The provenance-misrejection repair now refuses a provenance disproof recorded
  without its rejection, even beside a verification, and reaches a row whose
  earlier rejection was lifted; a pre-0.14 corruption tombstone is now held as
  rejected, so `policy-reevaluation` stops reporting it skipped (#496).

- A scan-policy re-evaluation pass that could not judge every artifact now ends
  its `policy-reevaluation` job `failed` (retried; the error names the
  artifacts) instead of `completed`, and `hort_policy_reevaluation_artifacts_total`
  gains `result="not_judged"` (#485).

- A gitops apply that removes a repository still holding artifacts — live or
  soft-deleted — is now refused before it writes anything (the pod parks
  not-ready) instead of deleting those artifacts with it. Restore the repository
  to the configuration to recover; a repository that has ever held an artifact
  currently cannot be removed (#483).

- Chunked uploads remain available across multiple server replicas. Outside Helm,
  multi-process deployments require shared storage and a shared session store (#475).

- The `AppContext built` startup line now reports `storage_backend` (`s3` | `filesystem`)
  and `staging_backend` (`object_store` | `filesystem`); `stateful_upload_staging_dir`
  appears only when filesystem staging is in use (#493).

- `hort_scan_terminal_total{result="rejected"}` now counts rejecting scan
  decisions rather than scans with findings. Dashboards and queries spanning
  the upgrade will show a step in this series (#477).

- `hort_upstream_insecure_total` now counts fetches in which the plaintext opt-in
  was actually exercised, not every fetch through a flagged mapping; an alert keyed
  on any increment goes quiet for a mapping that stays on `https://` (#501).

- Outbound TLS — including the NATS leg, now on the same crypto provider as
  every other TLS surface — offers a post-quantum hybrid key exchange first and
  prefers P-384 over X25519 and P-256; an operator enforcing a curve policy or
  inspecting TLS at a middlebox should confirm those exchanges are permitted
  (#468).

- Repositories declared `gradle`, `yarn`, `pnpm` or `poetry` are handled as
  Maven, npm and PyPI: prefetch triggers on them now run, `hort-cli
  list-versions` and a self-service prefetch without a version now answer for
  them, their artifacts are scanned by `trivy` and `osv` instead of being
  released unscanned, and a `ScanPolicy` naming those backends for them now
  applies — remove any `scanBackends: []` waiver added only because that policy
  was rejected (#469).

- `hort-cli list-versions` on an OCI repository now answers an error instead of
  an empty list; ask the registry for the image's tags instead
  (`GET /v2/<repository>/<image>/tags/list`). The `oci_unsupported` result of
  `hort_discovery_list_versions_total` and `hort_prefetch_self_service_total` is
  renamed `format_unsupported` (#469).

- `format: conda` now names the native conda format, which hort does not serve
  yet: re-declare such a repository as `format: pypi` if it held PyPI packages
  (#469).

- `notFoundCacheSeconds` now takes effect on every format, not only Maven: a
  mapping declaring it on an npm, PyPI, cargo or OCI repository now applies (#469).

- An artifact held for an indeterminate scan in a scope whose `ScanPolicy`
  declares no scan backends now releases on the sweep once its quarantine window
  has elapsed, instead of waiting for a curator's waive (#480).

- A request refused because an artifact's event stream is past its event cap now
  answers `409` naming the cap instead of an opaque `500` (#492).

### Fixed

- Publishing to `poetry`, `yarn` and `pnpm` repositories, and pulling through
  `gradle`, `poetry`, `yarn` and `pnpm` proxy repositories, now work (#469).
- Maven version sets that Maven itself orders in a cycle (`MNG-6568`) — a flat
  unknown qualifier such as `.BUILD-SNAPSHOT` beside a pre-release of the same
  base, as Spring names its artifacts — no longer fail their `maven-metadata.xml`
  request, and version selection no longer depends on the order versions were
  read in. `<latest>` moves only for a set holding such a pair (#502).
- PyPI accepts every version spelling PEP 440 normalizes (`1.0-1`, `1.0rev1`,
  `1.0.rc1`) and sorts an invalid one such as `1.0+` below every valid version;
  npm, Cargo and PyPI compare numbers past 2^64 by value (#502).

- A scan-policy re-evaluation pass no longer re-holds an artifact it just released;
  re-holds taken on unusable findings are named as `summary_fallback_re_held` (#495).

- NATS credentials in `HORT_NATS_URL` now reach the broker and the CA bundle no
  longer forces TLS (use `tls://`); a URL with a path, a control character or an
  unencoded `/` in a credential now fails the start (#494).
- The NATS connection opens on the first delivery rather than at boot, and an
  event whose notifier is missing is retried and counted (`no_notifier`) instead
  of silently dropped (#494).
- A non-blocking scan verdict for an artifact held `scan_indeterminate` now
  stores the quarantine window it stamps, and the release sweep measures a held
  artifact carrying no stored window from its creation time — such an artifact
  had no automatic exit at all. Affected artifacts release on the next sweep
  once their window has elapsed (#488).

- An artifact un-rejected by a policy change while its quarantine window was
  still open is now released by the timer once the window elapses, instead of
  staying quarantined indefinitely; affected artifacts release on the next sweep
  (#484).

- Bulk curation waivers now reach every hold a single waiver reaches: an
  indeterminate scan, and a rejection a curator may override. Both bulk verbs
  now resolve a version list exactly: a version past a package's first 256 rows
  is found instead of reported missing, and a version carrying several files is
  refused with the candidate artifact ids instead of one being picked (#480).

- The repository security score's scan time no longer moves backwards and now
  advances on every completed scan (#479). Existing stored values are corrected
  by the next scan, not on upgrade.

- OCI manifest pushes and pulls now accept released content when another name for
  the same bytes has an indeterminate scan; rejected content remains withheld (#473).

- `hort-server reconcile-groups` now heals Maven and Gradle artifacts left out of
  their group; pass `--since` to reach links lost more than seven days ago (#469).
- A cached upstream `404` now answers only the request that received it, so it no
  longer hides the same digest from another repository, path prefix or image (#469).
- Pushing a cosign signature manifest to a repository whose declared format is
  not `oci` now returns a validation error, as every other push already did;
  declare the repository with the format whose protocol serves it (#472).
- `staging-sweep` runs in whichever `hort-server` replica the invocation
  reaches, not on the worker — where, on Helm, it deleted nothing — and fails
  when it cannot see that replica's staging directory. Uploads staged before
  the upgrade cannot be resumed; delete their files by hand (#470).
- A small archive that compresses unusually well — typically a `useradd`
  layer, whose zero-filled login records compress to almost nothing — is no
  longer refused for its compression ratio and held `scan_indeterminate` with
  every image binding it; the ratio now applies only past 256 MiB written. A
  layer already held that way stays held until rescanned: `hort-cli admin
  rescan <artifact-id>`, or `cron-rescan-tick` once its rescan interval has
  elapsed — scheduled by default by the Ansible role, off by default in the Helm
  chart (#474).

### Security

- A repository key of another protocol's repository now gets the missing-key response on
  every protocol route (OCI still challenges an anonymous caller), leaves the OCI catalog
  and is minted no OCI token scope (#469).
- A plaintext (`http://`) upstream request, on any hop, is refused unless its mapping carries
  `insecureUpstreamUrl: true`; an `http://` `indexUpstreamUrl` without it is rejected at apply (#501).
- A Python sdist is now scanned for the dependencies it declares as well as its
  egg metadata, and a Java archive, wheel, npm tarball or sdist in which no
  analyzer recognises anything is now held `scan_indeterminate` instead of
  released. Artifacts already released that way stay released: rescan them
  (`hort-cli admin rescan <artifact-id>`, or a `rescanIntervalHours` sweep) so
  their scan policy judges the vulnerabilities now reachable, and `hort-cli
  curation block artifact` any whose rescan still finds nothing to analyse (#471).
- The staging sweep no longer deletes uploads in progress. Wherever the worker
  shared the server's storage volume — the Ansible role's default, which sweeps
  every 15 minutes — each run deleted every staged upload and failed pushes in
  flight. `HORT_STAGING_MAX_AGE_SECS` below `HORT_OCI_SESSION_MAX_AGE_SECS`
  now refuses boot (#470).
- `serde_json` 1.0.157 closes RUSTSEC-2026-0649 and RUSTSEC-2026-0650, reachable
  wherever hort parses JSON it did not author — upstream registry metadata and
  client request bodies.
- A policy re-evaluation can no longer release a rejected artifact whose
  observation window ends while the pass runs without its `provenanceMode:
  required` signature verified; its audit record now names the status reached (#487).
- A rejection a curator's waive cannot reach — a corruption tombstone, an admin
  rejection, or one with no recorded reason — now stays in force under a later
  waivable rejection, so no waive, timer release or re-judgement lifts it, and a
  bulk waive holding such an entry releases nothing. A corruption tombstone
  written before 0.14.0 carries no rejection event of its own and is outside
  this; the release sweep counts an artifact held this way as
  `held_rejection_in_force` (#492).
- A scan-policy re-evaluation no longer judges an artifact whose status changed
  while the pass ran — it re-rejected one a curator had just blocked. A row whose
  status contradicts its event history is refused instead, so its
  `policy-reevaluation` job fails naming it; the stranded-artifacts how-to says
  what to do about each shape (#491).

## [0.19.0] - 2026-12-04

### Changed

- A non-ASCII `HORT_UPSTREAM_USER_AGENT` / `upstream.userAgent` (an accented
  contact name, say) is no longer accepted: the built-in default User-Agent is
  used instead, and the chart now rejects such a value at install time (#20).

- An OCI manifest is now served under the media type its own body declares
  rather than the `Content-Type` it was pushed or pulled under, and a manifest
  whose declared type contradicts its own shape is refused; a client whose
  `Accept` names only the old, wrong type now gets `406` (#464).

- The OCI pull-through no longer mirrors an upstream manifest whose body hort
  cannot parse: the pull is refused with `400 UNSUPPORTED` and no artifact row
  or tag is created, where such a manifest was previously stored and then
  failed every read (#383).

### Fixed

- The per-class queue-depth sampler no longer reads the job history on every
  sample, so its cost tracks the queue rather than throughput (#466).

- Digest lookups on the serving path — the download gate, the bulk curator
  reads and the tag-write lock — no longer scan a whole repository, so their
  cost tracks the answer rather than the repository's size (#465).

- A conforming OCI image index that binds no children (`manifests: []`) is no
  longer refused on a hosted `PUT`; it was already accepted through the
  pull-through (#464).

- A rejected or scan-indeterminate verdict now withholds the content under every
  name in the repository that binds it, not only the one that was judged; a
  client asking for another name gets that verdict's own refusal (`403` for a
  rejection, `503` without a deadline for an indeterminate scan) instead of the
  bytes (#459).
- An OCI digest written before 0.18.1 is reachable only under the name of its
  first push; pulling it under a name that never pushed it answers `404` (#459).
- A referrer is now listed in the OCI Referrers response under the media type its
  own document declares rather than the one its `PUT` carried; referrers pushed
  before this keep the type recorded for them (#464).

- Re-evaluating a rejected artifact without a scan policy now preserves its default
  observation window, and the curation queue shows the corresponding deadline (#383).

- A proxied npm packument no longer advertises versions with missing or unusable
  `dist.integrity`; their downloads were already refused, breaking installs that resolved to them (#383).

### Security

- Upgraded `openidconnect` to 4.1.0, moving off the `curve25519-dalek` versions
  affected by RUSTSEC-2026-0620 and off the `crypto-bigint` version behind
  RUSTSEC-2026-0387, whose risk acceptance is withdrawn rather than carried (#20).

- An OCI request whose `Authorization` header cannot be used — invalid base64, a
  Basic payload that is not `username:password`, an unsupported scheme — is now
  refused with `401` and the usual challenge instead of being served as
  anonymous, and `/v2/auth` no longer mints an anonymous token for one (#383).

## [0.18.1] - 2026-11-27

### Breaking changes

- **Credentialed requests now need TLS evidence**, and the waiver is empty by
  default. The chart's own admin-task CronJobs call the plaintext Service URL,
  so they answer `426` until either `tlsSidecar.enabled` terminates TLS inside
  the pod or `tlsNotRequiredFrom` names the callers' range — and that range can
  only be measured from the refusals the new build logs, never guessed, so plan
  a two-step rollout (#457).
- **An enabled `metrics.serviceMonitor` now also requires `tlsSidecar.enabled`
  and five CA/bearer fields**, and the chart fails to render without them
  instead of scraping unauthenticated. With the sidecar on, `metrics.bindAddr`
  must be exactly `127.0.0.1:<service.metricsPort>`; `allowUnspecifiedBind`
  does not exempt it (#462).

### Added

- The Helm chart can serve HTTPS from the server pod, including health probes and admin-task CronJobs. Provide a certificate covering the bare Service name and its CA bundle, enable `tlsSidecar`, and require HTTPS at the edge (#457).

- A credentialed Prometheus scrape of `/metrics` now has a TLS path: the chart's
  TLS sidecar serves it on its own `tlsSidecar.metricsHttpsPort`, with the CA
  and bearer references the chart previously told operators to add by hand
  (#462).

### Changed

- The worker image now carries Trivy 0.76.2 and osv-scanner 2.7.1, up from
  0.70.0 and 2.3.8; the native (non-Kubernetes) install and the bundled-tool
  NOTICE move with it. Both scanners' rulesets advanced over those releases, so
  an artifact rescanned after the upgrade can earn findings it did not have
  before (#463).

- A withheld artifact whose scan reached no verdict now records **which** of
  four origins caused it — an inert backend/format pairing, skipped archive
  link entries, an empty filesystem report, or an assembled image no backend
  assessed — on the event trail and the job summary rather than only in the
  worker log. The stable identifier therefore changes from
  `no_analyzer_matched` to a per-origin form, so a dashboard or alert matching
  the old string needs updating (#461).

### Fixed

- The upload-payload metadata cap now applies to verified ingest (hosted PyPI
  publication, OCI manifest and blob writes, every pull-through) and to pushed
  signature manifests, so an oversized payload is refused before any content
  reaches storage instead of being accepted unbounded (#458).
- A proxied cargo sparse index no longer advertises a version whose upstream
  `cksum` is missing or malformed; such a version's download was always
  refused, so resolving to it broke the build (#458).
- A Maven checksum sidecar for an unresolved `-SNAPSHOT` path now resolves to
  the same timestamped build the file request resolves to, instead of
  answering 404 and failing a client with a strict checksum policy (#458).
- Stored event-chain evidence that cannot be read back now fails the
  checkpoint cycle terminally (`failed_terminal`, with a `chain_evidence_locus`
  log field) instead of being retried as a transient outage (#458).
- An `Authorization` header whose scheme is not spelled in canonical case
  (`bearer`/`basic`), or which separates scheme and credential with more than
  one space, is now accepted as the credential it is instead of being treated
  as no credential at all (#458).
- A digest-addressed OCI manifest or blob request no longer resolves across
  image names inside one hort repository: identity is now scoped to the OCI
  `<name>` it was pushed under, so the same bytes can be held under two names.
  Rows written by earlier releases keep the name-free path and stay readable;
  0.19.0 rewrites them (#459).
- An OCI referrers list now returns only referrers pushed under the image name
  that was asked for, as the Distribution Spec requires; referrers written by
  earlier releases carry no name and stay listed under every name until 0.19.0
  rewrites them (#459).
- An OCI image index is now accepted only when its child manifests exist under
  the same image name the index is pushed under, instead of anywhere in the
  hort repository; a child under a different name answers
  `MANIFEST_BLOB_UNKNOWN`, and pushing it under the index's own name resolves
  it (#459).
- An OCI cross-repository blob mount now reads `from=` as an image namespace
  (`<repository>/<image name>`) rather than as a bare hort repository key, so a
  mount between two image names inside one repository works and a blob held
  only under a different name is no longer mounted; a source written by an
  earlier release still mounts, and an unmountable source still falls back to a
  normal upload (#459).
- An OCI manifest is now accepted only when its config and layer blobs exist
  under the image name it is pushed under; a blob held only under a different
  name answers `MANIFEST_BLOB_UNKNOWN`, and uploading or cross-mounting it into
  that name resolves it (#459).
- An OCI pull-through for an image name whose bytes another name in the same
  repository already holds now stores and serves that name's own row, instead
  of answering from the other name's row and re-fetching from the upstream on
  every request (#459).

- A `cargo publish` now bounds its metadata JSON at 1 MiB, where no bound
  applied before, and returns the refusal in cargo's own error envelope so the
  publisher sees the reason (#458).

### Security

- The TLS requirement above covers credentialed API, OCI and metrics requests
  and token issuance; anonymous reads are unaffected, and
  `HORT_BEARER_ALLOW_OVER_HTTP` does not waive token exchange. The edge must
  overwrite the forwarded scheme header, and the waiver cannot cover a peer
  inside `HORT_TRUSTED_PROXY_CIDRS` — on Kubernetes the in-cluster hop
  therefore needs TLS rather than a waiver (#457).
- Updated `kube` to 4.2.1, resolving RUSTSEC-2026-0600.
- Discovery now answers 404 instead of 403 for repositories the caller cannot
  read, matching the response for a missing repository (#458).
- The deployment hardening guide now states what the event-chain anchor bucket
  must be provisioned with: S3 Object Lock enabled **and** a bucket default
  retention in COMPLIANCE mode. Object Lock enabled without a default
  retention stores every checkpoint mutably, which hort cannot detect —
  re-check an existing anchor bucket with
  `aws s3api get-object-lock-configuration` (#458).
- A token revoked while a validation for it was already in flight is no longer
  served from the per-replica validation cache for the rest of the cache TTL
  (#458).
- A cached federation JWKS is now bound to the issuer identity it was fetched
  under, so repointing or recreating an OIDC issuer takes effect at once
  instead of after the JWKS refresh interval (#458).

## [0.18.0] - 2026-11-21

### Migration notice

- **The declared rollback floor rises from 0.12.0 to 0.17.3.** Five migrations
  that are already applied on any running instance are now declared as
  contractions, and the strictest of them is
  `039_policy_projections_quarantine_duration_nonnegative.sql`, whose
  constraint has been in place since 0.17.3. The schema-compatibility register
  therefore reports a `min_binary_version` of 0.17.3 where it previously
  reported 0.12.0. No schema changes here and nothing errors during the
  rollout — the register now states a floor the schema has imposed since
  0.17.3 — but a rollback plan written against the older figure is wrong.
  Check the boot log before rolling back, and see the
  [upgrade how-to](docs/architecture/how-to/deploy/upgrade.md).
- **`artifacts.quarantine_status` is narrowed to its four storable states**
  (migration `044_artifacts_quarantine_status_storable_set.sql`), tolerated by
  0.14.1 and newer. That is below the floor above, so it adds nothing an
  operator must act on: every supported upgrade path starts at a release whose
  writers cannot emit a value it refuses, and `hort-server migrate` refuses
  and names the floor if an older one is connected.

### Added

- Refused Cargo, npm, PyPI and Maven content reads now leave a log line with the
  artifact, repository, path, response status and withholding reason (#454).

### Changed

- `hort-server migrate` refuses a pending contraction only when a connected
  release is older than that migration's own declared floor, and names the
  floor it used (#433).

### Fixed

- OCI referrers descriptors now include source annotations and the spec-defined
  `artifactType` fallback; filtered lists disclose the applied filter (#456).
- Maven `.jar`/`.war` artifacts are no longer withheld as scan-indeterminate for
  an unreadable embedded dependency declaration — a dependency that resolved
  before no longer starts answering 403. An artifact already withheld clears on
  its next scheduled rescan rather than on upgrade (#454).
- A 401 now offers Bearer and Basic in separate `WWW-Authenticate` fields, so
  `mvn deploy` and `gradle publish` can authenticate to HTTPS URLs without an explicit port (#453).
- The Maven read path now answers 404 for maven-resolver's `.meta/prefixes.txt`
  probe instead of a coordinate-validation 400 (#453).
- Concurrent attempts to enqueue the same scan job now resolve as an ordinary
  conflict without a database error or aborted transaction (#452).
- The expiry backstop's in-flight `provenance-verify` lookup is now index-backed
  instead of scanning the whole `jobs` table on every call (#451).
- An upstream mapping whose host resolves to a private or loopback address —
  an internal registry or in-cluster mirror — is no longer refused at connect;
  a download URL taken from upstream metadata still is (#422).
- A PyPI distribution whose dependency declaration cannot be read in full is
  no longer reported as declaring nothing, or as declaring a complete list;
  such a distribution now holds for scan review instead of completing as
  not-applicable (#430).
- Pushing an OCI manifest whose config or layer digest is held by a
  terminally-blocked artifact is now refused every time, instead of sometimes
  being accepted and then undeliverable on every pull (#432).
- An event-chain checkpoint now anchors the stream seals since the last
  anchored checkpoint rather than the whole seal history, so the anchor store
  no longer grows with every tick (#423).
- A scheduled task that fails transiently and then succeeds on retry no longer
  ends as a permanently `Failed` Job (#449).
- A bulk waive that could not apply every entry no longer reports success: it
  is refused before anything is released when the reason is visible in
  advance, and reported as partial — `outcome: "partial"`, CLI exit 4 — when it
  is not (#435).

### Removed

- The token-list response (`GET /api/v1/users/me/tokens`) no longer carries
  `last_used_at`, which always read `null`; when a token was last used is
  answered by `GET /api/v1/events?category=token_use` (#436).

## [0.17.5] - 2026-11-17

### Security

- OCI upload sessions are bound to the writer and the name that opened them.
  Uploads in flight across the upgrade must be re-initiated (#458).
- Accepted the informational `unmaintained` advisories for `chrono`
  (RUSTSEC-2026-0543) and `humantime` (RUSTSEC-2026-0542) — neither reports a
  defect, all versions are affected, and no upgrade exists (#448).

## [0.17.4] - 2026-11-17

### Migration notice

- **A cold pull of a composed artifact now holds its whole closure for the
  configured observation window.** A constituent — an index's child manifest, a
  manifest's config or layer blob — skips the window only while a referencing
  parent is already released, where before it was deliverable as soon as its own
  scan finished; on a repository with a long `quarantineDuration`, expect
  first-time pulls by digest to `503` for that duration.
- **A `ScanPolicy` that sets `compositeVerdictMode` is refused at apply.**
  The field is retired, including the value `promoted`, which earlier releases
  accepted. Remove the line from every policy document before upgrading, or
  the first gitops apply after the upgrade fails and `hort-server` exits
  non-zero at boot. Nothing to do if no policy document sets it.
- **A composed OCI image's scan verdict now decides its manifest's release
  unconditionally.** On the previous default the composition was assessed
  without release authority and a single constituent layer hort could not
  analyse in isolation (`UnsupportedContainer`, `NoAnalyzerMatched`) withheld
  the manifest with no deadline; such a layer no longer holds the artifact on
  its own, and the composite verdict decides. Images held this way become
  deliverable; images whose composite verdict carries blocking findings are
  rejected where the per-layer rule previously let them through.
- **Artifacts already stored are reassessed by the `cron-rescan-tick` sweep,
  which the chart ships disabled.** Run `hort-cli admin task invoke
  cron-rescan-tick` once after upgrading and repeat while its
  `result_summary` reports a non-zero `stranded_eligible` or
  `composite_unassessed` count; each invocation enqueues at most 1000 scans
  per population. Without it, layers held under the old rule stay held and
  images with no composite assessment keep serving. See
  `docs/architecture/how-to/recover-stranded-artifacts.md`.
- **The Ansible Podman flavour now deploys `postgres:15-alpine` instead of
  `postgres:15`.** The base moves from glibc to musl, which changes the C
  library behind PostgreSQL's collations, so an existing
  `/var/lib/hort/postgres-data` first initdb'd under the Debian image needs its
  collation-dependent indexes rebuilt (`REINDEX DATABASE`) after the switch;
  nothing in the deploy path does it for you. Set `postgres_image` back to the
  Debian tag to defer. File ownership needs no action: the `postgres` uid
  differs between the bases (999 on Debian, 70 on Alpine) and the quadlet
  bind-mounts with `:U`, so Podman re-chowns the directory on first start —
  which takes time proportional to its size. The native flavour is unaffected;
  it installs PostgreSQL from Debian apt and pulls no image.
- **The database column is not dropped in this release.**
  `policy_projections.composite_verdict_mode` and its CHECK constraint still
  exist and are no longer read. The migration that removes them ships in a
  later release, per the expand/contract policy (ADR 0030) — do not expect the
  column to be gone after upgrading, and no action is needed for it.

### Added

- `destroy_content` / `destroy_record` can be granted for a single repository:
  `retention-evaluate` accepts a `repository_id` in its params and then
  evaluates only that repository, authorized against a repository-scoped grant
  (#447).
- `api_tokens` rows record which issuance path minted them (`issued_via`, also
  on the token-list response); rows predating the column read `unknown` (#271).
- New default-on daily `api-token-retention-sweep` deletes rows over 90 days past
  their own `expires_at` or `revoked_at`, discarding the last-used timestamp, IP
  and user-agent; a token with neither mark set is never touched (#271).
- The curation queue now names the bytes each row decides about: the
  artifact's SHA-256 digest and the tags pointing at it, in the admin API
  JSON, `hort-cli curation queue --output json`, and the CLI table (digest
  abbreviated there) (#176).
- Curation decisions can be addressed by version list or content digest:
  `POST /api/v1/admin/curation/{waive-versions,waive-digests,block-digests}`.
  A bulk waive caps at 25 entries and is all-or-nothing — one unresolvable,
  ambiguous or non-quarantined entry returns `409` with a per-entry report
  and releases nothing (#176).
- New curator/admin read surface for the artifacts the release gate is holding
  for a missing attestation, with each hold's age:
  `GET /api/v1/admin/retention/{overview,held}`. The overview's counts are an
  upper bound (`held_pending_signature_candidates`) and are artifact counts,
  not byte counts (#244).
- New admin readout of what each repository holds — live artifact rows,
  distinct contents and the weight of those contents:
  `GET /api/v1/admin/inventory`. The byte figure is a catalog weight, not disk
  usage: it is not additive across repositories and not reclaimable space (#280).
- A `RetentionPolicy` can now collect quarantined, rejected or
  scan-indeterminate artifacts, with `spec.heldStates` naming the states and
  a positive `AgeExceeds` on every branch of the predicate measured from the
  artifact's entry into the state. Omitted or empty — the default for every
  existing policy — such artifacts stay protected exactly as before (#288).

### Changed

- An OCI manifest declaring more than 255 blob references, more than 8 GiB of
  content, or a `config`/`layers[]` descriptor with no readable `size` (which
  the image spec requires), is now refused at the push (`400 MANIFEST_INVALID`)
  and not mirrored from an upstream (`400 UNSUPPORTED`): such an image used to
  be accepted and then held with no verdict for ever (#428).
- A non-image OCI artifact manifest — an SBOM attachment, a signature referrer,
  a BuildKit attestation manifest — is no longer held as an image with an
  unsupported layer; a multi-arch image carries one attestation manifest per
  platform, and a scan policy held every one of them indefinitely (#428).
- An OCI blob a manifest declares to be something other than an image layer —
  a Helm chart's content, an SBOM or signature payload — is no longer scanned
  as a root filesystem and records "not applicable" instead of package
  findings; a layer, and a blob no manifest names yet, are scanned as before
  (#428).
- A composed OCI image the scanner assembled whole and found no package
  surface in — a from-scratch image — is now released rather than held
  `scan_indeterminate`; an image that could not be assembled is held exactly
  as before (#440).
- A gitops apply now fails when a `ScanPolicy` waives scanning
  (`scanBackends: []`) for an `oci` repository: the composed image is such an
  artifact's only assessment, and the waiver skips it while itself authorising
  release. Declare the backends that should assess the composition, or scope a
  policy with backends to that repository. The waiver is unchanged for every
  other format (#428).
- A scan in which every backend ran and none could analyse the artifact now
  leaves its job row `completed` with the reason in `result_summary`, and ticks
  the new `hort_scan_jobs_total{result="nothing_analysable"}` instead of
  `failed`. The artifact is still held `scan_indeterminate`; it no longer
  appears under `?kind=scan&status=failed`, and the stranded sweep re-asks only
  once the policy's rescan interval has elapsed — list it with
  `GET /api/v1/admin/curation/queue?status=scan_indeterminate` and recover it
  by fixing the policy's `scanBackends` and rescanning (#427).
- **Breaking:** invoking a destructive admin task now requires an explicit
  permission that being an administrator does **not** confer —
  `destroy_content` for `retention-purge` and an executing
  `retention-evaluate`, `destroy_record` for `eventstore-archive`. The
  `task:destructive` claim is gone. Apply a global grant bound to the
  invoking identity (`kind: user` / `kind: serviceAccount`) before running
  one; a dry-run `retention-evaluate` still needs neither (#285).
- A service account may now hold `destroy_content`, so the retention CronJobs
  can run unattended on the job's own identity instead of by hand: declare a
  `serviceAccount`-subject grant, add the permission to the token's mint, and
  rotate the token — a token's capability is frozen at mint, so the grant alone
  does not reach an existing one. `destroy_record` is refused to a service
  account outright, so `eventstore-archive` keeps only the manual path (#285).
- `hort-cli curation waive <artifact_id>` is now `curation waive artifact
  <artifact_id>`; `waive versions`, `waive digests` and `block digests`
  address a decision in bulk (#176).
- A PyPI scan now reads the distribution's own dependency declaration, so a
  proxied distribution's dependencies reach the scan. Expect dependency
  findings on proxied PyPI repositories; they do not by themselves reject the
  distribution (#424).
- `hort_sbom_resolution_total{format="pypi"}` reports a new `declared` value
  instead of `not_applicable` — re-key any dashboard on that series, and alert
  on `unusable_lockfile`, the arm that withholds an artifact (#424).
- An OCI manifest push naming a constituent hort has already decided about no
  longer answers `400 MANIFEST_BLOB_UNKNOWN`: a rejected constituent answers
  `403 DENIED` naming that digest, and one held for want of a scan verdict
  answers `503 UNAVAILABLE`. A constituent not yet pushed is unchanged (#429).
- **Rust toolchain 1.97.1 → 1.100.0** (#437): MSRV 1.100 (`Cargo.toml`,
  `.clippy.toml`, `rust-toolchain.toml`), builder, compose and E2E client images
  on `rust:1.100-slim`. Building from source now needs Rust 1.100 or newer;
  runtime-baseline move only, no behaviour change.

### Fixed

- A scan that assesses very many findings now records its verdict and all of its
  finding rows; such a scan previously left the artifact reading as if it had no
  findings at all (#441).
- `hort-cli admin task get` no longer panics on a job whose `result_summary` or
  `last_error` is large (a `retention-evaluate` dry run's is), and its table now
  shows a readable prefix of those two fields naming `--output json` for the
  whole value (#445).
- An artifact that returns to the observation window now begins it where hort
  can first prove the content was published, not at the moment of the re-scan.
  Content hort has held for longer than its repository's `quarantineDuration`
  is therefore released, instead of waiting out a fresh window again on every
  tick (#443, #444).
- The rescan sweep no longer re-enqueues a scan for the same artifacts on every
  tick when their scan reaches no verdict — an image whose constituent the
  upstream no longer serves, or an artifact no configured backend can analyse.
  Both the interval sweep and the composite-reassessment sweep now wait out the
  policy's `rescanIntervalHours` after a scan has reported (#427).
- A rescan that finds very many new vulnerabilities no longer leaves the
  artifact without a verdict: the audit event now records the most severe new
  findings plus the true total, instead of being too large to store.
- A scan of an artifact with very many findings now records a verdict instead
  of failing at the attempt cap. Such an artifact is re-evaluated on its
  severity counts, so a CVE exclusion cannot release it — it stays rejected
  until its findings fit or a curator waives it (#441).
- An image layer or archive whose members carry absolute paths is now scanned
  instead of being held unassessed as an unusable archive.
- The Maven transitive-prefetch cascade now warms a BOM a POM imports through
  `<dependencyManagement>` (`type=pom, scope=import`), so a BOM-managed tree
  cascades instead of stopping at `deps_extracted=0` (#439).
- A retention dry run's `freed_bytes` estimate no longer vanishes because one
  reclaimable target is missing from storage: it reports the sum over the
  targets it could size as `at_least`, with a count of the ones it could not,
  and `hort-cli admin retention preview` renders that as a floor (#281).
- An OCI image index is refused at push when a child it names has no manifest
  in the repository (only a blob under that digest), or when anything the
  child itself binds carries a terminal verdict — previously both pushes
  answered `201` and the image could never be pulled (#429).
- An OCI manifest or blob `GET` whose artifact turns terminal mid-request now
  answers that status's own refusal (`403`/`503`) and records it, instead of
  `500` with nothing in the registry's own log (#429).
- An artifact whose embedded dependency declaration cannot be read is no
  longer recorded as a clean scan under a policy whose only backend adjudicates
  the component list — it is held instead. Affects PyPI, Cargo and Maven
  (#424).
- A PyPI requirement whose specifier does not pin exactly one version
  (`==1.*`, `==1.0,!=1.0`, `===1.0`) no longer reaches the SBOM as a versioned
  component, so advisory matching is not keyed on a version nothing resolves
  to (#424).
- A PyPI metadata field folded across lines is now read whole: a distribution
  that marks `Requires-Dist` dynamic on a continuation line is held rather than
  recorded clean, and a folded requirement no longer drops out of the component
  list and the prefetch cascade (#424).
- A write-granted publisher can now resolve its own artifact held
  `scan_indeterminate` — OCI manifest and cargo index entry — so an upload held
  for want of a scan verdict can still be signed.
- An OCI image manifest whose composition could not be produced within the
  scan's attempt budget — an unreachable upstream or a store that did not
  answer — is now held `quarantined` rather than terminal
  `scan_indeterminate`, so a write-granted read still reaches it and the
  `cron-rescan-tick` sweep re-asks once the condition clears. Counted on
  `hort_scan_record_outcome_failures_total{result="composition_not_produced"}`
  (#428).
- The `transitive_deps` prefetch trigger no longer enqueues a dependency-walk
  job for an artifact that declares none — only the format's own manifest
  document is walked. Skips are counted on
  `hort_prefetch_cascade_seed_skipped_total{format}` (#421).
- An admin task's `TaskFailed` audit record is no longer lost when the end of
  the audit stream is contended — both halves of the invoke/outcome trail now
  retry the append (#426).

### Removed

- `quotaBytes` on an `ArtifactRepository` envelope is retired: no quota was
  ever enforced, so a gitops apply declaring the field now fails — drop the
  line to apply. The admin effective-config response no longer reports it
  (#280).
- `compositeVerdictMode` on a `ScanPolicy` envelope is retired: the composed
  image's verdict decides its manifest's release unconditionally, so a gitops
  apply declaring the field now fails — drop the line to apply. The admin
  effective-config response no longer reports it (#428).

### Security

- **The GitLab pipeline now scans the container images it builds and the base
  images it pins for fixable `CRITICAL` CVEs** — blocking for an image hort
  builds, a warning for a base image it only pins, and a hard failure either
  way when the scan could not run at all. Self-hosted pipelines need the
  runner to reach Trivy's vulnerability database; see *Runner prerequisites*
  in `docs/ci/README.md` for the one variable an installation behind a
  registry mirror has to set (#437).

## [0.17.3] - 2026-11-08

### Added

- A refused OCI manifest or blob pull is now reconstructable from
  `hort-server`'s logs, with the repository, the reference, the resolved
  digest, the status and the reason it was withheld (#258).
- A held artifact now records whether the publisher must sign it, sign its
  parent, or wait for an operator to repair verification. Subscribers to
  provenance event types will begin receiving `ProvenanceHeld` events (#400).
- A failed admin task now writes a `TaskFailed` audit event alongside its
  `jobs` row, so a failure outlives the row's 7-day retention; subscribers to
  the task event types will begin receiving it (#331).

### Changed

- An artifact held `scan_indeterminate` is no longer a dead end: the rescan
  sweep re-picks it, and a later scan verdict releases or rejects it with no
  curator waiver (#419).
- Ingesting a child manifest of a multi-arch OCI index now fetches and ingests
  that child's config and layer blobs, so a held index no longer leaves the
  tree under it uncached. Not governed by `prefetchPolicy.enabled` (#312).
- Artifact scan subscribers now receive `ScanCompleted` and its policy verdict
  only when findings or the policy decision change; the latest scan time and
  findings rows still refresh on every scan. The per-artifact event bound is
  also raised, so an artifact whose history had outgrown it is scannable and
  releasable again (#406).
- Queued work is now ranked by who is waiting on it, and a flood of
  background work can no longer occupy a worker's whole claim batch or
  all of a kind's run permits, so scheduled maintenance no longer
  outranks or crowds out the publish and release paths, and a
  clearance-gating `provenance-verify` — the last gate before a release
  decision — is distinguishable from the bulk ingest-time verify rather
  than sharing its `trigger_source`. Rows already queued keep the rank
  they were enqueued with and drain normally; no migration or backfill.
  `HORT_SCANNER_RESERVED_SLOTS_PER_CLASS` (default `1`) sets how many
  slots each waited-on class is held at both points, and background work
  therefore drains more slowly under load. A queued task no longer spends
  a retry attempt while it waits for capacity, so work that only waited
  is no longer failed terminally for waiting. Whether each class is being
  served — including the rows that hold a claim while they wait for
  capacity — is now on `hort-server`'s `/metrics`
  (`hort_admin_tasks_class_unserved{class}`), at the window
  `HORT_TASK_CLASS_SERVICE_THRESHOLD_SECS` sets (default `300`; set it on
  the server and the worker) (#399).
- A failed service-account token bootstrap hook now keeps its log until the
  next install or upgrade, so an operator can read it after the fact (#196).

### Fixed

- The Maven transitive-prefetch cascade now warms a POM's `<parent>` as well
  as its dependencies, so a parent chain is walked per cascade depth instead
  of one link per quarantine window (#418).
- A subscription edited, paused, resumed or disabled while it is delivering, or
  running on more than one replica, no longer re-delivers events it had already
  delivered the next time its process restarts (#311).
- A scan policy written with a negative quarantine duration is now refused by
  name instead of being stored; already-stored negative values are untouched
  and are reported when a policy carrying one is next written (#253).
- Per-version metadata between 64 KB and 256 KB now publishes for npm, PyPI and
  cargo, and clients read the same fields wherever it is stored (#416).
- A work class starving at one kind's run permit is now reported even when a
  different kind of the same class keeps completing: the service verdict is
  emitted per kind as well as per class, on new
  `hort_admin_tasks_class_kind_*` series (the existing
  `hort_admin_tasks_class_*` series are unchanged). Alarm on
  `hort_admin_tasks_class_kind_unserved` to get the kind named (#415).
- An artifact's event stream can no longer be grown past its bound: a repeatable
  write now refuses with 409 instead of freezing the artifact for every later
  release, scan or transition (#412).
- A rescan with an unchanged verdict no longer re-adds its findings to the
  per-repository security-score counts (#412).
- Background work now runs on a worker whose client-waited queues never empty:
  past a bound derived from `HORT_TASK_CLASS_SERVICE_THRESHOLD_SECS` the
  longest-waiting row takes the next run permit whatever its class. A worker
  started with `HORT_SCANNER_RESERVED_SLOTS_PER_CLASS=0` now warns at startup
  which guarantee that waives (#414).
- A worker whose `HORT_SCANNER_BATCH_SIZE` is too small to serve every work
  class now refuses to start instead of silently never claiming one of them:
  raise it to at least
  `waited-on classes × HORT_SCANNER_RESERVED_SLOTS_PER_CLASS + 1` (`3` at the
  default share, which the shipped default of `4` already clears). A row handed
  to another worker while this one waited for capacity is also no longer run
  twice (#409).
- Repeated OCI manifest ingests now restore missing constituent claims, keeping their bytes protected from storage GC (#410).
- Operator-requested work now runs on an instance with sustained client traffic (#405).
- OCI digest request parameters that violate the descriptor grammar now return
  `DIGEST_INVALID`; malformed image-index child digests return `MANIFEST_INVALID`
  instead of `UNSUPPORTED` (#407).
- Retention previews now identify missing reclaimable content by hash separately
  from storage failures. Release preflight now names terminal rejection and
  its re-scan or curator-waiver recovery paths when a dependency remains
  absent after warming and quarantine (#400).
- The curation queue now distinguishes an unscanned artifact from a clean
  scan and identifies OCI blobs and manifests by path. On
  `GET /api/v1/admin/curation/queue` each row gains a `path`, and
  `finding_count` is **absent** rather than `0` for an artifact that has never
  been scanned — a client that reads it as a required field needs updating
  (#400).
- The OCI cross-repository blob mount
  (`POST /v2/<name>/blobs/uploads/?mount=…&from=…`, used by `skopeo copy` and
  cross-repository re-tagging) answered `500` whenever the target repository's
  scan policy requested a scan for the mounted blob, leaving the artifact
  registered but never scanned. It now answers `201` and the scan runs (#402).
- A scan job enqueued by `hort-server seed-import` could not be claimed, so a
  seed-imported artifact never received its first scan verdict and stayed held
  at the release gate (#402).
- A failed cross-repository mount, coalesced pull-through follower
  registration or seed import no longer leaves an unscanned, immediately
  downloadable artifact behind: the registration and its quarantine/scan gate
  now commit together or not at all (#403).
- An artifact left unquarantined and unscanned by an earlier failed
  registration is now healed by repeating the mount (the same `skopeo copy`,
  re-tag or seed import), which runs the quarantine/scan gate instead of
  reporting success and changing nothing. Such an artifact is held — `503`
  on download — until the scan verdict it was always owed arrives (#404).
- A pull-through upstream answering `410 Gone` for an artifact, blob or
  manifest is now a miss (404) rather than a bad gateway (502/503), so a client
  stops retrying and a virtual repository walks on to the next member (#395).
- An OCI image index whose child descriptor declares no readable `size` is now
  refused with `MANIFEST_INVALID` instead of being accepted; `size` is a
  REQUIRED descriptor property. Re-push such an index with a conformant
  `manifests[].size` (#395).

## [0.17.2] - 2026-11-02

### Added

- `UpstreamMapping.spec.notFoundCacheSeconds` sets how long a 404 from that
  upstream stays negative-cached, so a release mirror and a snapshot mirror no
  longer share one deployment-wide window. Omitted keeps
  `HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS`; effective on Maven proxies (#391).

### Changed

- The default scan attempt budget (`HORT_SCANNER_MAX_ATTEMPTS`, chart
  `worker.scanner.maxAttempts`) is now 6, so a persistently failing job takes
  ~156 minutes instead of ~96 to become a permanent `failed` row.

### Fixed

- A quarantined artifact's `Retry-After` no longer advertises one second while
  its scan verdict is outstanding; the floor is
  `HORT_QUARANTINE_RETRY_AFTER_FLOOR_SECS`, default 20 s — set it to your scan
  turnaround (#331).
- A Maven proxy whose upstream has neither the artifact nor a checksum sidecar
  now answers 404 rather than 502, so a virtual Maven repository serves a
  coordinate only a later member holds (#391).

## [0.17.1] - 2026-11-01

### Added

- `HORT_UPSTREAM_TIMEOUT_SECS` (chart: `upstream.timeoutSeconds`) sets the
  deadline on an upstream pull-through fetch, for a large blob that cannot
  finish inside the unchanged 30 s default. Default behaviour is unchanged;
  a value the binary cannot use aborts boot rather than reverting to 30 (#331).

### Deprecated

- `ArtifactRepository.spec.storage.path` is deprecated and routes nothing; blob
  placement is the one global CAS selected by `HORT_STORAGE_BACKEND`. Declaring
  it warns once per repository at apply — and fails `validate-config --strict`,
  so drop the `path:` line; a `storage:` block with `backend:` alone is valid.
  A later release removes the field (#331).

### Changed

- `hort-server` now warns once per boot, and sets
  `hort_rescan_drive_undriven`, when a ScanPolicy declares a
  `rescanIntervalHours` that nothing drives — the `cron-rescan-tick` CronJob
  is off by default and is the only driver of both interval rescans and
  stranded-artifact recovery. No default changes; enable
  `scheduledTasks.cronRescanTick.enabled` if you want the cadence you
  declared (#388).

### Fixed

- The boot-time quarantine-posture log line no longer prints tracing field
  names where its three counts belong (#331).
- A `ScanPolicy.quarantineDuration` the deadline arithmetic cannot represent is
  refused at apply, naming the value and the bound, instead of crashing the
  apply or the release sweep once stored (#389).
- The release sweep now skips such a repository, naming it and the value at
  `ERROR`, rather than stopping every release in the deployment (#389).
- A scan job that failed transiently no longer reads back as `completed`, so an
  artifact whose scan could not run is no longer held forever without a
  verdict (#388).
- `HORT_SCANNER_MAX_ATTEMPTS` now also bounds the task dispatcher, which
  previously used a fixed 5 regardless of the configured value (#388).
- A constituent fetch that breaks while a composite scan assembles an image now
  names the side that failed — an upstream body that ended early was reported
  as a storage write failure — and carries the HTTP status, declared
  `Content-Length`, bytes read and elapsed time (#388).
- An artifact whose quarantine window has elapsed is no longer left unreleased
  because artifacts under a different quarantine duration filled every release
  sweep batch (#388).
- `hort-cli admin task invoke --help` no longer advertises `scan`, which the
  server does not route and which answered `405`; the per-artifact instrument
  is `hort-cli admin rescan <ARTIFACT_ID>` (#388).
- An OCI layer whose scan found no analyzer to claim it is no longer held
  terminally while the manifest that names it serves, so its blob no longer
  answers `503` on an image hort reports as released. Takes effect on a
  ScanPolicy with `compositeVerdictMode: promoted`; a layer already held this
  way stays terminal and needs `hort-cli curation waive` as well (#390).

## [0.17.0] - 2026-10-31

### Added

- An admin can cut a CLI session off before it expires — `hort-cli admin
  cli-session revoke` with the token in hand, or `revoke-user <user_id>` for
  every session a user holds when the device is gone. Not a lockout: the user
  can log in again immediately, and it needs an admin session rather than a
  service account (#363).

### Fixed

- The retention purge now takes an artifact out of service before it deletes
  any of its bytes. A download attempted while the sweep is working through its
  batch answers `404` instead of `500` (#364).
- A policy whose projection row fell behind its event stream no longer refuses
  every later change: the write re-derives the row from the stream and retries,
  so one failed projection update stops wedging the whole gitops apply. The
  retry also schedules the policy re-evaluation pass a dropped gate change
  never got, so the population stops being judged under the superseded gate.
  Only a real concurrent writer is refused, as `503` with `Retry-After` (#362).

### Security

- **Checks that arrived after the write, and a Job allowance wider than it had
  to be.** An OCI image index whose `manifests[]` carries a descriptor with no
  usable digest — or a child whose stored size disagrees with the size declared
  for it — is now refused rather than accepted with a graph edge missing, and a
  malformed `subject.userId` in a gitops `PermissionGrant` is rejected before
  the apply's first write instead of after it. The chart's Job-egress allowance
  can now be narrowed to destinations you name, via the opt-in
  `networkPolicy.jobEgress`; left empty it keeps the shipped allowance, so an
  upgrade changes nothing (#382).
- **A boundary drawn when something is issued now holds when it is consumed.**
  An OCI `/v2/auth` bearer minted for `push` on one repository no longer
  authorises a write on another repository it was granted only `pull` on; a
  JWKS fetch redirected from `https` to `http` on the issuer's own host is
  refused; and one forged signature no longer makes every other signing key
  read as stale. OCI clients holding a token minted before this release are
  challenged and re-mint (#381).
- **A digest hort recorded is now the digest hort checks, and a fact is re-read
  before it is acted on.** A same-length corrupted CAS read fails the download
  instead of completing as a successful `200`, the metadata mirror refuses a
  body altered at rest rather than becoming the checksum authority for a later
  pull and no longer exposes its staging writes as keys of their own, a PyPI
  Simple index advertises hort's own digest for a file hort holds, and a
  retention purge can no longer delete an artifact a mutable ref was repointed
  at concurrently (#380).
- **The event chain and the row derived from it can no longer drift apart
  unnoticed.** `verify-event-chain` now checks each stream's recomputed hash at
  every position a checkpoint anchored, so a wholesale rewrite that also
  extends the stream is reported instead of passing; and an artifact-lifecycle
  commit whose event batch is not the artifact's own stream is refused rather
  than committed atomically against the wrong artifact (#379).
- **Prefetch fan-out is now bounded where it claimed to be, and a prefetch
  target asks who owns the name.** `prefetchPolicy.maxDescendants` caps a
  cascade's total rows across every branch instead of per branch, so a wide
  dependency graph warms fewer packages than before; a PyPI version warms at
  most 128 distribution files; an index read carrying no credential no longer
  fires the PyPI prefetch triggers; self-service prefetch into a virtual
  repository refuses a name one of its members owns; and a PyPI version with a
  quarantined file is no longer advertised because a sibling file was released
  (#378).
- **Three bounds that were bypassed after being checked now hold.** Wheel
  PEP 658 metadata extraction no longer holds the whole wheel in memory,
  releasing an upload session no longer discards one admitted concurrently
  (which let a principal exceed the upload-session cap), and OSV advisory
  responses are now read under byte ceilings — refused, never truncated, with a
  new `hort_advisory_query_total{result="body_too_large"}` label (#377).
- **A publish whose archive disagrees with its coordinates is now refused.**
  npm, Cargo and Maven hosted publishes read the identity the uploaded
  archive declares about itself and reject a disagreement in each format's
  own error shape, and a PyPI upload whose filename names a different
  version than the form field is rejected. A Maven jar with no embedded
  `pom.properties` still publishes (#376).
- **Scan evidence a release decision could not read no longer reads as clean.**
  An artifact whose stored findings are unreadable is judged on its recorded
  severity counts instead of released, a CVE exclusion no longer clears a hold
  it cannot be matched against (rescan to restore exact matching), and an
  artifact under an active curation block is no longer handed to the release
  timer (#375).
- **An incomplete answer from the advisory feed is no longer booked as a
  complete one.** A bulk-diff tick that could not read part of an ecosystem
  archive holds the feed checkpoint and re-reads that window, and a batch
  reply with the wrong result count fails instead of caching an invented
  "no advisories" (#374).
- **An input a scanner could not read no longer records a passing scan.**
  Artifacts that such paths released as "nothing to assess" now stay held
  until they are assessed, and a hosted PyPI publish's declared dependencies
  reach the scan (#373).
- **The failed-credential controls (PAT brute-force lockout, auth rate limit)
  now key on the real caller, and a deployment that cannot identify one
  refuses to start.** Set `HORT_TRUSTED_PROXY_CIDRS` to your edge's source
  ranges, or `HORT_CLIENT_IP_FROM_SOCKET_PEER=true` (chart
  `clientIpFromSocketPeer`) if clients reach hort directly (#372).
- **`HasFindingDetectedFor` now measures how long the vulnerability has been
  known, not how long the artifact has been scanned** — the advisory's
  publication date where a scanner reports one, else our own first observation
  of that vulnerability, and no match at all where neither exists. A retention
  policy using this predicate previously expired an artifact as soon as a
  finding appeared, if the artifact had been scanned for longer than the grace
  period; it now waits out the grace period. Migration 034 adds a nullable
  `scan_findings.advisory_published_at`, populated on rescan (#369).
- The runtime role can no longer write either migration-bookkeeping table:
  `hort-server migrate` revokes every write privilege on `_sqlx_migrations`
  and `schema_compat_register` from `hort_app_role` on every run, leaving
  `SELECT` for the boot gates. Operators who retrofit grants with
  `GRANT … ON ALL TABLES IN SCHEMA public` must re-run the migrate Job
  (#366).
- **A queued destructive admin task re-checks its requester's authority before
  it runs** and fails, naming the cause, if it no longer holds — so revoking an
  identity also stops the destructive work it already queued. Destructive tasks
  now require an `admin` user: a non-admin holding a `task:destructive` claim
  mapping can still submit one, but it is refused at execution (#367).
- The event-store retention sweep now anchors the seals it makes, so
  `verify-event-chain` no longer reports them unanchored until the next
  scheduled checkpoint. A sweep whose anchoring fails reports a failed job
  naming the affected streams (#332).

## [0.16.0] - 2026-10-26

### Added

- **An OCI image manifest is scanned as a composed image**, fetching layers a
  pull-through repository does not already hold. Under
  `compositeVerdictMode: promoted` the composition's verdict gates the
  manifest, and an individual layer stops being withheld for its own package
  findings or for a container hort cannot decode; worker scratch disk and
  upstream egress rise either way (#353).

### Fixed

- **Soft-deleted artifacts no longer appear as work.** A deleted artifact is
  gone from the curation queue and the patch-candidate listing, and consumes
  no rescan batch capacity; the provenance-misrejection repair additionally
  accepts an `artifact_id` to scope a run to one artifact (#359).
- **Three findings surfaces now report the artifact's last scan rather than
  every scan it ever had.** The curation queue's `finding_count` /
  `max_severity`, the patch-candidate listing (and the order it ranks by), and
  the retention evaluator's findings read all fall once an artifact has been
  rescanned; a vulnerability a later scan no longer reports drives no
  retention expiry, and a released predecessor whose last scan found nothing
  stops being offered as a patch target. No scan history is removed (#360).
- **The provenance-misrejection repair reaches a rejection no signature can
  ever contradict.** `POST /api/v1/admin/quarantine/provenance-misrejections/repair`
  now also returns an artifact whose only provenance verdict is an unsigned
  rejection to the hold, which unblocks signature pushes that a stranded
  `application/vnd.oci.empty.v1+json` descriptor was refusing; a repaired
  artifact that nothing has verified holds rather than releasing, and a
  present-but-invalid signature stays rejected (#359).
- **The discovery versions endpoint admits a service-account caller.** A CI
  job holding the `read` grant can classify a withheld version through
  `GET /api/v1/repositories/{repo_key}/discovery/versions/{package}` instead
  of being refused for its token kind; personal access tokens stay refused
  (#358).
- **An OCI push no longer fails against a rejected blob or manifest.** The
  pre-upload `HEAD` a pusher issues reports existence to a caller with granted
  Write; the content `GET` stays refused for everyone (#357).

### Security

- **The event-chain verifier judges a run against every anchored checkpoint,
  not only the newest.** `hort-server verify-event-chain` can now exit `2`
  where it previously exited `0` or `3` (#352).
- **Three audit fixes on the gitops and job paths:** a service account can no
  longer rotate over a Secret another one owns, and apply rejects two
  `ServiceAccount` envelopes sharing one `fallbackRotation.targetSecret`; a
  gitops apply drops every exclusion row it was told to drop, not only one per
  CVE and package pattern; and a worker whose job the abandoned-lease sweep
  handed on can no longer overwrite the worker now running it (#355).
- **Dependency security advisories:** RUSTSEC-2026-0381, -0382, -0383 and
  -0385 upgraded away, along with the patched instance of -0387; -0387's
  remaining instance has no patched release and is accepted on hort's
  verify-only path, where no signing key is held (#356).
- **`hort-server verify-event-chain` no longer reports tampering on untouched
  rows**, and now detects a payload key that matches no event field. No stored
  `event_hash` changes (#272).

## [0.15.0] - 2026-10-18

### Added

- **`hort-cli admin retention preview` / `apply`** — a retention policy can be
  dry-run before it takes anything. The preview draws the same candidates
  through the same predicates, appends no `ArtifactExpired`, and reports the
  rows and the bytes a real run would free (#283, #289).
- **`jobs-row-retention-sweep`** — a daily task kind (migration `027`,
  `scheduledTasks.jobsRowRetentionSweep`, 03:30 UTC) that reclaims terminal
  `jobs` rows and keeps the newest state row per kind (#297).
- **A job row abandoned in `running` is recovered** instead of sitting there
  forever (#306).
- **A denial records which leg denied it** — `RbacEvaluator::authorize_explained`
  returns `Allowed` / `DeniedGrants` / `DeniedCap` / `DeniedBoth` beside the
  unchanged predicate (#239).
- **CAS read verification is a binding contract**, enforced structurally
  rather than hand-written per adapter (#341).

### Changed

- **One authority owns the manual release: the curator.** The admin route
  `POST /api/v1/admin/quarantine/<id>/release` and `hort-cli admin quarantine
  release` are **gone**; the curator's waive covers the transition, including
  the stuck-scanner case (#345).
- **A `RetentionPolicy`'s `repos` scope names repositories by name, not by
  UUID.** Policies written with UUIDs must be rewritten (#282).
- **A check that could not be carried out holds the artifact instead of
  rejecting it.** `ProvenanceOutcome::Indeterminate` separates an unusable
  trust root, unreadable attestation material and a verifier error from a
  real disproof (#350).
- **The worker refuses to start on a trust root it cannot build a verifier
  from**, and a re-tagged signature reports `DigestMismatch` rather than
  `BundleMalformed` (#350).
- **The gitops YAML parser is `serde-saphyr`** — pure Rust, replacing a
  binding to the unmaintained `unsafe-libyaml` (RUSTSEC-2024-0449) (#347).
- **A ZIP entry whose name cannot be decoded is no longer read under an
  invented one**: the metadata reader skips and counts it, the scan extractor
  refuses the archive (#278).
- **A failing job becomes terminal at the attempt cap**, and its five attempts
  now span 96 minutes instead of seven and a half (#341).
- **`HORT_RETENTION_STREAM_MODE=archive` is refused at startup** while no
  cold-storage writer exists; `delete` is the way forward (#333).
- **`UnusedFor` is refused at gitops apply** while no usage signal exists;
  `AgeExceeds` is the alternative (#299).
- **Retention policies using `HasFixAvailable` now expire matching
  artifacts.** Findings recorded before this change read as "no fix" until
  their artifact is rescanned (#323).

### Fixed

- **Retention works at all.** `KeepLastN` matched nothing, the candidate query
  could not enumerate a single artifact, the evaluation restarted its keyset
  cursor on every run, and a completed purge left the artifact unreadable
  instead of reclaiming its space (#284, #286, #287, #322).
- **`KeepLastN(n)` could leave n artifacts and no downloadable one** — a
  quarantined or rejected sibling counted toward the keep set (#292).
- **A retention preview no longer takes the destructive single-flight key**,
  so previewing first stopped making the confirmation lie (#291).
- **The preview's byte figure is no longer bounded by a guess**, and the query
  behind it lost a 38x performance cliff (#290, #293).
- **`NOTHING CHANGED SINCE THE PREVIEW YOU NAMED` compares the artifacts, not
  the totals** (#326).
- **The `retention-purge` start gate no longer opens after a sweep that did
  not converge** (#321).
- **The storage-GC purge locks the blob it destroys**, not one artifact row
  (#320).
- **A retention expiry can no longer push an artifact stream past the
  200-event cap**, which made every capped reader decide on the oldest 200
  events (#324).
- **An artifact whose findings the policy did not block is released.** A
  non-empty finding list set `rejected` terminally whatever the policy verdict
  beside it said (#344).
- **A stored quarantine status the domain cannot parse no longer decodes to
  the most permissive one** (#334).
- **A gitops bundle is no longer half-applied when a late check refuses it**,
  and a `ScanPolicy` scoped to an undeclared repository is rejected instead of
  crashlooping the pod (#334).
- **A lifecycle decision can no longer be committed over a newer verdict**
  (#334).
- **The CAS scrub classifies a real hash mismatch as a mismatch** instead of a
  read error (#341).
- **The publish kill switch (`HORT_PUBLISH_BODY_MAX_SIZE=0`) refuses the
  publish itself**, and reaches every hosted format (#341).
- **A compensating delete removes only the job row it inserted** (#349).
- **An exclusion is removed by its identity, not by its CVE** — a policy may
  hold several exclusions for one CVE (#349).
- **A failed OCI manifest `DELETE` no longer strands a live manifest without
  its keepalive edges** (#301).
- **A soft delete releases the content reference**, so the bytes have a
  release path (#295).
- **Notification subscribers receive the artifact lifecycle.** Delivery read a
  channel the atomic append path never fed, and an exhausted failure budget
  during catch-up did not stop the task (#296).
- **A pull-through response that triggers a quarantine reports the policy's
  own window**, not a flat 3600 s `Retry-After` (#240).
- **`hort-server validate-config` runs the rules it claimed to run** (#304).
- **Terminal `scan` and `prefetch` job rows are reclaimed on the non-k8s
  deploy**, and the prefetch rotation cursor survives its sweep (#308).

### Security

- **`zip` 8.6.0 -> 9.0.3**, resolving RUSTSEC-2026-0367, -0368 and -0369
  against the archive reader. hort calls neither affected extraction API, so
  it was not exposed (#278).
- **An OCI manifest is served only while every artifact in its closure is.**
  The read path consulted the manifest's own status and never its
  constituents. The rule applies to the whole existing inventory from the
  first request after upgrade — no migration, no backfill, no repair
  instrument — and because signature manifests share constituents, a few
  terminally rejected blobs withdraw a large population at once. New
  signatures and image pulls are unaffected (#342).
- **A finding condemns only an artifact that carries the named component**
  (#351).
- **Material a provenance verifier could not read no longer condemns an
  artifact**: a caller holding only write access could attach unreadable
  bundle bytes to someone else's validly signed image (#350).
- **Artifact-lifecycle events no longer bypass repository visibility** on
  `GET /api/v1/events` and in subscription delivery (#338).
- **The PyPI simple index escapes upstream text** instead of interpolating it
  into the page (#338).
- **`hort-server admin --output=file:<path>` refuses a path whose permissions
  or type it did not set** (#338).
- **A failed OCI blob-upload `PATCH` can no longer grow the staging file past
  the upload cap** (#338).
- **An upstream credential is bound to its mapping's own origin** — an
  absolute URL read out of upstream metadata could otherwise carry it
  elsewhere (#343).
- **The anti-replay seen-set remembers a federated JWT for as long as that JWT
  can be presented** (#349).
- **A repeated key in a `ServiceAccount`'s `claims` map no longer applies
  silently** (#347).
- **A one-hour break-glass credential can no longer compose into a 30-day
  standing full-admin one** (#334).
- **An authority change commits with its audit event** on every write path,
  and the old commit-then-append shape no longer compiles (#341).
- **Content-reference edges commit in the transaction that makes the claiming
  artifact live** — on ingest, on both pull-through legs and on the OCI
  manifest `PUT` — so the storage GC cannot delete bytes a live artifact
  claims (#335).
- **Garbage collection no longer deletes quarantined evidence's bytes through
  a released sibling**, no longer decides from a page row read before the
  deleting began, and an event-stream seal now carries the version its own
  proof was read at (#335).
- **A running subscription delivers against its live row and its owner's live
  admin authority**, not the state it was spawned with (#339, #341).
- **The chart's unrestricted-egress Job exception selects only this release's
  Jobs** — the previous `podSelector` matched any pod that set one label
  (#341).
- **A published hort image or chart is gated on the checks meant to secure
  it**; the publish workflows consumed none of each other's verdicts (#339).
- **Refused at gitops apply instead of accepted and ignored**:
  `ScanPolicy.maxArtifactAge`, `ScanPolicy.licensePolicy`, an `Exclusion`
  scoped to a repository, and a `virtualMembers` entry of another format
  (#334).

## [0.14.0] - 2026-09-20

### Added

- **A scan policy can no longer pair a scanner with a format it cannot
  analyse** (#259). Which backend produces a verdict for which repository
  format is a fixed property of the build — `trivy` reads the payload and
  covers every format it can materialise; `osv` reads only the payload
  SBOM, so it covers `npm`, `pypi`, `cargo` and `maven`, but not `oci`,
  which exposes no SBOM. Until now a `ScanPolicy` could name `osv` over an
  OCI repository and Hort accepted it: the policy read as two scan
  authorities and one of them analysed nothing, every artifact there being
  held rather than scanned. That map is now written down, backed by a test
  per cell in which a known-vulnerable fixture yields a real finding, and a
  guard asserts the record and the scanners themselves can never disagree.

  **`hort validate-config` and gitops apply now reject the inert pairing**,
  in one of two shapes: a backend that cannot analyse a governed
  repository's format (the message names the pairing and the backends that
  *do* cover it), or a repository whose format no compiled-in backend
  covers at all (the message points at the explicit waiver). What is
  checked is the pairing the runtime will actually form: a repo-scoped
  policy wins over a global one, so a global policy is never rejected for a
  repository that declares its own. `scanBackends: []` is untouched — it is
  the operator's explicit "do not scan this repository", a decision rather
  than an inert pairing.

  **Operator action, one shape only:** a **global** `scanBackends: [trivy,
  osv]` over a deployment that also serves OCI repositories will be
  rejected at the next apply. Split it into a global `[trivy]` plus
  per-repository policies adding `osv` where the format has an SBOM
  (`npm` / `pypi` / `cargo` / `maven`); note that a repo-scoped policy
  replaces the global one rather than merging with it, so the scoped policy
  repeats the settings. The shipped alpha-fixture tree is the worked
  example. No other pairing in any shipped or documented configuration
  changes.

  At scan time the worker consults the same map before invoking a backend,
  which covers what apply-time rejection cannot reach — a repository with
  no policy at all falling back to the built-in default, or a policy that
  predates the rule. Such a backend is no longer invoked at all (no
  download, no unpack, no scanner process), and the run records why:
  `hort_scan_record_outcome_failures_total{result="inert_pairing"}` when
  another backend covers the format, which keeps the artifact held exactly
  as before while naming the pairing as the thing to fix.

- **Prefetch now works on Maven repositories** (#233). A Maven proxy could
  already be configured with `prefetchPolicy.triggers: [scheduled]` and the
  configuration was accepted, but nothing happened at run time: the scheduled
  tick had no way to compare two Maven versions, so it skipped the repository
  without a word. It now reads the upstream's `maven-metadata.xml`, compares
  versions with Maven's own version-ordering rules (so `1.10.0` is newer than
  `1.9.0`, which a naive text comparison gets backwards), and warms the newest
  releases like any other format. `hort-cli prefetch` against a Maven
  repository works the same way, including resolving "the latest version" when
  none is given — previously it was refused as an unsupported format.

  Which formats can be prefetched is now decided in exactly one place instead
  of three, and a test enforces that a format able to discover upstream
  versions can always order them. That pairing is what a repository's accepted
  prefetch policy rests on, so it can no longer be half-configured: a policy
  Hort accepts is a policy Hort acts on. In the impossible case that the two
  halves are ever changed apart, the tick now says so loudly and increments
  `hort_prefetch_ordering_missing_total` rather than skipping in silence.

- **A proxied multi-arch image index now starts its children's quarantine
  windows at index ingest, not at first client access** (#229). Pulling a
  multi-arch image through a proxy repository ingests the image index and
  records the child manifests it declares — but until now those children were
  fetched only when a client later asked for one, so the index's observation
  window and each child's ran back to back. A base-image bump therefore cost
  two full windows before the image was pullable. Every pull-through leg that
  mints an index artifact — a pull by digest, a pull by tag, and a
  request coalesced behind another repository's pull — now queues one
  background ingest per declared child, so the windows run concurrently and the
  image becomes pullable roughly a window sooner.

  **No window is shortened.** Each child is held on ingest exactly as it would
  have been on a later client pull, and its window is anchored the same way it
  would have been then; a window that would have started tomorrow simply starts
  today. Every child still needs its own window *and* its own scan verdict to
  release, and releasing an index still does not release a held child. The
  children are fetched by the worker, off the request path: an index pull's
  own response is unchanged, and if the queue is unavailable the child simply
  falls back to being fetched on first access as before. Eager child ingest is
  unconditional — an index's children are the declared contents of the artifact
  a client just asked for, not speculation — and adds no configuration.

  **The fan-out is bounded.** A child that is itself an index queues its own
  children, so a nested chain could otherwise grow without limit from a single
  client pull of a pathological upstream. Alongside the existing per-index
  child cap, the recursion now stops after four levels — real image trees nest
  one — and says so in the log; children below the cap are not lost, they are
  simply fetched on first access as before. Both bounds are fixed internal
  limits, not settings: there is nothing here for an operator to tune.

- **An npm packument now says which versions Hort is holding, instead of
  leaving them looking as if they never existed** (#251). Two surfaces of the
  same registry used to contradict each other. Asking for a held version's
  tarball returned `503` with a `Retry-After` — the truth. Asking the catalog
  what versions exist left it out of `versions{}` and out of `dist-tags`, so
  anyone checking concluded the version was missing upstream — a pinned
  `package-lock.json` install then fails, and the packument hands every human
  who reads it the wrong answer.

  The packument now carries an additional top-level `hort` block naming each
  withheld version, why it is withheld, and — for a version inside its
  observation window — when the hold lifts:

  ```json
  "hort": { "held": [ { "version": "7.29.7", "status": "quarantined",
                        "available_after": "2026-08-26T08:18:00Z" } ] }
  ```

  `status` distinguishes a version that is *waiting* (`quarantined`) from one a
  scan verdict went against (`rejected`, `scan_indeterminate`) — telling a
  client to wait for a rejected version would be a lie in the other direction,
  so those carry no deadline at all. `available_after` is computed from the
  same window the tarball route's `Retry-After` counts down to, so the two
  answers cannot drift; where Hort cannot compute it the field is absent rather
  than guessed. The whole block is omitted when nothing is held, so an ordinary
  packument does not grow a key.

  **Nothing about resolution changes.** `versions{}` and `dist-tags` come out
  byte-identical to before, and the per-version route still refuses a held
  version, so a version range, a bare `npm install` or `latest` still cannot
  resolve to something that would `503`. That is the reason the versions are
  withheld in the first place; the block only stops the catalog being silent
  about it. `npm-pull-through.md` now documents the whole diagnosis path,
  including how to tell a `503` (Hort has it, briefly) from a `404` (nobody
  published it).

### Changed

- **SBOM extraction from the stored payload now runs for proxy, virtual and
  staging repositories as well, not just hosted ones** (#266). A format that
  derives its SBOM from the artifact's own payload — cargo's embedded
  `Cargo.lock` today — previously read that payload only for artifacts in a
  `Hosted` repository, so a proxy with no metadata fallback (a Maven proxy,
  for instance) got no SBOM at all: `osv` scanned nothing while the
  repository's policy still claimed a threat level. The scanner now delivers
  what the repository configuration declares for every repository class the
  handler applies to; whether a finding against it blocks a release is
  `enforcement`'s decision, not the scanner's. `enforcement: record` is the
  recommended mode on proxied lockfile-resolving formats, since there a
  resolved component names the upstream author's dev-time resolve rather than
  the consumer's own build. See `docs/adr/0056-resolved-component-sboms-from-payload.md`'s
  amendment.

- **A signature that arrives late will no longer cost you the artifact**
  (#242) — recorded as a standing decision; the enforcement change follows. Under
  `provenanceMode: required`, an artifact whose signature had not reached Hort
  by the end of its observation window was rejected permanently, and no later
  successful verification could lift it — while with `cosign` the signature
  always follows the image it signs, so a short `quarantineDuration` (a
  sensible *exposure* choice for first-party CI, and nothing in its name says
  it also bounds how long signing may take) silently doubled as a signing
  deadline. The decision now says such an artifact is **held** — still
  unpullable, still fail-closed — for as long as it takes, and that only a
  signature which is present and invalid is ever terminal. See
  `docs/adr/0039-keyed-provenance-verification.md`.

- **Rolling a release back no longer requires rolling the schema back with
  it** (#226). Every start of `hort-server` and `hort-worker` re-runs the
  migration step with the installed binary, and the serving binary
  separately re-checked the schema version at boot. Both refused any schema
  newer than the binary, so a deployment that had applied even a purely
  additive migration could not be rolled back to the previous release: the
  older binary would not start, although the expand/contract discipline
  guarantees it serves that schema correctly. Both checks now ask the same
  question — is this schema one this binary supports? — and a schema that is
  merely newer is accepted, logged as a warning so an operator can see the
  fleet is not on the schema's own release.

  **The strictness that mattered is kept.** A schema *older* than the binary
  is still the normal upgrade path (the migrations get applied), and a
  genuinely broken history — a recorded migration the binary does not know
  sitting below ones it does, or a migration missing from the middle of the
  applied sequence — is still refused by both checks, now naming the
  offending versions in the refusal. Checksum verification of the migrations
  the two sides share is unchanged and still aborts a mismatch.

  **How far back a rollback may go is now answered from the schema itself,
  not assumed** (#226). An older binary fails against a newer schema for
  exactly one reason: one of the migrations it does not carry removed
  something it still references. Migrations that only add are harmless
  however many of them there are, so five releases without a removal are as
  safe as one, and a fixed "one release back" bound would refuse rollbacks
  that are provably fine. Applying a migration now records, in the database,
  the oldest release that migration tolerates — taken from the destructive-DDL
  manifest the applying release ships — and both boot checks read those
  records back for exactly the migrations they do not carry. A binary old
  enough to be affected is refused, and the refusal names the migration that
  blocks it and the version it would work from; anything else starts,
  whatever the distance. A migration with no record at all is treated as one
  that removed something: silence is not evidence. Every start also reports
  how far back the current schema tolerates a binary, alongside the schema
  versions it already logged — the question a rollback decision turns on and
  that nothing could answer before.

- **The prefetch-row retention sweep now also collects the background
  index-child ingest's finished rows** (#229). `prefetch-row-retention-sweep`
  previously covered only the transitive prefetch cascade, so the new
  per-child ingest rows would have been kept forever. They are the same kind
  of work — high-churn, best-effort, holding nothing durable — and re-running
  a collected one is a no-op rather than a re-fetch, so they ride the same
  sweep rather than getting one of their own.

- **The prefetch-row retention sweep now ships enabled** (#229).
  `scheduledTasks.prefetchRowRetentionSweep.enabled` defaulted to `false` on
  the reasoning that the transitive prefetch cascade is opt-in per repository,
  so a deployment that never opted in accumulated nothing for the sweep to
  collect. That stopped being true once the background index-child ingest's
  rows joined it: those accrue on any OCI proxy repository with no opt-in at
  all, one per declared child manifest per image-index pull. A retention fix
  that only reaches operators who had already enabled a sweep for an unrelated
  feature is not a fix, so the default flips — the same day-one-rows reasoning
  that has the scan-row sweep shipping enabled. **Both deployment flavours
  move**: the Helm chart's `scheduledTasks.prefetchRowRetentionSweep.enabled`
  and the Ansible role's `prefetch-row-retention-sweep` timer, which was
  disabled for the same reason and additionally filed under "needs extra
  infrastructure" although it needs none. An operator using neither feature
  gains one idle scheduled task whose delete matches nothing. Operators who had
  explicitly set the value keep whatever they set.

### Fixed

- **`osv` no longer returns a clean verdict for an artifact it never
  examined** (#259). The OSV backend adjudicates the payload SBOM and
  nothing else, and when no SBOM was available it returned an empty
  finding set — which is the value that *means* "examined, found nothing
  wrong". An `oci` artifact under a policy naming `osv` therefore earned a
  clean scan verdict from a backend that had read none of its bytes, and
  that verdict carried release authority. It now abstains instead: no
  verdict, recorded as not-applicable, and release rests on whatever
  backend actually looked (`trivy` for OCI). Deployments whose OCI policies
  name only `osv` will see those artifacts held rather than released — the
  apply-time rejection above is what stops that configuration being
  written in the first place.

- **An empty Trivy report over a fully materialised root filesystem is now
  "nothing to assess", not a hold** (#274). Staging UAT surfaced a
  `nginx:alpine` pull through a Trivy policy where the base layer scanned
  and released normally but a package-less layer (the image's
  CA-certificate files, no OS package database) never did: Trivy's
  `rootfs` target came back with no analysed target, which the adapter
  read the same way regardless of which target produced it — an
  *unassessed* surface, held `scan_indeterminate` forever. Nearly every
  real multi-layer image carries a layer like this, so every such image
  under a Trivy policy hung indefinitely. `rootfs` runs every OS-package,
  language and binary analyzer over the whole extracted tree, so an empty
  result there is those analyzers agreeing the tree has no package surface
  at all — the same completed "not applicable" fact an OCI manifest or
  config blob already records, reached this time by actually running the
  scan. An `fs`-mode empty report is unchanged: that target is one
  artifact whose analyzer either engages or does not, so it still holds as
  an unassessed surface.

- **A policy created with `enforcement: record` now records from its first
  apply** (#267). `create_policy` built the rest of the policy projection
  from the submitted command but hard-coded `enforcement` to `reject`, so a
  freshly-applied `record` policy enforced `reject` until a later apply
  diffed and corrected it. The projection now takes `enforcement` from the
  command like every other field.
- **OSV scanning now covers Maven artifacts** (#265). `scan_backends:
  ["osv"]` on a Maven repository was accepted at apply time but scanned
  nothing at run time — the Maven format handler had every piece the
  scanner needed (the POM reader, the coordinates, the `Maven` ecosystem,
  the `maven` purl type) but never wired them into an SBOM, so
  `OsvScanner::scan` always logged "scan skipped — no SBOM provided" and
  moved on. A published `.pom` now yields its declared compile- and
  runtime-scope dependencies as scannable components, and a `.jar`/`.war`
  yields the same from its embedded `META-INF/maven/{groupId}/{artifactId}/pom.xml`
  when present; either way the artifact's own coordinate is always in the
  SBOM as the subject, so osv-scanner can flag the artifact itself even
  when its dependency versions cannot be resolved from the POM alone (a
  version inherited from a parent POM or an imported BOM, for instance).

- **Trivy scans now examine the artifact's actual content, and a scan with
  nothing to examine no longer counts as clean** (#264). The Trivy adapter
  wrote every artifact to disk as `<sha256>.bin` and pointed `trivy fs` at the
  directory. Trivy chooses its analyzers by file name and directory layout and
  does not open archives, so a lone `.bin` matched nothing for every format:
  the report came back with no analysed target, the empty finding list was
  recorded as a clean scan, and the artifact was released on that basis. Since
  `["trivy"]` is the backend list a deployment gets without configuring a scan
  policy, this was the default path. A pull of a known-vulnerable
  `log4j-core-2.14.1.jar` through a Trivy-policy Maven proxy reported zero
  findings.

  Artifacts are now materialised the way the analyzers expect: a Java archive
  keeps its `.jar`/`.war`/`.ear`/`.par` name, a POM is written as `pom.xml`,
  wheels and sdists and `.crate` files are extracted, an npm tarball is
  extracted to `node_modules/<name>/` (the only place Trivy reads a
  `package.json`), and an OCI image layer is extracted as a root filesystem so
  its OS package database is read.

  Each kind is also scanned with the **subcommand its analyzer actually runs
  under**. Trivy's coverage matrix splits its analyzers between targets along
  the pre-build / post-build line: a built artifact — a Java archive, a Python
  wheel or egg, a `package.json` under `node_modules` — is analysed by the
  Image and Rootfs targets only, while a declaration such as `pom.xml` or
  `requirements.txt` is analysed by the Filesystem and Repository targets only.
  Pointing `trivy fs` at a JAR therefore runs no analyzer at all, which is why
  the `log4j-core` JAR still produced no verdict once it was correctly named:
  post-build kinds now use `trivy rootfs`, pre-build ones stay on `trivy fs`,
  and the same `log4j-core` pull reports CVE-2021-44228. When a report still
  comes back with no analysed target, the warning now carries Trivy's stderr
  tail and a listing of what was actually materialised, so the next such case
  is diagnosable from the log.

  **Second half, and the reason the first was invisible for so long:** a
  scanner that found nothing to analyse is no longer recorded as a scanner
  that found nothing wrong. Those were the same empty list; they are now
  different results. When no configured backend produces a verdict — the
  payload is an archive Hort refuses to unpack, or no analyzer claimed
  anything — the artifact is held `scan_indeterminate` (the existing
  fail-closed hold for a missing verdict) with a warning naming the format
  and the backend, and
  `hort_scan_record_outcome_failures_total{result="nothing_analysable"}`.

  **"Nothing to assess" is its own answer, and it is not a hold.** Some
  artifacts carry no package surface at all: an OCI image's manifest row and
  its config blob are metadata about the image, not content anyone could
  find a CVE in. Holding them would not be caution — no scan could ever
  clear them, so a Trivy-policed OCI repository would hold every image it
  ingested, forever. These now record a completed assessment with nothing
  assessed: the scan axis is satisfied, the observation window alone governs
  the release (it is not shortened or skipped), and the audit trail says
  *not applicable* rather than *analysed, clean* — a distinction the
  `ScanCompleted` event now carries explicitly, so the two can never be
  confused when reading an artifact's history.
  `hort_scan_terminal_total` gains a matching `not_applicable` result. A
  layer that carries an OS package database still gets a real, analysed
  verdict. Scan results recorded before this release read back as analysed,
  which is what they were.

  **Operators should expect new holds.** A Trivy-only policy on a cargo
  repository now holds a library crate rather than releasing it clean: a
  published `.crate` carries dependency ranges and, for a library, no
  `Cargo.lock`, so nothing can be attributed to a concrete version and there
  never was a real scan. The same applies to `zstd`-compressed image layers,
  which Hort cannot currently unpack. An npm tarball is now placed
  where Trivy's analyzer looks for it, so it may well come back as an
  analysed target — but read what that verdict means: a tarball pins no
  dependency versions, so a clean result there says the package's identity
  was read, not that its dependencies were checked against advisories. The
  fix in each case is the repository's `scanBackends`, not the scanner. See
  `docs/architecture/explanation/scanning-pipeline.md` for the per-format
  coverage table.

  Archive extraction is bounded and fail-closed — extracted-bytes,
  decompression-ratio and entry-count caps, entry-name path-traversal
  rejection, permissions stripped — and a tripped bound refuses the whole
  archive rather than scanning a fragment. One further latent bug fixed along
  the way: a Trivy report whose `Results` field was an explicit JSON `null`
  (what Go emits for an empty result set) failed to parse and was charged to
  the retry budget as a scanner malfunction.

  **A layer's own symlinks no longer hold it forever.** A symlink or hardlink
  entry is never materialised — it carries no bytes, so creating it would
  only hand the scanner another path to follow — but extraction still refused
  the *whole archive* whenever such a link's target was absolute or pointed
  outside the workspace. A root filesystem is full of exactly that shape
  (`/bin/sh -> /bin/busybox`, merged-usr `lib -> usr/lib`), so every real OCI
  layer under a Trivy policy held indefinitely: manifest and config recorded
  `not_applicable` and released, but the one layer that actually carries the
  package database never got a verdict. Since the target is never followed,
  an out-of-root target cannot write, read or expose anything either — link
  entries are now skipped and counted (surfaced in the adapter's logs)
  regardless of where they point, and only an entry's own escaping *name*
  remains a refusal.

- **A curator looking at an artifact the integrity scrubber condemned now sees
  why** (#245). When the CAS scrubber re-reads a stored blob and the bytes do
  not hash to their content hash, it tombstones the artifact — marks it
  `rejected` so nothing can download it again. It recorded the corruption
  itself, but not the rejection, and the curation queue reads a row's reason
  from the rejection record: the artifact showed up condemned with no
  explanation next to it, and no way to list exactly those artifacts. The
  tombstone now records the rejection alongside the corruption, in one write,
  so the queue shows the reason `corruption` and `?reason=corruption` (or
  `hort-cli curation queue --reason corruption`) lists them.

  Corruption is deliberately **not** clearable by a scan: a clean scan of
  corrupt bytes is a clean scan of somebody else's content. Recovering from a
  false positive — an operator restoring the blob from a known-good backup —
  is the admin release, as before. Artifacts tombstoned by an earlier version
  keep their old record, so they still show an empty reason and will not match
  the new filter; they remain condemned either way.

  `hort-cli curation queue --reason` no longer keeps its own list of accepted
  values. It had gone stale — the CLI refused `provenance`, `admin` and
  `scan_policy_retroactive` client-side while the server was serving rows
  carrying exactly those — so the value is now passed through and the server,
  which derives the list from the rejection reasons it can actually record,
  answers.

- **An image whose signature arrives a moment after it is pushed is no longer
  rejected for being unsigned** (#243). Under `provenanceMode: required`, hort
  verified provenance as soon as the manifest landed — but with cosign the
  signer must resolve the manifest before it can attach a signature to it, so
  the verify routinely ran first and found nothing. That was treated as a
  terminal verdict: the image went `rejected`, and the signature that arrived a
  second later changed nothing. A missing signature is a statement about a
  point in time, so it can never be terminal; it is now an indefinite **hold**
  instead, and the image clears and releases the moment the signature is seen,
  whether that is a second or a day later. Only a *positive disproof* — a
  signature that is present and invalid — still rejects, and it now writes the
  terminal event that every other rejection axis already wrote, so a rejected
  image can be audited from its own stream instead of from a status with
  nothing behind it.

  Two operator-facing consequences. A held image's `503` no longer carries
  `Retry-After`: the hold waits on an external event rather than on the clock,
  and advertising a retry schedule it does not have put well-behaved clients in
  an unbounded retry loop. And the standing held population is now visible —
  `hort_provenance_held_artifacts` and `hort_provenance_hold_oldest_age_seconds`
  report how many artifacts are waiting and how long the oldest has waited,
  split by whether they are waiting for their own signature or their parent's.

  For the images already stranded by the old behaviour there is a one-shot,
  admin-only repair — `POST /api/v1/admin/quarantine/provenance-misrejections/repair`,
  **dry-run by default** — that returns them to the hold so the ordinary
  release sweep can release them. It touches only artifacts whose own event
  stream contradicts their rejection, and leaves every genuine rejection alone;
  see *Recovering stranded artifacts* §5 in the docs. Relatedly, the curation
  queue's `?reason=` filter no longer answers `400` for discriminators the
  queue itself emits (`provenance`, `admin`, `scan_policy_retroactive`).

- **A proxied image index served under a single-image `Content-Type` now gets
  its membership rows written** (#229). The pull-through path decided whether a
  manifest was an index from the upstream's declared media type, while the rest
  of the OCI ingest path decides from the manifest body. Where an upstream
  mislabels an index — the bytes are an index, the header says single image —
  the two disagreed, and the index's child-membership rows were silently never
  recorded, which is the same incomplete-membership state the membership-edge
  backfill exists to repair. Digest verification cannot catch this: the bytes
  match their digest, only the header is wrong. The body now decides
  everywhere; the declared type is still checked against it and a disagreement
  is logged, but it no longer determines what is recorded.
- **The worker's ingest path now runs the late-joiner provenance clearance**
  (#263), so eager-ingested children of a signed proxied image index no longer
  stay held under `provenanceMode: required`.

### Removed

- **The provenance-hold population gauges**, `hort_provenance_held_artifacts`
  and `hort_provenance_hold_oldest_age_seconds` (#260). They were set from one
  release-sweep tick's candidate batch and could not describe the held
  population — no replacement metric; the operator's view of the held set is
  the admin curation queue.

## [0.13.0] - 2026-09-04

### Fixed

- **OCI blobs are no longer terminally rejected as `Unsigned` under
  `provenance_mode: required`** (#230). cosign signs only a manifest or index
  digest, so an image's config and layer blobs never carry an attestation of
  their own — their clearance arrives from their subject. When the quarantine
  observation window was shorter than the client's push took, a blob's first
  provenance verify ran with the window already closed *and* with no inbound
  reference edge yet (clients push blobs before the manifest that names them),
  and the verdict resolved to a terminal `Rejected{Unsigned}`. That state is
  unreachable by re-evaluation, waiver, admin override and the clearance
  cascade alike, so a correctly signed image became permanently unservable as
  a function of the client's push order.

  Classification is now made from the artifact's own identity — a new
  `FormatHandler::is_provenance_constituent` (default `false`; the OCI handler
  answers `true` for blob rows and `false` for manifests and indexes) — rather
  than from `content_references` edges, which record what has been ingested so
  far and are therefore absent in exactly the window that mattered. An unsigned
  constituent is **held** and cleared only by its subject (the existing
  verify-time cascade, or the ingest-time late-joiner self-clear); no new
  release authority is introduced, and a constituent whose subject never
  arrives stays held and ages out through retention. Subject semantics are
  unchanged: a manifest or index with a closed window and no signature is still
  terminally `Unsigned`, and a forged signature on any row is still rejected
  immediately.

### Added

- **`hort_provenance_verify_total{result="held_pending_subject"}`** (#230) — a
  new `result` label value, also surfaced as the `provenance-verify` job's
  `result_summary`, counting constituents held pending their subject's
  clearance. Distinct from `held_pending_signature`, which means an artifact
  that may still be signed; this population previously resolved to a silent
  terminal rejection. See `docs/metrics-catalog.md`.

### Changed

- **Rust toolchain 1.94.1 → 1.97.1** (#227): MSRV 1.97 (`.clippy.toml`, `Cargo.toml`,
  `rust-toolchain.toml`), builder and E2E client images on `rust:1.97.1-slim`
  (digest-pinned). Runtime-baseline move only; no behaviour change.
- **Credential-hashing and digest dependency stack moved to the RustCrypto
  new generation** (argon2 0.6, password-hash 0.6, sha2/sha1/md-5 0.11,
  hmac 0.13, p256 0.14; #199). Observable behaviour is unchanged: Argon2id
  parameters and the stored credential format are identical (existing
  credentials keep verifying), CAS SHA-256 digests are byte-identical, and
  webhook signatures keep their wire form.

## [0.12.3] - 2026-09-01

### Fixed

- **cargo sparse index: `pubtime` is now emitted in cargo's strict wire
  format** (`yyyy-mm-ddThh:mm:ssZ` — 20 characters, `Z` only, no fractional
  seconds). cargo ≥ 1.93 parses the field with a strict deserializer and
  treats the **whole index line** as invalid when it fails, so the RFC 3339
  offset format (plus microsecond precision on stored timestamps) served
  since 0.12.2 made every locally ingested version unresolvable for modern
  cargo clients — resolution failed with "version X's index entry is
  invalid" across hosted, proxy, and virtual cargo repositories. (#225)

## [0.12.2] - 2026-09-01

### Added

- **Expand/contract policy for schema migrations, enforced by a structural
  guard** (#214; incident record #215). Destructive DDL — `DROP COLUMN`,
  `DROP TABLE`, a table/column `RENAME`, a column type change, `SET NOT NULL`
  on an existing column — may now ship only in a release strictly *after* the
  last release whose code referenced the identifier; expand and contract never
  share a release. A migration set has to be applicable while the previous
  release's binaries are still serving, and migration
  `020_drop_artifacts_is_deleted.sql` was not: it dropped `artifacts.is_deleted`
  in the same release (0.12.0) that removed the last code reference, so the
  still-running 0.11.0 fleet failed every artifact query the moment the
  pre-upgrade hook completed.

  The policy is now mechanical. A new DB-free, git-free, sub-second guard
  (`cargo test -p hort-app --test expand_contract_guard`, part of
  `cargo test --workspace`) scans `migrations/` for destructive DDL and
  cross-checks it against a checked-in manifest,
  `migrations/CONTRACTIONS.toml`. It fails when a contraction is undeclared or
  declared inexactly, when the workspace version is not strictly greater than
  the entry's `reference_removed_in`, or when the workspace's production
  sources still name a removed identifier. The manifest is seeded with the
  tree's existing destructive migrations, with `020` recorded as the incident
  exemplar. See [ADR
  0030](docs/adr/0030-sensitive-surface-structural-guards.md).

- **`docs/architecture/how-to/deploy/upgrade.md`** — operator upgrade how-to:
  what the expand/contract guarantee buys on a routine upgrade, how to handle
  a release carrying a `### Migration notice` (two-step upgrade, or a
  maintenance window), why self-hosting deployments that mirror their own
  images have no safety net during an API-degrading window, and why automated
  Flux remediation must be suspended for a flagged release — an automatic
  chart rollback against a forward-only contraction pins the outage instead of
  clearing it.

- **Chart pre-upgrade image pre-pull hook.** A new `prePull.enabled`
  (default true) pre-install/pre-upgrade hook pre-pulls the release's
  `hort-server` / `hort-worker` images onto every node eligible to run
  those Deployments, strictly before the migrate hook runs. Closes the
  node-cache-miss window where the migrate hook pulls the new image onto
  its own node while a different node still needs it for the real
  Deployment pod, inside the degraded upgrade window.

- **Cargo sparse-index lines now carry an optional `pubtime`** (#217),
  the version's publish timestamp in RFC 3339 UTC — omitted, never
  invented, when hort has no timestamp for a version. Hosted repositories
  serve the artifact's own `created_at`; proxy repositories serve the
  upstream-asserted publish time when hort has it, else the artifact's
  own first-seen-here `created_at`, else omit the field entirely for a
  version hort has never pulled through; virtual repositories pass the
  winning member's value through unchanged. Closes the gap where
  Renovate's crate datasource, finding no `pubtime`, fell back to an
  unimplemented per-version API route and lost the timestamp
  `minimumReleaseAge`-style rules depend on. One-way outward only: the
  served field is derived from data hort already owns and is never read
  back into any release or quarantine decision.

- **Terminal scan-job rows are garbage-collected.** Every scan — each
  periodic rescan included — left a terminal row in the jobs table
  forever, and a scanner outage grew permanent `failed` rows at roughly
  one per stranded artifact per retry-exhaustion cycle, with no ceiling
  and no cleanup. A new `scan-row-retention-sweep` (worker task + daily
  Helm CronJob, enabled by default, `horizon_seconds` operator knob with
  a 7-day default) deletes terminal `kind='scan'` rows past the horizon —
  scoped to exactly that kind, because other kinds keep their newest
  terminal row as durable state (the event-chain verifier's checkpoint).
  Candidacy semantics are untouched: the rescan queries never read
  terminal rows, and a stranded artifact selects identically whether its
  last failed row exists or was swept. Migration 023 widens the
  jobs-kind check for the new task kind (additive only). (#216)

### Changed

- **`quality:sonar` reads back its own quality-gate verdict, and clippy
  findings now reach Sonar.** `sonar.qualitygate.wait=true` makes the
  scanner wait on the server-side gate computation, and a `quality:sonar-findings`
  job (still `allow_failure: true`) prints the gate's failing conditions, open
  issues, and unreviewed security hotspots to the log so a red gate is never
  silent. `test:lint` now emits `clippy-report.json`, which
  `sonar-project.properties` imports via `sonar.rust.clippyReport.reportPaths`.
  The scanner image is pinned by digest through the internal mirror instead of
  tracking `:latest`.
- **`quality:sonar` is now blocking.** The gate baseline is established and
  clean on the integration trunk, so `allow_failure` is removed: a red gate
  now fails the pipeline, and a dead/expired Sonar token fails it too (with
  `quality:sonar-findings` explaining it as an auth failure) instead of
  passing silently.
- **`RELEASING.md`'s promotion checklist gains a Migration-notice step.** A
  release whose migration set contains a contraction now carries a
  `### Migration notice` changelog entry naming the dropped or narrowed
  object, the minimum binary version that tolerates the change, and the
  operator action, so a maintenance window can be planned rather than
  discovered.

### Fixed

- **Chart CronJob schedules are now anchored to UTC by default instead of
  controller-local time.** None of the chart's 18 CronJob templates set
  `spec.timeZone`, so Kubernetes interpreted every `schedule:` in the
  kube-controller-manager's local time zone — a template comment promising
  "daily at 03:00 UTC" could fire at a different wall-clock hour depending on
  the cluster. Every chart CronJob now renders `spec.timeZone` from the new
  shared value `scheduledTasks.timeZone` (default `"Etc/UTC"`); operators
  relying on the old local-time behavior can set `scheduledTasks.timeZone` to
  their controller's zone.

- **The wheel-metadata and OCI membership-edge backfills no longer
  starve on permanent skips.** Both admin-task backfills walked
  candidates `ORDER BY id LIMIT batch_size` with no cursor, and a
  skipped item (corrupt wheel ZIP, no METADATA member, oversized
  METADATA; an OCI manifest whose bytes don't parse or carry no
  config-role reference) wrote nothing — so it never left candidacy nor
  its position at the batch head. A backlog of ≥ `batch_size`
  permanently-unprocessable rows with low ids meant the backfill never
  progressed past them, reporting `Completed` every invocation while a
  valid item behind them was never reached — the same starvation shape
  as the quarantine-release sweep fixed for `#208`, here without a
  release-authority stake. Each run now walks its full candidate set via
  an in-run keyset cursor (`WHERE id > $after ORDER BY id LIMIT
  $batch_size`, paged, cursor advanced after every page regardless of
  outcome), and a **structural** skip (one re-running cannot change,
  since CAS content is immutable) additionally writes a durable
  `content_references` marker (`wheel_metadata_skipped` /
  `oci_membership_skipped`) that permanently excludes the row from
  candidacy — a **transient** skip (CAS/DB error) writes no marker and
  is retried on the next invocation. New task param
  `ignore_skip_markers` (default `false`) re-surfaces marked rows, e.g.
  after a parser fix. Run-summary skip counters split into
  `skipped_structural` / `skipped_transient` for both tasks (replacing
  `skipped_no_metadata`/`errors` and
  `skipped_cas_missing`/`skipped_unparseable`/`errors` respectively). No
  migration — the marker rows use the existing `content_references`
  table. (#211)

- **The scheduled prefetch tick now rotates across the whole repo × package
  space instead of re-reading page 1 forever.** The walk read the first
  1000 prefetch-enabled repositories and the first 1000 package names per
  repository every tick, with no cross-tick cursor — deployments beyond
  either ceiling silently never refreshed the remainder (the doc comment's
  claimed multi-tick walk had no mechanism behind it). The tick now
  persists a keyset cursor (last fully-processed repository/package) in its
  completion summary and resumes strictly after it each tick, wrapping to
  the start after a full traversal, so a traversal of W plannable prefetches
  completes within ⌈W / 5000⌉ ticks and the per-tick caps are page sizes,
  not visibility ceilings. Budget semantics are unchanged: deduplicated
  enqueues still consume no budget. The summary's new `cursor` field makes
  the walk's progress operator-visible. (#212)

- **Concurrent OCI manifest/tag pushes no longer 500 on group/ref append
  races; Maven group links no longer silently lost on concurrent
  same-GAV uploads.** `ArtifactGroupUseCase::add_member` and
  `RefUseCase::set` now adopt the bounded read-decide-append contract
  (ADR 0060): a losing append conflict re-reads the refreshed state,
  succeeds idempotently if the caller's intent is already satisfied, and
  otherwise rebuilds and re-appends — bounded, with a busy signal on
  exhaustion instead of an unbounded loop. The OCI `group_attach_*` /
  `ref_set` sites map that exhaustion to `503` + `Retry-After` instead of
  `500`. (#221)

## [0.12.1] - 2026-08-29

### Fixed

- **The quarantine-release sweep no longer starves.** Candidacy was
  ordered oldest-first with a hard per-tick batch cap, and a candidate
  the sweep skips — no scan authority, or a provenance clearance still
  pending, the canonical case being a config/layer blob whose clearance
  can only ever arrive through its parent manifest's cascade — stays
  `quarantined` and therefore stays at the head of the next tick's
  selection. Once a whole batch of the oldest candidates was permanently
  unreleasable, **no artifact anywhere in the deployment was ever
  released again**, with nothing in the logs that looked like a failure.
  Candidacy now rotates: a new nullable
  `artifacts.release_attempt_at` column records when the sweep last
  *attempted* a row (scheduling metadata only — it records that a
  decision was attempted, never what it was, and is deliberately not
  event-sourced), the sweep stamps the whole batch each tick, and
  selection orders by that cursor `NULLS FIRST` before the window
  anchor. A never-attempted artifact is therefore served on the very
  next tick regardless of backlog size, and a backlog of N is fully
  re-attempted every ceil(N / 1000) ticks. Release authority is
  untouched: candidacy is still "window elapsed" and every release still
  goes through the fail-closed per-artifact check, so the cursor can
  only change *which* candidates a bounded batch re-checks first, never
  whether one may be released. Migration
  `022_artifacts_release_attempt_at.sql` adds the column and replaces
  the single-column candidacy index with the matching `(release_attempt_at
  NULLS FIRST, quarantine_window_start)` partial index. (#208)

### Changed

- **The sweep's per-tick accounting names the gate that is actually
  holding each candidate, and a saturated sweep is alertable.** The
  `quarantine-release-sweep` task's `result_summary` key
  `skipped_no_authority` — a fabricated `candidates - released` delta —
  is replaced by two true per-cause counts reported by the use case
  itself, `skipped_no_scan_authority` and `skipped_provenance_pending`
  (also the log line's fields). The old delta conflated a scan-authority
  hold, which drains once scanners catch up, with a provenance hold,
  which may never self-clear, and additionally counted candidates that
  are merely no longer releasable as though they were held. A tick that
  fills the batch and releases nothing now emits a `warn!`
  ("sweep saturated, nothing releasable this tick") carrying both
  counts, in place of the routine `info!` — the stall signature is an
  operator alert rather than a line that reads like a normal policy
  outcome. (#208)
- **The sweep's provenance-pending count now splits out structural
  parent-gated holds.** `skipped_provenance_pending` used to conflate
  two operator-distinct situations: an artifact whose own scan or
  signature is still outstanding (actionable — resolves per artifact or
  with time), and a config/layer blob constituent whose only clearance
  path is its parent manifest's cascade (structural — moves only when
  the root gets signed, and a never-signed root's blobs hold
  indefinitely by design). The `quarantine-release-sweep` task's
  `result_summary` gains a third count, `held_parent_gated`, carrying
  the parent-gated share of what used to be reported under
  `skipped_provenance_pending`; the log line's tick-complete and
  stall-warn fields gain the same field. A stall made of the
  structural kind is not the same event as one made of the actionable
  kind, and only the split makes that warning readable rather than
  alarming. (#209)

## [0.12.0] - 2026-08-27

### Added

- **npm `dist-tags` are passed through, intersected with the served
  set.** hort served exactly one tag — `latest`, *inferred* as the
  semver-max of the served set — and discarded every other tag the
  authoritative source published. Consequences: a maintainer who pinned
  `latest` at an older release had that choice silently overridden, and
  `npm install <pkg>@next` / `@beta` / `@rc` could not resolve at all
  through hort. The whole tag map is now served, from the source that
  actually authors it: upstream's map for a proxy repository (widened
  into the cached projection, CRUD like the rest of it — hort is not its
  author), and the maintainer's own for a hosted one, held as
  `mutable_refs` rows and event-sourced through `RefMoved` /
  `RefRetired`. Hosted tags are written two ways: the `dist-tags` object
  in the `npm publish` envelope (captured after a successful ingest, so a
  tag can never point at a version that failed to land), and the npm
  CLI's own routes, `PUT` / `DELETE
  /npm/{repo_key}/-/package/{pkg}/dist-tags/{tag}` — `npm dist-tag add`
  and `npm dist-tag rm`, gated on the same Write permission as publish
  and rejected on proxy and virtual repositories, which have no
  authorable tag store. A virtual repository merges its members' maps in
  priority order under the existing dependency-confusion rules: the first
  surviving member to define a tag name owns it, and a proxy member
  contributes neither versions nor tags once a non-proxy member owns the
  name, so a public `next` can never shadow an internal package's tags.
  The gate is the intersection: **a tag whose target version is not
  served is dropped, never rewritten**, so a tag can no longer be a
  pointer to something hort would refuse to serve, and the per-version
  route resolves any surviving tag (`GET /npm/{repo}/{pkg}/next`) with an
  unknown tag returning the same anti-enumeration 404 as an unknown
  version. `latest` is verbatim when it survives; the previous derivation
  remains only as its fallback, never as an override. Under a null gate
  the intersection degrades to identity — hort's `dist-tags` is
  upstream's, byte for byte. No migration: the refs table, entity,
  events, and adapter already existed. Pre-widening cached projections
  decode to an empty map and heal on re-projection, so no cold-cache
  event on deploy. (#202)

### Changed

- **Artifact deletion is now an event-sourced soft delete.** Deleting an
  artifact — today reachable through the OCI manifest `DELETE` by digest —
  used to be a bare `DELETE FROM artifacts` with no domain event: the one
  terminal artifact-lifecycle transition that recorded nothing. It now
  emits a new `ArtifactDeleted { artifact_id, repository_id, path,
  content_hash }` event on the artifact's own stream
  (`StreamCategory::Artifact` — no new stream category), attributed to the
  authenticated caller, appended atomically with the state change so the
  projection can never be marked deleted without the event that records
  it. The `artifacts` row is **retained** with a new nullable `deleted_at`
  column instead of being removed, so an auditor can still answer "what
  content did this path hold, and who removed it?". Every live read
  filters `deleted_at IS NULL`; the content-age anchor
  (`first_seen_at = MIN(created_at)`) deliberately still counts deleted
  rows, because deletion cannot un-observe when the content was first
  seen and excluding them could only shorten an observation window. The
  table-wide `UNIQUE (repository_id, path)` constraint becomes a partial
  unique index predicated on `deleted_at IS NULL`, so a deleted row no
  longer reserves its path: a fresh ingest there succeeds and mints a new
  artifact (new id, new row, new stream). Deleting an absent or
  already-deleted artifact stays a no-op (`NotFound`) and appends no
  second terminal event. The CAS blob is untouched — blob lifetime
  remains refcount-gated GC, since another artifact may reference the same
  bytes. Migration `021_artifacts_soft_delete.sql`. (#145)

### Fixed

- **npm packuments now carry per-version install metadata.** Every
  `versions[v]` entry hort served was exactly `{name, version, dist}`:
  the proxy projector discarded the rest of the upstream per-version
  object, and although a hosted publish stored the full block nothing
  ever read it back. A fresh, non-lockfile install through hort
  (`npm install <pkg>` / `pnpm add <pkg>`) therefore saw every version as
  dependency-free and silently materialised a near-empty tree, while
  `engines`/`os`/`cpu` filtering, `deprecated` warnings and
  install-script detection were inert. Lockfile installs were unaffected
  (they carry their own resolved graph), which is why this went
  unnoticed. Both the packument and the abbreviated per-version route now
  emit the npm registry API's abbreviated-metadata (install-v1) field set
  — `dependencies`, `optionalDependencies`, `peerDependencies`,
  `peerDependenciesMeta`, `bundledDependencies`, `bin`, `directories`,
  `engines`, `os`, `cpu`, `libc`, `deprecated`, `hasInstallScript`,
  `funding` — passed through **verbatim** from the authoritative source
  (the upstream packument for proxy repositories, the stored publish
  block for hosted ones, following the CAS reference when the block
  spilled past the 256 KB inline threshold). A field absent at the source
  stays absent: nothing is synthesised and nothing is emitted as `null`.
  The set is a fixed whitelist, not a step toward full packument
  equality — `description`, `scripts`, `devDependencies`, `time` and the
  rest remain dropped. Pre-existing upstream-projection cache entries
  decode unchanged and simply carry no manifest fields until their next
  refresh. (#204)

### Added

- **npm abbreviated per-version / dist-tag route** —
  `GET /npm/{repo_key}/{name}/{version-or-tag}` (and the `@scope` variant)
  now serves the npm registry convention's per-version manifest:
  `{name, version, dist:{tarball, shasum[, integrity]}}` for an exact
  served version, or for the literal tag `latest` (resolved by the same
  prerelease-excluding derivation the packument uses — one shared
  definition). Previously the unscoped shape collided with the
  scoped-packument route and returned a misleading
  `"scoped npm name must start with '@'"` 400, which broke `corepack`
  package-manager activation against a hort registry
  (`COREPACK_NPM_REGISTRY`): corepack always issues
  `GET /<pkg>/<version-or-tag>`, so every cold `COREPACK_HOME` failed.
  Resolution runs against the same filtered served set as the packument,
  so a quarantined or otherwise non-servable version 404s
  indistinguishably from a nonexistent one; tarball routes are unaffected
  (their literal `-` segment keeps matcher precedence). Tags other than
  `latest` still resolve nowhere — upstream tag pass-through is tracked
  separately (#202). (#203)

- **`GET /api/v1/repositories/{repo_key}/prefetch/jobs/{job_id}`** — a
  read-only, id-addressed lookup of a self-service prefetch job's outcome
  (`status`, `attempts`, `last_error`, `result_summary`, `kind`,
  `created_at`, `completed_at`). Authz is identical to the
  `POST .../prefetch` that minted the id (`CliSession` or `ServiceAccount`
  token, `Permission::Read ∧ Permission::Prefetch` on the repository); a
  job that exists but belongs to a different repository, or is not a
  `prefetch` / `prefetch-dependencies` job, 404s indistinguishably from an
  unknown id — no cross-repo enumeration by id-probing. No list/filter/retry
  surface. (#158)

### Changed

- **Event-chain verification is now default-on, and a missing checkpoint
  anchor is no longer a daily failure where no anchor is expected.**
  `scheduledTasks.verifyEventChain.enabled` now defaults to `true`, so an
  **existing install gains this CronJob on upgrade** (it still sits under
  the `scheduledTasks.adminTasksEnabled` umbrella; set `enabled: false` to
  opt out). Tamper detection an operator has to opt into is tamper
  detection most deployments never get. Default-on is safe because the
  missing-anchor semantic is split at its source: whether an anchor is
  expected is derived from one shared predicate — S3 storage **and** a
  provisioned anchor public key — that the checkpoint writer and the
  verifier both consult, so a filesystem install (which can never host an
  S3 Object-Lock WORM anchor) verifies its chain, expects no anchor, and
  exits `0`. A real chain break still exits `2` everywhere; a
  missing/stale checkpoint where an anchor **is** expected still exits
  `3`. The verify job is never given the anchor private signing key —
  verification is a public-key operation. Metric semantics:
  unanchored-verified records `hort_event_chain_verify_total{result="ok"}`
  — the `{ok, broken, missing_checkpoint}` series set is unchanged, and
  the anchored-vs-unanchored distinction rides the exit code, the log line
  and the new `anchor_expected` field of the subcommand's JSON output.
  `--fail-on-missing-checkpoint` (and the chart's
  `failOnMissingCheckpoint`, now defaulting to `null`) became tri-state:
  unset derives, an explicit `true`/`false` forces. See ADR 0057. (#165)

- **Server-side upstream-fetch metrics now name the format that actually
  fetched.** The server built a single pull-through proxy with a
  hardcoded `format_label: "oci"` and handed it to all five inbound
  format crates, so every npm / PyPI / Maven / Cargo on-miss fetch
  reported `format="oci"` on `hort_upstream_fetch_total`,
  `hort_upstream_fetch_duration_seconds` and — security-relevant —
  `hort_upstream_insecure_total`, where an operator triaging "which
  upstream is plaintext?" was pointed at the wrong format. The server
  now builds one proxy instance per served format (`oci`, `npm`, `pypi`,
  `maven`, `cargo`), all sharing a single `reqwest::Client` and hence a
  single connection pool, and each inbound crate selects its own via a
  per-format registry on `AppContext`. There is no fallback instance: an
  incomplete composition fails at boot. No new label values — the closed
  set is unchanged; what changed is that the correct member of it is
  emitted. The worker's two deliberately subsystem-labelled instances
  (`prefetch_tick`, `provenance`) are untouched. `HttpUpstreamProxyConfig`
  lost its `Default` impl so an omitted `format_label` can no longer
  inherit `"oci"` silently. (#170)

### Fixed

- **npm `dist-tags.latest` no longer resolves to a prerelease while a
  release is served.** The served packument derived `latest` as a bare
  semver-max over the served set, so any package whose next version has a
  published prerelease (for React, a permanent condition) advertised that
  prerelease — e.g. `19.3.0-canary-…` over `19.2.8` — and a bare
  `npm i <pkg>` / `pnpm add <pkg>` installed a canary, under both
  `indexMode` arms. `latest` is now the max over the **non-prerelease**
  served versions; a served set consisting only of prereleases falls back
  to the max prerelease (a prerelease-only package still gets a usable
  tag); an empty served set still emits no `dist-tags` block, and build
  metadata (`1.2.3+build.5`) does not count as a prerelease. Lockfile
  installs, explicit versions, and range specs were never affected.
  Upstream `next`/`beta`/`rc` tag pass-through remains future work
  (#202); Maven's `<release>` derivation was verified correct for
  Maven's own model (only `SNAPSHOT` is special there). (#200)

- **A scan finding whose severity a backend could not read no longer
  discards another backend's correctly-scored reading of the same
  advisory.** When a backend cannot determine a severity it emits the
  fail-closed `Critical` floor — a record byte-identical to a genuine
  unscored `Critical` (same tier, no CVSS, no informational class). The
  cross-backend merge compared collisions on severity tier alone, so that
  floor won every time, including against a scored finding for the same
  advisory: `rsa 0.9.10` / `RUSTSEC-2023-0071` sat terminally rejected for
  six weeks on a verdict no backend had actually reached, reproducibly,
  because the merge was deterministic over unchanged inputs. `Finding`
  now carries `severity_basis` (`assessed` / `unassessed`), emitted
  `unassessed` at the three fail-closed sites and nowhere else, and the
  merge prefers a finding that carries a real reading — a CVSS score, a
  recognised informational class, or an `assessed` marker — over one that
  does not, **across severity tiers**. Two real readings still compare by
  tier, so a scored `Low` never talks down a scored `Critical`. Findings
  persisted before the field existed deserialise as `assessed`, the
  fail-safe: a legacy record cannot be proven to be a fail-closed default,
  so it keeps today's behaviour rather than becoming demotable. New
  break-glass switch `HORT_FINDING_MERGE_ALLOW_INFORMED_DOWNGRADE`
  (default `true`; Helm `worker.scanner.findingMerge.allowInformedDowngrade`)
  reverts the merge to strict always-fail-closed — engaging it makes the
  release gate stricter, not looser. See
  [ADR 0059](docs/adr/0059-finding-reconciliation.md). (#177)

- **One advisory returned under two ids no longer rejects a package
  twice over.** OSV returns a RustSec advisory *and* its GitHub-reviewed
  GHSA mirror as separate records in the same response. The mirror
  frequently carries neither a severity nor an informational marker, so
  it fell back to the fail-closed `Critical` and shadowed the sibling
  that does carry the advisory's metadata — and the cross-backend merge
  could not reconcile the pair, because the two records have **different
  advisory ids**. `rand 0.7.3` and `typemap 0.3.3` were rejected this
  way, on a verdict no backend reached, with `rejected` terminal for
  serving. Both OSV adapters now collapse mutually-aliased findings for
  a package into one finding per advisory, keeping the best-informed
  member: a real CVSS beats a recognised informational class, which
  beats a severity read without a score, which beats the fail-closed
  floor. A genuinely-scored advisory therefore still blocks —
  `traitobject 0.1.1` (CVSS 9.8) stays rejected. The collapsed-away
  identifiers are unioned onto the surviving finding's aliases, so an
  operator exclusion keyed by any of them still clears the advisory.
  Artifacts already in the terminal `rejected` state are not freed
  automatically; see
  [ADR 0059](docs/adr/0059-finding-reconciliation.md) for the operator
  paths. (#174)

- **The quarantine-release sweep no longer strands artifacts in a
  repository whose scan-policy row does not resolve.** Sweep candidacy was
  the only consumer of the quarantine window without a `DefaultPolicy`
  fallback, so a repository holding quarantined artifacts but with no
  resolvable non-archived policy row was silently dropped from the release
  sweep forever — its full-window artifacts stranded permanently while the
  API deadline read "expired". Candidacy now falls back to the default 24 h
  window like every other consumer; an explicit `quarantineDuration: 0`
  policy stays permissive (never a candidate), unchanged. (#190)

## [0.11.0] - 2026-08-22

### Added

- **`ScanPolicy` gained `enforcement: reject | record`** — a per-policy
  choice of what a blocking scan verdict *does*, orthogonal to the
  knobs that decide which findings are blocking (`severityThreshold`,
  `licensePolicy`, `negligibleAction`). Under the default `reject` —
  which an omitted field parses to, so no existing policy file needs an
  edit — nothing changes. Under `record` the scan still runs, the
  per-finding rows, the findings blob and the `PolicyEvaluated(Fail)`
  verdict are still written, and the artifact is **not** rejected:
  publication proceeds with findings, leaving retrieval-time blocking to
  the consuming policy. Every API and metrics surface reports the
  violations identically in both modes; the scan-result evaluation log
  line and the `hort_policy_evaluation_total{result}` label name which
  enforcement applied (`findings_recorded` vs `reject`), so an operator
  never has to infer it. Because a `record`-mode artifact's own
  `ScanCompleted` carries findings, it releases through a new, distinct
  `ScanRecorded` release authority rather than a widened
  `ScanSucceeded` — the release is auditable as "released with recorded,
  over-threshold findings", and the authority carries the same
  provenance precondition as the other timer authorities, so `record`
  un-gates the scan axis only (an unverified artifact under
  `provenanceMode: required`, an artifact matched by an active curation
  rule, and an artifact that was never scanned at all are all still
  held). Changing the field re-judges the existing population in both
  directions and without re-running a scanner: `record` → `reject`
  re-derives every in-scope artifact's verdict from its stored findings
  and re-holds the now-non-compliant ones, `reject` → `record`
  un-rejects the scan-rejected population while preserving the
  remaining observation window. An unknown value is an apply-time
  rejection naming the field and both valid values. (#191)

- **`hort_sbom_resolution_total{format, result}`** — how each scan's SBOM
  components were derived (`resolved` / `no_lockfile` /
  `unusable_lockfile` / `payload_unavailable` / `not_applicable` /
  `hosted_only`),
  alongside the existing `hort_sbom_extraction_total`, which gains a
  `payload_unavailable` result. `resolved / (resolved + no_lockfile +
  unusable_lockfile)` is the share of scans that examined dependencies at
  all — a registry scanning subjects only was previously indistinguishable
  from one scanning everything. **`hort_sbom_components_skipped_total{format}`**
  counts dependencies a resolved closure traversed but could not emit for
  having no registry coordinates (path- and git-sourced entries). (#191)

- **OCI membership-edge backfill.** The `oci-membership-edge-backfill`
  admin task repairs OCI image-manifest rows ingested before the
  pull-through path registered their `content_references` config/layer
  edges, restoring GC keepalive for blobs referenced only by such a row.
  One-shot, manually invoked, idempotent; reports rows scanned/repaired,
  edges written, and skips by reason. (#162)

- **Curator-invokable per-artifact re-evaluation.**
  `POST /api/v1/admin/curation/quarantine/:artifact_id/reevaluate` and
  `hort-cli curation reevaluate <artifact-id>` let a curator recompute a
  `Rejected` artifact's verdict from its stored findings under the
  currently active policy — no policy mutation, no forced outcome. (#152)

- **Maven artifacts can be prefetch-warmed.** The per-format prefetch
  dispatch implemented leaf pulls for PyPI, Cargo and npm and
  short-circuited everything else as "no compose-style download URL".
  For Maven that rationale was inverted — its layout
  (`{group-path}/{artifact}/{version}/{filename}`) is the most
  composable download URL in the system — so the only way to start a
  Maven quarantine clock was a build failing on first contact. Maven
  GAVs now warm through the same verified two-leg pull as the other
  leaf formats. (#153)

- **Chart: bootstrap service-account identities are a values-driven
  list.** The `svc-token-bootstrap` Job was hardwired to one identity
  (`cronjob-tasks`, `admin_task_invoke`) writing one Secret, so any
  further bootstrap identity needed a manual in-pod mint plus a
  hand-created Secret — unreproducible on rebuild, and dependent on a
  Secret name that RBAC `resourceNames` rules bind to. The Job now
  iterates `scheduledTasks.svcTokens`, minting every listed permission
  per identity (effective authority is cap ∩ grants, so a
  one-permission mint silently strands sibling grants) and writing each
  to its declared `secretName`. Per-identity idempotence keeps today's
  semantics, and an empty `secretName` resolves to the existing default
  — existing installs need no values change. (#155)

### Changed

- **Scans of hosted cargo crates now compute their verdict from the
  versions the crate was actually built against.** A published `.crate`
  embeds its own `Cargo.lock`; scan orchestration streams the stored
  artifact out of CAS and the cargo handler walks that lockfile's
  closure, so every SBOM component carries an exact resolved version
  instead of the declared range's floor (`serde = "1"` was scanned as
  version `1`, matching advisories that the built `serde 1.0.x` never
  had). A crate whose payload carries **no** lockfile now yields a
  subject-only SBOM — the crate itself is still scanned, but the
  range-floor dependency list is no longer produced at all, because it
  cannot feed an honest verdict. A lockfile that is present but unusable
  is reported distinctly from one that is absent. Extraction happens at
  scan time from the payload, which makes it **retroactive**: a rescan of
  an already-published artifact produces resolved components with no
  backfill and no ingest-path change. Dev-only dependency subtrees are
  excluded using the `kind` information in the stored index metadata —
  consumers never compile them. Formats that do not derive their SBOM
  from the payload (npm, PyPI, every opaque format) are unchanged and do
  not pay for a CAS read. **Proxied, virtual and staging repositories are
  unchanged too**: only a hosted publish's lockfile is the authenticated
  publisher's own build witness, whereas a proxied library's is the
  upstream author's dev-time resolve that consumers re-resolve and never
  run — findings against it would carry gate power over a crate every
  consumer would resolve safely. Those scans keep the metadata-only SBOM
  they had before, and cost no CAS read. (#191)

- **A principal with write authority on a cargo repository now resolves
  held versions in that repository's sparse index.** `cargo publish`
  resolves each crate's intra-workspace dependencies through the index
  even under `--no-verify`, so publishing a workspace into a hosted repo
  with a quarantine window failed at the second crate — mid-chain, with
  the earlier crates already uploaded and only yankable. This extends the
  existing OCI push-then-sign hold exemption (ADR 0039 §10) to the cargo
  index and records the generalised rule in **ADR 0055**: *a principal
  that may write to a repository may resolve held metadata there; held
  bytes never leave quarantine, for anyone.* Scope: `Quarantined` only
  (`Rejected` / `ScanIndeterminate` stay hidden from every caller,
  publisher included), metadata only (a held `.crate` is still `503` to
  its own publisher), keyed on **granted** write authority rather than
  the presented token's capability, and not applied to virtual
  (aggregating) repositories. Nothing is released earlier and the
  release predicate is unchanged. (#179)

- **The cargo sparse-index route emits `Cache-Control: private,
  no-store` and `Vary: Authorization`.** The served set now varies by
  principal, so a shared cache or reverse proxy must not store one
  caller's response and replay it to another. Unconditional — absent
  directives permit heuristic caching, so conditioning the headers on the
  hold-read having engaged would leave the ordinary responses cacheable
  under the same URL key. (#179)

- **Intra-workspace dependencies name the `hort-crates` registry.**
  Without the key they are crates.io dependencies, which the release
  job's `[source.crates-io] replace-with` sends to the read-only
  aggregation index — a repository the release identity cannot publish
  to, where the hold-read above correctly does not engage.
  `.cargo/config.toml` declares the matching `[registries.hort-crates]`
  index (cargo refuses to parse a manifest naming a registry it has no
  index for), and the `publishable_manifests` guard asserts both halves
  plus their agreement with each member's `publish` allow-list. (#179)

- **BREAKING (operators): the server and worker Deployment selectors now
  carry an `app.kubernetes.io/component` discriminator.** Previously both
  Deployments' `spec.selector.matchLabels` matched each other's pods, so
  the `hort-server` Service could route to worker pods and a PodDisruption
  Budget could count the wrong workload. `spec.selector` is immutable
  after create, so **`helm upgrade` fails against an existing release**
  with a `spec.selector is immutable` error. This is a one-time step per
  install; a fresh install needs no action. The chart README documents
  three migration paths — delete-then-upgrade, `--cascade=orphan`
  re-adoption for zero-downtime-sensitive installs, and a suspend/resume
  sequence for Flux-managed installs. (#159)

- **The quarantine window is now anchored on the earliest defensible
  evidence of the content's age**, not on whichever code path happened
  to mint the repository row. The anchor is the minimum over the ingest
  instant, hort's own earliest observation of that exact content in any
  of its repositories (derived live, no new schema), a trusted upstream
  publish time from *this* repository's own mapping, and the
  referenced-tree-descendant carve-out. Both minting paths share one
  derivation, so a pull-through coalesce no longer yields different
  windows depending on which caller won the dedup race, and content hort
  has already held for a while is no longer re-held for a full window on
  registration into a second repository. An upstream claim observed
  through another repository's mapping never shortens this repository's
  window. Release authority is unchanged — an artifact still needs its
  own `ScanSucceeded` / `ScanWaived` (ADR 0054, ADR 0007). (#163)

- **The zero-window quarantine carve-out now applies on the registration
  path as well as on ingest.** A referenced-tree descendant registered by
  content hash previously got a full quarantine window even though its
  parent's carve-out already applied to the same content, so the two
  minting paths disagreed about the same artifact. Both paths now share
  the carve-out decision. (#161)

### Fixed

- **Hosted cargo index entries now carry the crate's real dependencies
  and features.** Every hosted entry was synthesized with `deps: []` and
  `features: {}` because the publish handler kept only `name`/`vers` from
  cargo's publish body and discarded the rest. Cargo validates a feature
  edge against the *index entry*, not the dependency's own manifest, so
  publishing a workspace where one crate names a sibling's feature failed
  with "package `hort-http-core` depends on `hort-app` with feature
  `test-support` but `hort-app` does not have that feature" — which is
  what broke `v0.11.0-beta.8` after five of six crates had uploaded. More
  broadly, an entry claiming a crate has no dependencies hands any
  consumer an unbuildable graph. The publish handler now parses the whole
  metadata object and persists it in sparse-index shape (the publish
  API's `version_req` becomes the index's `req`, a renamed dependency's
  aliased name and original package name swap fields, and features using
  the namespaced `dep:` or weak `pkg?/feat` syntax are split into
  `features2` with `v: 2`), and the hosted index source serves it. The
  served `cksum` remains the stored CAS digest — a publisher-supplied
  checksum is neither trusted nor kept. A publish body whose metadata
  cannot be parsed is now rejected rather than ingested as an entry that
  silently claims no dependencies. Versions published before this change
  have nothing stored and keep serving exactly as they did; republishing
  is what fills them in. A cargo publish now also produces an SBOM with
  the crate's declared dependencies as components. (#188)

- **A crates publish that fails partway can now be re-run.** An upload is
  irreversible — a published version can be yanked, never replaced — so a
  release that broke on the third crate left the first two in the registry
  and cargo refused to republish them, killing the re-run at crate one.
  Every crate that never uploaded was then unshippable at that version and
  the whole tag had to be abandoned, which is what happened to
  `v0.11.0-beta.7`. The release job now checks each crate against the
  registry index *before* its attempt and skips the ones already there,
  logging each skip by name and version. The check is an index lookup, never
  an interpretation of cargo's exit status: after cargo has run, "refused to
  republish" and "the upload failed" are the same non-zero, so a loop that
  continued past it would ship a release with crates silently missing. Any
  genuine publish failure still aborts the release. (#186)

- **CVSS v3.x base scores are now computed from OSV severity vectors.**
  OSV frequently delivers severity as a bare vector with no
  pre-computed number — RustSec advisories almost always do. Severity
  extraction tried numeric `groups[].max_severity`, then a
  trailing-`/<float>` heuristic, then a text label; a pure vector
  survived none of them, so the advisory landed unscored and the SUP-4
  fail-closed rule recorded it as `Critical`. Fully-scored `Medium`
  advisories therefore tripped `severityThreshold: high` policies —
  concretely, `rsa 0.9.10` sat terminally `rejected` on `crates-proxy`
  and structurally blocked the vetted crates publish. Vectors are now
  parsed and scored per the CVSS specification, which is authoritative
  over the previous heuristics. Genuinely unscored advisories still
  fail closed to `Critical`. (#151)

- **CVSS-vector severity scoring is no longer inert on advisory
  enrichment.** The pre-scan enrichment queried OSV `/v1/querybatch`,
  which returns only each advisory's `id` and `modified` — no `severity`
  array, no `database_specific`. Every enrichment finding therefore fell
  through to the fail-closed `Critical` with a NULL CVSS score, which
  both made `severityThreshold` non-discriminating on affected
  repositories and let the manufactured `Critical` outrank the
  osv-scanner backend's correctly-scored finding in the dedup merge (the
  Marvin advisory RUSTSEC-2023-0071 scores 5.9 → `Medium`, but was
  recorded as `Critical`/unscored). Each distinct advisory id is now
  hydrated from `GET /v1/vulns/{id}` before severity is derived, cached
  on `(id, modified)` in the evictable `advisory:osv:vuln:` keyspace, one
  request per distinct id per scan. Hydration is fail-soft: a failure
  degrades that one advisory to the pre-existing unscored `Critical` and
  ticks the new `hort_advisory_hydration_total{result="failed"}` counter
  rather than failing the scan. New knob
  `HORT_ADVISORY_OSV_VULNS_URL` (default `https://api.osv.dev/v1/vulns`,
  Helm `worker.advisory.osvVulnsUrl`) — operators running an internal OSV
  mirror must point it there alongside `HORT_ADVISORY_OSV_API_URL`. The
  SUP-4 fail-closed default for genuinely unscored advisories is
  unchanged. (#172)

- **The worker's CAS volume is no longer mounted read-only on
  Kubernetes.** The chart mounted the shared CAS with `readOnly: true`
  on the worker Deployment, enforcing a consume-only contract that had
  already stopped being true: scan outcomes persist per-finding blobs as
  hash-referenced CAS objects, and worker-side prefetch ingest writes
  the blob it verified. Every worker-driven CAS write failed with
  `Read-only file system (os error 30)`. Compose had already dropped
  `:ro` for the same reason; the chart never followed. Operators on the
  filesystem backend need no action beyond the upgrade — the mount is
  now writable. (#157)

- **A just-ingested artifact is no longer re-pulled upstream on a
  prefetch re-POST.** The held-check treated a row with no quarantine
  lifecycle (`QuarantineStatus::None`) as "known upstream but not
  ingested" and re-enqueued it. That premise was structurally false:
  the query reads only `artifacts` rows, and every such row is ingested
  content — "known upstream, not ingested" manifests as the row being
  absent. `None` actually means ingested with no quarantine lifecycle,
  which is stamped by design for pure Sigstore-bundle referrers and for
  ingests matching no scan policy. Such rows are now classified held.
  Ingested-or-not and quarantine status are two dimensions and are no
  longer conflated. (#160)

- **Self-service prefetch against a virtual repository can see held
  state.** The held-check pre-flighted each item against the id of the
  repository named in the URL. A virtual repository owns no artifact
  rows — those are keyed by the member repository — so every warm
  reported `already_held: 0` and re-enqueued the full set, however much
  of it was already served. The check now walks the virtual's members in
  the ADR 0031 priority order. (#146)

- **`issue-svc-token --require-authority` is now scope-aware.** The
  preflight checked every declared permission against global-scope
  grants only, while runtime authorization checks the actual repository
  scope. A repository-scoped grant therefore satisfied runtime but
  failed the preflight, and the error text told the operator to create
  *global* grants — steering toward privilege widening exactly where
  narrow scoping was the point, and making repository-scoped bootstrap
  identities impossible without over-granting. The new optional
  `--repository <name>` checks each permission against that exact
  scope; omitting it keeps today's global check. (#156)

## [0.10.0] - 2026-08-09

### Security

- **Release-gate bypasses closed (audit package).** Three high-severity paths
  could serve or release content that had not passed the gate:
  `register_by_hash` (cross-repo blob mount and pull-dedup followers) skipped
  the scan gate entirely; a release-gate verdict commit could resurrect and
  release an already-rejected artifact from a stale snapshot; and the Events
  API skipped its admin-category check under bearer-only auth, exposing audit
  streams to any token. (#107, #108, #109)
- **Federated-identity and policy-resolution hardening.** A `ServiceAccount`
  whose `federatedIdentities` claims carried only a discriminator could be
  assumed by any subject from a shared issuer; duplicate-scope `ScanPolicy`
  envelopes resolved nondeterministically and could bypass the ADR 0016
  cross-opt-in linter. Both are now rejected at apply time. (#111, #112)
- **PyPI proxy input validation.** Serve paths no longer forward unvalidated
  request paths upstream, closing a path-traversal request-forgery against a
  credentialed upstream and an index-amplification vector. (#110)
- **Unknown-`kid` JWTs no longer force an unthrottled JWKS refetch**, which
  a caller could use to amplify load against the IdP and hold the refresh
  lock. (#114)
- **`/metrics` is now admin-listener-only and gated by a dedicated
  `read_metrics` grant, with no anonymous-scrape opt-out.** The main
  public listener no longer serves `/metrics` under any configuration
  (previously reachable there when `HORT_METRICS_BIND` was unset); the
  admin listener's `/metrics` route now requires
  `Permission::ReadMetrics` rather than bare authentication. (#113)
- **Rejected input is no longer echoed back** in OCI, npm and PyPI error
  messages. (#123)
- **Low-severity audit cleanup bundle** across TLS, secret handling,
  injection surfaces, OIDC and supply-chain documentation. (#117)

### Changed

- **Dependencies moved forward in one coordinated wave**, including
  `axum` 0.8, `sqlx` 0.9, `reqwest` 0.13, `jsonwebtoken` 11, `kube` 4 with
  `k8s-openapi` 0.28, the RustCrypto new generation (`rand` 0.10,
  `ed25519-dalek` 3) and a broad lockfile refresh. Auth- and adapter-facing
  majors were gated on validation- and error-classification parity before
  landing. (#95–#104, #128)
- **Dependency waves now ship as a minor release.** The policy and its
  rationale are recorded in `RELEASING.md`. (#121)
- **Pull-through proxy quarantine windows raised to three days** on the
  reference deployment, widening the supply-chain observation window.
  (#126)

### Fixed

- **Quarantine no longer strands or wrongly rejects artifacts under
  `provenance_mode: Required`.** Seed-imported artifacts stayed unscanned
  forever; zero-window OCI descendants were terminally rejected; a
  never-signed artifact could escape terminal rejection because its verify
  job starved; and a constituent ingested *after* its subject was verified
  (a later platform of a multi-arch image, for example) received no
  clearance at all and held indefinitely — it now clears itself against the
  signed subject at ingest. (#115, #131, #132, #135)
- **Upstream-registry parse failures are no longer reflected verbatim** to
  PyPI simple-index clients. (#124)

### Removed

- **`HORT_METRICS_REQUIRE_AUTH` / Helm `metrics.requireAuth`.** The
  anonymous-scrape escape hatch is retired end-to-end (config, chart,
  docs) — a caller must always present a bearer carrying the
  `read_metrics` grant. Setting the removed env var is silently
  ignored; a values file setting `metrics.requireAuth` is rejected by
  chart schema validation. (#113)
- **Inert `JwtAlg::Es512`.** The variant was accepted at apply time but
  could never match at runtime; it is gone rather than silently
  misleading. (#122)

## [0.9.15] - 2026-08-01

### Changed

- **`async-nats` 0.48 → 0.50.** Oversized event payloads now surface the
  new `MaxPayloadExceeded` error explicitly instead of a generic publish
  failure. (#89)

### Fixed

- **Freshly-pushed OCI artifacts are no longer terminally rejected by the
  provenance gate.** A race between the ingest transition and the
  provenance-verify worker let the verifier observe an artifact before its
  quarantine-window anchor was written; under `provenance_mode: Required`
  this terminally rejected a uniform ~25–31 % of first-party signed pushes
  as `Unsigned` within milliseconds of the push — manifest 404 by digest,
  dangling tags, failed `cosign sign` — with no API path to release them.
  Ingest now commits `ArtifactIngested` + `ArtifactQuarantined` in one
  transition (no enqueued job can observe an anchor-less artifact), the
  verifier requeues instead of rejecting when a young artifact still shows
  no anchor, and scan/provenance verdict commits are column-scoped so they
  can no longer overwrite a concurrent transition's quarantine columns
  with a stale snapshot. (#90)
- **`scan_indeterminate` artifacts serve an honest 503 on the OCI
  surface.** Previously HEAD returned 200 (to every caller) while GET
  failed with a 500 — a fail-closed policy hold miscategorized as a server
  fault, and a HEAD/GET parity break. Both OCI read gates now match
  exhaustively per artifact state; the 503 carries no `Retry-After` (the
  hold has no self-resolving deadline) and no write-authorized hold-read
  exemption. (#92)
- **Proxy 503 `Retry-After` reflects the real quarantine deadline** instead
  of clamping to ~1 second — the observation-window deadline is resolved
  against the active scan policy's configured duration. (#76)
- **CI token minting no longer fails with 503 "SA-stream append retry
  budget exhausted"** under concurrent service-account mints. (#87)
- **Versioned event-store appends on streams past 201 events no longer
  fail permanently** — expected-version derivation no longer reads a
  capped stream prefix; every unbounded-stream caller was audited and
  fixed. (#88)
- **Large image pushes complete** — chunked OCI blob uploads no longer die
  at the ~60 s gateway timeout. (#86)
- **hort.rs `/dl/` version-archive directories no longer return 403** for
  the archive page's download links. (#85)

### Security

- `event-listener` 5.4.1 → 5.4.2 (RUSTSEC-2026-0221). (#90, #92)

## [0.9.14] - 2026-07-27

### Added

- **Self-hosted project websites.** [project-hort.de](https://project-hort.de)
  (landing page + operator documentation) and [hort.rs](https://hort.rs)
  (hort-cli page + user documentation) now build from this repo
  (`scripts/build-site.sh`) and deploy via the `website` ansible role
  (`deploy/ansible/site-website.yml`) — self-contained static sites with no
  runtime dependency on hort-server. hort.rs additionally serves the
  permanent, append-only `/dl/` version archive of hort-cli release
  binaries; every archived asset is verified (SHA-256 + cosign keyless
  signature, the installer's own parameters) before it is placed, and a
  populated tag directory is never re-fetched or overwritten. (#77, #78)

### Changed

- **CI federation is discriminated by OIDC audience, not a GitHub
  `environment:`.** The `gha-ci` / `gha-release` service accounts now match
  on a dedicated `aud` claim (`hort-server-ci` / `hort-server-release`)
  requested per workflow; the CI jobs drop the non-gating `environment: ci`
  marker that minted a misleading GitHub deployment record on every routine
  run. `environment: release` stays on the release jobs, where the
  deployment records are meaningful. (#82)

### Fixed

- **The crates-publish release job can converge.** The vetted cargo proxy
  was warmed only by ad-hoc traffic, so `cargo publish` discovered hort's
  exact pinned dependency versions missing one 24-h quarantine window at a
  time. A `prefetch-warm` workflow now warms the proxy with the exact
  `Cargo.lock` on develop pushes and nightly (all misses quarantine in
  parallel, one window total), and the self-service prefetch endpoint
  accepts the spec-designed read+prefetch ServiceAccount caller instead of
  rejecting every CI run with a 403. (#80)

### Security

- **`lru` upgraded 0.12.5 → 0.18.1, removing RUSTSEC-2026-0002 outright**
  instead of accepting the advisory via build-side ignores or a registry
  Exclusion. The advisory-sync guard now treats registry-level `Exclusion`s
  as a hard-gated nuclear option (they waive a finding for *every* registry
  consumer, not just hort's own build) — any Exclusion without an explicit
  justification marker fails the gate. (#80)

## [0.9.13] - 2026-07-23

### Added

- **GitOps schema `project-hort.de/v1`.** The configuration schema is promoted
  to a stable `v1` ahead of the 1.0 release; every shipped example, fixture,
  and doc snippet now declares `apiVersion: project-hort.de/v1`. Existing
  `project-hort.de/v1beta1` trees continue to parse and apply identically —
  the bump is opt-in per file, with no forced operator migration. (#67)

### Changed

- **The auth-scope rate limiter now counts authentication *failures* only.**
  Previously every authenticated write drew down the anti-credential-stuffing
  bucket (`HORT_RATELIMIT_AUTH_PER_MIN`, default 60/min), so a bulk multi-arch
  `cosign copy` push would 429 regardless of the write limit — and no fixed
  ceiling could fit both workloads. Failed or anonymous credential attempts are
  still rejected at the configured rate *before* any token validation runs;
  valid-principal writes are now governed solely by the write scope
  (`HORT_RATELIMIT_WRITE_PER_MIN`, 300/min). (#66)
- **Hosted OCI manifest-PUT failures are now diagnosable.** The seven
  post-ingest write steps of the manifest/index PUT path previously collapsed
  any error into an opaque `500 INTERNAL` logged only at `warn!`; each now
  logs at `error!` naming the failing step, the underlying error, and the
  manifest/child digests. (#73)

### Fixed

- **The PyPI pull-through proxy is functional again.** The upstream simple
  index was fetched as HTML and hard-rejected over a 2 MiB cap, making any
  large package (e.g. `rapidfuzz`, whose HTML index is 5.3 MiB) permanently
  unresolvable; the fetch is now PEP 691 JSON via a streaming parser (with
  HTML fallback for non-compliant upstreams), and a `ReleasedOnly` proxy now
  enqueues a prefetch on a cold index request so `pip` can bootstrap instead
  of hard-failing on an empty index. (#72)
- **Cold pull-through blob downloads no longer 503 during the release
  handoff.** A freshly-fetched blob was always quarantined by ingest and
  released by its own scan a few seconds later — after the blocking GET had
  already returned 503, forcing a retry per cold layer. The GET now waits
  (bounded, `HORT_OCI_PULLTHROUGH_RELEASE_WAIT_SECS`, default 10 s) for the
  blob's own scan/release when its quarantine window has already elapsed, and
  serves 200 directly; genuine time-quarantines still 503 immediately, and
  the fail-closed release predicate is untouched. (#65)
- **Large-layer pull-through fetches no longer lose their coalesce leader.**
  A transient lock-store hiccup could lapse the 90 s leader lease mid-fetch
  (the heartbeat only retried on its next 30 s tick), abandoning an in-flight
  download and re-fetching from scratch. The heartbeat now retries within the
  tick, and the lease TTL is operator-tunable
  (`HORT_PULL_DEDUP_LEADER_LOCK_TTL_SECS`). (#65)
- **The `registry.hort.rs` chart-flavor publish has a target repository.** The
  self-contained-registry work shipped the publish job but never defined the
  `hort-charts` gitops repository, so the chart push 404'd; the repo (hosted,
  world-readable, release-gated push, no quarantine on the signed first-party
  chart) is now part of the shipped gitops tree. (#71)
- **Native-deploy worker scans work under the hardened systemd unit.** The
  worker unit's `ProtectSystem=strict` left trivy no writable cache directory,
  so every scan failed and scanned repositories never released anything; the
  unit now provisions a persistent `/var/cache/hort-worker` and points
  `TRIVY_CACHE_DIR`/`XDG_CACHE_HOME` at it. (#74)
- **Native-deploy scheduled-task tokens self-heal after a database rebuild.**
  The `cronjob-tasks` service-account token was only minted when its on-disk
  file was absent, so a DB recreate left every token-gated scheduled task
  silently failing with 401; the mint now runs on every deploy and re-mints
  exactly when the token row is missing. (#75)

## [0.9.12] - 2026-07-21

### Added

- **Self-contained Helm chart + `registry.hort.rs` hosting for the full cold-start
  chain.** A single `global.imageRegistry` chart value rewrites every image
  reference (server, worker, dex) to a sovereign registry, and a second chart
  flavor published to `registry.hort.rs/hort-charts/hort-server` ships that preset
  packaged. An operator can now run hort as the sole in-cluster registry and pull
  the entire cold-start chain — `hort-server`, `hort-worker`, `dex`, `postgres`,
  and the chart itself — from `registry.hort.rs` with **no** per-node
  `registries.yaml` (direct-upstream remains only the containerd fallback). Base
  images are mirrored to a hosted `hort-base` repo whose scan bar is
  `critical` (upstream base-image CVEs are not locally remediable, so a `high`
  bar would flap the mirror for a hold no operator can action). The default
  (`global.imageRegistry: ""`) renders byte-identically to the previous chart, so
  existing ghcr consumers are untouched. (#60)

### Changed

- **A proxied image index eagerly registers and prefetches its children on
  pull-through.** The index ingest now warms its child manifests and blobs up
  front instead of ingesting descendants sequentially on first access, removing
  the per-child sequential-ingest latency on multi-arch pulls. The release
  predicate is unchanged — each descendant still requires its own scan authority
  (ADR 0007). (#51)

- **Prefetch ingest now flows through the pull-dedup coalescer.** `prefetch_ingest`
  bypassed `PullDedup` despite its module doc claiming coverage; a concurrent
  prefetch and on-demand pull of the same content now coalesce to a single
  upstream fetch, as documented. (#57)

### Fixed

- **A wedged pull-dedup coalesce leader no longer poisons its followers
  indefinitely.** A stalled leader left every follower blocked until process
  restart (a root cause behind #53-class ingest stalls). The leader now runs under
  a bounded deadline (`HORT_PULL_DEDUP_LEADER_TIMEOUT_SECS`, default 600 s) with
  RAII cleanup that evicts the coalesce entry and releases waiting followers, and
  emits `leader_timeout` / `leader_cancelled` metrics. (#55)

- **Federation token-exchange no longer 500s on concurrent mints for the same
  service account.** Simultaneous token mints raced on the service-account
  event-stream append and the loser returned an unretried version conflict as a
  500. The append now retries under a bounded CAS loop, and a genuinely contended
  mint returns `503` with `Retry-After` rather than a 500. (#62)

- **GitHub Actions federation: the CI and release identities are now disjoint.** A
  release-environment OIDC token matched **both** `gha-ci` and `gha-release`, so
  the federated exchange failed closed on `multiple_sa_match` (401) and blocked
  every release-publish path under `HORT_PROXY_ENABLED`. `gha-ci` is now scoped to
  a non-gating `ci` deployment environment, making the two identities disjoint by
  construction (positive-claim scoping, the standard for GitHub-Actions OIDC
  federation). (#64)

### Security

- **The GitHub `hort-auth` action no longer echoes the token-exchange response
  body to CI logs.** On a failed exchange the action printed the raw response body
  (the GitHub twin of the previously-fixed GitLab leak), which could surface a
  bearer token in public Actions logs. The failure path is now sanitized. (#61)

## [0.9.11] - 2026-07-19

### Added

- **`HORT_STORAGE_PUT_TIMEOUT_SECS`** (default `300`) — an overall bound on the
  S3/object-store `put` multipart sequence (init + parts + complete + copy +
  staging delete). `object_store` bounds each individual HTTP call but nothing
  capped the aggregate, so a degraded backend could stall a pull-through
  ingest for tens of minutes with no error. The whole operation now fails fast
  at the configured bound.

### Fixed

- **Anonymous `docker pull` of a public pull-through repository now completes
  its token handshake.** `GET /v2/auth` unconditionally `401`'d without a
  `Authorization: Basic` credential, dead-ending the challenge-driven flow used
  by skopeo, buildah, podman and cosign. Per the OCI Distribution Spec token
  flow, the mint endpoint now issues a token for an anonymous request, granting
  `pull` exactly when the repository is public — byte-identical to the
  consume-side read gate. Private repositories, `push`/`delete` actions and
  `registry:catalog` are never anonymously granted; an all-private request
  mints a valid token with an empty `access[]` rather than a `401`. (#48)

- **A proxied multi-arch image index now releases together with its children.**
  Manifest ingest records `content_references` edges to the config and layer
  blobs it references (previously only index→child edges existed), and an
  artifact that is already a referenced descendant gets a zero-length
  quarantine window instead of waiting out a window in which no additional
  observation happens. The release predicate itself is unchanged — a descendant
  still requires its own scan authority (ADR 0007). These edges were initially
  written only on the hosted-push path; the pull-through ingest path now writes
  them too, which is what makes the behavior reach proxied images at all. (#46)

- **Purging a manifest or index no longer strands its `oci_*` reference edges.**
  Purge tombstones the artifact row rather than hard-deleting it, so the
  `ON DELETE CASCADE` never fired, and purge itself swept only the
  `primary_content`/`metadata_blob` refcount kinds. The dangling
  `oci_index_member`/`oci_subject`/`oci_config`/`oci_layer` source-edges then
  kept every blob they pointed at permanently ineligible for GC. Purge now
  sweeps all kinds, matching the manifest-DELETE path. (#49)

- **A pull-through blob that genuinely does not exist upstream now returns a
  terminal `BLOB_UNKNOWN` 404 instead of a `502`.** Every `fetch_blob` failure —
  including an upstream `404` — collapsed into a "upstream unavailable" `502`,
  which containerd treats as retryable: a pod with an absent layer sat in
  `PodInitializing` indefinitely with no `ErrImagePull`. (#53)

- **The clearance-gating provenance-verify jobs are enqueued at elevated
  priority.** For a repository that waives scanning, the signature-arrival
  provenance-verify is the only job gating release, and at priority 0 it queued
  behind the entire bulk ingest backlog — so `ProvenanceVerified` landed too
  late and the release sweep kept skipping for lack of clearance. The two
  clearance-gating enqueues (signature-arrival and expiry-backstop) now preempt
  bulk ingest work. Scheduling order only; the fail-closed release-authority
  gate (ADR 0007) is untouched. (#44)

- **The public Helm chart (`ghcr.io/project-hort/charts/hort-server`) is
  signed.** It was pushed unsigned, leaving Flux `.spec.chart.spec.verify`
  consumers with no legacy `.sig` tag to gate against. It is now keyless-signed
  (Fulcio OIDC — the same trust anchor as the public images) in legacy `.sig`
  mode, which is what Flux's source-controller discovers, and the release fails
  if the signature tag is missing. `install.md` §5.0 documents the `cosign
  verify` command and a Flux `matchOIDCIdentity` verify block. (#47)

### Changed

- **The storage `put` timeout reports which phase stalled.** On elapse it names
  the backend, the phase (init-multipart / reading / uploading-part /
  final-part / head-dedup / complete / copy / delete-staging), bytes read and
  parts uploaded, so a stalled ingest yields evidence rather than a bare
  timeout. An optional per-part debug timeline is available under
  `RUST_LOG=debug`. Pure observability — no change to multipart behavior. (#53)

## [0.9.10] - 2026-07-16

_Release-pipeline verification + CI / test-harness hardening; no user-facing
product changes. Restores and verifies the public release pipeline that failed
on v0.9.9, and hardens CI: GitLab pipeline scope (#38), podman-runner pinning
for the long test jobs (#39), `test:unit`/`test:coverage` parallelization (#43),
an OCI provenance-E2E read-grant fix (#41), E2E worker throughput (#44), and
`build-binaries` apt-retry hardening against transient mirror outages (#45)._

## [0.9.9] - 2026-07-15

### Added

- **`HORT_RATELIMIT_EXEMPT_CIDRS`** (Helm `rateLimitExemptCidrs`) — source CIDRs
  whose resolved client IP bypasses both rate-limit buckets. For first-party CI
  that shares one egress IP (or sits behind one ingress) and would otherwise
  collapse into a single per-IP bucket and `429` on legitimate publish bursts.
  Keyed on the trust-resolved client IP (not a spoofable header). Note: this
  also removes the per-IP anti-credential-stuffing limit on the token-mint
  paths for that range — list only fully trusted CI egress ranges.

### Fixed

- **A gitops boot-apply with an upstream host outside
  `HORT_UPSTREAM_ALLOWLIST_HOSTS` now parks the pod not-ready (`/readyz` 503)
  with a clear reason instead of writing some rows and then crashlooping.** The
  allowlist was enforced only in the write stage (after repository rows were
  already persisted), so a config gap left the config half-applied and the pod
  in `CrashLoopBackOff`. The check now runs in the pre-write validation pass, so
  the same violation is caught before any write and fails closed — the
  documented apply-time scope (create/update only; deletes and unchanged rows
  exempt) is unchanged.

- **The inbound rate limiter now sustains its configured per-minute rate.** The
  auth (`HORT_RATELIMIT_AUTH_PER_MIN`, default 60) and write
  (`HORT_RATELIMIT_WRITE_PER_MIN`, default 300) token buckets replenished one
  token per minute regardless of the cap, so after the initial burst, sustained
  traffic was throttled to ~1 request/minute — roughly 60×/300× tighter than
  documented — which persistently `429`'d automated writers such as CI pushing
  multi-layer images. Tokens now replenish at the configured per-minute rate.
- **Rate-limit `429` responses no longer advertise `Retry-After: 0`.** A
  sub-second wait is rounded up to at least 1 second, so a throttled client
  backs off for a beat instead of hot-looping on an immediate retry.

### Security

- Bumped `crossbeam-epoch` to 0.9.20 (transitive, via the Prometheus metrics
  exporter) to clear RUSTSEC-2026-0204 (invalid pointer dereference in the
  `fmt::Pointer` impl for `Atomic`/`Shared`). Bumped the `serial_test`
  dev-dependency to 3.5.0, which drops the unsound `scc` (RUSTSEC-2026-0205);
  `scc` was test-only and never shipped.

## [0.9.8] - 2026-07-05

Headlines: OCI **image-index / manifest-list (multi-arch) push**; **working
push-then-sign under `provenance_mode: Required`** end to end — an unsigned
image (index-shaped included) is held for the quarantine window, keyed cosign
v3 signatures verify against the pinned key, and a verified signature clears
the signed tree so the released image pulls (issues #13, #14, #15);
**identity-only service accounts** — authority comes exclusively from explicit
`PermissionGrant`s and issued-token caps snapshot the effective grants
(ADR 0044); OCI **chunked blob-upload push** (buildah / podman / skopeo stream
layers via HTTP `Transfer-Encoding: chunked`, no `Content-Length`, streamed and
bounded by the publish-body limit); and an authoritative, self-pruning
per-`(repo, principal)` OCI **upload-session cap**.

### Added

- **OCI image-index / manifest-list (multi-arch) support.** Hosted OCI repos
  accept `application/vnd.oci.image.index.v1+json` and Docker manifest-list
  PUTs (previously rejected `MANIFEST_INVALID`), so `skopeo copy --all`,
  buildah/podman multi-arch pushes, and cosign signing of the index digest
  work. An index is stored as a generic manifest artifact riding the normal
  quarantine/scan/release/provenance lifecycle; each child manifest is
  validated to exist in-repo on PUT, the declared media type is cross-checked
  against the manifest shape, and index→child membership keeps every child's
  content alive under GC. (issue #15, ADR 0043)
- A `hort-sweep-ticker` sidecar in the reference compose deployment enqueues
  the quarantine-release sweep periodically — compose's stand-in for the Helm
  `scheduledTasks` CronJobs / native `hort_timers`, so release and expiry
  decisions happen without a surrounding scheduler. (issue #14)

### Changed

- **The `ServiceAccount` gitops envelope is identity-only** — it declares who
  may assume the account (`federatedIdentities[].claims`, `fallbackRotation`)
  and confers no authority. A service account's authority is exclusively its
  explicit `PermissionGrant`s (`serviceAccount`-subject grants, ADR 0037), and
  the two unattended issuance sites — the federation `/exchange` and the
  fallback-rotation mint — derive the issued token's cap as a snapshot of the
  effective grants at issuance (the exchange additionally intersects the
  RFC 8693 `scope` parameter; rotated fallback tokens now carry the SA's real
  granted authority instead of an empty, deny-all cap). Grants added apply at
  the next exchange or rotation; revocations bite outstanding tokens
  immediately through the live grants leg. (issue #13, ADR 0044)
- A **write-authorized** caller may now `GET` (not just `HEAD`) a held
  manifest: keyed `cosign sign` resolves the subject manifest by GET before
  attaching a signature, so the HEAD-only exemption blocked in-place
  push-then-sign. A manifest is a routing document — layer blobs stay gated
  (503) for every caller while held, and non-writers still receive 503 for
  both verbs. (issue #14, ADR 0039)
- **Keyed cosign signing against a hosted repo must use
  `--registry-referrers-mode=oci-1-1`** (subject-based referrers); the legacy
  `sha256-<hex>.sig` tag mode is not linked to its subject on the push path, so
  a signature pushed that way stays invisible to the verifier.

### Removed

- The `role:` and `repositories:` fields of the `ServiceAccount` gitops
  envelope. An envelope still declaring them fails apply at parse; migration
  014 drops the columns. (ADR 0044)

### Fixed

- **An anonymous OCI read denied at the repository level now returns `401` +
  a mode-appropriate `WWW-Authenticate` challenge instead of a bare `404`.**
  A standard `docker pull` / kubelet pull of a private image presents no
  credential on its first request and only retries with its
  `imagePullSecrets` credential when challenged; a `404` gave it nothing to
  react to, so the pull failed even with a correctly configured Secret. The
  new challenge is byte-identical (modulo the request's own echoed scope)
  whether the repository is private or does not exist at all, so no new
  existence oracle opens; an authenticated caller without read access still
  gets the unchanged `404 NAME_UNKNOWN` anti-enumeration response. Anonymous
  writes on `/v2/*` now advertise the same mode-appropriate challenge scheme
  instead of a hardcoded legacy one.
- **A native `hort_pat_*` / `hort_svc_*` token presented directly on `/v2/*`
  now validates under `HORT_AUTH_PROVIDER=disabled` +
  `HORT_NATIVE_TOKENS_ENABLED=true` deployments, matching behavior already
  in place when an IdP is configured.** Such a token was previously rejected
  at the OCI auth middleware before it ever reached token validation.
- **The quarantine hold-read exemption keys on the principal's granted write
  authority, so native-token cosign signing completes.** The exemption
  (held-manifest HEAD/GET, held-blob HEAD existence probe) resolved `Write`
  through the grants leg **and** the presented token's cap. Standard OCI
  clients scope a subject read as `pull`, so under native tokens cosign's
  subject read rides a read-only capability token and the cap leg failed the
  exemption's `Write` check — the held-manifest GET `503`d and `cosign sign`
  aborted. The exemption now consults the grants leg alone (the read itself
  stays cap-gated); a bounded, documented exception to the ADR 0036
  cap-intersection invariant (ADR 0039 §10), with the fail-closed admin-claim
  guard preserved. The push-then-sign E2E gains a native-token-mode run where
  cosign's subject read rides a pull-scoped capability token. (issue #13)
- **The `GET /v2/` auth-discovery probe advertises the Bearer `/v2/auth`
  challenge when native tokens are enabled.** The probe hardcoded
  `WWW-Authenticate: Basic realm="hort"`, so OCI clients (skopeo, docker,
  podman, cosign) cached Basic for the session and never minted a capability
  token at `/v2/auth` — an opaque `hort_pat_*`/`hort_svc_*` credential then
  rode the Basic password slot, which no read-path validator accepts, and
  every read degraded to anonymous (private repos anti-enumerate to 404:
  pushes succeeded, the pushed image could not be read back or signed). The
  probe now emits the same challenge the `/v2/*` middleware selects: `Bearer
  realm="<base>/v2/auth",service="<host>"` with the signing key wired, legacy
  Basic otherwise. (issues #13, #16)
- **cosign v3 keyed signatures now verify.** `cosign sign --key
  --registry-referrers-mode=oci-1-1` (cosign v3) emits a Sigstore v0.3 bundle
  referrer carrying a DSSE envelope, not the legacy `simplesigning` layer the
  `cosign-key` backend consumed — a validly keyed-signed image was judged
  `NoAttestation` and rejected `Unsigned`. The keyed verifier now extracts the
  DSSE PAE signing input, signature, and subject-digest binding from a keyed
  bundle (no Fulcio chain) and verifies it against the pinned P-256 key,
  rejecting a signature over a different digest. The legacy `simplesigning`
  carriage and keyless (Fulcio-chain) bundle routing are unchanged.
  (issue #14, ADR 0039)
- **A validly signed image is now consumable under `provenanceMode: required`
  (provenance-clearance cascade).** cosign signs only the top-level digest, so
  the per-artifact provenance gate terminally rejected every constituent of a
  signed image — child manifests and config/layer blobs can never carry their
  own signature — leaving a released multi-arch index unpullable (child GETs
  404). A verified signature now cascades the provenance clearance to the
  constituents bound by the verified content: the index's signed bytes carry
  the child-manifest digests and each manifest's bytes carry its config/layer
  digests, so the signature over the root covers exactly that tree. The
  cascade is repository-scoped, applies only to held artifacts (a terminally
  rejected constituent stays rejected), clears only the provenance gate (scan
  and quarantine-window gates remain per-artifact), and records each cascaded
  clearance as a `ProvenanceVerified` attributed to the root digest via
  `cascaded_from`; the cascade append retries once on a version conflict and a
  re-verify of a directly-cleared subject re-drives it, so re-signing heals a
  partial cascade. A never-signed image and its constituents still reject
  `Unsigned` at window expiry. (ADR 0039 §11, ADR 0043)
- **`provenance_mode: Required` supports the push-then-sign CI flow.** An
  unsigned artifact is held for its quarantine window and re-verified when the
  cosign signature arrives; it is rejected `Unsigned` only if still unsigned at
  window expiry (issue #13).
- **OCI chunked blob-upload push now works (buildah / podman / skopeo).** The OCI
  blob-upload `PATCH` and finalize `PUT` handlers hard-required a `Content-Length`
  header and rejected its absence with `BLOB_UPLOAD_INVALID`. Clients that stream a
  layer via HTTP `Transfer-Encoding: chunked` send no `Content-Length` (RFC 7230
  §3.3.2 forbids it alongside chunked TE), so every such push failed
  deterministically. `Content-Length` is now optional on both handlers: when absent
  the body is streamed and bounded in-stream by the publish-body limit (an
  over-limit body is rejected `SIZE_INVALID` with staging capped), and the actual
  bytes staged are authoritative; when present the declared-length cross-check is
  unchanged. (issues 11, 12)
- **OCI blob-upload-session cap no longer leaks (issue 9).** The
  per-`(repo, principal)` cap on concurrent OCI upload sessions was a
  free-floating counter that only decremented on explicit release: an abandoned
  upload (POST with no final PUT and no DELETE) never decremented it, and its TTL
  refreshed on every increment, so a retry storm could pin the counter at the cap
  and raising the cap could not clear it. The cap is now an authoritative,
  self-pruning live-session **set**, keyed per `(format, repo, principal)` and
  reconciled on every admit: it age-prunes members older than the session max-age
  (catching both POST-only and PATCHed abandons), rejects at cap with no write
  (so a rejection never refreshes the TTL — the leak is structurally gone), and
  fails closed on CAS-loop exhaustion. Pathological write contention now surfaces
  as a transient `503 Service Unavailable` + short `Retry-After` (never a `500`).
  Adds the `HORT_OCI_SESSION_MAX_AGE_SECS` config knob (1..=604800 s, default
  3600; previously a hardcoded constant), a bounded cap-exceeded `Retry-After`
  (15 s), and the OCI-spec `DELETE /v2/<name>/blobs/uploads/<uuid>` cancel route.

### Security

- **`quick-xml` DoS advisories RUSTSEC-2026-0194 / -0195 accepted as a bounded
  risk.** `quick-xml` (transitive via `object_store`) has no `object_store`-
  compatible fixed release. It is reachable only through `object_store` parsing
  XML from the TLS-verified, operator-configured S3/Azure backend, not the
  artifact push/pull path. Ignored in `.cargo/audit.toml` + `deny.toml`; revisit
  when `object_store` adopts `quick-xml >= 0.41.0`.

## [0.9.7] - 2026-06-30

Headlines: ingest now commits the scan and
provenance-verify enqueues **atomically** with the artifact transition, closing
a dual-write window that could leave an artifact ingested-but-unscanned; a clean
re-scan of a terminal (rejected) artifact no longer loops the worker job; and a
RustSec advisory fix (anyhow → 1.0.103).

### Security

- **anyhow upgraded to 1.0.103 (RUSTSEC-2026-0190).** Fixes an unsoundness in
  `anyhow::Error::downcast_mut()` — adding context via `Error::context` and then
  calling `downcast_mut` constructed a mutable reference through a shared borrow,
  violating Rust's aliasing rules (undefined behavior). The patched release
  reworks how the reference is built.

### Fixed

- **Ingest commits its scan and provenance-verify enqueues atomically with the
  artifact transition.** The auto-scan and provenance-gate `jobs` rows now land
  in the **same transaction** as the `ArtifactIngested` / `ScanRequested` events,
  so a crash or failure between the two can no longer strand an artifact with the
  event but no job — which previously left it quarantined and unscanned until a
  manual rescan. The no-strand guarantee is backend-agnostic: the Postgres
  adapter fulfils it with one transaction; a native event-store backend must use
  a transactional outbox.
- **A clean re-scan of a terminal (rejected) artifact no longer loops the worker
  job.** Recording a now-clean scan onto an already-`rejected` artifact now
  records the fresh findings without attempting the illegal state transition,
  instead of failing and retrying the job to exhaustion. The artifact stays
  `rejected` (only an exclusion re-evaluation clears it); the refreshed findings
  enable an honest later recovery.

## [0.9.6] - 2026-06-27

Beta release (`0.9.6-beta.5`). Headlines: scan-policy is now **continuously
enforced** — a gate-affecting policy change re-derives every in-scope artifact's
verdict from its stored findings in **both directions**, closing a fail-open
where a tightened policy left already-decided artifacts un-re-evaluated (ADR 0041);
and OSV **informational** advisories (`unmaintained` / `unsound` / `notice`) no
longer over-block — they ride a non-enforcing **negligible** lane, operator-steered
per policy (ADR 0040). Plus a keyed cosign-key provenance backend.

### Security

- **Scan-policy is continuously enforced — the fail-open tightening gap is
  closed.** A gate-affecting `ScanPolicy` change (raising a severity threshold,
  adding a blocked class, `negligibleAction: block`, or adding/removing an
  exclusion) now re-derives every in-scope artifact's verdict from its **stored
  scan findings** under the new policy, in **both directions** — releasing
  now-passing rejections and re-holding now-failing releases — via an async
  worker pass off the request path. Previously a *tightening* re-evaluated
  nothing, leaving artifacts the operator had just declared unacceptable still
  downloadable. No scanner is re-run (the stored findings are the evidence) and
  no new release authority is added: a re-release fires only on the full
  cross-axis conjunction scan ∧ curation ∧ provenance, preserving the fail-closed
  release predicate. (ADR 0041)

### Added

- **OSV informational advisories ride the negligible lane, operator-steered.**
  RustSec `unmaintained` / `unsound` / `notice` advisories — which carry no
  CVSS — no longer map to Critical and reject an artifact; they route to the
  non-enforcing negligible tier. The new `ScanPolicy.negligibleAction`
  (`ignore`, the default — never block; `warn` — record only; `block` — reject)
  steers them per policy. The raw OSV class is persisted, so an
  exclusion-triggered re-evaluation respects the current policy; a finding with
  no CVSS **and** no recognised informational class still fails closed to
  Critical. (ADR 0040)
- **Keyed (cosign-key) provenance backend** — verify artifact provenance against
  a pinned cosign public key, alongside the existing keyless path.
- **gitlab-ci federation `ServiceAccount`** — a gitops `ServiceAccount` for
  GitLab CI OIDC federation against a hort instance.

### Changed

- **`cron-rescan-tick` is enabled by default** in the native `hort_timers`
  Ansible role, so proxied artifacts are rescanned on a cadence out of the box.

### Fixed

- **Native osv-scanner pinned to v2.3.8** (with a pin-sync guard against the
  worker container's `OSV_SCANNER_VERSION`). The native deploy had drifted to
  v1.9.1, which lacks the v2 `scan source` CLI the scanner adapter invokes — so
  every scan failed and proxied artifacts stranded in quarantine.
- **GitLab CI hort-auth federation** — install `curl` before the OIDC exchange,
  trust the internal-PKI CA before it, and configure the cargo
  credential-provider + HTTP-Basic token, so federated CI works against a hort
  instance behind an internal CA.
- **Prefetch resolves cargo/npm download URLs from authoritative upstream
  metadata.** Proxied cargo/npm dependency prefetch now derives each download URL
  from the package's authoritative upstream metadata, so prefetched artifacts
  fetch from the correct location.

## [0.9.5] - 2026-06-26

Beta release (`0.9.5-beta.1`). Headline: the OCI `/v2/auth` authorization model
is reworked into a per-identity **capability token**, service accounts are made
**strictly non-admin**, and a first-class **no-IdP admin-bootstrap** path is added.

### Security

- **OCI `/v2/auth` is a per-identity capability token.** The token-exchange mint
  no longer confers ambient admin (the mint principal carries `claims: []`);
  authority is the caller's `User`-subject `PermissionGrant`s intersected with the
  token cap — the same basis the consume side re-evaluates — closing the over-grant
  where the mint granted `pull`/`push` scopes that the `/v2/*` resource gate then
  denied. Admin is not an OCI scope and the token never carries it. (ADR 0036)
- **Service accounts are strictly non-admin — no exception.** `issue-svc-token`
  rejects `--permission=admin` and requires a pre-existing gitops `ServiceAccount`;
  a gitops `serviceAccount`-subject `PermissionGrant` may not carry `admin`; and the
  apply-time RBAC linter no longer exempts SA-owned `Admin` grants from the
  high-privilege reject. (ADR 0037, ADR 0038)
- **Fail-closed cap backstop.** A cap-bound native token (`Pat` / `ServiceAccount`)
  presenting the `admin` claim with a `None` cap is denied; OIDC and CliSession
  principals, which legitimately carry no cap, are unaffected. (ADR 0036)

### Added

- **gitops `PermissionGrant` may target a ServiceAccount by name** —
  `subject: { kind: serviceAccount, name: … }` resolves at apply to a `User`-subject
  grant on the SA's backing user, so a non-admin service account can hold scoped
  `read` / `curate` / `admin_task_invoke` / global authority without an `is_admin`
  bit (the domain `GrantSubject` taxonomy is unchanged). (ADR 0037)
- **`hort-server admin bootstrap-session`** — a DSN-gated, short-lived (≤1 h),
  non-service-account admin token for the no-IdP / first-admin / break-glass path,
  gated by `HORT_TOKEN_ALLOW_ADMIN`. (ADR 0038)
- **Optional Dex IdP sidecar** (Helm + Ansible) wiring the human-admin
  OIDC → CliSession path; **off by default**. (ADR 0038)
- **Native systemd timers** for the periodic worker tasks (`hort_timers` Ansible
  role) — the native-flavour equivalent of the Helm CronJobs.

### Changed

- **Admin-identity model — IdP-assumed, zero standing privilege.** Human admin is
  OIDC (Dex / the organisation's SSO) → CliSession, or the DSN-gated
  `bootstrap-session`; the deployment de-admins the operator/cron service accounts
  (`maintainer-dev` → `read`, `maintainer-curator` → `curate`, `cronjob-tasks` →
  `admin_task_invoke`, all non-admin via standalone `serviceAccount` grants).
  Destructive scheduled tasks (`eventstore-archive` / `retention-purge` /
  `retention-evaluate`) are **off by default** — they require a fresh admin session
  and are run on demand (a propose→confirm→execute approval workflow is the tracked
  follow-on). (ADR 0038)
- **`HORT_TRUSTED_PROXY_CIDRS`** is set in the deployment so `hort-server` observes
  the real client IP behind the edge (nginx) proxy.

### Fixed

- **`issue-svc-token` could not find a gitops-declared service account**
  (`0.9.5-beta.2`). `svc_username` looked up `hort-svc-<name>` while a gitops
  `ServiceAccount` apply creates its backing user as `sa:<name>`, so the
  "requires a pre-existing gitops ServiceAccount" mint flow — the Ansible
  `maintainer-dev`/`maintainer-curator` tokens and the Helm `cronjob-tasks` token
  — was non-functional in `0.9.5-beta.1`. The convention is now single-sourced as
  `hort_domain::entities::service_account::backing_username` and every
  construct/parse site (CLI lookup, gitops apply, auth parse, k8s payload) routes
  through it, guarded by a cross-convention test.
- **Server parked (registry served `503`) when the IdP was disabled**
  (`0.9.5-beta.2`). The Ansible gitops tree shipped the `admins` `ClaimMapping`
  unconditionally, but the native/podman flavors default
  `HORT_AUTH_PROVIDER=disabled`; `hort-server`'s gitops preflight then refuses the
  dormant ClaimMapping and parks (`/readyz=503`, status-only). The deploy now
  gates the ClaimMapping on the IdP being enabled (`hort_dex_enabled`) and removes
  it otherwise — which also un-parks a host previously synced with it present.
  Admin without an IdP remains the DSN-gated `bootstrap-session` (ADR 0038).

## [0.9.4] - 2026-06-21

Beta release. The feature set is described in the documentation under `docs/`.

### Added

- **Maven / Gradle format handler.** Pull-through proxying for Maven Central and
  Gradle repositories, covering the multi-file artifact shape (POM, JAR, and the
  per-file `.sha1` / `.md5` sidecars) and Gradle module metadata. Upstream
  transfers are checksum-verified against a SHA-1 floor — a Maven artifact whose
  upstream checksum cannot be verified is not served (ADR 0032 *Maven/Gradle
  multi-file handler*, ADR 0033 *SHA-1 upstream transfer-verification floor*).
- **Maven / Gradle virtual (aggregated) repositories.** `type: virtual`
  aggregation now covers Maven/Gradle (joining npm / PyPI / Cargo), so a single
  virtual repo can front several Maven members under the same
  dependency-confusion defences (ADR 0031).
- **Public supply-chain deployment for `registry.hort.rs` (dogfood).** An
  Ansible-based deployment (rootless-podman and native-systemd flavours) plus the
  gitops config — repositories, upstream mappings, policies, service-account
  federation — and CI workflows that run hort as its own public pull-through
  registry (ADR 0034 *public dogfood deployment*).

### Changed

- **Federated CI OIDC token exchange is now independent of interactive-OIDC
  configuration.** `POST /api/v1/auth/exchange` serves the federated-JWT branch
  (GitHub Actions / GitLab CI → gitops `OidcIssuer` rows) with
  `HORT_AUTH_PROVIDER=disabled`, requiring only `HORT_NATIVE_TOKENS_ENABLED=true`
  — no interactive identity provider (`HORT_OIDC_ISSUER_URL` /
  `HORT_OIDC_CLI_CLIENT_ID` / Keycloak) is needed. The interactive device-flow
  path and its `/.well-known/hort-client-config` discovery doc stay gated on
  `HORT_AUTH_PROVIDER=oidc`. The three federation ship-gate guardrails
  (JWT-replay seen-set, `aud`→ServiceAccount binding, empty-claims fail-closed)
  are unchanged.

### Fixed

- **OCI registry is now usable by the standard clients (`crane`, `docker`,
  `oras`).** The Distribution-Spec `/v2/auth` token endpoint declared its
  repeatable `scope` query parameter as a list but parsed it with an extractor
  that cannot decode repeated query keys, so every *scoped* token request — i.e.
  every real pull or push — failed query deserialization with
  `400 "expected a sequence"` and no bearer was ever issued. Scoped requests now
  decode correctly (single and repeated `scope=`), and a per-request scope-count
  cap bounds the (credential-gated) authorization work.
- **OCI pull-through and hosted push now work for gated / private
  repositories.** The `/v2/auth` scope→repository mapping resolved the full
  Distribution-Spec name `<repo_key>/<image>` as a repository key, which never
  matched the first-path-segment repo key, so a scoped token carried an empty
  grant set and the consume-side cap denied every pull/push on a non-public
  repo. The scope now resolves the owning repository by its first path segment,
  matching the `/v2/*` request path; public-repo anonymous pulls were
  unaffected.
- **OCI `/v2/auth` no longer rejects the credential before the token exchange.**
  The `/v2/*` bearer-auth middleware (`oci_bearer_auth`) also ran on the
  `/v2/auth` token endpoint and treated the inbound `Basic <PAT>` as a bearer
  JWT — which a PAT (or a federated token) is not — so it was rejected with
  `401` before the PAT→token-exchange handler could run, breaking push/pull and
  proxy pull-through for every credentialed client. The middleware now
  path-skips `/v2/auth`, so the handler's PAT validation and bearer mint run.
- **PyPI virtual (aggregated) repositories are now installable with `pip`.** A
  `pip install` through a `type: virtual` PyPI repo failed on pip's PEP 658
  `.metadata` fetch — the metadata endpoint served against the virtual repo
  (which owns no artifacts) and returned `404`, which modern pip treats as a
  hard error. The `.metadata` endpoint now routes through the same authoritative
  member the wheel download resolves, so the served metadata always matches the
  served wheel (ADR 0031 *virtual-repository dependency-confusion defences*).
- **Gated cargo proxies are now reachable by a plain `cargo build`.** A gated
  (`isPublic: false`) cargo pull-through proxy could not be used by the stock
  `cargo` client: cargo only sends its token once it has read `auth-required`
  from `config.json`, but the handler omitted that field and returned
  `NotFound` to anonymous callers, so cargo's bootstrap failed with
  `config.json not found in registry`. The cargo `config.json` endpoint is now
  anonymously readable and advertises `auth-required: <!is_public>`; the crate
  index and download endpoints stay gated (anonymous requests still collapse to
  `NotFound`). This is a deliberate, bounded anti-enumeration give-up for
  `config.json` only — repo existence + `dl`/`api` URLs become visible, never
  crate content (ADR 0035 *cargo config.json anon-readable + auth-required*).
  npm and pypi are unaffected (their clients always send credentials). Closes
  #1.
- **The config-scrub CronJob now mounts the gitops-config volume.** The Helm
  scrub job started without the directory `HORT_CONFIG_DIR` points at; it now
  mounts the same gitops-config volume the server uses, so the directory exists.
- **OCI push no longer fails on the blob-existence pre-check under a quarantine
  policy.** During an OCI push, a write-authorized client's blob-existence `HEAD`
  was routed through the quarantine read-gate and returned `503`, blocking the
  push. The existence pre-check for a write-authorized push is now exempt from
  the quarantine gate, so pushes to a quarantined repository proceed while reads
  stay gated.

## [0.9.3] - 2026-06-21

Beta release. The feature set is described in the documentation under `docs/`.

### Added

- **Virtual (aggregated) repositories** for npm, PyPI, and Cargo (ADR 0031). A
  `type: virtual` repository aggregates several member repositories — for
  example a private hosted member plus the public pull-through mirror — behind a
  single registry URL. Serve-time resolution merges the members' indexes
  (packument / simple-index / sparse-index) and resolves concrete downloads
  *first-authoritative*: the highest-priority member that holds a coordinate
  serves it, and that member's release/quarantine gate is surfaced verbatim.
  Name-level pinning is a dependency-confusion defence — a package name owned by
  a higher-priority (e.g. private) member is never shadowed or substituted by a
  lower-priority public proxy. Per-member visibility is enforced on every read
  (ADR 0021): a caller who cannot see a private member never learns it exists,
  so a public virtual cannot leak a private member's contents. Virtuals are
  read-only; publishing to one is rejected.

### Fixed

- **Authenticated reads of private repositories returned 404.** Authenticated
  callers — admins included — were wrongly denied read access to private
  repositories: npm packuments and tarballs, PyPI simple indexes and files,
  Cargo config / sparse-index and crate downloads, and the admin security-score
  endpoints. The GET read path resolved the request principal from the wrong
  request-extension slot (the write-path "bare" slot instead of the optional
  slot the read middleware populates), so every authenticated read silently fell
  back to anonymous and a private repository appeared absent. Fail-closed —
  authenticated users were denied and no private data was disclosed — but it
  broke legitimate authenticated access (and blocked the virtual-repository
  feature, whose private member could never be read). Write paths
  (publish / upload) were unaffected.
- **GitHub release pipeline now ships assets.** Releases are created as a draft
  and then published, so they succeed under GitHub's "Immutable releases"
  setting; earlier releases could publish with zero assets. The multi-arch
  (amd64 / arm64) `hort-worker` image and the Helm chart are now published on
  release, and the CI coverage and `cargo-deny` jobs were repaired.

## [0.9.2] - 2026-06-17

Beta release. The feature set is described in the documentation under `docs/`.

### Added

- **`hort admin workers list` / `GET /api/v1/admin/workers`** — an admin-only
  read of the scanner-worker registry showing each worker's advertised
  backends and liveness (`live` flag + last-heartbeat age). A worker that has
  stopped heartbeating stays in the listing as `LIVE=NO` rather than being
  filtered out, so operators can distinguish "my trivy worker died" from "I
  never had one". This wires a reader for the worker heartbeat, which had been
  orphaned when H20 moved `scanBackends` validation off the live registry (the
  `ScannerRegistryRepository::list_live(window)` port method becomes
  `list_all()` — the ~5-minute liveness threshold moves up to the use case as
  a presentation policy). Admin-gated; reuses the existing admin auth.
- **`scanner-registry-prune` housekeeping task** — a default-enabled worker
  CronJob (hourly) that deletes `scanner_registry` rows whose last heartbeat is
  older than 7 days, so pod churn (rollouts, HPA scaling) cannot grow the
  worker-coordination table without bound. Degrades safe (a missed prune only
  grows the table; liveness is recomputed on read). The admin worker-list read
  is also defensively bounded (`ORDER BY last_heartbeat DESC LIMIT 1000`).

### Fixed

- **Gitops boot no longer parks not-ready on a fresh deployment with a correct
  `scanBackends` policy (regression H20).** Apply-time `ScanPolicy.scanBackends`
  validation now checks each entry against the binary's compiled-in scanner set
  (`hort_app::scanning::KNOWN_SCAN_BACKENDS` = `trivy`, `osv`) instead of the
  live `scanner_registry` worker table. The previous live-registry check was a
  boot-ordering hazard: on a fresh DB the server applies config before any
  `hort-worker` has registered its first heartbeat, so a correct
  `scanBackends: [trivy]` policy was rejected fail-closed, parking the server
  not-ready (`/healthz` 200, so the kubelet never restarted it) until an
  operator manually bounced the pod. A backend name is a permanent property of
  the build, independent of worker-registration timing; whether a worker
  advertising it is *running* is a runtime-liveness concern for metrics/health,
  not a config-validity error. Typos / unsupported backends are still rejected
  at apply. (ADR 0007 `ScanWaived` empty-list waiver and the ADR 0016
  `trust_upstream_publish_time_requires_scan_backends` linter are unaffected.)
- **OCI manifest pull-through no longer 404s against strict content-negotiation
  registries (e.g. `registry.k8s.io` / Artifact Registry).** Two fixes: (1) the
  inbound handler now reads **all** `Accept` header lines (`get_all`), not just
  the first — a client that splits its `Accept` across multiple header lines
  (Go's `http.Header.Add`, as containerd's resolver uses) was being silently
  narrowed to its first type; and (2) the upstream manifest fetch now always
  advertises the full canonical manifest media-type set (OCI manifest/index +
  Docker manifest/list) regardless of the client's `Accept`, so a pull-through
  fetches the canonical manifest it will store rather than a per-client
  projection. Previously, a Docker manifest-list image (e.g. `pause:3.9`)
  fetched with an OCI-only `Accept` made the backing registry return 404, which
  hort surfaced as "manifest unknown". Narrow clients are still negotiated at
  serve time (`406` with manifest-pair leniency), and the cached representation
  is now `Accept`-independent.

### Security

- Provenance verification now cryptographically verifies the Rekor **Merkle
  inclusion proof** and the **checkpoint signature**, fully offline, against
  the pinned trust root's Rekor key (Sigstore v0.3 bundle format) — closing
  the `sigstore-rs#285` gap where `sigstore` 0.14's `verify_digest` left those
  steps unimplemented. A bundle whose transparency-log entry is not provably
  in the log is now rejected (`RekorNotFound`) instead of being accepted on
  the strength of the Fulcio chain + signature alone. (ADR 0027)
- The container-image publish pipeline now **fails closed on fixable CRITICAL
  CVEs**: the release Trivy scan runs with `exit-code: 1`, `severity: CRITICAL`,
  and `ignore-unfixed: true`, so a newly-disclosed fixable CRITICAL blocks the
  publish until it is patched or explicitly accepted in `.trivyignore`. (audit
  INFRA-3)
- `HORT_BEARER_ALLOW_OVER_HTTP=true` together with an `https://`
  `HORT_PUBLIC_BASE_URL` is now a **boot hard-fail**
  (`ConfigError::BearerOverHttpContradictsTls`): a TLS-terminated deployment has
  no legitimate need to relax the bearer-token transport guard, so the
  self-contradictory pair is rejected at startup rather than silently widening
  the bearer-token exposure surface. A genuinely plaintext-internal deploy
  (`http://` or unset public base URL) is unaffected. (audit INFRA-13)
