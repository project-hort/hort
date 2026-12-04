# syntax=docker/dockerfile:1.29
#
# hort-server — v2 service binary image.
#
# Scope: the compose stack for development and E2E testing. Not the
# production image. Uses debian:trixie-slim at
# runtime instead of distroless so `sh`/`ls` are available for live
# debugging during early E2E shake-out.

# ---------- Stage 1: builder ----------
# Digest-pinned (B10/INFRA-8); Dependabot (docker ecosystem) bumps tag+digest.
# rust:1.100.1-slim-trixie — the same builder image, BY DIGEST, that
# docker/Dockerfile.{hort-server,worker} pin; they spell the tag
# `rust:${RUST_VERSION}-slim`, which resolves to this same digest.
# scripts/ci/base-image-refs.sh counts digests, not tags, and asserts one rust
# reference across the three — so this value and theirs move together or the
# base-image preflight fails on the count.
FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder

WORKDIR /src

# Copy the minimum needed for a workspace build. The top-level migrations/
# directory is needed because `sqlx::migrate!("../../migrations")` (in
# crates/hort-server/src/migrate.rs) embeds the SQL files at compile time;
# the COPY destination must match the macro path (resolves to /src/migrations).
COPY Cargo.toml Cargo.lock ./
# `.cargo/config.toml` declares the `hort-crates` registry that every
# intra-workspace dependency names. Cargo refuses to PARSE a manifest
# naming a registry it has no index declaration for, so without this the
# build fails before it compiles anything. `path` still resolves locally —
# declaring an index does not fetch it.
COPY .cargo ./.cargo
COPY crates ./crates
COPY migrations ./migrations
# hort-server depends on hort-attribution, which embeds these workspace-root
# files at compile time via `include_str!` (the dual licenses and the generated
# third-party manifests). Without them the build fails with "couldn't read
# `.../LICENSE-MIT`: No such file or directory". Mirrors docker/Dockerfile.hort-server.
COPY LICENSE-MIT LICENSE-APACHE THIRD-PARTY-LICENSES.md THIRD-PARTY-LICENSES.json ./

# `sqlx::migrate!` is a proc-macro that reads the filesystem at expansion
# time and emits `tracked_path!()` entries for each migration file it sees.
# Cargo re-runs the macro only when a tracked file changes; it does NOT
# detect newly-added migration files, because they weren't in the tracked
# set at the previous expansion. The Docker `COPY migrations`
# layer above invalidates correctly when migrations change, but inside
# the cached `/src/target` mount the compiled artifact for `migrate.rs`
# is still considered up-to-date, so the macro is never re-run and new
# migrations silently go missing from the embedded set.
#
# Touching `migrate.rs` (the only file that invokes `sqlx::migrate!`)
# gives it a newer mtime than its cached artifact, forcing cargo to
# recompile that crate and the proc-macro to re-scan the migrations
# directory. Cheap — no other code depends on mtime.
RUN touch crates/hort-server/src/migrate.rs

# Build release binary. No SQLX_OFFLINE needed — the postgres adapter uses
# runtime sqlx APIs, not compile-time `query!` macros. cargo-chef could
# speed incremental rebuilds; punt that until build time becomes a
# bottleneck.
# sharing=locked on the cargo-registry cache: `docker compose up --build` builds
# hort-server/hort-worker/… concurrently, all sharing this cache id — serialize
# crate unpacks to avoid the ".cargo-ok: File exists (os error 17)" race.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target \
    cargo build --release --bin hort-server && \
    cp target/release/hort-server /usr/local/bin/hort-server

# ---------- Stage 2: runtime ----------
# A digest bumped inside the last quarantine window is not servable to
# this build: CI resolves base images through the dogfood proxy and a
# freshly ingested artifact answers `503 artifact is quarantined`. See
# RELEASING.md, "Base images: warm the pinned digests before tagging".
# Digest-pinned (B10/INFRA-8).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime

# Runtime deps: CA roots for outbound TLS (upstream fetch), nothing else.
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Non-root user + CAS root dir. UID/GID 65532 matches the
# `gcr.io/distroless/*:nonroot` convention, which the v2 worker image
# (docker/Dockerfile.worker, distroless/cc:nonroot) also uses. Aligning
# the two images lets them share the `cas` named volume without an
# EACCES on cross-image writes — the worker's
# `ScanOrchestrationUseCase::record_outcome` writes per-finding blobs
# back to the same CAS the server reads from.
RUN groupadd --system --gid 65532 hort && \
    useradd --system --uid 65532 --gid 65532 --home-dir /var/lib/hort-server \
            --no-create-home --shell /usr/sbin/nologin hort && \
    mkdir -p /var/lib/hort-server/cas && \
    chown -R 65532:65532 /var/lib/hort-server

COPY --from=builder /usr/local/bin/hort-server /usr/local/bin/hort-server

USER 65532
WORKDIR /var/lib/hort-server

EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/hort-server"]
