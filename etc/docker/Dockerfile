# ---------------------------------------------------------------------------
# Arbor — multi-stage Docker build
#
# Techniques used:
#   1. cargo-chef for dependency caching (avoids rebuilding deps on src changes)
#   2. Multi-stage build (planner → builder → runtime)
#   3. Debian slim runtime image (minimal footprint, glibc compatible)
#   4. Non-root user in runtime
#   5. Layer ordering optimised for Docker layer cache
#   6. .dockerignore-friendly (see etc/docker/.dockerignore)
#   7. Pre-compiled Jolt guest ELF — runtime doesn't need Rust or jolt CLI
#
# Build:
#   docker build -f etc/docker/Dockerfile -t arbor .
#
# Run:
#   docker run --rm arbor --help
# ---------------------------------------------------------------------------

# ---- Stage 0: chef planner (compute dependency recipe) --------------------
FROM rust:1.99-bookworm AS planner

RUN cargo install cargo-chef --locked

WORKDIR /app
COPY . .

# Analyse the workspace and produce a recipe.json that captures dependency
# information without any source code — this is the cache key.
RUN cargo chef prepare --recipe-path recipe.json


# ---- Stage 1: builder (compile dependencies, then the project) ------------
FROM rust:1.99-bookworm AS builder

# System dependencies:
#   protobuf-compiler    – tonic-build needs protoc
#   libprotobuf-dev      – Google well-known .proto files (any.proto, timestamp.proto, etc.)
#   pkg-config/cmake     – native dependency builds
#   git                  – git-based Cargo dependencies (jolt, arkworks)
RUN apt-get update && apt-get install -y --no-install-recommends \
        protobuf-compiler \
        libprotobuf-dev \
        pkg-config \
        cmake \
        git \
    && rm -rf /var/lib/apt/lists/*

RUN cargo install cargo-chef --locked

# Install the RISC-V target required by the Jolt guest crate.
RUN rustup target add riscv64imac-unknown-none-elf wasm32-unknown-unknown

# Install the Jolt CLI (needed to cross-compile the guest program to RISC-V).
# Pinned to the same commit as jolt-sdk in Cargo.lock for reproducibility. The jolt repo
# has many packages with binaries, so name the `jolt` package explicitly.
# GIT_SHORT_HASH / GIT_DATE are required because jolt's build.rs reads git
# metadata via env!() but cargo's git checkout lacks a .git directory.
RUN GIT_SHORT_HASH="00df7b67" GIT_DATE="unknown" \
    cargo install --git https://github.com/a16z/jolt \
        --rev 00df7b6712cb5a79ecbdb4fb4c52ae9f4b050b8d \
        --locked \
        jolt --bin jolt

WORKDIR /app

# --- Cache layer: build only dependencies from the recipe ------------------
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json

# --- Build the actual project ----------------------------------------------
COPY . .

RUN cargo build --release -p arbor-service -p arbor-witness-bin -p arbor-prover-worker \
        -p arbor-cli -p arbor-explorer && \
    strip target/release/arbor-service-bin target/release/arbor-witness target/release/arbor-prover \
        target/release/arbor target/release/arbor-explorer

# --- Arbor Explorer's WebAssembly checkers (browser-side verification) ----
RUN apps/explorer/build-wasm.sh

# --- Pre-compile the Jolt guest ELFs --------------------------------------
# The append and disclosure guests that the server, prover, and CLI load with
# --precompiled-elf / --guest-elf, so the runtime needs no jolt CLI.
#
# `arbor setup` builds both guests the way the prover and verifier do and
# refuses any ELF or verifier key that differs from the pins in arbor-verify,
# so pin drift fails this build instead of every service at startup. The
# verifier keys it writes ship in the image too.
RUN mkdir -p /app/guest-elf && \
    target/release/arbor setup --guest-elf-out /app/guest-elf \
        --verifier-key-out /app/guest-elf/arbor-verifier.key \
        --disclosure-key-out /app/guest-elf/disclosure.key


# ---- Stage 2: runtime (minimal image) ------------------------------------
FROM debian:bookworm-slim AS runtime

# libssl + ca-certificates for outbound TLS (Trillian endpoint),
# tini for proper PID 1 signal handling.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        tini \
    && rm -rf /var/lib/apt/lists/*

# Non-root user.
RUN groupadd --system arbor && \
    useradd --system --gid arbor --create-home arbor

# Copy the release binary.
COPY --from=builder /app/target/release/arbor-service-bin /usr/local/bin/arbor-service-bin
# The tlog-witness server, for the compose `witness` service (run with --entrypoint).
COPY --from=builder /app/target/release/arbor-witness /usr/local/bin/arbor-witness
# The stateless prover worker, for docker-compose.provers.yml (run with --entrypoint).
COPY --from=builder /app/target/release/arbor-prover /usr/local/bin/arbor-prover
# The arbor CLI and Arbor Explorer, for the compose explorer services.
COPY --from=builder /app/target/release/arbor /usr/local/bin/arbor
COPY --from=builder /app/target/release/arbor-explorer /usr/local/bin/arbor-explorer
COPY --from=builder /app/apps/explorer/web /opt/arbor/explorer-web
COPY --from=builder /app/apps/explorer/demo.sh /usr/local/bin/arbor-explorer-demo

# Copy the pre-compiled guest ELF.
COPY --from=builder /app/guest-elf /opt/arbor/guest-elf

# The Dory setups `arbor setup` derived above (deterministic, pinned by SHA-256 in
# arbor-verify). Startup only checks their hashes instead of deriving them again, which
# takes about 80 s on a 4-core machine; a file that fails its pin is re-derived.
COPY --from=builder --chown=arbor:arbor /root/.cache/dory/dory_28.urs /root/.cache/dory/dory_34.urs \
    /home/arbor/.cache/dory/

# Engine store (checkpoint, jobs, proofs) lives under /data.
RUN mkdir -p /data && chown arbor:arbor /data
VOLUME ["/data"]

USER arbor
WORKDIR /data

# Default args point at common paths — override at runtime.
ENTRYPOINT ["tini", "--", "arbor-service-bin"]
CMD [ \
    "--listen", "[::]:50051", \
    "--store-path", "/data/arbor.db", \
    "--http-listen", "[::]:9090", \
    "--precompiled-elf", "/opt/arbor/guest-elf" \
]

EXPOSE 50051 9090

# Metadata.
LABEL org.opencontainers.image.title="arbor" \
      org.opencontainers.image.description="Transparency log with ZK append proofs" \
      org.opencontainers.image.source="https://github.com/mw2000/arbor"
