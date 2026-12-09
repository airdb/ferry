# syntax=docker/dockerfile:1

# Use glibc Debian Rust builder so proc-macros (async-trait, serde_derive, etc.)
# compile natively on glibc host while target binaries statically link musl
# for both linux/amd64 and linux/arm64 (aarch64).
FROM rust:1-bookworm AS builder
ARG TARGETARCH
WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "${ARCH}" in \
         amd64) MUSL_TARGET="x86_64-unknown-linux-musl" ;; \
         arm64) MUSL_TARGET="aarch64-unknown-linux-musl" ;; \
         *) echo "Unsupported architecture: ${ARCH}" && exit 1 ;; \
       esac \
    && echo "${MUSL_TARGET}" > /tmp/musl_target \
    && rustup target add "${MUSL_TARGET}"

# Copy dependency manifests
COPY Cargo.toml Cargo.lock ./
COPY crates/ferry-core/Cargo.toml crates/ferry-core/Cargo.toml
COPY crates/ferry-conn/Cargo.toml crates/ferry-conn/Cargo.toml
COPY crates/ferry-fingerprint/Cargo.toml crates/ferry-fingerprint/Cargo.toml
COPY crates/ferry-expr/Cargo.toml crates/ferry-expr/Cargo.toml
COPY crates/ferry-router/Cargo.toml crates/ferry-router/Cargo.toml
COPY crates/ferry-config/Cargo.toml crates/ferry-config/Cargo.toml
COPY crates/ferry-tls/Cargo.toml crates/ferry-tls/Cargo.toml
COPY crates/ferry-ratelimit/Cargo.toml crates/ferry-ratelimit/Cargo.toml
COPY crates/ferry-waf/Cargo.toml crates/ferry-waf/Cargo.toml
COPY crates/ferry-cache/Cargo.toml crates/ferry-cache/Cargo.toml
COPY crates/ferry-audit/Cargo.toml crates/ferry-audit/Cargo.toml
COPY crates/ferry-trace/Cargo.toml crates/ferry-trace/Cargo.toml
COPY crates/ferry-upstream/Cargo.toml crates/ferry-upstream/Cargo.toml
COPY crates/ferry-mirror/Cargo.toml crates/ferry-mirror/Cargo.toml
COPY crates/ferry-ingress/Cargo.toml crates/ferry-ingress/Cargo.toml
COPY crates/ferry-escaper/Cargo.toml crates/ferry-escaper/Cargo.toml
COPY crates/ferry-plugin/Cargo.toml crates/ferry-plugin/Cargo.toml
COPY crates/ferry-transport/Cargo.toml crates/ferry-transport/Cargo.toml
COPY crates/ferry-egress/Cargo.toml crates/ferry-egress/Cargo.toml
COPY crates/ferry-proxy/Cargo.toml crates/ferry-proxy/Cargo.toml
COPY bin/ferry/Cargo.toml bin/ferry/Cargo.toml
COPY bin/ferry-ctl/Cargo.toml bin/ferry-ctl/Cargo.toml
COPY bin/ferry-fw/Cargo.toml bin/ferry-fw/Cargo.toml

# Copy workspace source and compile static musl binaries
COPY crates ./crates
COPY bin ./bin
COPY assets ./assets
COPY examples ./examples

RUN MUSL_TARGET="$(cat /tmp/musl_target)" \
    && export CC_x86_64_unknown_linux_musl=musl-gcc \
    && export CC_aarch64_unknown_linux_musl=musl-gcc \
    && export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    && export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    && cargo build --release --bins --target "${MUSL_TARGET}" \
    && mkdir -p /rootfs/usr/local/bin /rootfs/etc/ferry /rootfs/var/log/ferry /rootfs/var/cache/ferry /rootfs/etc/ssl/certs \
    && cp "target/${MUSL_TARGET}/release/ferry" /rootfs/usr/local/bin/ferry \
    && cp "target/${MUSL_TARGET}/release/ferry-ctl" /rootfs/usr/local/bin/ferry-ctl \
    && cp "target/${MUSL_TARGET}/release/ferry-fw" /rootfs/usr/local/bin/ferry-fw \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && cp examples/ferry.toml /rootfs/etc/ferry/ferry.toml \
    && chmod 0777 /rootfs/var/log/ferry /rootfs/var/cache/ferry

FROM airdb/rustbox AS runtime

COPY --from=builder /rootfs/ /

EXPOSE 8080 8443 3128 9090

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/ferry-ctl", "ping", "--addr", "127.0.0.1:9090", "--path", "/ping"]

ENTRYPOINT ["/usr/local/bin/ferry"]
CMD ["-c", "/etc/ferry/ferry.toml"]
