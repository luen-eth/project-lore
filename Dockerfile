# syntax=docker/dockerfile:1
#
# Base images are pinned by digest; see "Updating the pinned versions" in
# the README. The same image runs `lore proxy`, the built-in agents' egress
# proxy, in the compose stack.

FROM rust:1.100-trixie@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/lore /lore

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS whatsapp-build
ARG TARGETARCH=amd64
ARG GO_VERSION=1.27.4
ARG GO_SHA256_AMD64=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
ARG GO_SHA256_ARM64=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && case "${TARGETARCH}" in \
         amd64) sha="${GO_SHA256_AMD64}" ;; \
         arm64) sha="${GO_SHA256_ARM64}" ;; \
         *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz" -o /tmp/go.tgz \
    && echo "${sha}  /tmp/go.tgz" | sha256sum -c - \
    && tar -C /usr/local -xzf /tmp/go.tgz \
    && rm /tmp/go.tgz
ENV PATH="/usr/local/go/bin:${PATH}"
WORKDIR /whatsapp
COPY whatsapp-bridge/go.mod whatsapp-bridge/go.sum ./
COPY whatsapp-bridge/main.go ./
RUN --mount=type=cache,target=/root/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /lore-whatsapp .

FROM scratch AS source-binaries
COPY --from=build /lore /lore
COPY --from=whatsapp-build /lore-whatsapp /lore-whatsapp

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS release-download
ARG TARGETARCH
ARG LORE_RELEASE_TAG
ARG LORE_RELEASE_SHA256
RUN set -eu; \
    case "${LORE_RELEASE_TAG:-}" in \
        ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._+-]*) echo "Set LORE_RELEASE_TAG to the GitHub release tag" >&2; exit 1 ;; \
    esac; \
    digest=${LORE_RELEASE_SHA256:-}; \
    case "$digest" in *[!0-9a-fA-F]*) digest='' ;; esac; \
    test "${#digest}" -eq 64 || { echo "Set LORE_RELEASE_SHA256 to the trusted archive SHA-256" >&2; exit 1; }; \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "Unsupported release architecture: $TARGETARCH" >&2; exit 1;; esac
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    archive="project-lore-linux-${TARGETARCH}.tar.gz"; \
    curl --fail --silent --show-error --location --retry 2 --connect-timeout 15 --max-time 180 \
         --proto '=https' --proto-redir '=https' \
         "https://github.com/luen-eth/project-lore/releases/download/${LORE_RELEASE_TAG}/${archive}" \
         --output "/tmp/$archive"; \
    printf '%s  %s\n' "$LORE_RELEASE_SHA256" "/tmp/$archive" | sha256sum --check --strict; \
    tar -xzOf "/tmp/$archive" lore > /lore; \
    tar -xzOf "/tmp/$archive" lore-whatsapp > /lore-whatsapp; \
    test -s /lore && test -s /lore-whatsapp; \
    chmod 0755 /lore /lore-whatsapp; \
    rm "/tmp/$archive"

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime
COPY --chmod=0555 scripts/init-service-secrets.sh /usr/local/libexec/lore-init-service-secrets
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data lore \
    && mkdir /data && chown lore:lore /data
USER lore
ENV LORE_DATA_DIR=/data \
    LORE_BIND=0.0.0.0:8080 \
    LORE_TRUST_PROXY=on
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["lore", "healthcheck"]
ENTRYPOINT ["lore"]

FROM runtime AS release
COPY --from=release-download /lore /usr/local/bin/lore
COPY --from=release-download /lore-whatsapp /usr/local/bin/lore-whatsapp

FROM runtime AS source
COPY --from=source-binaries /lore /usr/local/bin/lore
COPY --from=source-binaries /lore-whatsapp /usr/local/bin/lore-whatsapp
