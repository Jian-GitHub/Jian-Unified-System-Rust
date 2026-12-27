# Argus（服务器与服务监控面板的后端）作为独立服务。在仓库根目录构建：
#   docker build -f deploy/argus.Dockerfile --build-arg FINGERPRINT=$(tools/fingerprint.sh argus) -t argus .
# 机器上的探针 argus-agent 不在镜像里，由 .github/workflows/argus-agent.yml 出静态二进制。迁移用同一镜像的 initContainer：
#   argus --migrate-only
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=argus-target,target=/src/target,sharing=locked \
    cargo build --release --locked -p argus --bin argus \
    && mkdir -p /out && cp target/release/argus /out/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10005 argus
COPY --from=build /out/argus /usr/local/bin/
USER argus
ENV ARGUS_CONFIG=/etc/argus/argus.toml
EXPOSE 8080
ENTRYPOINT ["argus"]
# 内容指纹（tools/fingerprint.sh argus），CI 传入；放在最后，不影响前面各层的缓存。
ARG FINGERPRINT=dev
LABEL org.opencontainers.image.version="fp-${FINGERPRINT}"
