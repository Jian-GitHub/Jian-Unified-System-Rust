# Argus（服务器与服务监控面板的后端）作为独立服务。在仓库根目录构建：
#   docker build -f deploy/argus.Dockerfile --build-arg FINGERPRINT=$(tools/fingerprint.sh argus) \
#     --build-arg AGENT=$(tools/fingerprint.sh argus-agent) -t argus .
# 探针 argus-agent 的安装包也在镜像里，面板自己发给各机器：机器只要连得上面板就能装。迁移用同一镜像的 initContainer：
#   argus --migrate-only
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=argus-target,target=/src/target,sharing=locked \
    cargo build --release --locked -p argus --bin argus \
    && mkdir -p /out && cp target/release/argus /out/

# 探针由 .github/workflows/argus-agent.yml 在各架构上构建并试跑过，这里按内容指纹取同一份。
# 两个工作流同时开始时它可能还没出来，最多等 20 分钟。
FROM rust:1.94-bookworm AS agent
ARG AGENT
WORKDIR /out
RUN set -eu; [ -n "$AGENT" ] || { echo "--build-arg AGENT is required" >&2; exit 1; }; \
    for arch in x86_64 aarch64; do for f in argus-agent-$arch-linux.tar.gz argus-agent-$arch-linux.tar.gz.sha256; do \
      curl -fsSL --connect-timeout 15 --retry 60 --retry-delay 20 --retry-max-time 1200 --retry-all-errors -O \
        "https://github.com/Jian-GitHub/Jian-Unified-System-Rust/releases/download/argus-agent-fp-$AGENT/$f"; \
    done; done; sha256sum -c ./*.sha256

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10005 argus
COPY --from=build /out/argus /usr/local/bin/
COPY --from=agent /out/ /usr/local/share/argus-agent/
USER argus
ENV ARGUS_CONFIG=/etc/argus/argus.toml
EXPOSE 8080
ENTRYPOINT ["argus"]
# 内容指纹（tools/fingerprint.sh argus），CI 传入；放在最后，不影响前面各层的缓存。
ARG FINGERPRINT=dev
LABEL org.opencontainers.image.version="fp-${FINGERPRINT}"
