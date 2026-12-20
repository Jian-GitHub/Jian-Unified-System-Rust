# Hephaestus 的收入 API 作为独立服务（hephaestus）。在仓库根目录构建：
#   docker build -f deploy/hephaestus.Dockerfile --build-arg FINGERPRINT=$(tools/fingerprint.sh hephaestus) -t hephaestus .
# 经 Apollo 的内部接口（apollo-internal:8081）登录，不链接 Apollo 服务端。k8s 里迁移用同一镜像的 initContainer：
#   hephaestus --migrate-only
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=hephaestus-target,target=/src/target,sharing=locked \
    cargo build --release --locked -p hephaestus --bin hephaestus \
    && mkdir -p /out && cp target/release/hephaestus /out/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10004 hephaestus
COPY --from=build /out/hephaestus /usr/local/bin/
USER hephaestus
ENV HEPHAESTUS_CONFIG=/etc/hephaestus/hephaestus.toml
EXPOSE 8080
ENTRYPOINT ["hephaestus"]
# 内容指纹（tools/fingerprint.sh hephaestus），CI 传入；放在最后，不影响前面各层的缓存。
ARG FINGERPRINT=dev
LABEL org.opencontainers.image.version="fp-${FINGERPRINT}"
