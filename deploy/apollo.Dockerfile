# Apollo（身份与认证）作为独立服务（apollo）。在仓库根目录构建：
#   docker build -f deploy/apollo.Dockerfile --build-arg FINGERPRINT=$(tools/fingerprint.sh apollo) -t apollo .
# 两个端口：8080 对外，8081 只给集群内（apollo-internal）。不承载 Hermes 管理端与发信。k8s 里迁移用同一镜像的
# initContainer：
#   apollo --migrate-only
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=apollo-target,target=/src/target,sharing=locked \
    cargo build --release --locked -p apollo --bin apollo \
    && mkdir -p /out && cp target/release/apollo /out/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10005 apollo
COPY --from=build /out/apollo /usr/local/bin/
USER apollo
ENV APOLLO_CONFIG=/etc/apollo/apollo.toml
EXPOSE 8080 8081
ENTRYPOINT ["apollo"]
# 内容指纹（tools/fingerprint.sh apollo），CI 传入；放在最后，不影响前面各层的缓存。
ARG FINGERPRINT=dev
LABEL org.opencontainers.image.version="fp-${FINGERPRINT}"
