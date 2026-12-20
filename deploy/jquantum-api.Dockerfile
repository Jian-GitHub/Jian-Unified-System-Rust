# JQuantum 的 HTTP 接口作为独立服务（jquantum-api）。在仓库根目录构建：
#   docker build -f deploy/jquantum-api.Dockerfile --build-arg FINGERPRINT=$(tools/fingerprint.sh jquantum) -t jquantum-api .
# 只装接口；计算节点仍是 deploy/worker.Dockerfile（jus-server worker）。k8s 里迁移用同一镜像的 initContainer：
#   jquantum-api --migrate-only
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=jquantum-api-target,target=/src/target,sharing=locked \
    cargo build --release --locked -p jquantum --bin jquantum-api \
    && mkdir -p /out && cp target/release/jquantum-api /out/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10003 jquantum
COPY --from=build /out/jquantum-api /usr/local/bin/
USER jquantum
ENV JQUANTUM_CONFIG=/etc/jquantum/jquantum-api.toml
EXPOSE 8080
ENTRYPOINT ["jquantum-api"]
# 内容指纹（tools/fingerprint.sh jquantum），CI 传入；放在最后，不影响前面各层的缓存。
ARG FINGERPRINT=dev
LABEL org.opencontainers.image.version="fp-${FINGERPRINT}"
