# jus-server 与 jus-etl 的镜像。在仓库根目录构建：
#   docker build -f deploy/Dockerfile --build-arg FINGERPRINT=$(tools/fingerprint.sh jus-server jus-etl) -t jus-server .
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
# 缓存挂载：本地反复构建时复用依赖与增量产物（CI 的 runner 每次是新的，挂载为空，靠 gha 层缓存）。
# target 在缓存挂载里，产物要在同一个 RUN 里拷出来。
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=jus-server-target,target=/src/target,sharing=locked \
    cargo build --release --locked -p jus-server -p jus-etl \
    && mkdir -p /out && cp target/release/jus-server target/release/jus-etl /out/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 jus
COPY --from=build /out/jus-server /out/jus-etl /usr/local/bin/
USER jus
ENV JUS_CONFIG=/etc/jus/jus.toml
EXPOSE 8080
ENTRYPOINT ["jus-server"]
# 内容指纹（tools/fingerprint.sh jus-server jus-etl），CI 传入；放在最后，不影响前面各层的缓存。
ARG FINGERPRINT=dev
LABEL org.opencontainers.image.version="fp-${FINGERPRINT}"
