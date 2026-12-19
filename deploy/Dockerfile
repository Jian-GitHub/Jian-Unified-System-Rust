# jus-server 与 jus-etl 的镜像。在仓库根目录构建：
#   docker build -f deploy/Dockerfile -t jus-server .
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p jus-server -p jus-etl

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 jus
COPY --from=build /src/target/release/jus-server /src/target/release/jus-etl /usr/local/bin/
USER jus
ENV JUS_CONFIG=/etc/jus/jus.toml
EXPOSE 8080
ENTRYPOINT ["jus-server"]
