# Hermes 的镜像：家里的发信端（hermes --role=sender），也可作独立的管理端。在仓库根目录构建：
#   docker build -f deploy/hermes.Dockerfile -t hermes .
# 镜像里没有架构相关的东西：在 x86_64 的家用服务器上构建就是 amd64，在 arm64 上构建就是 arm64。
# 发信端要连宿主机上的 Postfix（127.0.0.1:2525），所以用宿主机网络运行：
#   docker run -d --network host -v /etc/hermes:/etc/hermes:ro -v hermes-state:/var/lib/hermes hermes
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p hermes-svc --features cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10002 hermes \
    && mkdir -p /var/lib/hermes && chown hermes /var/lib/hermes
COPY --from=build /src/target/release/hermes /usr/local/bin/
USER hermes
ENV HERMES_CONFIG=/etc/hermes/hermes.toml
# 已发日志（去重）：放在卷上，重启、换镜像后仍在。
VOLUME /var/lib/hermes
ENTRYPOINT ["hermes"]
CMD ["--role=sender"]
