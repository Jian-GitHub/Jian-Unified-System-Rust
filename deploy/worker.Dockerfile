# JQuantum 计算节点：OpenMPI + QuEST + libjquantum + jus-server worker。
#
# QuEST 头文件与两个动态库仍在 Go 仓库里（libjquantum.so 只有二进制），用 BuildKit 的命名上下文引入，
# 不把二进制复制进这个仓库：
#   docker build -f deploy/worker.Dockerfile \
#     --build-context jquantum-cpp=../Jian-Unified-System-Go/jquantum/jquantum-cpp \
#     -t jquantum-worker .
# 注意要用 quest/include/jquantum.h（exportToJson 带 jobId 的四参数版本），include/jquantum.h 已过时。
FROM rust:1.94-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p jus-server

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates openmpi-bin libopenmpi-dev g++ openssh-server openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /root/.ssh \
    && printf 'StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\n' >> /etc/ssh/ssh_config \
    && printf 'PasswordAuthentication no\nPermitRootLogin prohibit-password\n' >> /etc/ssh/sshd_config
COPY --from=jquantum-cpp quest/include /jquantum/quest/include
COPY --from=jquantum-cpp lib /jquantum/lib
COPY --from=build /src/target/release/jus-server /usr/local/bin/
COPY deploy/worker-entrypoint.sh /usr/local/bin/
ENV JUS_CONFIG=/etc/jus/jus.toml LD_LIBRARY_PATH=/jquantum/lib
EXPOSE 22
ENTRYPOINT ["worker-entrypoint.sh"]
