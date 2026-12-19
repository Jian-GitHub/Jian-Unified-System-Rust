#!/bin/sh
# MPI 用 SSH 在其他节点上启动进程：密钥来自 k8s Secret（挂载在 /etc/jus/ssh），从不打进镜像。
set -e
install -m 600 /etc/jus/ssh/id_ed25519 /root/.ssh/id_ed25519
install -m 644 /etc/jus/ssh/id_ed25519.pub /root/.ssh/authorized_keys
ssh-keygen -A >/dev/null
/usr/sbin/sshd
exec jus-server worker
