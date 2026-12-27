#!/bin/sh
# 在一台 Linux 机器上安装（或升级）Argus 探针：
#   curl -fsSL <本文件的地址> | sudo ARGUS_URL=https://… ARGUS_KEY=… sh
# 卸载：
#   curl -fsSL <本文件的地址> | sudo sh -s -- --uninstall
#
# 只做这些事：下载静态二进制到 /usr/local/bin/argus-agent（校验 SHA-256），密钥写进 /etc/argus-agent.env（只有 root 可读），
# 装一个 systemd 服务。探针以临时的无特权用户运行，不监听端口，不执行面板发来的命令；不碰 sshd、防火墙与任何已有的用户。
set -eu

RELEASE=${ARGUS_RELEASE:-https://github.com/Jian-GitHub/Jian-Unified-System-Rust/releases/download/argus-agent}
BIN=/usr/local/bin/argus-agent
ENV=/etc/argus-agent.env
UNIT=/etc/systemd/system/argus-agent.service

die() { echo "argus-agent: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (sudo)"
command -v systemctl >/dev/null || die "systemd is required"

if [ "${1:-}" = --uninstall ]; then
  systemctl disable --now argus-agent 2>/dev/null || true
  rm -f "$UNIT" "$ENV" "$BIN"
  systemctl daemon-reload
  echo "argus-agent removed"
  exit 0
fi

# 升级时可以不再给地址与密钥：沿用已有的。
if [ -z "${ARGUS_KEY:-}" ]; then
  [ -f "$ENV" ] || die "ARGUS_URL and ARGUS_KEY are required"
else
  case "${ARGUS_URL:-}" in https://* | http://*) ;; *) die "ARGUS_URL must start with https://" ;; esac
fi

case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
file=argus-agent-$arch-linux.tar.gz
curl -fsSL --retry 3 -o "$tmp/$file" "$RELEASE/$file"
curl -fsSL --retry 3 -o "$tmp/$file.sha256" "$RELEASE/$file.sha256"
(cd "$tmp" && sha256sum -c "$file.sha256" >/dev/null) || die "checksum mismatch; try again in a minute"
tar -xzf "$tmp/$file" -C "$tmp" argus-agent
"$tmp/argus-agent" --version
install -m 0755 "$tmp/argus-agent" "$BIN.new"
mv "$BIN.new" "$BIN"

if [ -n "${ARGUS_KEY:-}" ]; then
  (umask 077 && printf 'ARGUS_URL=%s\nARGUS_KEY=%s\n' "$ARGUS_URL" "$ARGUS_KEY" > "$ENV.new")
  mv "$ENV.new" "$ENV"
fi

cat > "$UNIT" <<'UNIT'
[Unit]
Description=Argus agent
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/argus-agent.env
ExecStart=/usr/local/bin/argus-agent
Restart=always
RestartSec=5
# 发 ICMP 需要的唯一一项权限；其余全部收掉。
DynamicUser=yes
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
MemoryMax=64M

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable argus-agent >/dev/null 2>&1
systemctl restart argus-agent
sleep 2
systemctl is-active --quiet argus-agent || { journalctl -u argus-agent -n 20 --no-pager >&2; die "did not start"; }
echo "argus-agent is running"
