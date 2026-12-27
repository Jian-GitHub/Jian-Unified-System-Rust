#!/bin/sh
# 在一台 Linux 机器上安装（或升级）Argus 探针：
#   curl -fsSL <本文件的地址> | sudo ARGUS_URL=https://… ARGUS_KEY=… sh
# 同时统计本机 nginx 的流量（流量图用）：命令里加 ARGUS_NGINX=yes，或写明 ARGUS_NGINX=/路径/nginx.conf；
# 升级时沿用上次的选择，ARGUS_NGINX=no 关掉。
# 卸载：
#   curl -fsSL <本文件的地址> | sudo sh -s -- --uninstall
#
# 只做这些事：下载静态二进制到 /usr/local/bin/argus-agent（校验 SHA-256），密钥写进 /etc/argus-agent.env（只有 root 可读），
# 装一个 systemd 服务。探针以临时的无特权用户运行，不监听端口，不执行面板发来的命令；不碰 sshd、防火墙与任何已有的用户。
# 只有选了 nginx，探针才多一项“能读任何文件”的权限（访问日志通常只有 root 与 nginx 自己可读），此时家目录、口令与 SSH 密钥
# 对它不可见；它不改 nginx 的配置，也不需要重载。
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

nginx=${ARGUS_NGINX:-}
[ -n "$nginx" ] || nginx=$(sed -n 's/^ARGUS_NGINX=//p' "$ENV" 2>/dev/null || true)
case "$nginx" in
  no) nginx= ;;
  yes)
    nginx=
    for f in /www/server/nginx/conf/nginx.conf /etc/nginx/nginx.conf /usr/local/nginx/conf/nginx.conf; do
      if [ -f "$f" ]; then nginx=$f; break; fi
    done
    [ -n "$nginx" ] || die "nginx.conf not found; set ARGUS_NGINX=/path/to/nginx.conf"
    ;;
  '' | /*) ;;
  *) die "ARGUS_NGINX must be yes, no or an absolute path" ;;
esac
[ -z "$nginx" ] || [ -f "$nginx" ] || die "$nginx does not exist"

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

(
  umask 077
  if [ -n "${ARGUS_KEY:-}" ]; then
    printf 'ARGUS_URL=%s\nARGUS_KEY=%s\n' "$ARGUS_URL" "$ARGUS_KEY"
  else
    grep -v '^ARGUS_NGINX=' "$ENV"
  fi > "$ENV.new"
  [ -z "$nginx" ] || printf 'ARGUS_NGINX=%s\n' "$nginx" >> "$ENV.new"
)
mv "$ENV.new" "$ENV"

caps=CAP_NET_RAW
hidden=
if [ -n "$nginx" ]; then
  caps="CAP_NET_RAW CAP_DAC_READ_SEARCH"
  hidden="InaccessiblePaths=-/root -/home -/etc/shadow -/etc/shadow- -/etc/gshadow -/etc/gshadow- -/etc/sudoers -/etc/sudoers.d -/etc/ssh"
fi

cat > "$UNIT" <<UNIT
[Unit]
Description=Argus agent
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/argus-agent.env
ExecStart=/usr/local/bin/argus-agent
Restart=always
RestartSec=5
# 发 ICMP 要 NET_RAW；读 nginx 的日志要 DAC_READ_SEARCH，只在选了它时才有。其余全部收掉。
DynamicUser=yes
AmbientCapabilities=$caps
CapabilityBoundingSet=$caps
$hidden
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
