#!/bin/sh
# 在一台 Linux 机器上安装（或升级）Argus 探针。命令在面板的“添加服务器”里，每台机器都一样：
#   curl -fsSL https://<面板的机器入口>/install.sh | sudo sh
# 它会要一枚 Apollo 令牌（作用域含 Argus），拿去换这台机器自己的密钥；令牌用完就丢，不写进任何文件。
# 已经登记过的机器再跑一次就是升级，不要令牌，也不会多出一台。
# 无人值守：sudo ARGUS_TOKEN=… sh（令牌会留在你的命令历史里）。
# 同时统计本机 nginx 的流量（流量图用）：找到 nginx 时会问；也可以写明 ARGUS_NGINX=yes 或 ARGUS_NGINX=/路径/nginx.conf。
# 升级时沿用上次的选择，ARGUS_NGINX=no 关掉。
# 卸载：
#   curl -fsSL https://<面板的机器入口>/install.sh | sudo sh -s -- --uninstall
#
# 只连面板，不连别处。
# 只做这些事：从面板下载静态二进制到 /usr/local/bin/argus-agent（校验 SHA-256），密钥写进 /etc/argus-agent.env（只有 root 可读），
# 装一个 systemd 服务。探针以临时的无特权用户运行，不监听端口，不执行面板发来的命令；不碰 sshd、防火墙与任何已有的用户。
# 只有选了 nginx，探针才多一项“能读任何文件”的权限（访问日志通常只有 root 与 nginx 自己可读），此时家目录、口令与 SSH 密钥
# 对它不可见；它不改 nginx 的配置，也不需要重载。
set -eu

# 面板给出脚本时把下一行填成自己的地址（argus/src/enroll.rs）。
PANEL=
ARGUS_URL=${ARGUS_URL:-$PANEL}
BIN=/usr/local/bin/argus-agent
ENV=/etc/argus-agent.env
UNIT=/etc/systemd/system/argus-agent.service

die() { echo "argus-agent: $*" >&2; exit 1; }
# 有没有人坐在终端前。经管道运行时标准输入是脚本自己，要问人只能找终端。
someone() { (: < /dev/tty) 2>/dev/null; }
# 带着身份请求面板，印出状态码，正文写进 $tmp/reply。身份走标准输入：命令行里的东西进程列表谁都看得到。
panel() {
  bearer=$1; shift
  printf 'header = "Authorization: Bearer %s"\n' "$bearer" |
    curl -sS -K - --max-time 20 -D "$tmp/head" -o "$tmp/reply" -w '%{http_code}' "$@" || true
}
# 上一次请求是不是被 Cloudflare 拦下的：它会写 cf-mitigated，这时请求根本没到面板，重试也没用。
# 探针以后的上报走同一条路，所以要先放行，装上才有意义。
unblocked() {
  grep -qi '^cf-mitigated:' "$tmp/head" 2>/dev/null || return 0
  ip=$(curl -s --max-time 10 "$1/cdn-cgi/trace" 2>/dev/null | sed -n 's/^ip=\([0-9a-fA-F.:]*\)$/\1/p')
  die "Cloudflare blocked this server before it reached the panel (usually Bot Fight Mode). Allow its address ${ip:-(its public IP)} in Cloudflare: Security > WAF > Tools > IP Access Rules, then run the same command again"
}
nginx_conf() {
  for f in /www/server/nginx/conf/nginx.conf /etc/nginx/nginx.conf /usr/local/nginx/conf/nginx.conf; do
    if [ -f "$f" ]; then echo "$f"; return; fi
  done
}

[ "$(id -u)" = 0 ] || die "run as root (sudo)"
command -v systemctl >/dev/null || die "systemd is required"
command -v curl >/dev/null || die "curl is required"

if [ "${1:-}" = --uninstall ]; then
  systemctl disable --now argus-agent 2>/dev/null || true
  rm -f "$UNIT" "$ENV" "$BIN"
  systemctl daemon-reload
  echo "argus-agent removed"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# ── 密钥：已有的还认，就是升级；不认，或还没有，就登记 ──
key=${ARGUS_KEY:-}
asked=
if [ -z "$key" ] && [ -f "$ENV" ]; then
  old=$(sed -n 's/^ARGUS_KEY=//p' "$ENV")
  url=$(sed -n 's/^ARGUS_URL=//p' "$ENV")
  status=$(panel "$old" "$url/agent/v1/key")
  unblocked "$url"
  case "$status" in
    204) key=$old ARGUS_URL=$url; echo "argus-agent: already on the panel, upgrading" ;;
    401) echo "argus-agent: the panel no longer knows this machine, adding it again" ;;
    # 旧面板没有这个入口，或面板此刻不在：密钥照旧，只升级
    *) key=$old ARGUS_URL=$url; echo "argus-agent: could not ask the panel, keeping the key" ;;
  esac
  # 上次登记了却没装完：接着装，该问的照样问
  if [ ! -x "$BIN" ] && someone; then asked=yes; fi
fi
case "$ARGUS_URL" in https://* | http://*) ;; *) die "ARGUS_URL must start with https://" ;; esac
[ -n "$key" ] || key=${ARGUS_NEW_KEY:-}
if [ -z "$key" ]; then
  token=${ARGUS_TOKEN:-}
  if [ -z "$token" ]; then
    someone || die "ARGUS_TOKEN is required when there is no terminal"
    asked=yes
    printf 'Apollo token with the Argus scope (hidden): ' > /dev/tty
    trap 'stty echo < /dev/tty; rm -rf "$tmp"; exit 1' INT TERM
    stty -echo < /dev/tty
    IFS= read -r token < /dev/tty || true
    stty echo < /dev/tty
    trap - INT TERM
    echo > /dev/tty
  fi
  token=$(printf %s "$token" | tr -d ' \t\r\n')
  case "$token" in '' | *[!A-Za-z0-9._-]*) die "that does not look like a token" ;; esac
  name=$(uname -n | tr -cd 'A-Za-z0-9._-')
  status=$(panel "$token" -H 'content-type: application/json' -d "{\"name\":\"$name\"}" "$ARGUS_URL/agent/v1/enroll")
  unblocked "$ARGUS_URL"
  case "$status" in
    200) ;;
    401) die "the token is invalid, expired or revoked; create a new one in Apollo" ;;
    403) die "the token does not have the Argus scope" ;;
    409) die "the panel is full (200 servers)" ;;
    429) die "too many attempts; wait a minute" ;;
    *) die "cannot reach the panel at $ARGUS_URL (HTTP $status)" ;;
  esac
  key=$(sed -n 's/.*"key":"\([0-9a-f]\{64\}\)".*/\1/p' "$tmp/reply")
  rm -f "$tmp/reply"
  [ -n "$key" ] || die "the panel gave no key"
  echo "argus-agent: added to the panel as $name"
fi
# 先记下密钥：后面哪一步失败了，再跑一次就接着装，面板上不会多出一台。
keep() {
  (umask 077; printf 'ARGUS_URL=%s\nARGUS_KEY=%s\n' "$ARGUS_URL" "$key" > "$ENV.new"
   [ -z "$1" ] || printf 'ARGUS_NGINX=%s\n' "$1" >> "$ENV.new")
  mv "$ENV.new" "$ENV"
}
was=$(sed -n 's/^ARGUS_NGINX=//p' "$ENV" 2>/dev/null || true)
keep "$was"

nginx=${ARGUS_NGINX:-}
[ -n "$nginx" ] || nginx=$was
if [ -z "$nginx" ] && [ -n "$asked" ] && [ -n "$(nginx_conf)" ]; then
  printf 'Found nginx. Count its traffic too? The agent will be able to read its logs. [y/N] ' > /dev/tty
  IFS= read -r answer < /dev/tty || answer=
  case "$answer" in [Yy]*) nginx=yes ;; esac
fi
case "$nginx" in
  no) nginx= ;;
  yes)
    nginx=$(nginx_conf)
    [ -n "$nginx" ] || die "nginx.conf not found; set ARGUS_NGINX=/path/to/nginx.conf"
    ;;
  '' | /*) ;;
  *) die "ARGUS_NGINX must be yes, no or an absolute path" ;;
esac
[ -z "$nginx" ] || [ -f "$nginx" ] || die "$nginx does not exist"
keep "$nginx"

case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

file=argus-agent-$arch-linux.tar.gz
for f in "$file" "$file.sha256"; do
  curl -fsSL --connect-timeout 15 --max-time 300 --retry 3 -D "$tmp/head" -o "$tmp/$f" "$ARGUS_URL/agent/v1/download/$f" || {
    unblocked "$ARGUS_URL"
    die "cannot download the agent from $ARGUS_URL. The key is saved: run the same command again to continue"
  }
done
(cd "$tmp" && sha256sum -c "$file.sha256" >/dev/null) || die "checksum mismatch; try again in a minute"
tar -xzf "$tmp/$file" -C "$tmp" argus-agent
"$tmp/argus-agent" --version
install -m 0755 "$tmp/argus-agent" "$BIN.new"
mv "$BIN.new" "$BIN"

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
