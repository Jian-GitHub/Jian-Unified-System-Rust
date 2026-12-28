#!/usr/bin/env bash
# 镜像内容指纹：tools/fingerprint.sh <package> [<package>...]，输出 12 位十六进制。
#
# 规则（改规则要同时改 FP_RULE，旧指纹全部失效、所有镜像重建一次）：
#   sha256 覆盖以下文件排序后的 "<git blob 哈希> <路径>" 列表，外加一行 FP_RULE：
#   1. 每个给定包及其传递的工作区路径依赖（normal 与 build 依赖；dev 依赖不进二进制，不算）
#      所在目录下全部受 git 跟踪的文件（src、Cargo.toml、tests 等，宁多勿少）；
#   2. 工作区根的 Cargo.toml、Cargo.lock，以及存在时的 rust-toolchain(.toml)、rustfmt.toml、.cargo/config(.toml)；
#   3. 下面 extras 表里给该包列出的额外文件：它的 Dockerfile、它嵌入的迁移目录。
# 只用 `git ls-files -s` 的 blob 哈希：不需要编译，与提交时间、作者、提交信息无关，同样内容在任何提交上结果相同。
# 注意算的是 git 索引里的内容：本地有未暂存的改动或未跟踪的文件时会在 stderr 警告（CI 上是干净检出，没有这个问题）。
# 不进指纹的：.github/workflows/image.yml（构建参数只影响标签）。改了构建方式需要强制重建时，改一下对应 Dockerfile 即可。
set -euo pipefail

FP_RULE=fp-v1

# 额外文件表：包 → Dockerfile 与嵌入的迁移（sqlx::migrate! 编进二进制）。新增服务镜像时在这里加一行。
# jus-server 镜像同时装 jus-etl，所以两个包都列 deploy/Dockerfile；worker.Dockerfile 不在 CI 构建，不列。
extras() {
  case "$1" in
    jus-server | jus-etl) echo deploy/Dockerfile migrations ;;
    hermes-svc) echo deploy/hermes.Dockerfile migrations ;;
    # hermes::db 把全部 schema 的迁移编进每个链接它的二进制，所以列整个 migrations 目录。
    jquantum) echo deploy/jquantum-api.Dockerfile migrations ;;
    hephaestus) echo deploy/hephaestus.Dockerfile migrations ;;
    # 镜像里带着探针的安装包，探针变了镜像也要变。
    argus) echo deploy/argus.Dockerfile deploy/argus-agent/install.sh argus-agent/ migrations ;;
    apollo) echo deploy/apollo.Dockerfile migrations ;;
  esac
}

[ $# -ge 1 ] || { echo "usage: $0 <package> [<package>...]" >&2; exit 2; }
cd "$(git rev-parse --show-toplevel)"

meta=$(cargo metadata --format-version 1 --no-deps)
root=$(jq -r .workspace_root <<<"$meta")

# 包名 → 目录（相对工作区根）与工作区路径依赖。
pkg_dir() {
  jq -r --arg n "$1" --arg root "$root/" \
    '.packages[] | select(.name == $n) | .manifest_path | ltrimstr($root) | sub("/?Cargo.toml$"; "")' <<<"$meta"
}
pkg_deps() {
  jq -r --arg n "$1" \
    '.packages[] | select(.name == $n) | .dependencies[] | select(.path != null and .kind != "dev") | .name' <<<"$meta"
}

# 传递闭包（广度优先）。
declare -A seen=()
queue=("$@")
while [ ${#queue[@]} -gt 0 ]; do
  p=${queue[0]}
  queue=("${queue[@]:1}")
  [ -z "${seen[$p]:-}" ] || continue
  [ -n "$(pkg_dir "$p")" ] || { echo "fingerprint: unknown workspace package: $p" >&2; exit 2; }
  seen[$p]=1
  while read -r d; do [ -n "$d" ] && queue+=("$d"); done < <(pkg_deps "$p")
done

paths=(Cargo.toml Cargo.lock rust-toolchain rust-toolchain.toml rustfmt.toml .rustfmt.toml .cargo/config .cargo/config.toml)
for p in "${!seen[@]}"; do
  d=$(pkg_dir "$p")
  # 包在工作区根时目录为空：只能取根 Cargo.toml（本仓库没有这种包）。
  [ -n "$d" ] && paths+=("$d/")
done
for p in "$@"; do
  # shellcheck disable=SC2207
  paths+=($(extras "$p"))
done

if ! git diff --quiet -- "${paths[@]}" || [ -n "$(git ls-files --others --exclude-standard -- "${paths[@]}")" ]; then
  echo "fingerprint: warning: unstaged or untracked files under the fingerprinted paths are NOT counted" >&2
fi

{
  echo "$FP_RULE"
  git -c core.quotepath=off ls-files -s -- "${paths[@]}" | awk -F '\t' '{ split($1, a, " "); print a[2] " " $2 }' | LC_ALL=C sort -u
} | sha256sum | cut -c1-12
