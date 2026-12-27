#!/usr/bin/env bash
# 迁移只做扩展且不可变（README「迁移规则」）。迁移按服务分目录：migrations/<schema>/，schema 是
# apollo、hephaestus、jquantum、hermes、argus 之一；migrations/legacy/ 是拆分前的七条，原样冻结。
#   1. 已有的迁移文件不许修改、删除、改名；
#   2. 新迁移只能加在服务目录里，不许含破坏性语句，除非文件里有一行 `-- contract: <理由>`（收缩期，旧版本已全部下线）；
#   3. 新迁移只建、改本服务 schema 里的对象；
#   4. 唯一一次允许的改写是拆分：顶层的旧迁移原样（同一个 blob）移进 legacy/，同一次变更里各服务目录新增
#      同版本号的拆分文件。之后顶层不再有迁移，这条规则不会再被触发；新迁移不许复用 legacy 的版本号。
# 用法：tools/check-migrations.sh <基准提交>   比较 <基准提交> 与 HEAD。
set -euo pipefail

base=${1:?usage: tools/check-migrations.sh <base-commit>}
schemas='apollo|hephaestus|jquantum|hermes|argus'
fail=0
error() {
  echo "::error file=$1::$2"
  fail=1
}

# 拆分时的原样移动：基准里顶层的 migrations/X.sql 与 HEAD 的 migrations/legacy/X.sql 是同一个 blob。
# （不用 git 的改名检测：同一内容在 legacy/ 与服务目录里各有一份时，它配对哪一个不确定。）
same_blob() {
  [ "$(git rev-parse -q --verify "$base:$1" 2>/dev/null)" = "$(git rev-parse -q --verify "HEAD:$2" 2>/dev/null)" ] &&
    git rev-parse -q --verify "HEAD:$2" >/dev/null
}
# 本次变更里移进 legacy/ 的旧版本号。
moved=" "
# 已有文件：除新增（A）与拆分时的原样移动以外，任何变化都拒绝。
while IFS=$'\t' read -r status path; do
  [ -z "$status" ] && continue
  name=${path#migrations/}
  if [ "$status" = D ] && [[ "$name" != */* ]] && same_blob "$path" "migrations/legacy/$name"; then
    moved+="${name%%_*} "
  elif [ "$status" != A ]; then
    error "$path" "existing migration $path must not be modified, moved or deleted ($status); add a new migration instead"
  fi
done < <(git diff --no-renames --name-status "$base" HEAD -- 'migrations/')

legacy_versions=" $(git ls-tree --name-only HEAD migrations/legacy/ | xargs -rn1 basename | cut -d_ -f1 | tr '\n' ' ')"

# 新文件：位置、版本号、只动本 schema、破坏性语句需要收缩声明。
destructive='\bdrop[[:space:]]+(table|column|schema|type|view)\b|\brename\b|\balter[[:space:]]+column[[:space:]]+[^[:space:]]+[[:space:]]+(set[[:space:]]+data[[:space:]]+)?type\b|\bset[[:space:]]+not[[:space:]]+null\b'
while read -r path; do
  [ -z "$path" ] && continue
  # legacy/ 只在拆分时原样移入，之后冻结。
  if [[ "$path" == migrations/legacy/* ]]; then
    same_blob "migrations/${path#migrations/legacy/}" "$path" ||
      error "$path" "migrations/legacy/ is frozen: it only holds the unsplit migrations, moved there unchanged"
    continue
  fi
  if ! [[ "$path" =~ ^migrations/($schemas)/[0-9]+_[^/]+\.sql$ ]]; then
    error "$path" "new migration $path must go into migrations/<schema>/ (one of: ${schemas//|/, })"
    continue
  fi
  schema=${BASH_REMATCH[1]}
  version=$(basename "$path" | cut -d_ -f1)
  if [[ "$legacy_versions" == *" $version "* && "$moved" != *" $version "* ]]; then
    error "$path" "version $version belongs to the unsplit history (migrations/legacy/); use a new version number"
  fi
  # 非注释行里建、改别的 schema 的表或索引（外键引用 apollo.account、LIKE 模板不算）。
  others=$(echo "$schemas" | tr '|' '\n' | grep -vx "$schema" | paste -sd'|')
  if hits=$(grep -inE "(create|alter)[[:space:]]+table[[:space:]]+(if[[:space:]]+not[[:space:]]+exists[[:space:]]+)?($others)\.|index[[:space:]].*[[:space:]]on[[:space:]]+($others)\." "$path" \
    | grep -vE '^[0-9]+:[[:space:]]*--'); then
    error "$path" "migration $path in migrations/$schema/ touches another service's schema"
    echo "$hits"
  fi
  if grep -qE '^[[:space:]]*--[[:space:]]*contract:[[:space:]]*[^[:space:]]' "$path"; then
    echo "$path: contract migration ($(grep -m1 -oE 'contract:.*' "$path"))"
    continue
  fi
  if hits=$(grep -inE "$destructive" "$path" | grep -vE '^[0-9]+:[[:space:]]*--'); then
    error "$path" "new migration $path has destructive statements; keep it expand-only or add '-- contract: <reason>'"
    echo "$hits"
  fi
done < <(git diff --no-renames --diff-filter=A --name-only "$base" HEAD -- 'migrations/')

[ "$fail" = 0 ] && echo "migrations are expand-only and immutable"
exit "$fail"
