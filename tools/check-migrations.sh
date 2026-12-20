#!/usr/bin/env bash
# 迁移只做扩展且不可变（README「迁移规则」）：
#   1. 已有的迁移文件不许修改、删除、改名；
#   2. 新迁移不许含破坏性语句，除非文件里有一行 `-- contract: <理由>`（收缩期，旧版本已全部下线）。
# 用法：tools/check-migrations.sh <基准提交>   比较 <基准提交> 与 HEAD。
set -euo pipefail

base=${1:?usage: tools/check-migrations.sh <base-commit>}
fail=0

# 已有文件：除新增（A）以外的任何变化都拒绝。
while IFS=$'\t' read -r status path _; do
  [ -z "$status" ] && continue
  if [ "$status" != A ]; then
    echo "::error file=$path::existing migration $path must not be modified or deleted ($status); add a new migration instead"
    fail=1
  fi
done < <(git diff --no-renames --name-status "$base" HEAD -- 'migrations/*.sql')

# 新文件：破坏性语句（忽略大小写，只看非注释行）需要收缩声明。
destructive='\bdrop[[:space:]]+(table|column|schema|type|view)\b|\brename\b|\balter[[:space:]]+column[[:space:]]+[^[:space:]]+[[:space:]]+(set[[:space:]]+data[[:space:]]+)?type\b|\bset[[:space:]]+not[[:space:]]+null\b'
while read -r path; do
  [ -z "$path" ] && continue
  if grep -qE '^[[:space:]]*--[[:space:]]*contract:[[:space:]]*[^[:space:]]' "$path"; then
    echo "$path: contract migration ($(grep -m1 -oE 'contract:.*' "$path"))"
    continue
  fi
  if hits=$(grep -inE "$destructive" "$path" | grep -vE '^[0-9]+:[[:space:]]*--'); then
    echo "::error file=$path::new migration $path has destructive statements; keep it expand-only or add '-- contract: <reason>'"
    echo "$hits"
    fail=1
  fi
done < <(git diff --no-renames --diff-filter=A --name-only "$base" HEAD -- 'migrations/*.sql')

[ "$fail" = 0 ] && echo "migrations are expand-only and immutable"
exit "$fail"
