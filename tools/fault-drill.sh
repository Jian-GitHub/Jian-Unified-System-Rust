#!/usr/bin/env bash
# 故障演练（验收用，运维在能 kubectl 的机器上执行）：逐个停掉一个服务，看其余服务是否按 README 写的那样降级，
# 再恢复，确认恢复与事件发件箱排空。最后打印一张 markdown 汇总表。
#
# 演练的服务：apollo、hephaestus、jquantum-api、hermes-manager（Deployment）与 nats（StatefulSet），每个：
#   1. 基线：全部检查按正常时的期望通过（不通过就跳过这个服务，环境本来就不健康）；
#   2. 记下副本数，缩到 0，等 Pod 消失，再等 --settle 秒（默认 75：盖过 Hephaestus 写请求的 60 秒与
#      JQuantum 吊销快照的 30 秒两道门槛）；
#   3. 按下面的降级表检查其余服务；记下事件发件箱的积压（只报告）；
#   4. 恢复副本数、等 rollout 完成；检查回到基线（最多 --recover-timeout 秒）；积压回落到基线以下（--drain-timeout）。
# 中途退出（出错、Ctrl-C）时把缩掉的服务恢复回去、删掉探测 Pod。
#
# 降级表（README「Apollo 独立部署」「Hephaestus 独立部署」「JQuantum 独立部署」）：
#   apollo 停    hephaestus：/healthz、/readyz 200（Apollo 只报告不影响就绪）；已确认过的会话读请求用缓存（≤15 分钟），
#                写请求 60 秒后 503；jquantum-api：已缓存的公钥照常验签，clusterInfo 200，提交照常（吊销跟随 NATS）
#   hephaestus 停  其余不受影响
#   jquantum-api 停 其余不受影响
#   hermes-manager 停 其余不受影响（信留在账本里，回来后补发）
#   nats 停      apollo、hephaestus、jquantum 照常服务；发件箱积压；jquantum 提交（敏感操作）30 秒后 503
# 停掉的服务自己的检查期望 5xx 或连不上（000）。
#
# 检查（带 * 的要凭据，用环境变量给，经 curl -K - 从标准输入传，不进命令行与进程列表；没给就跳过）：
#   apollo.healthz      GET  <apollo>/healthz                                   200
#   apollo.jwks         GET  <apollo>/.well-known/jwks.json                     200
#   heph.healthz        GET  <hephaestus>/healthz                               200
#   heph.readyz         GET  <hephaestus>/readyz                                200
#   heph.session_anon   GET  <hephaestus>/api/v1/session（无 Cookie）           401
#   heph.read*          GET  <hephaestus>/api/v1/session（HEPH_COOKIE）         200
#   heph.write*         POST <hephaestus>/api/v1/work-records `{}`（HEPH_COOKIE + HEPH_CSRF）400/422：校验失败、什么都不写
#   jq.cluster_anon     POST <jquantum>/v1/job/clusterInfo（无令牌）            401
#   jq.cluster*         POST <jquantum>/v1/job/clusterInfo（JQ_TOKEN）          200
#   jq.submit*          POST <jquantum>/v1/job/submit 只有一个无关字段（JQ_TOKEN）400：缺 ariadne、什么都不建
#   HEPH_COOKIE 形如 `<cookie 名>=<值>`（浏览器里 Hephaestus 的会话 Cookie），HEPH_CSRF 是 /api/v1/session 回的 csrf_token，
#   JQ_TOKEN 是一个 JQuantum 子系统令牌（`jus-server token` 或账户站签发）。
#   Hephaestus 的会话缓存在各 Pod 的内存里：副本多于 1 时，Apollo 停机期间的 heph.read 可能落到没缓存这个会话的 Pod
#   （那就是 401/503，不算 Hephaestus 的缺陷）；演练时 hephaestus 保持 1 个副本，或多跑几次看。
#
# 探测方式：
#   --probe pod（默认）在命名空间里起一个不注入 sidecar 的 curl Pod，直接打 Service（默认地址见下）。
#     命名空间已应用 allow-nothing（默认拒绝）时它进不去，改用 --probe local 与公网地址。
#   --probe local 在本机 curl，地址用 --apollo-url 等给（公网入口）。
# 积压查询（可选）：--psql-target <命名空间>/<Pod 或 deploy/名字>（kubectl exec 进去跑 psql），
#   或 --psql-cmd '<本机命令>'（例如 Postgres 在节点上：'sudo -u postgres psql -d jus'）。两者都没有就不查积压。
#
# 用法：
#   tools/fault-drill.sh --dry-run                       只打印要执行的命令
#   HEPH_COOKIE=… HEPH_CSRF=… JQ_TOKEN=… tools/fault-drill.sh --yes [--only apollo,nats] [--psql-cmd '…']
# 其他参数：--namespace jus  --context <kubectl 上下文>  --settle 75  --recover-timeout 180  --drain-timeout 300
#   --apollo-url URL  --hephaestus-url URL  --jquantum-url URL  --probe-image curlimages/curl:8.11.1
#   --psql-user jus  --psql-db jus
set -euo pipefail

namespace=jus
context=
dry_run=0
yes=0
only=
settle=75
recover_timeout=180
drain_timeout=300
probe=pod
probe_image=curlimages/curl:8.11.1
probe_pod=fault-drill-probe
apollo_url=http://apollo.jus.svc:8080
hephaestus_url=http://hephaestus.jus.svc:8080
jquantum_url=http://jquantum-api.jus.svc:8080
psql_target=
psql_cmd=
psql_user=jus
psql_db=jus

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case $1 in
  --dry-run) dry_run=1 ;;
  --yes) yes=1 ;;
  --only) only=${2:?}; shift ;;
  --namespace) namespace=${2:?}; shift ;;
  --context) context=${2:?}; shift ;;
  --settle) settle=${2:?}; shift ;;
  --recover-timeout) recover_timeout=${2:?}; shift ;;
  --drain-timeout) drain_timeout=${2:?}; shift ;;
  --probe) probe=${2:?}; shift ;;
  --probe-image) probe_image=${2:?}; shift ;;
  --apollo-url) apollo_url=${2:?}; shift ;;
  --hephaestus-url) hephaestus_url=${2:?}; shift ;;
  --jquantum-url) jquantum_url=${2:?}; shift ;;
  --psql-target) psql_target=${2:?}; shift ;;
  --psql-cmd) psql_cmd=${2:?}; shift ;;
  --psql-user) psql_user=${2:?}; shift ;;
  --psql-db) psql_db=${2:?}; shift ;;
  -h | --help) usage 0 ;;
  *) echo "unknown argument: $1" >&2; usage 2 ;;
  esac
  shift
done

case $probe in pod | local) ;; *) echo "--probe must be pod or local" >&2; exit 2 ;; esac
if [ "$dry_run" = 0 ] && [ "$yes" = 0 ]; then
  echo "refusing to run: this scales production services to 0. Add --yes (or --dry-run to see the commands)." >&2
  exit 2
fi

kubectl=(kubectl)
[ -n "$context" ] && kubectl+=(--context "$context")
kubectl+=(-n "$namespace")

# 服务 → 工作负载种类（缩放与恢复用）。
declare -A KIND=([apollo]=deployment [hephaestus]=deployment [jquantum-api]=deployment [hermes-manager]=deployment [nats]=statefulset)
SERVICES=(apollo hephaestus jquantum-api hermes-manager nats)
CHECKS=(apollo.healthz apollo.jwks heph.healthz heph.readyz heph.session_anon heph.read heph.write jq.cluster_anon jq.cluster jq.submit)
# 检查归属的服务：它停了，这条检查期望 5xx 或连不上。
declare -A OWNER=([apollo.healthz]=apollo [apollo.jwks]=apollo [heph.healthz]=hephaestus [heph.readyz]=hephaestus
  [heph.session_anon]=hephaestus [heph.read]=hephaestus [heph.write]=hephaestus [jq.cluster_anon]=jquantum-api
  [jq.cluster]=jquantum-api [jq.submit]=jquantum-api)
# 正常时的期望（状态码的正则）。
declare -A BASE=([apollo.healthz]=200 [apollo.jwks]=200 [heph.healthz]=200 [heph.readyz]=200 [heph.session_anon]=401
  [heph.read]=200 [heph.write]='400|422' [jq.cluster_anon]=401 [jq.cluster]=200 [jq.submit]=400)
# 降级表：「停掉的服务|检查」→ 期望；没列的沿用 BASE。
declare -A DEGRADED=([apollo|heph.write]=503 [nats|jq.submit]=503)
DOWN='5[0-9][0-9]|000'

expect() { # <停掉的服务或空> <检查>
  local down=$1 check=$2
  if [ -n "$down" ] && [ "${OWNER[$check]}" = "$down" ]; then
    echo "$DOWN"
  else
    echo "${DEGRADED[$down|$check]:-${BASE[$check]}}"
  fi
}

say() { echo "[$(date -u +%H:%M:%S)] $*" >&2; }

# 打印并执行；--dry-run 只打印。凭据从不在参数里（经 curl 的 -K - 从标准输入给），打印出来也没有。
run() {
  echo "+ $*" >&2
  [ "$dry_run" = 1 ] && return 0
  "$@"
}

# 一条检查的 HTTP 状态码（连不上是 000）；缺凭据的检查输出 skip。凭据写成 curl 的配置从标准输入读（-K -），
# 不进本机与 Pod 里的进程参数。
probe() {
  local check=$1 url secret=
  local -a args=(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 -K -)
  case $check in
  apollo.healthz) url=$apollo_url/healthz ;;
  apollo.jwks) url=$apollo_url/.well-known/jwks.json ;;
  heph.healthz) url=$hephaestus_url/healthz ;;
  heph.readyz) url=$hephaestus_url/readyz ;;
  heph.session_anon) url=$hephaestus_url/api/v1/session ;;
  heph.read)
    [ -n "${HEPH_COOKIE:-}" ] || { echo skip; return; }
    url=$hephaestus_url/api/v1/session
    secret="cookie = \"$HEPH_COOKIE\""
    ;;
  heph.write)
    [ -n "${HEPH_COOKIE:-}" ] && [ -n "${HEPH_CSRF:-}" ] || { echo skip; return; }
    url=$hephaestus_url/api/v1/work-records
    secret=$(printf 'cookie = "%s"\nheader = "x-csrf-token: %s"' "$HEPH_COOKIE" "$HEPH_CSRF")
    args+=(-X POST -H 'content-type: application/json' --data '{}')
    ;;
  jq.cluster_anon)
    url=$jquantum_url/v1/job/clusterInfo
    args+=(-X POST -H 'content-type: application/json' --data '{}')
    ;;
  jq.cluster)
    [ -n "${JQ_TOKEN:-}" ] || { echo skip; return; }
    url=$jquantum_url/v1/job/clusterInfo
    secret="header = \"authorization: Bearer $JQ_TOKEN\""
    args+=(-X POST -H 'content-type: application/json' --data '{}')
    ;;
  jq.submit)
    [ -n "${JQ_TOKEN:-}" ] || { echo skip; return; }
    url=$jquantum_url/v1/job/submit
    secret="header = \"authorization: Bearer $JQ_TOKEN\""
    args+=(-X POST -F 'fault-drill=1')
    ;;
  esac
  args+=("$url")
  if [ "$dry_run" = 1 ]; then
    run "${args[@]}" >/dev/null
    echo dry-run
  elif [ "$probe" = pod ]; then
    run "${kubectl[@]}" exec -i "$probe_pod" -- "${args[@]}" <<<"$secret" 2>/dev/null || true
  else
    run "${args[@]}" <<<"$secret" 2>/dev/null || true
  fi
}

ROWS=()
record() { # <停掉的服务> <阶段> <检查> <期望> <实际> <结果>
  ROWS+=("| $1 | $2 | $3 | \`${4//|/\\|}\` | $5 | $6 |")
}

# 跑全部检查，逐条记录；返回不通过的条数（skip 与 dry-run 不算）。
checks() { # <停掉的服务或空> <行里的服务名> <阶段> [quiet]
  local down=$1 label=$2 phase=$3 quiet=${4:-} failed=0 check want got verdict
  for check in "${CHECKS[@]}"; do
    want=$(expect "$down" "$check")
    got=$(probe "$check")
    if [ "$got" = skip ] || [ "$got" = dry-run ]; then
      verdict=$got
    elif [[ $got =~ ^($want)$ ]]; then
      verdict=pass
    else
      verdict=FAIL
      failed=$((failed + 1))
    fi
    [ -z "$quiet" ] && record "$label" "$phase" "$check" "$want" "$got" "$verdict"
  done
  return "$failed"
}

# 事件发件箱与邮件账本里还没发出的条数，一行一个 schema：`schema count`。
BACKLOG_SQL="SELECT 'apollo', count(*) FROM apollo.event_outbox WHERE published_at IS NULL AND failed_at IS NULL
UNION ALL SELECT 'hephaestus', count(*) FROM hephaestus.event_outbox WHERE published_at IS NULL AND failed_at IS NULL
UNION ALL SELECT 'jquantum', count(*) FROM jquantum.event_outbox WHERE published_at IS NULL AND failed_at IS NULL
UNION ALL SELECT 'hermes', count(*) FROM hermes.outbox WHERE sent_at IS NULL AND failure IS NULL AND handed_at IS NULL"

backlog() {
  local -a cmd
  if [ -n "$psql_target" ]; then
    cmd=(kubectl)
    [ -n "$context" ] && cmd+=(--context "$context")
    cmd+=(-n "${psql_target%%/*}" exec "${psql_target#*/}" -- psql -U "$psql_user" -d "$psql_db")
  elif [ -n "$psql_cmd" ]; then
    read -r -a cmd <<<"$psql_cmd"
  else
    return 0
  fi
  if [ "$dry_run" = 1 ]; then
    run "${cmd[@]}" -AtF ' ' -c "<backlog query>" >/dev/null
    return 0
  fi
  # 查不到（psql 出错）时输出空：不判断排空，只在汇总里少一行。
  { run "${cmd[@]}" -AtF ' ' -c "$BACKLOG_SQL" | tr '\n' ';' | sed 's/;$//'; } || say "backlog query failed"
}

# 积压回落：每个 schema 的条数不超过基线（基线是 `a 1;b 0;…`）。
drained() { # <基线> <现在>
  local base=$1 now=$2 entry schema n limit
  local -a entries
  IFS=';' read -r -a entries <<<"$now"
  for entry in "${entries[@]}"; do
    read -r schema n <<<"$entry"
    limit=$(tr ';' '\n' <<<"$base" | awk -v s="$schema" '$1 == s { print $2 }')
    [ "${n:-0}" -le "${limit:-0}" ] || return 1
  done
}

# 中途退出时恢复缩掉的服务、删掉探测 Pod。
scaled=
scaled_replicas=
cleanup() {
  if [ -n "$scaled" ]; then
    say "restoring $scaled to $scaled_replicas replicas"
    run "${kubectl[@]}" scale "${KIND[$scaled]}/$scaled" --replicas="$scaled_replicas" || true
  fi
  if [ "$probe" = pod ]; then
    run "${kubectl[@]}" delete pod "$probe_pod" --ignore-not-found --wait=false >/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "$probe" = pod ]; then
  run "${kubectl[@]}" delete pod "$probe_pod" --ignore-not-found >/dev/null
  run "${kubectl[@]}" run "$probe_pod" --image="$probe_image" --restart=Never \
    --annotations=sidecar.istio.io/inject=false --labels=app=fault-drill --command -- sleep 86400 >/dev/null
  run "${kubectl[@]}" wait --for=condition=Ready "pod/$probe_pod" --timeout=120s >/dev/null
fi

for service in "${SERVICES[@]}"; do
  if [ -n "$only" ] && [[ ",$only," != *",$service,"* ]]; then
    continue
  fi
  workload="${KIND[$service]}/$service"
  say "== $service"
  if ! checks "" "$service" baseline; then
    say "$service: baseline is not healthy; skipping this service"
    continue
  fi
  base_backlog=$(backlog)
  if [ "$dry_run" = 1 ]; then
    replicas=1
    run "${kubectl[@]}" get "$workload" -o 'jsonpath={.spec.replicas}' >/dev/null
  else
    replicas=$(run "${kubectl[@]}" get "$workload" -o 'jsonpath={.spec.replicas}')
  fi
  if [ "${replicas:-0}" -lt 1 ]; then
    say "$service has $replicas replicas already; skipping"
    record "$service" down - - "replicas=$replicas" skip
    continue
  fi
  scaled=$service
  scaled_replicas=$replicas
  run "${kubectl[@]}" scale "$workload" --replicas=0
  run "${kubectl[@]}" wait --for=delete pod -l "app=$service" --timeout=180s || true
  say "$service is down; waiting ${settle}s"
  [ "$dry_run" = 1 ] || sleep "$settle"
  checks "$service" "$service" down || true
  down_backlog=$(backlog)
  [ -n "$down_backlog" ] && record "$service" down backlog "(报告)" "$down_backlog（基线 $base_backlog）" info

  run "${kubectl[@]}" scale "$workload" --replicas="$replicas"
  scaled=
  run "${kubectl[@]}" rollout status "$workload" --timeout=300s
  deadline=$((SECONDS + recover_timeout))
  until checks "" "$service" recovered quiet; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      break
    fi
    sleep 5
  done
  checks "" "$service" recovered || true
  if [ -n "$base_backlog" ] && [ "$dry_run" = 0 ]; then
    deadline=$((SECONDS + drain_timeout))
    now=$(backlog)
    until drained "$base_backlog" "$now" || [ "$SECONDS" -ge "$deadline" ]; do
      sleep 10
      now=$(backlog)
    done
    if drained "$base_backlog" "$now"; then
      record "$service" recovered backlog "≤ 基线 $base_backlog" "$now" pass
    else
      record "$service" recovered backlog "≤ 基线 $base_backlog" "$now" FAIL
    fi
  fi
done

failures=0
for row in "${ROWS[@]}"; do
  [[ $row == *"| FAIL |" ]] && failures=$((failures + 1))
done
echo
echo "## 故障演练 $(date -u +%Y-%m-%dT%H:%MZ)（命名空间 $namespace，探测 $probe）"
echo
echo "| 停掉的服务 | 阶段 | 检查 | 期望 | 实际 | 结果 |"
echo "|---|---|---|---|---|---|"
printf '%s\n' "${ROWS[@]}"
echo
echo "不通过：$failures"
[ "$failures" = 0 ]
