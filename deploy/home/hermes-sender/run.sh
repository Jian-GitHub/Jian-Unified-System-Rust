#!/bin/sh
# 由 cron 每分钟调用：没在跑就启动（开机后与崩溃后自动拉起）；在跑则 flock 立即退出。日志超过 20MB 就轮转一次。
cd "$(dirname "$0")" || exit 1
[ -f hermes.log ] && [ "$(stat -c %s hermes.log)" -gt 20971520 ] && mv -f hermes.log hermes.log.1
exec flock -n .run.lock ./hermes --role=sender --config hermes.toml >> hermes.log 2>&1
