# 家里的发信端（hermes --role=sender）

从 JP 的消息总线拉信（`wss://bus.jianunifiedsystem.com`，Cloudflare 隧道 → NATS WebSocket），打开封装，交给本机 Postfix 容器（127.0.0.1:2525）。不连数据库，不需要 sudo。

位置：`~/code/apps/hermes/`（目录 700）

- `hermes`：Release `hermes-sender-fp-<指纹>` 里的 `hermes-x86_64-linux-glibc2.35.tar.gz`，先核对 sha256。
- `hermes.toml`：本目录的样子，其中 `$HOME` 换成实际路径。
- `nkey.seed`（600）：NATS 用户 hermes-sender 的种子，从 JP 的 `/root/nats/nats-hermes-sender.seed` 直接用管道传过来，不落别处。
- `seal.key`（600）：`./hermes keygen-seal seal.key` 生成。打印出来的公钥写进 apollo-config 与 jus.toml 的 `[apollo] mail_seal_public_key`。
- `run.sh` 与 crontab `* * * * * /home/jian/code/apps/hermes/run.sh`：每分钟检查一次，没在跑就启动（flock），开机与崩溃后自动拉起。

## 升级

1. 下载新包、核对 sha256。
2. 留一份 `hermes.prev-<旧指纹>`。
3. `pkill -f "^./hermes --role=sender"`，换上新的 `hermes`，一分钟内 cron 拉起。

回滚就是把 prev 换回来。

## 看它是否正常

- JP 上 hermes-manager 的 `hermes_sender_heartbeats_total` 在涨。
- NATS connz 里有 `hermes-sender`。
- 告警 MailSenderSilent：15 分钟没心跳就报。
