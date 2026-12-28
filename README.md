# Jian-Unified-System-Rust

Jian Unified System 的 Rust 实现：一个模块化单体，每个限界上下文由一个纯内核 crate 与一个外壳 crate 组成，
编译进同一个 `jus-server` 二进制。上下文之间直接调用 Rust 函数，不走网络；HTTP 是唯一对外的门。

上下文：**Apollo**（身份与认证）、**Hephaestus**（收入记录）、**JQuantum**（量子电路模拟）、**Hermes**（通信基座与通知邮件），
从 Go 版重写而来。没有 gRPC：唯一的远端调用者是浏览器和 JQuantum 的 Python 客户端，它们都走 HTTP。

## 布局

```
Cargo.toml          workspace：统一 lints 与依赖版本
jus-kernel/         跨上下文的最小共享：AccountId、Timestamp（一个文件；纯，与 *-core 同受 CI 纯度检查）
jus-contracts/      服务之间的线上契约：总线信封、events.<服务>.… 主题、吊销 KV、发信的请求/交付/回报/死信
                    （一个文件；只有数据类型与常量，依赖只许 serde、serde_json、time，CI 检查）
jus-server/         组合根：读配置、装配所有上下文、启动
apollo-core/        Apollo 纯内核：无 async、无 I/O、无 unsafe
  values.rs         全部值对象（INV-02、05、07、08）
  credential.rs     CredentialSet：事件溯源的登录方式聚合（INV-01、02、04、06）
  ceremony.rs       挑战会话的类型状态（INV-03）
  grant.rs          子系统令牌（INV-05、06）
  account.rs        账户资料与联系方式
apollo-guard/       本地验签：每个业务服务链接它；只依赖 apollo-core、jus-kernel、jus-contracts，不依赖 apollo 与 hermes（CI 检查）
  lib.rs            令牌格式、KeySet（唯一的验签路径，Apollo 自己也用）、Verifier（JWKS 拉取与缓存）
  revocations.rs    吊销快照：跟随 NATS KV、单调合并、存进服务自己的 schema
apollo/             Apollo 外壳：每个功能一个文件，用例与路由写在一起；不依赖 hermes-svc、hephaestus、jquantum（CI 检查）
  account.rs        注册、登录、资料、联系方式、改密、删号
  passkey.rs        Passkey 注册、登录、绑定
  oauth.rs          GitHub / Google 登录与绑定、一次性 handoff 码
  grant.rs          子系统令牌、JWKS、在线校验
  sso.rs            浏览器 SSO（授权码 + PKCE）、Google Sheets 代理
  internal.rs       集群内部接口（单独端口 internal_listen）：为 Hermes 管理端封装收件人与正文，只交出密文；
                    Hephaestus 的 SSO（换码、内省、登出）与 Google Sheets 代理
  main.rs           独立服务 apollo：--migrate-only、/healthz、/readyz、对外与内部两个端口；不承载发信与别的服务
  http.rs store.rs crypto.rs   共用：登录态提取、Postgres、密码学
hephaestus-core/    Hephaestus 纯内核（工坊账本，规格 spec/hephaestus.md）：金额、日期、时长的解析与格式
  entry.rs          工作条目：事实 ⊕ 修改、报酬来历、费率卡估价、概览
  sheet.rs          来源表：映射、猜映射、逐行解析、同步计划
  invoice.rs        发票：行项目、草稿刷新、冻结、编号
  pdf.rs            发票 PDF（PDF 内置 Helvetica，无依赖、字节可复现）
hephaestus/         Hephaestus 外壳：经 Apollo SSO 登录的账本 API；不依赖 apollo（CI 检查）
  session.rs        登录、会话、CSRF；端到端测试
  link.rs           通往 Apollo 内部接口的链路（进程内或 HTTP）、会话缓存（故障隔离）；端到端测试
  main.rs           独立服务 hephaestus：--migrate-only、/healthz、/readyz、经 apollo-internal 登录
  ledger.rs         开票人、付款方、工作线、条目、概览、CSV 导出
  sync.rs           Google 连接、来源表、同步的预览与应用
  invoices.rs       发票的草稿、开出、收款、作废与 PDF
jquantum-core/      JQuantum 纯内核：电路结构校验、QuEST C++ 生成、集群容量
  codegen.rs        门表与代码生成
jquantum/           JQuantum 外壳；不依赖 apollo 与 hephaestus（CI 检查）
  lib.rs            提交、取结果、集群信息（Python 客户端的接口），每条路由的敏感度
  auth.rs           令牌校验三选一：在线（单体注入）、本地验签 + 吊销快照、影子比较
  main.rs           独立服务 jquantum-api：--migrate-only、/healthz、/readyz、本地验签
  worker.rs         计算节点：心跳、取作业、mpicxx 编译、mpirun 执行
argus-core/         Argus 纯内核（监控面板，规格 spec/argus.md）：探针与面板的线上契约、滚动平均
  watch.rs          告警规则、服务健康、“持续多久才算数”的判定
argus-agent/        机器上的探针（静态二进制，只上报、不监听、不执行命令）；探测的执行也给面板用
argus/              Argus 面板的后端；不依赖别的服务（CI 检查）
  session.rs        经 Apollo SSO 登录；每个账户只看得到自己的
  enroll.rs         一行命令登记机器：Apollo 令牌换这台机器的密钥
  ssh.rs            经 SSH 代装探针
  fleet.rs          服务器、探针上报、实时推送（SSE）与历史曲线
  services.rs       服务探测、可用率与延迟
  alerts.rs         规则、事件账本、通知（Webhook 与邮件）
  flow.rs           端到端测试
hermes/             通信基座：每个服务都链接它；不依赖任何业务上下文、apollo-guard 与 hermes-svc（CI 检查）
  db.rs             连接池（超时、application_name）与回滚安全的启动迁移：按 schema 迁移、从拆分前的记录基线
  http.rs           HTTP 外壳：错误与信封、请求体、活动审计、客户端 IP、恒定时间比较
  bus.rs            NATS JetStream 连接与发布（Nats-Msg-Id 去重）、各服务的事件发件箱与转发循环
  mail.rs           通知邮件：事务内写发件箱，后台经 SMTP 投递；收件人由组合根注入；经总线请求发信
  telemetry.rs      可观测性（特性 telemetry）：JSON 日志、OTLP 追踪、Prometheus 指标、活动审计；各服务的二进制共用
hermes-svc/         Hermes 的服务：管理端与家里的发信端，二进制 hermes；业务服务不链接它
  map.rs            通信地图即代码：每个身份的 NATS 权限、允许的同步调用（HTTP 路由）、开放的端口；地图指纹
  render.rs         `hermes render`：从地图生成 nats-server.conf、istio-authz.yaml、db-roles.sql、services.md（确定性输出）
  dbroles.rs        数据库角色即代码：每个服务的属主、迁移、运行时三个角色与最小权限（db-roles.sql）
  topology.rs       总线拓扑即代码：stream、消费者、KV 桶（特性 manager 时声明）
  manager.rs        管理端：请求入账、取封好的信（进程内封装或经 Apollo 内部接口）交给总线、记回报、数死信、看心跳（特性 manager）
  sender.rs         家里的发信端：拉信、打开封装、交给本机 Postfix、回报；已发日志去重（特性 sender）
  main.rs           hermes 二进制：--role=manager [--migrate-only]|sender、render、nats-config、keygen-seal、keygen-nkey（特性 cli）
jus-etl/            一次性迁移 Go 版 MySQL → PostgreSQL（默认演练并回滚，打印报告）
  apollo.rs         账户重放成凭证事件、Passkey 格式转换、联系方式加密
migrations/         PostgreSQL 迁移：每个服务一个目录、一个 schema（apollo/ hephaestus/ jquantum/ hermes/ argus/），
                    legacy/ 是拆分前的七条（冻结，只供基线与回滚）
deploy/             镜像（jus-server、apollo、jquantum-api、hephaestus、argus、JQuantum 计算节点、Hermes）与 k8s 清单
jus.example.toml    配置样例
spec/apollo.md      Apollo 的全部不变量，一个文件写完
```

## 可观测性

一个请求留下三种信号，用同一组标识串起来（`request_id`、`trace_id`、`enduser.id`）：

- **日志**：stdout 上的 JSON，一个请求一行访问日志，含路由模板、状态、耗时、活动名与结果、账户。
- **追踪**：OTLP/HTTP 发往 Collector，按 W3C `traceparent` 接上 Istio 网关的链路。
- **指标**：`:9464/metrics`。`jus_http_requests_total`、`jus_http_request_duration_seconds`（RED）、
  `jus_activity_total{action,outcome}`（业务活动）、`jus_db_pool_*`、`jus_uptime_seconds`；
  邮件：`hermes_outbox_pending`、`hermes_outbox_oldest_unsent_seconds`、`hermes_mail_dead_total{by}`、
  `hermes_sender_last_seen_seconds`（家里发信端的心跳，经总线发信时）；
  事件发件箱：`outbox_oldest_unpublished_seconds{schema}`（不含已失败的）、`outbox_failed{schema}`（永远发不出去、
  已跳过、等人处理的条数）、`outbox_failed_total{schema,reason}`。失败的事件修好原因后用 `Outbox::requeue_failed` 重新排队。
  JQuantum 的令牌校验：`jquantum_auth_shadow_total{outcome}`（影子模式的比较，见下）、
  `apollo_revocations_staleness_seconds`（本地吊销快照多久没同步）。

部署在 `deploy/`：`observability.yaml` 是监测栈（Collector 尾部采样、Tempo 7 天、VictoriaMetrics 30 天、
VictoriaLogs 14 天且不超过 4 GiB、Grafana 与 JUS 仪表盘），`istio.yaml` 是网关追踪与访问日志、
切换后的路由、以及把只读流量复制给金丝雀版本的影子验证。

### 通信地图（Hermes 控制面）

谁在总线上发收什么、谁能同步调用谁的哪些路由、每个工作负载开哪些端口，只写在 `hermes-svc/src/map.rs` 一处。
部署用的配置都从它生成，不手写（生成物第一行带地图指纹，对得上就是同一份地图）：

```sh
hermes keygen-nkey nats-<用户>.seed            # 每个 NATS 用户一次：种子进 Secret，公钥写进 users.toml
hermes render --out out/ --users users.toml    # [--mtls strict] [--dry-run] [--gateway-sa ns/sa] [--monitoring-sa ns/sa]
#   out/nats-server.conf  完整的 NATS 配置（只有公钥）→ ConfigMap
#   out/istio-authz.yaml  PeerAuthentication + 默认拒绝的 AuthorizationPolicy → kubectl apply
#   out/db-roles.sql      每个服务的数据库角色与权限（超级用户执行，幂等，不含口令）
#   out/services.md       给人看的通信地图：身份、调用、主题、数据库身份
```

`users.toml` 形如 `[users]` 下 `jus-server = "U…"`；用户名是地图里的 NATS 用户（JQuantum 的是 `jquantum`）。
不给 `--users` 就不生成 NATS 配置：没有用户的 NATS 允许匿名连接。

Istio 的授权只对注入了 sidecar 的工作负载生效，身份来自 mTLS 证书，所以上线顺序是：每个工作负载用与身份同名的
ServiceAccount → 命名空间开启注入、Pod 重建 → 应用 PERMISSIVE 与 `--dry-run` 的策略，看 Envoy 的 shadow 拒绝
统计为零 → 去掉 `--dry-run` 重新生成并应用 → 确认入站全是 mTLS 后 `--mtls strict`。

每个对外接口在路由表里有一个活动名（`apollo.login.password`、`hephaestus.import.commit`……），
失败带具体种类（`denied`、`challenge_failed`、`version_conflict`……）。凭证事件、量子作业、邮件投递
等后台事实写成 `target: "activity"` 的事件。标签全部来自静态表，时间序列的数量有界。

## JQuantum 独立部署

JQuantum 的接口可以作为独立服务 `jquantum-api` 部署（镜像 `deploy/jquantum-api.Dockerfile`），单独发布、单独回滚；
计算节点不变。它本地验签：公钥从 Apollo 的 JWKS 拉取并缓存，吊销跟随 NATS KV（`auth_versions`、`revoked_grants`），
快照存进 jquantum schema。Apollo 停了，已缓存的公钥照常验签；吊销快照超过 30 秒没同步时，提交作业回 503，
取结果与集群信息照常（敏感度见 `jquantum/src/lib.rs` 开头的路由表）。

| 进程 | 令牌校验 | 需要 |
|---|---|---|
| jus-server | `[jquantum] auth = "in_process"`（默认）：Apollo 在线校验 | 无 |
| jus-server | `[jquantum] auth = "shadow"`：按在线校验放行，同时本地验签并比较 | `[bus]`，`[apollo] publish_revocations = true` |
| jquantum-api | 本地验签（唯一方式） | `[auth] jwks_url`、`[bus]`；缺一拒绝启动 |

顺序：先在单体打开 shadow，看 `jquantum_auth_shadow_total` 只有 `agree`（`guard_looser` 说明吊销没送到，必须为 0；
`guard_error` 是快照过旧或拿不到公钥），再部署 jquantum-api 并把网关的 `/v1/job/` 路由切过去。
jquantum-api 不在启动时迁移：initContainer 先跑 `jquantum-api --migrate-only`（Apollo、Hephaestus 的 schema 须已迁移）；
`/readyz` 要求数据库可达、本二进制的 jquantum 迁移都已应用、JWKS 装载过一次。配置（`JQUANTUM_CONFIG`）：

```toml
database_url = "postgres://jquantum:…@postgres.jus.svc:5432/jus"
listen = "0.0.0.0:8080"
max_connections = 4
[auth]
issuer = "https://account.jianunifiedsystem.com"     # 与 [apollo] issuer 一致
audience = "jquantum"
jwks_url = "http://apollo.jus.svc:8080/.well-known/jwks.json"
require_audience = false                             # 旧格式令牌全部到期后打开
[bus]
url = "nats://nats.jus.svc:4222"
nkey_file = "/etc/jquantum/nats.nkey"
name = "jquantum"                                    # NATS 用户名（hermes render 的通信图里是 jquantum，与 events.jquantum.> 一致）
[telemetry]
otlp_endpoint = "http://otel-collector.observability:4318"
```

## Hephaestus 独立部署

Hephaestus 的收入 API 可以作为独立服务 `hephaestus` 部署（镜像 `deploy/hephaestus.Dockerfile`），单独发布、单独回滚。
它是浏览器的 BFF：浏览器看到的接口、Cookie 名与格式和单体里完全相同，单体签发的会话 Cookie 直接可用（反过来也一样），
切换与回滚都不需要重新登录。登录与会话全部经 Apollo 的内部接口（集群内的 `apollo-internal:8081`，网关到不了），
本服务不链接 Apollo 服务端；Google 的刷新令牌不出 Apollo，Apollo 代它读表格，账户取自会话令牌。

| 内部接口（POST，`jus_contracts::internal`） | 请求 | 回应 |
|---|---|---|
| `/internal/v1/sso/exchange` | `{client, code, redirect_uri, verifier}` | 会话 + 不透明会话令牌 |
| `/internal/v1/sso/introspect` | `{client, token}` | 会话（无令牌） |
| `/internal/v1/sso/revoke` | `{client, token}` | `{}` |
| `/internal/v1/sheets/{status,start,finish,read,disconnect}` | `{client, token, state, code, spreadsheet, range}` | `{url, bound, connected, rows}` |

失败是 `{"code":状态码,"message":…,"error":"credentials|forbidden|invalid|not_found|conflict|unavailable"}`；
调用方只信带 `error` 的回答，网关或 Envoy 的 401/403/404 一律按暂时故障处理。单体里的 Hephaestus 在进程内调用
同一张内部路由表（不经网络、不缓存，行为与拆分前相同）。

Apollo 短暂停机时不拖垮 Hephaestus：内省成功的会话按令牌的 SHA-256 缓存在内存里（最多 1 万条，不存原始令牌）。
距上次确认不到 60 秒直接用；超过 60 秒重新内省，Apollo 不可达或 5xx 时读请求（GET/HEAD）用缓存到 15 分钟，
写请求 503（“changes are paused”）；Apollo 明确回答无效时立即逐出并 401。所以吊销的生效延迟平时不超过 60 秒，
Apollo 停机期间写不超过 60 秒、读不超过 15 分钟（只限停机前已确认的会话）。指标
`hephaestus_session_fallback_total{outcome=served|refused}`。

不在启动时迁移：initContainer 先跑 `hephaestus --migrate-only`（Apollo 的 schema 须已迁移）；`/readyz` 要求数据库可达、
本二进制的 hephaestus 迁移都已应用，Apollo 是否可达只报告（`apollo`），不影响就绪。配置（`HEPHAESTUS_CONFIG`）：

```toml
database_url = "postgres://hephaestus:…@postgres.jus.svc:5432/jus"
listen = "0.0.0.0:8080"
max_connections = 6
[apollo]
internal_url = "http://apollo-internal.jus.svc:8081"   # Apollo（今天是 jus-server）的 internal_listen
[hephaestus]                                           # 与 jus.toml 的 [hephaestus] 相同
authorize_url = "https://account.example.com/authorize"
public_url = "https://hephaestus.example.com"
state_secret = "…"                                     # 与单体相同：登录进行中的 state Cookie 跨切换有效
origins = ["https://hephaestus.example.com"]
[bus]                                                  # 可选：转发 hephaestus 的事件发件箱
url = "nats://nats.jus.svc:4222"
nkey_file = "/etc/hephaestus/nats.nkey"
name = "hephaestus"
[telemetry]
otlp_endpoint = "http://otel-collector.observability:4318"
```

顺序：jus-server 打开 `internal_listen`（集群内 Service `apollo-internal:8081`）→ `hermes render` 重新生成并应用授权策略
（hephaestus → apollo:8081 的两条已是 active）→ 部署 hephaestus（ServiceAccount `hephaestus`）→ 网关把 Hephaestus 的
`/api/v1/` 路由从 jus-server 切过去。回滚就是把路由切回 jus-server：会话都在 Apollo 里，谁签发的都通用。

## Argus

服务器与服务监控面板，独立服务 `argus`（镜像 `deploy/argus.Dockerfile`，清单与上线步骤 `deploy/argus.yaml`）。
规则见 `spec/argus.md`。配置（`ARGUS_CONFIG`）：

```toml
database_url = "postgres://postgres.jus.svc:5432/jus"   # 用户名与口令来自环境变量 PGUSER、PGPASSWORD
[apollo]
internal_url = "http://apollo-internal.jus.svc:8081"
[argus]
authorize_url = "https://account.example.com/authorize"
public_url = "https://argus.example.com"                # 前端；/api 由它代理到本服务
agent_url = "https://argus-api.example.com"             # 探针直达本服务的地址
state_secret = "…"                                      # 至少 32 个字符
cluster_owner = 1                                       # 这个集群是哪个 Apollo 账户的：只有他看得到集群的流量、能探测内网
metrics_url = "http://victoria-metrics.observability:8428"   # 可选：开启“指标”探测与流量页
logs_url = "http://victoria-logs.observability:9428"         # 可选：入口网关的访客来自哪里（流量页的地球）
# 不经过 nginx 与网关的域名，来处由每人在网页设置里接上自己的 Cloudflare，不用在这里配
geoip = "/usr/share/geoip/GeoLite2-City.mmdb"           # 可选：把地址换成国家与城市；不给就没有地球
language = "zh"                                         # Webhook 与邮件的语言（zh en ja ko）；手机按应用自己的
utc_offset_minutes = 720                                # 通知里的时区
[bus]                                                   # 可选：邮件通知
url = "nats://nats.jus.svc:4222"
nkey_file = "/etc/argus/nats.nkey"
name = "argus"
[telemetry]
otlp_endpoint = "http://otel-collector.observability:4318"
```

机器上的探针：`curl -fsSL <agent_url>/install.sh | sudo sh`，每台机器都是这一条，要求 systemd。它会要一枚 Apollo 令牌
（作用域含 Argus）；命令与去生成令牌的链接都在面板的“添加服务器”里，那里也能改用 SSH 代装（鉴权见规格 §2）。脚本是
`deploy/argus-agent/install.sh`，编进 argus 的镜像；二进制由 `.github/workflows/argus-agent.yml` 构建
（x86_64 与 aarch64，静态链接），也装在 argus 的镜像里，由面板给出，机器不用连 GitHub。
再跑一次就是升级，`| sudo sh -s -- --uninstall` 卸载干净。机器上有 nginx 时，脚本会问要不要把它的站点画进流量图
（多一项读文件的权限，见规格 §4）。

## Apollo 独立部署

Apollo 可以作为独立服务 `apollo` 部署（镜像 `deploy/apollo.Dockerfile`），单独发布、单独回滚。它只有身份与认证：
对外接口（`listen`，网关路由到这里）与集群内部接口（`internal_listen`，Service `apollo-internal:8081`，网关到不了；
独立部署时必填），配置了 `[bus]` 时启动先补发吊销、再转发 apollo 的事件发件箱。不承载 Hermes 管理端、不投递邮件、
不挂 JQuantum 与 Hephaestus；照抄 jus.toml 时 `[hermes]`、`[hermes_manager]`、`[hephaestus]`、`[jquantum]`、`[worker]`
被忽略，启动日志逐个告警。

Apollo 自己不发信（没有验证码、找回密码之类的邮件）。与邮件有关的只有两处，都是“收件地址归 Apollo”：
内部接口的封好的信（`internal::seal_mail`，独立的 Hermes 管理端经它取密文，需要 `[apollo] mail_seal_public_key`），
以及单体组合根注入给进程内投递的 `account::notification_target`（只在 jus-server 里）。所以拆出 Apollo 不需要改
任何发信路径，通信地图里 apollo 也不发 `mail.requested.v1`。

不在启动时迁移：initContainer 先跑 `apollo --migrate-only`（apollo 是依赖链的头，不需要别的 schema）；`/readyz` 要求数据库
可达、本二进制的 apollo 迁移都已应用。配置（`APOLLO_CONFIG`）：

```toml
database_url = "postgres://apollo:…@postgres.jus.svc:5432/jus"
listen = "0.0.0.0:8080"
internal_listen = "0.0.0.0:8081"                       # 必填：Hermes 管理端与 Hephaestus 只经它找 Apollo
max_connections = 8
cors_origins = ["https://account.example.com"]         # 与 jus.toml 相同
[apollo]                                               # 与 jus.toml 的 [apollo] 相同（含 [apollo.keys]，同一套密钥）
frontend_url = "https://account.example.com"
publish_revocations = true
mail_seal_public_key = "…"                             # 家里发信端的公钥：内部接口为管理端封信
# … keys、webauthn、github、google、sheets、sso_clients 原样照抄
[bus]                                                  # 可选：吊销补发与 apollo 发件箱的转发
url = "nats://nats.jus.svc:4222"
nkey_file = "/etc/apollo/nats.nkey"
name = "apollo"                                        # 通信地图里的 NATS 用户 apollo（users.toml 加它的公钥）
[telemetry]
otlp_endpoint = "http://otel-collector.observability:4318"
```

切换顺序（每一步都能单独回滚；单体的代码不用改，只改配置、Service 与路由）：

1. **发信交给独立的 Hermes 管理端。** 部署 `hermes --role=manager`（`[hermes_manager] apollo_internal_url =
   "http://apollo-internal.jus.svc:8081"`），确认 jus.toml 的 `[apollo] mail_seal_public_key` 与发信端的公钥相同，
   看到管理端交付、`mail.result.v1` 回报正常后，从 jus.toml 删掉 `[hermes_manager]` **和** `[hermes]` 两段：
   只删 `[hermes_manager]` 时 jus-server 会退回直连 SMTP，变成第三条投递路径。之后 jus-server 的启动日志
   “Hermes is not configured: notification emails stay in the outbox” 是预期的：信由管理端从同一张账本投递。
   两个投递循环同时跑是安全的：都按 `hermes.outbox` 的租约逐封领取，每封只交付一次；代价是双倍的轮询与封装负载，
   且两边必须用同一把发信端公钥（进程内用 `[hermes_manager] seal_public_key`，管理端经 Apollo 用
   `mail_seal_public_key`），否则一半的信发信端打不开。jus-server 只要配置了 `[bus]` 就还跑一份控制面
   （入账、回报、死信、心跳），与管理端共享持久消费者，每条消息只由一方处理，无害；仪表盘上
   `hermes_mail_dead_total` 按 sum、`hermes_sender_last_seen_seconds` 按 min 看。
   回滚：把两段加回 jus.toml、滚动重启 jus-server，再把管理端缩到 0。
2. **Apollo 独立运行，流量切过去。** 用户 `apollo` 的 NKey 加进 users.toml、`hermes render` 重新生成 NATS 配置
   （热加载）；部署 apollo（ServiceAccount `apollo`，`[apollo.keys]` 与 jus.toml 完全相同，同一个数据库）。
   两边同时在线是安全的：令牌、会话与 Cookie 由同一套密钥签发、状态全在数据库里，谁签发的另一边都认；
   发件箱转发并存无害（租约 + 消息 id 去重），吊销补发重复无害（KV 只留最新值）。apollo 就绪后：
   网关的 Apollo 路由（harmoniacore 的 `apollo-api-vs`）目的地从 `jus-server.jus.svc:8080` 改成 `apollo.jus.svc:8080`；
   Service `apollo-internal` 的选择器从 `app: jus-server` 改成 `app: apollo`（Hephaestus、管理端随之改连 apollo；
   apollo 的容器端口要与 jus-server 同名：8080 叫 `http`、8081 叫 `http-internal`，Service 按名字找 targetPort）；
   jquantum-api 的 `jwks_url` 所指的 Service 同样指向 apollo。
   回滚：路由与两个选择器改回 jus-server，jus-server 一直在跑、状态都在数据库里，不需要任何人重新登录。
3. **单体缩到 0。** 确认没有流量再到 jus-server：`sum(rate(jus_http_requests_total{app="jus-server"}[30m]))`
   为 0（只剩探针，探针不计入），内部接口也没有请求。然后 `kubectl scale deploy/jus-server --replicas=0`，
   Deployment、jus.toml 与镜像都留着作回滚。计算节点（`jus-server worker`）是另一个工作负载，不受影响。
   回滚：`--replicas=1`，再按第 2 步的回滚把路由改回。运维命令 `jus-server token` 仍可用 jus-server 镜像一次性执行。

Apollo 停机时其他服务的表现：

| 服务 | Apollo 停了 |
|---|---|
| hephaestus | 已确认过的会话：读请求用缓存到 15 分钟，写请求 60 秒后 503；新登录失败 |
| jquantum-api | 已缓存的公钥照常验签；吊销快照跟随 NATS KV，不依赖 Apollo，提交与取结果照常；只是拿不到新令牌 |
| argus | 已确认过的会话可以继续看到 1 小时，改设置 60 秒后 503；探测、告警、Webhook 与手机应用照常；新登录失败 |
| hermes（管理端） | 取封好的信失败（2 秒超时），信留在账本里按退避重试，72 小时内 Apollo 回来就补发；入账照常 |
| hermes（发信端） | 无信可发，心跳照常 |
| jus-server（第 3 步之前） | 它自己承载一份 Apollo，不受影响；第 2 步之后流量不到它 |
| 浏览器 | 账户站的登录、注册、改密不可用；已签发的令牌在本地验签的服务里照常 |

### 数据库角色（按服务）

一个库 `jus`，每个服务一个 schema、三个角色（`hermes render` 的 `db-roles.sql`，从地图的 `db` 生成）：

| 角色 | 登录 | 权限 | 谁用 |
|---|---|---|---|
| `<r>_owner` | 否 | 拥有本 schema 与其中全部对象；属主之外只有 `REFERENCES (id) ON apollo.account`（将来的外键） | 只经迁移角色 |
| `<r>_migrator` | 是，最多 3 条 | 属主的成员（INHERIT FALSE），登录即 `SET ROLE <r>_owner`：建的对象归属主 | initContainer `--migrate-only` |
| `<r>` | 是，池的两倍 | 本 schema 的 DML、序列取值，迁移记录只读；`statement_timeout`、事务内空闲 30 秒 | 服务本身 |

`<r>` 是 apollo（池 8）、hephaestus（6，statement_timeout 60 秒：导入时同一所有者的写在咨询锁上等）、jquantum（4）、
hermes（4）、argus（4），其余 15 秒。运行时角色没有任何跨 schema 的权限：外键以表的属主身份执行，所以 Apollo 删账户能级联
到别的 schema，别的服务插入引用 `apollo.account` 的行也不需要读它。库的 CONNECT、TEMPORARY 从 PUBLIC 收回。

`hermes::db::migrate_schema` 在已是最新时不发任何 DDL（运行时角色也能走），镜像 `public._sqlx_migrations` 在角色碰不到
别的 schema 时跳过（只为拆分前的镜像回滚；服务改用自己的角色后它们已不是回滚目标）。共用角色 `jus` 不删不减：它是
每个属主的成员，读写、迁移全部 schema 的能力不变，是每一步的回滚路径。上线：超级用户执行 `db-roles.sql`
（`\password` 设口令）→ 一次只切一个服务：配置的 `database_url` 去掉用户名与口令，initContainer 的环境变量
`PGUSER=<r>_migrator`、主容器 `PGUSER=<r>`，`PGPASSWORD` 各取自自己的 Secret（sqlx 在 URL 里没有用户时读它们）
→ 就绪、没有 permission denied → 下一个。回滚：PGUSER/PGPASSWORD 改回 `jus`（或 URL 写回 `jus:…@`）。计算节点（`jus-server worker`）与 jus-server 仍用 `jus`。

故障演练：`tools/fault-drill.sh`（运维执行，`--dry-run` 先看命令，`--yes` 才真的缩容）逐个停掉 apollo、hephaestus、
jquantum-api、hermes-manager、nats，按上面各节写的降级表检查其余服务，恢复后确认回到基线、发件箱排空，打印汇总表。

## 代码组织原则

理解或修改一个功能，最多打开两个文件：内核里一个，外壳里一个。

- 按功能成文件，不按技术层碎拆；一个功能的用例、路由、类型写在同一个文件里。
- 文件正常 150 到 600 行（含同文件测试）；超过 800 行 CI 警告，按概念拆分。
- 目录不超过两层；测试与被测代码同文件。
- trait 只在已有两个实现时存在；不为想象中的将来预建抽象。

## 迁移规则

每个服务都必须能单独回滚（`kubectl rollout undo`），所以迁移采用「扩展—收缩」两步走，CI 检查
（`tools/check-migrations.sh`）：

- **每个服务只迁移自己的 schema**：迁移放在 `migrations/<schema>/`，应用记录在 `<schema>._sqlx_migrations`
  （`hermes::db::migrate_schema`）。依赖顺序是 apollo → hephaestus → jquantum → hermes → argus（外键指向 `apollo.account`，
  部分表以 Apollo、Hephaestus 的同名表为模板）：过渡期的 jus-server 按这个顺序全部迁移，拆开的服务部署时 Apollo 在前。
  新迁移只建、改本服务 schema 里的对象。
- **已有迁移不可变**：已合入的迁移文件不许修改、删除、改名；要改结构就加一条新迁移。
- **新迁移只做扩展**：加表、加可空列或带默认值的列、加索引。旧版本代码必须能在新结构上照常读写。
- **收缩单独一步**：`DROP TABLE/COLUMN`、`RENAME`、改列类型、`SET NOT NULL` 只能在不再读写它的版本
  全部下线之后做，并在文件里写一行 `-- contract: <理由>`。
- 启动时忽略库里「已应用但本二进制不认识」的迁移（回滚后的旧镜像正是这种情况），已知迁移的校验和不符仍拒绝启动。

**拆分（唯一一次改写）**：拆分前的七条迁移跨 schema，记在 `public._sqlx_migrations`。它们原样（100% 相同）移进
`migrations/legacy/` 冻结，按 schema 拆成同版本号的文件，语句逐字相同（测试 `split_is_faithful` 核对），唯一的差别是
`CREATE SCHEMA` 加了 `IF NOT EXISTS`（记录表就在该 schema 里，要先建 schema）。CI 只在这一次允许顶层迁移移进
`legacy/`；之后顶层没有迁移，`legacy/` 不许再动，新迁移也不许复用旧版本号。

- **基线**：某个 schema 还没有任何记录、而 `public._sqlx_migrations` 存在时（生产库），把本 schema 中版本已记在
  那里的迁移直接记为已应用，不重跑；旧记录的校验和必须与 `legacy/` 相符。在 sqlx 的迁移锁里、一个事务完成，
  几个 Pod 同时启动也只做一次。
- **两个方向的回滚**：拆分前的镜像只认 `public._sqlx_migrations` 与七条旧迁移。新镜像在某个旧版本拆出的各部分都已
  应用后把它补记进 `public` 表（新镜像从头建的库也一样），所以旧镜像回滚上来什么都不重跑；拆分之后的新迁移只记在
  各 schema 自己的表里，旧镜像看不到，照常启动。

## 开发

```sh
cargo test                       # 全部测试，含性质测试
cargo test invNN                 # 只跑某条不变量，例如 cargo test inv01
cargo clippy --all-targets -- -D warnings

# 集成测试需要 PostgreSQL；不设置这个变量时自动跳过
JUS_TEST_DATABASE_URL=postgres://postgres@localhost:5432/jus cargo test

cargo run -p jus-server -- keygen   # 生成密钥
JUS_CONFIG=jus.toml cargo run -p jus-server -- migrate   # 只迁移（全部 schema，按依赖顺序）就退出
JUS_CONFIG=jus.toml cargo run -p jus-server
JUS_CONFIG=jus.toml cargo run -p jus-server -- worker   # JQuantum 计算节点（需要 MPI 与 QuEST）
JQUANTUM_CONFIG=jquantum-api.toml cargo run -p jquantum --bin jquantum-api   # JQuantum 接口作为独立服务
HEPHAESTUS_CONFIG=hephaestus.toml cargo run -p hephaestus --bin hephaestus     # Hephaestus 作为独立服务
APOLLO_CONFIG=apollo.toml cargo run -p apollo --bin apollo                       # Apollo 作为独立服务
ARGUS_CONFIG=argus.toml cargo run -p argus --bin argus                           # Argus 面板的后端
ARGUS_URL=http://localhost:8080 ARGUS_KEY=… cargo run -p argus-agent             # 探针（--once 只打印本机读数）

# 换邮箱密钥（不停机）：keygen 生成新的一对，旧私钥移到 retired_email_private，重启 apollo；
# 全部旧实例退出后运行下面这条，两次都成功且第二次 resealed=0，再删掉 retired_email_private 并重启。
# email_index 不能跟着换：它是登录邮箱的查找键，换了就找不到账户。
APOLLO_CONFIG=apollo.toml cargo run -p apollo --bin apollo -- --reseal

# 切换：先演练，读报告，再加 --commit。[apollo.keys] 要能解开 Go 版的信封：Go 版的 ML-KEM 私钥放在 email_private 或 retired_email_private。
JUS_CONFIG=jus.toml cargo run -p jus-etl -- --apollo mysql://… --hephaestus mysql://… \
    --jquantum mysql://… --jquantum-dir /path/to/BaseUserDir
```

## 里程碑

- **M0** 规格与内核：workspace、CI、`spec/apollo.md`、`apollo-core` 与全部性质测试。
- **M1** 外壳与技术验证：`apollo` 外壳、Postgres 存储、Passkey 与 ML-KEM 两个 spike。
- **M2** 契约测试：同一套黑盒套件同时跑 Go 版与 Rust 版。
- **M3** ETL 与切换：MySQL → PostgreSQL 一次性迁移。
- **M4** 收尾：其余上下文并入同一进程，下线 Go 版。
