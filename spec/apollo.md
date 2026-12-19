# Apollo 规格：领域不变量

Apollo 是 JUS 的身份与认证上下文。本文用自然语言写下它的领域不变量，每条都对应
`apollo-core` 里至少一个性质测试（proptest）。规格与代码冲突时，以本文为准，先改本文，再改代码。

设计背景见《Apollo 的 Rust 重构：需求与架构设计 v0.1》。Go 版 apollo 只作为需求来源。

## 阅读约定

- **陈述**：不变量本身，一句话。
- **为什么**：它保护的是什么。
- **落实**：它住在代码的哪里，靠类型还是靠检查。
- **测试**：守护它的性质测试，名字以 `invNN_` 开头，可以直接 `cargo test invNN` 运行。
- **不在内核**：内核看不到、只能由外壳保证的那一半。

---

## INV-01 账户始终至少保留一种可用登录方式

**陈述**：一个处于开启状态的账户，在任何时刻都至少拥有一种登录方式（密码、Passkey、第三方身份之一）。

**为什么**：失去全部登录方式的账户等于被永久锁死；Go 版靠“加锁 + SQL COUNT”维护它，分散且脆弱。

**落实**：`credential.rs`。登录方式全部归 `CredentialSet` 一个聚合，判断只有一处：
`ensure_not_last` 拒绝会让集合变空的 `RemovePasskey` 与 `UnlinkIdentity`。账户的生命周期是单向的：
`Unopened → Open → Closed`，开户只发生一次，删除之后一切命令都被拒绝。

**测试**：`inv01_open_account_always_has_a_method`、`inv01_lifecycle_is_one_way`
（任意长度不超过 60 的随机命令序列，每个用例 2000 次）。

**说明**：“集合非空”取决于运行时内容，无法廉价地编码进 Rust 类型，所以用检查加性质测试守护。
这正是将来交给可证明语言最合适的一条。

## INV-02 Passkey 签名计数单调递增（双零除外）

**陈述**：同一个 Passkey 每次断言的签名计数必须严格大于上一次；唯一例外是上一次与这一次都为零。

**为什么**：计数回退是认证器被克隆的信号（WebAuthn §6.1.1）。双零例外是因为许多平台认证器（如 iCloud 钥匙串）从不计数。

**落实**：`values.rs` 的 `SignCount::advance` 只返回更大的值或 `CounterRegression`；
`credential.rs` 的 `RecordAssertion` 必须经过它才能产生 `PasskeyAsserted`。

**测试**：`inv02_sign_count_only_moves_forward`、`inv02_accepted_counts_are_monotonic`、
`inv02_passkey_counts_never_regress`（聚合层面，整个事件流中计数只前进）。

## INV-03 每个挑战会话只能被消费一次，且只能被发起它的流程消费

**陈述**：WebAuthn 挑战、OAuth state、一次性交换码、SSO 授权码，每个都只能被使用一次，
只能在到期前使用，只能被同一种流程使用。

**为什么**：重放挑战是认证协议最常见的攻击面；Go 版用 `kind` 字符串加 `bind bool`、`mode string` 区分流程，组合可能出错。

**落实**：`ceremony.rs`。流程种类是类型参数 `Ceremony<K>`（七种：Passkey 注册、绑定、登录，OAuth，
OAuth 交换码，Google Sheets 连接，SSO 授权码），`consume(self, now)` 按值接收：
消费之后值就不存在了。从存储读回时，`restore` 核对种类标签。

**测试**：`inv03_consumed_only_before_expiry`、`inv03_only_the_originating_flow_can_restore`，
以及模块文档里的两个 `compile_fail` 示例（重复消费、跨流程消费都无法编译）。

**不在内核**：跨副本的单次消费由外壳用 `DELETE … RETURNING` 保证（M1 的适配器测试覆盖并发场景）。

## INV-04 外部身份全局唯一；每个账户每个提供方至多一个

**陈述**：一个 `(provider, subject)` 只属于一个账户；一个账户对每个提供方（GitHub、Google）至多绑定一个身份。

**为什么**：同一个 GitHub 账号能登录两个 JUS 账户，等于身份混淆。

**落实**：`credential.rs`。身份存放在 `BTreeMap<Provider, ExternalSubject>` 中，结构上每个提供方只有一个位置；
`LinkIdentity` 在该位置已被占用时拒绝（`ProviderLinked`），必须先解绑。

**测试**：`inv04_one_identity_per_provider`（事件流中同一提供方的两次绑定之间必有一次解绑）。

**不在内核**：“全局唯一”跨越账户，内核看不到；由数据库唯一约束 `UNIQUE (provider, subject)` 保证，
冲突时外壳返回 `Conflict`。

## INV-05 子系统令牌的权限只能是已知位的非空组合

**陈述**：权限（scope）是 JQuantum = 1、Argus = 2、Hephaestus = 4 的非空按位组合，不存在其他位。
令牌放行一个请求，当且仅当它的权限覆盖请求所需的每一位。

**为什么**：未知位在今天无害，在将来新增子系统时就会变成意外授权。

**落实**：`values.rs` 的 `Scope(NonZeroU8)` 只能经 `from_bits` 构造，未知位或零返回 `None`；
`grant.rs` 的 `Grant::check` 用 `contains` 判断覆盖。

**测试**：`inv05_scope_has_only_known_bits`、`inv05_scope_union_stays_valid`、`inv05_scope_must_cover_request`。

## INV-06 认证版本改变后，旧版本签发的全部会话与令牌立即失效

**陈述**：每个账户有一个只增不减的认证版本。会话与子系统令牌都记录签发时的版本；
只有与当前版本相等时才有效。

**哪些事件让版本前进**：

- 由用户选择：改密、删除 Passkey、解绑第三方身份。三者都带 `sign_out_everywhere`，
  用户勾选“让其他设备退出”时版本前进，否则不变。
- 总是前进：全局登出（`SessionsRevoked`）、删除账户（`Closed`）。
- 从不前进：哈希升级、绑定 Passkey 或第三方身份、记录 Passkey 断言。

版本前进后，外壳立即为发起操作的当前设备签发新令牌：退出的是“其他设备”，当前设备不掉线。

**为什么**：用户说“让所有设备退出”时，系统必须真的做到，而不是等令牌自然过期。

**落实**：`CredentialEvent::bumps_auth_version` 是唯一的判断点，`evolve` 据此递增；
`CredentialSet::accepts` 与 `Grant::check` 都以版本相等为前提。

**测试**：`inv06_auth_version_invalidates_old_sessions`（版本从不后退；前进当且仅当事件要求；之后旧版本被拒绝）、
`inv06_grants_die_with_their_auth_version`。

**决定**（2026-12-19，Jian）：删除 Passkey 与解绑身份是否让其他设备退出，交给用户选择。

## INV-07 邮箱明文只出现在内存中

**陈述**：邮箱明文不会出现在日志、错误信息或持久化数据中；持久化只有密文与带密钥的 HMAC 盲索引。

**为什么**：邮箱是最常被泄露、也最容易被用来关联身份的个人数据。Go 版的查找键是无密钥的 SHA-512，可被字典枚举。

**落实**：`values.rs` 的 `Email` 不实现 `Display`，`Debug` 输出固定占位符；明文只能经名字刻意笨拙的
`expose()` 取出，它只应出现在外壳的加密与盲索引适配器中。`Password` 与 `PasswordHash` 同样处理，
值对象的错误 `Invalid` 只带字段名、从不带原始输入。

**测试**：`inv07_email_never_leaks_through_debug`、`inv07_secrets_never_leak_through_debug`，
以及 `Email` 文档里的 `compile_fail` 示例（`println!("{email}")` 无法编译）。

**不在内核**：“持久化只有密文与盲索引”由外壳的 `crypto.rs` 与 `store.rs` 保证（M1）。

## INV-08 密码策略

**陈述**：密码为 8 到 128 个字符（按 Unicode 字符计），且同时包含大写字母、小写字母、数字和符号。

**为什么**：Go 版的 72 字节上限来自 bcrypt 的算法限制，会让中文等多字节密码提前触顶。Argon2id 没有这个限制，
上限从此只由安全与可用性决定。

**落实**：`values.rs` 的 `Password::parse` 是唯一入口，内容被 `Zeroizing` 包裹，离开作用域即清零。
新密码一律以 Argon2id 哈希；旧 bcrypt 哈希只能经 ETL 进入，并在用户下次密码登录成功时被
`RehashPassword` 透明升级（不让版本前进，用户不会掉线）。

**测试**：`inv08_password_policy`、`inv08_password_policy_any_unicode`（与一个刻意直白的参照实现对照）。

**说明**：“符号”在 Go 版是 Unicode 的标点或符号类别；Rust 标准库没有类别查询，这里取
“ASCII 标点，或既非字母数字、也非空白与控制字符”，对常见输入两者一致。

---

## 内核纯度规则

`apollo-core` 必须保持纯粹，CI 逐条检查：

1. 正式依赖只允许 `jus-kernel`、`thiserror`、`zeroize`。测试依赖只允许 `proptest`。
2. 不出现 `async`、`unsafe`、`std::fs`、`std::net`、`std::process`、`std::thread`、`SystemTime`、`Instant`。
3. 时间与随机数一律由外壳作为参数传入。

新增依赖或放宽规则，必须先修改本节并在 PR 中说明理由。
