//! Apollo 的外壳：用例编排、HTTP 入口、Postgres 与密码学适配。
//!
//! 每个功能一个文件，用例与路由写在一起，从上到下一次读完：
//! `account`（注册、登录、资料）、`passkey`、`oauth`、`grant`（子系统令牌）、`sso`（浏览器 SSO 与 Sheets）、
//! `internal`（只给集群内其他服务的内部接口，单独的监听端口）。
//! 共用的部分：`http`（登录态；错误与信封在 `hermes::http`）、`store`（事件流、资料、握手）、`crypto`。
//! 验签基座在 `apollo-guard`（只有公钥，其他服务链接它）；Apollo 签发与自己验签也用它的 `KeySet` 与令牌格式。
//!
//! 同一进程里的其他上下文（Hephaestus、JQuantum）直接调用 [`Apollo`] 的公开方法，不走网络。

pub mod account;
mod app_login;
pub mod crypto;
pub mod grant;
pub mod http;
pub mod internal;
pub mod oauth;
pub mod passkey;
pub mod sso;
pub mod store;

use std::sync::Arc;
use std::time::Duration;

use apollo_core::credential::{CredentialCommand, CredentialEvent, CredentialSet, decide, evolve};
use apollo_core::values::AuthVersion;
use axum::Router;
use jus_kernel::{AccountId, Timestamp};
use serde::Deserialize;
use sqlx::PgPool;

pub use apollo_core as core;

use crate::crypto::{Passwords, Tokens, Vault};
use crate::http::{Session, credential};
use hermes::http::{AppError, AppResult, Data};
use serde_json::{Value, json};

/// Apollo 的全部配置，来自 jus.toml 的 `[apollo]` 段。密钥一律 Base64。
#[derive(Clone, Deserialize)]
pub struct Config {
    /// OAuth 回调结束后跳回的前端地址。
    pub frontend_url: String,
    #[serde(default = "default_language")]
    pub default_language: String,
    /// 账户令牌有效期（小时）。
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
    /// 子系统令牌有效期（天）。
    #[serde(default = "default_grant_days")]
    pub grant_days: u64,
    /// GeoLite2 数据库路径；不配置则地区一律为 UNKNOWN。
    pub geoip: Option<String>,
    pub keys: Keys,
    pub webauthn: WebAuthnConfig,
    pub turnstile: Option<oauth::TurnstileConfig>,
    pub github: Option<oauth::ProviderConfig>,
    pub google: Option<oauth::ProviderConfig>,
    pub sheets: Option<oauth::ProviderConfig>,
    #[serde(default)]
    pub sso_clients: Vec<sso::ClientConfig>,
    /// 令牌的签发者（`iss`），各服务的验签配置必须与它一致。
    #[serde(default = "default_issuer")]
    pub issuer: String,
    /// 把认证版本的前进与子系统令牌的吊销写进事件发件箱，经 NATS KV 让其他服务本地拒绝。
    /// 发件箱只有配置了 `[bus]` 才会转发，所以 NATS 部署之前保持关闭，免得发件箱无限增长。
    #[serde(default)]
    pub publish_revocations: bool,
    /// 家里发信端的 X25519 公钥（Base64，`hermes keygen-seal` 打印）。配置后内部接口才能为 Hermes 管理端封装收件人；
    /// 不配置时该接口回 503，信留在 Hermes 的账本里等。
    #[serde(default)]
    pub mail_seal_public_key: Option<String>,
}

#[derive(Clone, Deserialize)]
pub struct Keys {
    pub email_public: String,
    pub email_private: String,
    /// 退役的邮箱私钥：只解不封，`apollo --reseal` 跑完就删掉。
    #[serde(default)]
    pub retired_email_private: Vec<String>,
    pub email_index: String,
    pub signing: String,
    pub previous_signing: Option<String>,
    /// 退役签名密钥的公钥（Base64）：只验不签，留在 JWKS 里直到用它签发的令牌全部到期。
    #[serde(default)]
    pub retired_public: Vec<String>,
    /// OAuth 浏览器绑定 Cookie 的 HMAC 密钥。
    pub cookie: String,
}

impl Keys {
    pub fn vault(&self) -> Result<Vault, crypto::KeyError> {
        Vault::new(
            &self.email_public,
            &self.email_private,
            &self.retired_email_private,
            &self.email_index,
        )
    }
}

#[derive(Clone, Deserialize)]
pub struct WebAuthnConfig {
    pub rp_id: String,
    pub rp_name: String,
    pub origins: Vec<String>,
}

fn default_language() -> String {
    "en".into()
}
fn default_session_hours() -> u64 {
    24 * 7
}
fn default_grant_days() -> u64 {
    90
}
fn default_issuer() -> String {
    apollo_guard::DEFAULT_ISSUER.into()
}

pub struct Apollo {
    pub(crate) db: PgPool,
    pub(crate) config: Config,
    pub(crate) vault: Vault,
    pub(crate) passwords: Passwords,
    pub(crate) tokens: Tokens,
    pub(crate) webauthn: webauthn_rs::Webauthn,
    pub(crate) geo: Option<maxminddb::Reader<Vec<u8>>>,
    pub(crate) web: reqwest::Client,
    pub(crate) mail_seal: Option<crypto_box::PublicKey>,
    pub(crate) attempts: app_login::Attempts,
}

impl Apollo {
    pub fn new(db: PgPool, config: Config) -> anyhow::Result<Arc<Self>> {
        let k = &config.keys;
        let vault = k.vault()?;
        let tokens = Tokens::new(
            &k.signing,
            &k.retired_public,
            k.previous_signing.as_deref(),
            &config.issuer,
            Duration::from_secs(config.session_hours * 3600),
        )?;
        let webauthn = passkey::build(&config.webauthn)?;
        let geo = config
            .geoip
            .as_deref()
            .map(maxminddb::Reader::open_readfile)
            .transpose()?;
        let web = reqwest::Client::builder().timeout(Duration::from_secs(8)).build()?;
        let mail_seal = internal::seal_key(config.mail_seal_public_key.as_deref())?;
        Ok(Arc::new(Self {
            db,
            config,
            vault,
            passwords: Passwords::new(),
            tokens,
            webauthn,
            geo,
            web,
            mail_seal,
            attempts: Default::default(),
        }))
    }

    /// 前端与子系统可见的全部路由。
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .merge(account::routes())
            .merge(passkey::routes())
            .merge(oauth::routes())
            .merge(grant::routes())
            .merge(sso::routes())
            .merge(app_login::routes())
            .with_state(self.clone())
    }

    /// 只给集群内其他服务的内部接口（`/internal/v1/…`）。由组合根挂在单独的监听端口上，从不并进 [`Self::router`]。
    pub fn internal_router(self: &Arc<Self>) -> Router {
        internal::routes().with_state(self.clone())
    }

    pub(crate) fn now(&self) -> Timestamp {
        store::from_time(time::OffsetDateTime::now_utc())
    }

    /// 校验账户令牌：签名、到期、以及认证版本与当前一致（INV-06）。
    pub async fn authenticate(&self, token: &str) -> AppResult<Session> {
        let (account, version) = self
            .tokens
            .verify_account(token, self.now())
            .ok_or(AppError::Credentials)?;
        match store::auth_version(&self.db, account).await? {
            Some(current) if current == version.get() => {
                hermes::http::record_user(account);
                Ok(Session {
                    account,
                    auth_version: version,
                })
            }
            _ => Err(AppError::Credentials),
        }
    }

    /// 运维命令 `jus-server token` 用：与登录签发的令牌完全相同。
    pub async fn issue_for_operator(&self, account: AccountId) -> AppResult<String> {
        self.issue(account).await
    }

    /// 为账户当前的认证版本签发令牌。
    pub(crate) async fn issue(&self, account: AccountId) -> AppResult<String> {
        let version = store::auth_version(&self.db, account)
            .await?
            .ok_or(AppError::Credentials)?;
        hermes::http::record_user(account);
        Ok(self
            .tokens
            .issue_account(account, AuthVersion::new(version), self.now()))
    }

    /// 改密、删 Passkey、解绑身份之后的回应。选择了“让其他设备退出”时，认证版本已前进，
    /// 包括当前令牌在内的旧令牌全部失效；这里为发起操作的当前设备签发新令牌，它不掉线（INV-06）。
    pub(crate) async fn after_credential_change(&self, account: AccountId, signed_out: bool) -> AppResult<Data<Value>> {
        if signed_out {
            Ok(Data(json!({ "ok": true, "token": self.issue(account).await? })))
        } else {
            Ok(hermes::http::done())
        }
    }

    /// 对凭证聚合执行一条命令：加载 → 内核判断 → 同一事务追加事件并更新投影。
    /// 并发写入导致乐观锁失败时，整条命令重试一次。`make` 在看到当前状态后才构造命令
    /// （例如先验证旧密码），所以它可能被调用两次。
    pub(crate) async fn execute(
        &self,
        account: AccountId,
        mut make: impl FnMut(&CredentialSet) -> AppResult<CredentialCommand>,
    ) -> AppResult<(CredentialEvent, CredentialSet)> {
        for attempt in 0..2 {
            let mut tx = self.db.begin().await?;
            let loaded = store::load_credentials(&mut tx, account).await?;
            let event = decide(&loaded.state, make(&loaded.state)?).map_err(credential)?;
            let after = evolve(loaded.state, &event);
            match store::append(&mut tx, account, loaded.seq, &after, &event, self.now()).await {
                Ok(_) => {
                    if event.bumps_auth_version() {
                        grant::auth_version_bumped(self, &mut tx, account, after.auth_version()).await?;
                    }
                    tx.commit().await?;
                    audit_credential(account, &event);
                    return Ok((event, after));
                }
                Err(AppError::Unavailable(reason)) if attempt == 0 && reason.starts_with("concurrent") => continue,
                Err(e) => return Err(e),
            }
        }
        Err(AppError::unavailable("credential change kept conflicting"))
    }

    /// 在同一事务里建账户并写下它的第一个事件。
    pub(crate) async fn open(
        &self,
        tx: &mut sqlx::PgConnection,
        account: AccountId,
        cmd: CredentialCommand,
    ) -> AppResult<()> {
        let event = decide(&CredentialSet::default(), cmd).map_err(credential)?;
        let after = evolve(CredentialSet::default(), &event);
        store::append(tx, account, 0, &after, &event, self.now()).await?;
        Ok(())
    }

    /// 子系统令牌的在线校验，供同进程的 JQuantum 等上下文调用。
    pub async fn check_grant(&self, token: &str, required: apollo_core::values::Scope) -> AppResult<AccountId> {
        grant::check(self, token, required).await
    }

    /// 当前的公钥集（与 `/.well-known/jwks.json` 相同）。同进程的上下文本地验签时直接取，不必经 HTTP。
    pub fn jwks(&self) -> Value {
        self.tokens.jwks()
    }

    /// 启动时把现存的吊销全量补发一遍（见 [`grant::republish_revocations`]）。
    pub async fn republish_revocations(&self) -> AppResult<usize> {
        grant::republish_revocations(self).await
    }

    /// 是否把吊销写进事件发件箱（`[apollo] publish_revocations`）。
    pub fn publishes_revocations(&self) -> bool {
        self.config.publish_revocations
    }

    /// 独立服务接上总线：补发吊销，再起 apollo 发件箱的转发（见 [`grant::start_relay`]）。
    pub async fn start_relay(&self, bus: hermes::bus::Bus) -> tokio::task::JoinHandle<()> {
        grant::start_relay(self, bus).await
    }

    /// 浏览器 SSO 会话的内省（Hephaestus 经内部接口调用 [`sso::introspect`]；这里给测试与运维）。
    pub async fn introspect_sso(&self, client: &str, token: &str) -> AppResult<sso::SessionView> {
        sso::introspect(self, client, token).await
    }
}

/// 凭证聚合的每个已提交事件都留一条审计：它是账户安全史的事实，与触发它的接口（访问日志里的活动）互相印证。
/// 只记事件种类与是否让其他设备退出，从不记哈希、密钥材料或外部账号。
fn audit_credential(account: AccountId, event: &apollo_core::credential::CredentialEvent) {
    tracing::info!(
        target: "activity",
        action = %format_args!("apollo.credential.{}", store::encode_event(event).0),
        account = account.get(),
        signed_out_everywhere = event.bumps_auth_version(),
        "credential event"
    );
}

impl Config {
    /// 一套临时密钥的最小配置：本地开发与集成测试用，进程退出即作废。
    pub fn ephemeral(frontend_url: &str) -> Self {
        use base64::Engine;
        let (email_public, email_private) = Vault::generate();
        let random = || {
            use rand_core::RngCore;
            let mut b = [0u8; 32];
            rand_core::OsRng.fill_bytes(&mut b);
            base64::engine::general_purpose::STANDARD.encode(b)
        };
        let host = url::Url::parse(frontend_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "localhost".into());
        Self {
            frontend_url: frontend_url.into(),
            default_language: default_language(),
            session_hours: default_session_hours(),
            grant_days: default_grant_days(),
            geoip: None,
            keys: Keys {
                email_public,
                email_private,
                retired_email_private: Vec::new(),
                email_index: random(),
                signing: Tokens::generate_seed(),
                previous_signing: None,
                retired_public: Vec::new(),
                cookie: random(),
            },
            webauthn: WebAuthnConfig {
                rp_id: host,
                rp_name: "JUS".into(),
                origins: vec![frontend_url.into()],
            },
            turnstile: None,
            github: None,
            google: None,
            sheets: None,
            sso_clients: Vec::new(),
            issuer: default_issuer(),
            publish_revocations: false,
            mail_seal_public_key: None,
        }
    }
}

/// 端到端流程：真实的 Postgres，真实的路由，从注册一路走到 SSO 与删号。
/// 需要环境变量 `JUS_TEST_DATABASE_URL`；没有就跳过（CI 里有 Postgres 服务）。
#[cfg(test)]
pub(crate) mod flow {
    use super::*;
    use axum::body::Body as HttpBody;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    pub async fn database() -> Option<PgPool> {
        let url = std::env::var("JUS_TEST_DATABASE_URL").ok()?;
        let db = PgPool::connect(&url).await.expect("connect test database");
        hermes::db::migrate_all(&db).await.expect("migrate");
        Some(db)
    }

    pub struct Client {
        pub apollo: Arc<Apollo>,
        router: Router,
    }

    impl Client {
        pub async fn new(config: Config) -> Option<Self> {
            Some(Self::on(database().await?, config))
        }

        /// 用指定的库（自己建库的测试用）。
        pub fn on(db: PgPool, mut config: Config) -> Self {
            config.sso_clients.push(sso::ClientConfig {
                id: "hephaestus".into(),
                redirect_uris: vec!["https://h.test/callback".into()],
                scope: 4,
                enabled: true,
            });
            let apollo = Apollo::new(db, config).expect("apollo");
            Self {
                router: apollo.router(),
                apollo,
            }
        }

        pub async fn call(&self, path: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
            let mut req = Request::post(path).header("content-type", "application/json");
            if let Some(t) = token {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            let res = self
                .router
                .clone()
                .oneshot(req.body(HttpBody::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
        }

        /// 期望成功并取出 data。
        pub async fn ok(&self, path: &str, token: Option<&str>, body: Value) -> Value {
            let (status, v) = self.call(path, token, body).await;
            assert_eq!(status, StatusCode::OK, "{path}: {v}");
            v["data"].clone()
        }
    }

    pub fn unique_email() -> String {
        format!(
            "t{}@example.com",
            crypto::random_token()[..12].to_lowercase().replace(['-', '_'], "x")
        )
    }

    const PW: &str = "Correct-Horse-9";

    /// SSO 授权接口不套信封（与 Go 版一致），直接返回 {"code":"…"}。
    async fn authorize(c: &flow::Client, token: &str, verifier: &str) -> String {
        let (status, body) = c
            .call(
                "/v1/sso/authorize",
                Some(token),
                json!({"client_id": "hephaestus", "redirect_uri": "https://h.test/callback",
                       "code_challenge": crypto::pkce_challenge(verifier)}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.get("data").is_none(), "no envelope: {body}");
        body["code"].as_str().unwrap().to_owned()
    }

    /// 换邮箱密钥：重封之后只凭新私钥就能登录、读资料、读 Google 授权；缺旧私钥时整体回滚。
    /// 在自己的库里跑：重封是全库操作，不能碰别的测试的数据。
    #[tokio::test]
    async fn reseal_moves_every_envelope_to_the_new_key() {
        use sqlx::{AssertSqlSafe, Executor, postgres::PgConnectOptions};
        let Ok(url) = std::env::var("JUS_TEST_DATABASE_URL") else {
            return;
        };
        let admin = PgPool::connect(&url).await.unwrap();
        let reset = "DROP DATABASE IF EXISTS apollo_reseal WITH (FORCE)";
        admin.execute(reset).await.unwrap();
        admin.execute("CREATE DATABASE apollo_reseal").await.unwrap();
        let options: PgConnectOptions = url.parse().unwrap();
        let db = PgPool::connect_with(options.database("apollo_reseal")).await.unwrap();
        hermes::db::migrate_schema(&db, "apollo").await.unwrap();

        let old = Config::ephemeral("https://id.test");
        let before = Client::on(db.clone(), old.clone());
        let email = unique_email();
        let reg = json!({"email": email, "password": PW, "confirm_password": PW, "language": "zh"});
        before.ok("/v1/account/registration", None, reg).await;
        let vault = old.keys.vault().unwrap();
        for sql in [
            "UPDATE apollo.account SET notification_email = $1",
            "INSERT INTO apollo.contact (account_id, kind, value, value_index) SELECT id, 1, $1, 'e' FROM apollo.account",
            "INSERT INTO apollo.contact (account_id, kind, value, value_index, phone_region)
             SELECT id, 2, left($1, 0) || '+6421000000', 'p', 'NZ' FROM apollo.account",
            "INSERT INTO apollo.google_connection (account_id, identity_id, refresh) SELECT id, 1, $1 FROM apollo.account",
        ] {
            let q = sqlx::query(AssertSqlSafe(sql)).bind(vault.seal("n@example.com"));
            q.execute(&db).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        }

        let mut new = old.clone();
        (new.keys.email_public, new.keys.email_private) = Vault::generate();
        let no_old_key = store::reseal(&db, &new.keys.vault().unwrap()).await;
        assert!(no_old_key.is_err());
        let mut during = new.clone();
        during.keys.retired_email_private = vec![old.keys.email_private.clone()];
        let both = during.keys.vault().unwrap();
        assert_eq!(store::reseal(&db, &both).await.unwrap(), (4, 0));
        assert_eq!(store::reseal(&db, &both).await.unwrap(), (0, 4), "可以重复运行");

        let after = Client::on(db.clone(), new.clone());
        let login = json!({"email": email, "password": PW});
        after.ok("/v1/account/login", None, login).await;
        let only_new = new.keys.vault().unwrap();
        let envelopes: Vec<String> = sqlx::query_scalar(
            "SELECT login_email FROM apollo.account UNION ALL SELECT notification_email FROM apollo.account
             UNION ALL SELECT value FROM apollo.contact WHERE kind = 1
             UNION ALL SELECT refresh FROM apollo.google_connection",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        let plain: Vec<_> = envelopes
            .iter()
            .map(|e| only_new.open(e).expect("new key opens"))
            .collect();
        assert_eq!(
            plain,
            [email.as_str(), "n@example.com", "n@example.com", "n@example.com"]
        );
        assert!(envelopes.iter().all(|e| vault.open(e).is_none()), "旧私钥一封也解不开");
        let phone: String = sqlx::query_scalar("SELECT value FROM apollo.contact WHERE kind = 2")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(phone, "+6421000000", "电话是明文，不动");

        db.close().await;
        admin.execute(reset).await.unwrap();
    }

    #[tokio::test]
    async fn password_account_lifecycle() {
        let Some(c) = Client::new(Config::ephemeral("https://id.test")).await else {
            return;
        };
        let email = unique_email();
        let reg = c
            .ok(
                "/v1/account/registration",
                None,
                json!({"email": email, "password": PW, "confirm_password": PW, "language": "zh"}),
            )
            .await;
        let first = reg["token"].as_str().unwrap().to_owned();

        // 重复注册与错误密码
        let (s, v) = c
            .call(
                "/v1/account/registration",
                None,
                json!({"email": email.to_uppercase(), "password": PW, "confirm_password": PW}),
            )
            .await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        let (s, v) = c
            .call(
                "/v1/account/login",
                None,
                json!({"email": email, "password": "Wrong-Horse-9"}),
            )
            .await;
        assert_eq!(
            (s, v["message"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("invalid credentials"))
        );
        let (s, _) = c
            .call(
                "/v1/account/login",
                None,
                json!({"email": unique_email(), "password": PW}),
            )
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "不存在的账户与错误密码同一回应");

        let login = c
            .ok("/v1/account/login", None, json!({"email": email, "password": PW}))
            .await;
        let token = login["token"].as_str().unwrap().to_owned();
        assert_eq!(login["language"], "zh");

        // 资料
        c.ok(
            "/v1/account/UpdateName",
            Some(&token),
            json!({"given_name": "Jian", "family_name": "Qi"}),
        )
        .await;
        let info = c.ok("/v1/account/GetUserInfo", Some(&token), json!({})).await;
        assert_eq!(info["given_name"], "Jian", "{info}");
        let added = c
            .ok(
                "/v1/account/AddContact",
                Some(&token),
                json!({"value": "+64 21 123 4567", "type": 2, "phone_region": "NZ"}),
            )
            .await;
        let (s, _) = c
            .call(
                "/v1/account/AddContact",
                Some(&token),
                json!({"value": "+64 21 123 4567", "type": 2, "phone_region": "NZ"}),
            )
            .await;
        assert_eq!(s, StatusCode::CONFLICT);
        let contact_id = added["contact"]["id"].as_str().unwrap().to_owned();
        c.ok("/v1/account/RemoveContact", Some(&token), json!({"id": contact_id}))
            .await;

        // 改密但不登出其他设备：旧令牌仍然有效
        let pw2 = "Battery-Staple-7";
        c.ok(
            "/v1/account/ChangePassword",
            Some(&token),
            json!({"current_password": PW, "new_password": pw2, "confirm_new_password": pw2}),
        )
        .await;
        c.ok("/v1/account/VerifyToken", Some(&first), json!({})).await;

        // 子系统令牌：签发、在线校验、权限不足
        let g = c
            .ok(
                "/v1/account/security/GenerateSubsystemToken",
                Some(&token),
                json!({"scope": [1]}),
            )
            .await;
        let grant = g["token"]["value"].as_str().unwrap().to_owned();
        let me = c.apollo.check_grant(&grant, core::values::Scope::JQUANTUM).await;
        assert!(me.is_ok(), "{me:?}");
        let denied = c.apollo.check_grant(&grant, core::values::Scope::HEPHAESTUS).await;
        assert!(matches!(denied, Err(AppError::Forbidden)));

        // SSO：授权码 + PKCE 换会话，内省，吊销
        let verifier = crypto::random_token();
        let code = authorize(&c, &token, &verifier).await;
        let wrong = sso::exchange(
            &c.apollo,
            "hephaestus",
            &code,
            "https://h.test/callback",
            &crypto::random_token(),
        )
        .await;
        assert!(wrong.is_err(), "错误的 verifier");
        let session = sso::exchange(&c.apollo, "hephaestus", &code, "https://h.test/callback", &verifier).await;
        assert!(session.is_err(), "授权码只能用一次，即便上一次失败");
        let code = authorize(&c, &token, &verifier).await;
        let session = sso::exchange(&c.apollo, "hephaestus", &code, "https://h.test/callback", &verifier)
            .await
            .unwrap();
        assert_eq!(session.display_name, "Jian Qi");
        assert_eq!(
            (session.given_name.as_str(), session.family_name.as_str()),
            ("Jian", "Qi")
        );
        let seen = c.apollo.introspect_sso("hephaestus", &session.token).await.unwrap();
        assert_eq!(seen.subject, session.subject);
        sso::revoke(&c.apollo, "hephaestus", &session.token).await.unwrap();
        assert!(c.apollo.introspect_sso("hephaestus", &session.token).await.is_err());

        // 改密并登出其他设备：所有旧令牌与子系统令牌同时失效（INV-06）
        let changed = c
            .ok(
                "/v1/account/ChangePassword",
                Some(&token),
                json!({"current_password": pw2, "new_password": PW, "confirm_new_password": PW,
                       "sign_out_everywhere": true}),
            )
            .await;
        let (s, _) = c.call("/v1/account/VerifyToken", Some(&token), json!({})).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let current = changed["token"]
            .as_str()
            .expect("the current device gets a fresh token");
        c.ok("/v1/account/VerifyToken", Some(current), json!({})).await;
        assert!(
            c.apollo
                .check_grant(&grant, core::values::Scope::JQUANTUM)
                .await
                .is_err()
        );

        // 删号：确认词错误被拒，正确后账户消失
        let token = c
            .ok("/v1/account/login", None, json!({"email": email, "password": PW}))
            .await["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let (s, _) = c
            .call(
                "/v1/account/DeleteAccount",
                Some(&token),
                json!({"current_password": PW, "confirmation": "delete"}),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        c.ok(
            "/v1/account/DeleteAccount",
            Some(&token),
            json!({"current_password": PW, "confirmation": "DELETE"}),
        )
        .await;
        let (s, _) = c
            .call("/v1/account/login", None, json!({"email": email, "password": PW}))
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn concurrent_commands_serialise() {
        let Some(c) = Client::new(Config::ephemeral("https://id.test")).await else {
            return;
        };
        let token = c
            .ok(
                "/v1/account/registration",
                None,
                json!({"email": unique_email(), "password": PW, "confirm_password": PW}),
            )
            .await["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let session = c.apollo.authenticate(&token).await.unwrap();
        // 两条命令同时到达：乐观锁让其中一条重试，事件序号不重不漏。
        let a = c
            .apollo
            .execute(session.account, |_| Ok(CredentialCommand::RevokeAllSessions));
        let b = c
            .apollo
            .execute(session.account, |_| Ok(CredentialCommand::RevokeAllSessions));
        let (a, b) = tokio::join!(a, b);
        assert!(a.is_ok() && b.is_ok(), "{:?} {:?}", a.err(), b.err());
        let version = store::auth_version(&c.apollo.db, session.account)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(version, session.auth_version.get() + 2);
    }
}
