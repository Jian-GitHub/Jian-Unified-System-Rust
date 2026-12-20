//! 本地验签：每个业务服务链接这个 crate，只凭 Apollo 公布的公钥（JWKS）校验子系统令牌，不回调 Apollo。
//!
//! 只验不签：这里没有私钥，不连 Apollo 的数据库，不依赖 `apollo`（服务端）与 `hermes`（CI 检查），
//! 只用 `apollo_core::values::Scope`、`jus_kernel::AccountId` 与 `jus_contracts::revocation`。
//! 令牌格式（[`GrantClaims`]）也定义在这里，Apollo 签发时用同一份；Apollo 自己验签同样走 [`KeySet`]。
//!
//! 一个请求的完整校验分两步：
//! 1. [`Verifier::verify_grant`]：算法、签名（按 kid 选公钥）、类型、签发者、受众、时间（60 秒容差）、权限；
//! 2. [`Revocations::check`]：吊销与认证版本；吊销快照超过 30 秒没有同步时，敏感操作失败即拒绝。
//!
//! 吊销来自 NATS KV 的 `auth_versions`（账户 → 认证版本）与 `revoked_grants`（授权 id → 到期时间），
//! 由 Apollo 经事件发件箱写入；[`watch`] 跟随它们，[`SnapshotTable`] 把快照存进服务自己的 schema，重启时先恢复
//! （这部分在子模块 `revocations`，从这里统一导出）。

mod revocations;

pub use revocations::{MAX_STALENESS, Revocations, SnapshotTable, watch};

use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apollo_core::values::Scope;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;
use jus_kernel::AccountId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const DEFAULT_ISSUER: &str = "https://account.jianunifiedsystem.com";
/// 到期与生效时间的时钟容差（秒）。
pub(crate) const LEEWAY: i64 = 60;
/// 遇到未知 kid 时重新拉取 JWKS 的最小间隔。
const REFETCH_EVERY: Duration = Duration::from_secs(30);
/// 定时重拉公钥集的间隔。
const REFRESH_EVERY: Duration = Duration::from_secs(600);

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("malformed token")]
    Malformed,
    #[error("unsupported algorithm")]
    Algorithm,
    #[error("unknown signing key")]
    UnknownKey,
    #[error("bad signature")]
    Signature,
    #[error("not a grant token")]
    Type,
    #[error("wrong issuer")]
    Issuer,
    #[error("wrong audience")]
    Audience,
    #[error("token expired")]
    Expired,
    #[error("token not yet valid")]
    NotYetValid,
    #[error("token scope does not cover the request")]
    InsufficientScope,
    #[error("token was revoked")]
    Revoked,
    #[error("revocation data is stale")]
    Stale,
}

// ───────────────────────────── 令牌格式 ─────────────────────────────

/// 子系统令牌的声明。`id`、`tokenId`、`scope`、`typ` 与旧格式一致；`iss`、`aud`、`nbf`、`authVersion` 是新增的，
/// 旧令牌没有它们（过渡期内仍被接受，见 [`Config::require_audience`]）。JOSE 头的 `typ` 新令牌为 `at+jwt`（RFC 9068）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    pub id: u64,
    #[serde(rename = "tokenId")]
    pub token_id: u64,
    pub scope: u8,
    #[serde(rename = "authVersion", default, skip_serializing_if = "Option::is_none")]
    pub auth_version: Option<u64>,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    pub exp: i64,
    pub typ: String,
}

/// 受众：权限里每一位对应一个子系统名。只有一位时是字符串，多位时是数组（RFC 7519 两种都允许）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    pub fn of(scope: Scope) -> Self {
        let names = [
            (Scope::JQUANTUM, "jquantum"),
            (Scope::ARGUS, "argus"),
            (Scope::HEPHAESTUS, "hephaestus"),
        ];
        let mut held: Vec<String> = names
            .into_iter()
            .filter(|(bit, _)| scope.contains(*bit))
            .map(|(_, name)| name.to_owned())
            .collect();
        if held.len() == 1 {
            Self::One(held.remove(0))
        } else {
            Self::Many(held)
        }
    }

    fn contains(&self, name: &str) -> bool {
        match self {
            Self::One(a) => a == name,
            Self::Many(all) => all.iter().any(|a| a == name),
        }
    }
}

/// 公钥的 kid：SHA-256 的前 8 字节，URL 安全 Base64。
pub fn kid(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(&Sha256::digest(key.as_bytes())[..8])
}

// ───────────────────────────── 公钥集 ─────────────────────────────

/// 一组按 kid 索引的 Ed25519 公钥。Apollo 自己验签也用它，保证全系统只有一条验签路径。
#[derive(Clone, Default)]
pub struct KeySet(Vec<(String, VerifyingKey)>);

impl KeySet {
    pub fn new(keys: impl IntoIterator<Item = VerifyingKey>) -> Self {
        Self(keys.into_iter().map(|k| (kid(&k), k)).collect())
    }

    /// 读 RFC 8037 的 JWKS；不认识的条目（非 OKP/Ed25519、别的算法、缺 kid）跳过。
    pub fn from_jwks(jwks: &Value) -> Self {
        let parse = |k: &Value| {
            if k["kty"] != "OKP" || k["crv"] != "Ed25519" || !(k["alg"].is_null() || k["alg"] == "EdDSA") {
                return None;
            }
            let x: [u8; 32] = URL_SAFE_NO_PAD.decode(k["x"].as_str()?).ok()?.try_into().ok()?;
            Some((k["kid"].as_str()?.to_owned(), VerifyingKey::from_bytes(&x).ok()?))
        };
        Self(
            jwks["keys"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(parse)
                .collect(),
        )
    }

    pub fn jwks(&self) -> Value {
        let keys: Vec<_> = self
            .0
            .iter()
            .map(|(kid, k)| json!({ "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": kid, "x": URL_SAFE_NO_PAD.encode(k.as_bytes()) }))
            .collect();
        json!({ "keys": keys })
    }

    /// 验证一个 JWS 紧凑序列化，返回 (头, 声明)。只接受 EdDSA（防算法混淆）；有 kid 就只用那把公钥，
    /// 没有 kid（不是 Apollo 签发的格式，留作兜底）才逐把尝试。不解释任何 `crit` 扩展，出现即拒绝。
    pub fn open(&self, token: &str) -> Result<(Value, Value), VerifyError> {
        use VerifyError::*;
        let mut parts = token.split('.');
        let (Some(head), Some(body), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Malformed);
        };
        if token.len() > 4096 {
            return Err(Malformed);
        }
        let json = |part: &str| -> Result<Value, VerifyError> {
            let raw = URL_SAFE_NO_PAD.decode(part).map_err(|_| Malformed)?;
            serde_json::from_slice::<Value>(&raw)
                .ok()
                .filter(Value::is_object)
                .ok_or(Malformed)
        };
        let header = json(head)?;
        if header["alg"] != "EdDSA" {
            return Err(Algorithm);
        }
        if header.get("crit").is_some() {
            return Err(Malformed);
        }
        let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| Malformed)?;
        let signature = ed25519_dalek::Signature::from_slice(&signature).map_err(|_| Malformed)?;
        let input = &token.as_bytes()[..head.len() + 1 + body.len()];
        let valid = |key: &VerifyingKey| key.verify_strict(input, &signature).is_ok();
        let accepted = match header.get("kid") {
            Some(Value::String(kid)) => valid(&self.0.iter().find(|(k, _)| k == kid).ok_or(UnknownKey)?.1),
            Some(_) => return Err(Malformed),
            None if self.0.is_empty() => return Err(UnknownKey),
            None => self.0.iter().any(|(_, k)| valid(k)),
        };
        if !accepted {
            return Err(Signature);
        }
        Ok((header, json(body)?))
    }
}

// ───────────────────────────── 验签器 ─────────────────────────────

/// 消费方服务的 `[auth]` 配置段。
#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    #[serde(default = "default_issuer")]
    pub issuer: String,
    /// 本服务的受众名，例如 `jquantum`、`hephaestus`。
    pub audience: String,
    /// Apollo 的 JWKS 地址，例如 `http://apollo.jus.svc:8080/.well-known/jwks.json`。不写则只用 [`Verifier::set_jwks`] 给的公钥。
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// 过渡期结束（旧令牌全部到期）后打开：拒绝没有 `iss`/`aud` 的旧格式令牌。
    #[serde(default)]
    pub require_audience: bool,
}

fn default_issuer() -> String {
    DEFAULT_ISSUER.into()
}

/// 通过了签名与声明检查的子系统令牌。旧格式令牌没有 `auth_version`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantPrincipal {
    pub account: AccountId,
    pub grant_id: u64,
    pub auth_version: Option<u64>,
    pub scope: Scope,
    pub expires_at: i64,
}

pub struct Verifier {
    config: Config,
    keys: RwLock<KeySet>,
    /// 上一次向 JWKS 地址发起拉取的时刻（无论成败），用于限速。
    fetched: Mutex<Option<Instant>>,
    web: reqwest::Client,
}

impl Verifier {
    /// 公钥集起初为空：第一个请求遇到未知 kid 时拉取。启动时可先调用 [`Self::refresh`]。
    pub fn new(config: Config) -> Self {
        let web = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("static HTTP client");
        Self {
            config,
            keys: RwLock::default(),
            fetched: Mutex::default(),
            web,
        }
    }

    /// 直接给定公钥集（测试，或离线环境用随镜像下发的静态 JWKS）。
    pub fn set_jwks(&self, jwks: &Value) {
        *self.keys.write().expect("keys lock") = KeySet::from_jwks(jwks);
    }

    /// 立即从 JWKS 地址拉取（不受限速）。没配置地址时什么都不做；拉到的公钥集为空时保留原来的，返回 false。
    pub async fn refresh(&self) -> Result<bool, reqwest::Error> {
        let Some(url) = &self.config.jwks_url else {
            return Ok(false);
        };
        *self.fetched.lock().expect("fetch lock") = Some(Instant::now());
        let jwks: Value = self.web.get(url).send().await?.error_for_status()?.json().await?;
        let keys = KeySet::from_jwks(&jwks);
        if keys.0.is_empty() {
            tracing::warn!(url, "apollo JWKS has no usable key; keeping the previous set");
            return Ok(false);
        }
        *self.keys.write().expect("keys lock") = keys;
        Ok(true)
    }

    /// 后台每 10 分钟重拉一次公钥集（启动时先拉一次）。只靠“遇到未知 kid 才拉”的话，
    /// apollo 撤下的密钥在本服务重启前会一直被接受；定时重拉把这个窗口限制在 10 分钟。
    pub fn spawn_refresh(self: std::sync::Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(REFRESH_EVERY);
            loop {
                tick.tick().await;
                if let Err(e) = self.refresh().await {
                    tracing::warn!(error = %e, "periodic apollo JWKS refresh failed; keeping the cached set");
                }
            }
        })
    }

    /// 遇到未知 kid：距上次拉取不足 30 秒就不拉（防止伪造 kid 的请求把 Apollo 打满）。返回是否拉到了新的公钥集。
    async fn refetch(&self) -> bool {
        {
            let mut last = self.fetched.lock().expect("fetch lock");
            if self.config.jwks_url.is_none() || last.is_some_and(|t| t.elapsed() < REFETCH_EVERY) {
                return false;
            }
            *last = Some(Instant::now());
        }
        match self.refresh().await {
            Ok(fetched) => fetched,
            Err(e) => {
                tracing::warn!(error = %e, "fetching apollo JWKS failed");
                false
            }
        }
    }

    pub async fn verify_grant(&self, token: &str, required: Scope) -> Result<GrantPrincipal, VerifyError> {
        self.verify_grant_at(token, required, now_secs()).await
    }

    /// 同 [`Self::verify_grant`]，时间（Unix 秒）由调用者给出。
    pub async fn verify_grant_at(&self, token: &str, required: Scope, now: i64) -> Result<GrantPrincipal, VerifyError> {
        let opened = self.keys.read().expect("keys lock").open(token);
        let (header, claims) = match opened {
            Err(VerifyError::UnknownKey) if self.refetch().await => self.keys.read().expect("keys lock").open(token)?,
            other => other?,
        };
        self.grant(&header, claims, required, now)
    }

    fn grant(&self, header: &Value, claims: Value, required: Scope, now: i64) -> Result<GrantPrincipal, VerifyError> {
        use VerifyError as E;
        let c: GrantClaims = serde_json::from_value(claims).map_err(|_| E::Malformed)?;
        if c.typ != "grant" {
            return Err(E::Type);
        }
        // 旧格式：既无 iss 也无 aud，头部 typ 为 JWT。新格式：两者都有，头部 typ 为 at+jwt。不接受混搭。
        let legacy = c.iss.is_none() && c.aud.is_none();
        if header["typ"] != if legacy { "JWT" } else { "at+jwt" } {
            return Err(E::Type);
        }
        if legacy {
            if self.config.require_audience {
                return Err(E::Audience);
            }
            metrics::counter!("apollo_verify_missing_aud_total").increment(1);
        } else if c.iss.as_deref() != Some(self.config.issuer.as_str()) {
            return Err(E::Issuer);
        } else if !c.aud.as_ref().is_some_and(|a| a.contains(&self.config.audience)) {
            return Err(E::Audience);
        }
        if now >= c.exp.saturating_add(LEEWAY) {
            return Err(E::Expired);
        }
        if c.nbf.is_some_and(|nbf| now.saturating_add(LEEWAY) < nbf) {
            return Err(E::NotYetValid);
        }
        let scope = Scope::from_bits(c.scope).ok_or(E::Malformed)?;
        if !scope.contains(required) {
            return Err(E::InsufficientScope);
        }
        Ok(GrantPrincipal {
            account: AccountId::new(c.id).ok_or(E::Malformed)?,
            grant_id: Some(c.token_id).filter(|id| *id != 0).ok_or(E::Malformed)?,
            auth_version: c.auth_version,
            scope,
            expires_at: c.exp,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) const NOW: i64 = 1_700_000_000;

    fn sign(key: &SigningKey, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).to_bytes())
        )
    }

    fn header(key: &SigningKey) -> Value {
        json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": kid(&key.verifying_key()) })
    }

    fn claims() -> Value {
        json!({ "iss": DEFAULT_ISSUER, "aud": ["jquantum", "hephaestus"], "id": 7, "tokenId": 5, "scope": 5,
                "authVersion": 2, "iat": NOW, "nbf": NOW, "exp": NOW + 600, "typ": "grant" })
    }

    /// 在 base 上覆盖字段；值为 null 表示删掉这个字段。
    fn with(mut base: Value, patch: Value) -> Value {
        for (k, v) in patch.as_object().unwrap() {
            match v {
                Value::Null => drop(base.as_object_mut().unwrap().remove(k)),
                v => base[k] = v.clone(),
            }
        }
        base
    }

    fn config(url: Option<String>) -> Config {
        Config {
            issuer: DEFAULT_ISSUER.into(),
            audience: "jquantum".into(),
            jwks_url: url,
            require_audience: false,
        }
    }

    #[tokio::test]
    async fn grant_claims_are_checked() {
        use VerifyError as E;
        let key = SigningKey::from_bytes(&[7; 32]);
        let v = Verifier::new(config(None));
        v.set_jwks(&KeySet::new([key.verifying_key()]).jwks());
        let run = |h: Value, c: Value| {
            let token = sign(&key, &h, &c);
            let v = &v;
            async move { v.verify_grant_at(&token, Scope::JQUANTUM, NOW).await }
        };
        let ok = run(header(&key), claims()).await.unwrap();
        assert_eq!((ok.account.get(), ok.grant_id, ok.auth_version), (7, 5, Some(2)));
        assert_eq!(ok.scope, Scope::JQUANTUM.union(Scope::HEPHAESTUS));

        let cases = [
            (json!({ "aud": "hephaestus" }), E::Audience),
            (json!({ "aud": null }), E::Audience),
            (json!({ "iss": "https://evil.test" }), E::Issuer),
            (json!({ "iss": null }), E::Issuer),
            (json!({ "exp": NOW - LEEWAY }), E::Expired),
            (json!({ "nbf": NOW + LEEWAY + 1 }), E::NotYetValid),
            (json!({ "scope": 4 }), E::InsufficientScope),
            (json!({ "scope": 9 }), E::Malformed),
            (json!({ "typ": "account" }), E::Type),
            (json!({ "id": 0 }), E::Malformed),
        ];
        for (patch, want) in cases {
            assert_eq!(
                run(header(&key), with(claims(), patch.clone())).await,
                Err(want),
                "{patch}"
            );
        }
        assert!(
            run(header(&key), with(claims(), json!({ "exp": NOW - LEEWAY + 1 })))
                .await
                .is_ok(),
            "容差之内"
        );
        assert!(
            run(header(&key), with(claims(), json!({ "aud": "jquantum" })))
                .await
                .is_ok()
        );

        // 头部：只认 EdDSA；typ 与格式相符；不认识的 crit 扩展拒绝。
        for (patch, want) in [
            (json!({ "alg": "none" }), E::Algorithm),
            (json!({ "alg": "HS256" }), E::Algorithm),
            (json!({ "typ": "JWT" }), E::Type),
            (json!({ "crit": ["exp"] }), E::Malformed),
            (json!({ "kid": 1 }), E::Malformed),
            (json!({ "kid": "unknown" }), E::UnknownKey),
        ] {
            assert_eq!(
                run(with(header(&key), patch.clone()), claims()).await,
                Err(want),
                "{patch}"
            );
        }
        assert!(
            run(with(header(&key), json!({ "kid": null })), claims()).await.is_ok(),
            "没有 kid 时逐把尝试"
        );
        let stranger = SigningKey::from_bytes(&[8; 32]);
        let forged = sign(&stranger, &header(&key), &claims());
        assert_eq!(
            v.verify_grant_at(&forged, Scope::JQUANTUM, NOW).await,
            Err(E::Signature)
        );
        let good = sign(&key, &header(&key), &claims());
        let parts: Vec<_> = good.split('.').collect();
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(with(claims(), json!({"scope": 7})).to_string()),
            parts[2]
        );
        assert_eq!(
            v.verify_grant_at(&tampered, Scope::JQUANTUM, NOW).await,
            Err(E::Signature)
        );
        assert_eq!(v.verify_grant_at("a.b", Scope::JQUANTUM, NOW).await, Err(E::Malformed));

        // 旧格式（无 iss、aud，头部 typ 为 JWT）：过渡期接受，打开 require_audience 后拒绝。
        let legacy = with(
            claims(),
            json!({ "iss": null, "aud": null, "authVersion": null, "nbf": null }),
        );
        let old_header = with(header(&key), json!({ "typ": "JWT" }));
        assert_eq!(
            run(old_header.clone(), legacy.clone()).await.unwrap().auth_version,
            None
        );
        assert_eq!(run(header(&key), legacy.clone()).await, Err(E::Type), "格式不许混搭");
        let strict = Verifier::new(Config {
            require_audience: true,
            ..config(None)
        });
        strict.set_jwks(&KeySet::new([key.verifying_key()]).jwks());
        let token = sign(&key, &old_header, &legacy);
        assert_eq!(
            strict.verify_grant_at(&token, Scope::JQUANTUM, NOW).await,
            Err(E::Audience)
        );
        assert_eq!(Audience::of(Scope::JQUANTUM), Audience::One("jquantum".into()));
    }

    /// 未知 kid 触发拉取 JWKS，但 30 秒内最多一次。
    #[tokio::test]
    async fn unknown_kid_refetches_at_most_every_30s() {
        let (a, b) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let served = Arc::new(Mutex::new(KeySet::new([a.verifying_key()]).jwks()));
        let hits = Arc::new(AtomicUsize::new(0));
        let app = {
            let (served, hits) = (served.clone(), hits.clone());
            axum::Router::new().route(
                "/jwks",
                axum::routing::get(move || async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    axum::Json(served.lock().unwrap().clone())
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let v = Verifier::new(config(Some(url)));
        let token = |k: &SigningKey| sign(k, &header(k), &claims());

        assert!(v.verify_grant_at(&token(&a), Scope::JQUANTUM, NOW).await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        *served.lock().unwrap() = KeySet::new([a.verifying_key(), b.verifying_key()]).jwks();
        let result = v.verify_grant_at(&token(&b), Scope::JQUANTUM, NOW).await;
        assert_eq!(
            (result, hits.load(Ordering::SeqCst)),
            (Err(VerifyError::UnknownKey), 1),
            "限速"
        );
        *v.fetched.lock().unwrap() = Instant::now().checked_sub(REFETCH_EVERY);
        assert!(v.verify_grant_at(&token(&b), Scope::JQUANTUM, NOW).await.is_ok());
        assert!(v.verify_grant_at(&token(&a), Scope::JQUANTUM, NOW).await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
