//! 第三方身份（GitHub、Google）：登录、绑定、列出、解绑；以及 Turnstile 人机验证。
//!
//! 授权码流程一律 PKCE S256，state 一次性消费（INV-03），并用 HttpOnly Cookie 绑定到发起它的浏览器。
//! 回调不再把令牌放进 URL（FR-13）：跳回前端时只带一次性交换码，前端用 POST 换取令牌。

use std::net::IpAddr;
use std::sync::Arc;

use apollo_core::ceremony::{
    Ceremony, CeremonyId, OAuth, OAuthHandoff, OAuthHandoffPayload, OAuthIntent, OAuthPayload,
};
use apollo_core::credential::{CredentialCommand, SignInMethod};
use apollo_core::values::{Email, ExternalSubject, Provider};
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use jus_kernel::AccountId;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::Row;
use url::Url;

use crate::Apollo;
use crate::account::login_data;
use crate::crypto::{pkce_challenge, random_token};
use crate::http::{Session, invalid};
use crate::store::{self, Codec};
use hermes::http::same;
use hermes::http::{AppError, AppResult, Body, ClientIp, Data, activity};

pub fn routes() -> Router<Arc<Apollo>> {
    Router::new()
        .route(
            "/v1/thirdParty/Continue",
            activity("apollo.oauth.start", post(continue_with)),
        )
        .route("/v1/thirdParty/Bind", activity("apollo.oauth.bind_start", post(bind)))
        .route(
            "/v1/thirdParty/Callback/{provider}",
            activity("apollo.oauth.callback", get(callback)),
        )
        .route("/v1/thirdParty/handoff", activity("apollo.login.oauth", post(handoff)))
        .route("/v1/thirdParty/GetInfo", activity("apollo.oauth.list", post(list)))
        .route("/v1/thirdParty/Remove", activity("apollo.oauth.unlink", post(remove)))
}

// ───────────────────────────── 配置与提供方协议 ─────────────────────────────

#[derive(Clone, Deserialize)]
pub struct ProviderConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
    pub auth_url: Option<String>,
    pub token_url: Option<String>,
    pub userinfo_url: Option<String>,
}

#[derive(Clone, Deserialize)]
pub struct TurnstileConfig {
    pub secret: String,
    pub hostname: String,
}

/// 各提供方的默认端点；测试与自建网关可在配置里覆盖。
fn endpoints(provider: Provider) -> (&'static str, &'static str, &'static str, &'static str) {
    match provider {
        Provider::GitHub => (
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "https://api.github.com/user",
            "read:user user:email",
        ),
        Provider::Google => (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            "https://openidconnect.googleapis.com/v1/userinfo",
            "openid email profile",
        ),
    }
}

impl Apollo {
    pub(crate) fn provider(&self, provider: Provider) -> AppResult<&ProviderConfig> {
        match provider {
            Provider::GitHub => self.config.github.as_ref(),
            Provider::Google => self.config.google.as_ref(),
        }
        .ok_or(AppError::Invalid)
    }

    /// 授权码换访问令牌（PKCE）。Sheets 授权也走这里。
    pub(crate) async fn exchange_code(
        &self,
        c: &ProviderConfig,
        default_token_url: &str,
        code: &str,
        verifier: &str,
    ) -> AppResult<Value> {
        let response = self
            .web
            .post(c.token_url.as_deref().unwrap_or(default_token_url))
            .header("accept", "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", c.redirect_url.as_str()),
                ("client_id", c.client_id.as_str()),
                ("client_secret", c.client_secret.as_str()),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .map_err(AppError::unavailable)?;
        if !response.status().is_success() {
            return Err(AppError::Credentials);
        }
        let token: Value = response.json().await.map_err(AppError::unavailable)?;
        if token["access_token"].as_str().is_none() {
            return Err(AppError::Credentials);
        }
        Ok(token)
    }

    pub(crate) async fn fetch_json(&self, url: &str, access_token: &str) -> AppResult<Value> {
        let response = self
            .web
            .get(url)
            .bearer_auth(access_token)
            .header("accept", "application/json")
            .header("user-agent", "jus-apollo")
            .send()
            .await
            .map_err(AppError::unavailable)?;
        if !response.status().is_success() {
            return Err(AppError::Credentials);
        }
        response.json().await.map_err(AppError::unavailable)
    }
}

pub(crate) fn authorize_url(base: &str, c: &ProviderConfig, scope: &str, state: &str, verifier: &str) -> String {
    let mut url = Url::parse(base).expect("static or configured authorize URL");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &c.client_id)
        .append_pair("redirect_uri", &c.redirect_url)
        .append_pair("scope", scope)
        .append_pair("state", state)
        .append_pair("code_challenge", &pkce_challenge(verifier))
        .append_pair("code_challenge_method", "S256");
    url.into()
}

/// 提供方给出的、已校验的用户资料。邮箱只在提供方确认已验证时才采信。
struct External {
    subject: ExternalSubject,
    name: String,
    email: Option<Email>,
    avatar: Option<String>,
}

async fn fetch_profile(apollo: &Apollo, provider: Provider, code: &str, verifier: &str) -> AppResult<External> {
    let c = apollo.provider(provider)?;
    let (_, token_url, userinfo_url, _) = endpoints(provider);
    let token = apollo.exchange_code(c, token_url, code, verifier).await?;
    let access = token["access_token"].as_str().unwrap_or_default();
    let info = apollo
        .fetch_json(c.userinfo_url.as_deref().unwrap_or(userinfo_url), access)
        .await?;
    let text = |v: &Value| v.as_str().map(str::to_owned).filter(|s| !s.is_empty());
    let (subject, name, email, avatar) = match provider {
        Provider::GitHub => {
            let id = info["id"].as_u64().filter(|id| *id > 0).ok_or(AppError::Credentials)?;
            let emails = apollo
                .fetch_json("https://api.github.com/user/emails", access)
                .await
                .unwrap_or(json!([]));
            let primary = emails
                .as_array()
                .into_iter()
                .flatten()
                .find(|e| e["primary"] == true && e["verified"] == true);
            let name = text(&info["name"]).or_else(|| text(&info["login"])).unwrap_or_default();
            (
                id.to_string(),
                name,
                primary.and_then(|e| text(&e["email"])),
                text(&info["avatar_url"]),
            )
        }
        Provider::Google => {
            let email = text(&info["email"]).filter(|_| info["email_verified"] == true);
            (
                text(&info["sub"]).ok_or(AppError::Credentials)?,
                text(&info["name"]).unwrap_or_default(),
                email,
                text(&info["picture"]),
            )
        }
    };
    Ok(External {
        subject: ExternalSubject::parse(&subject).map_err(|_| AppError::Credentials)?,
        name: name.chars().take(255).collect(),
        email: email.and_then(|e| Email::parse(&e).ok()),
        avatar: avatar.filter(|a| a.len() <= 2048),
    })
}

/// Cloudflare Turnstile。未配置时（本地开发）放行，并在启动日志里提示。
/// `action` 是前端渲染小组件时传的 action（登录表单是 "login"），每个入口各自校验自己的。
pub(crate) async fn verify_turnstile(
    apollo: &Apollo,
    response: &str,
    ip: Option<IpAddr>,
    action: &str,
) -> AppResult<()> {
    let Some(t) = &apollo.config.turnstile else {
        return Ok(());
    };
    if response.is_empty() || response.len() > 2048 {
        return Err(AppError::Invalid);
    }
    let ip = ip.map(|i| i.to_string()).unwrap_or_default();
    let result: Value = apollo
        .web
        .post("https://challenges.cloudflare.com/turnstile/v0/siteverify")
        .form(&[
            ("secret", t.secret.as_str()),
            ("response", response),
            ("remoteip", ip.as_str()),
        ])
        .send()
        .await
        .map_err(AppError::unavailable)?
        .json()
        .await
        .map_err(AppError::unavailable)?;
    if turnstile_accepts(&result, &t.hostname, action) {
        Ok(())
    } else {
        tracing::warn!(
            target: "activity",
            error_codes = %result["error-codes"],
            hostname = %result["hostname"],
            action = %result["action"],
            "turnstile rejected"
        );
        Err(AppError::Challenge)
    }
}

fn turnstile_accepts(result: &Value, hostname: &str, action: &str) -> bool {
    result["success"] == true && result["hostname"] == hostname && result["action"] == action
}

// ───────────────────────────── 握手状态的存取 ─────────────────────────────

impl Codec for OAuth {
    fn encode(p: &OAuthPayload) -> Value {
        let intent = match &p.intent {
            OAuthIntent::SignIn { region, language } => {
                json!({ "sign_in": { "region": store::region_str(*region), "language": language.as_str() } })
            }
            OAuthIntent::Link { account } => json!({ "link": account.get() }),
        };
        json!({ "provider": p.provider.as_str(), "verifier": p.pkce_verifier, "intent": intent })
    }
    fn decode(v: &Value) -> Option<OAuthPayload> {
        let intent = &v["intent"];
        let intent = if let Some(account) = intent["link"].as_u64() {
            OAuthIntent::Link {
                account: AccountId::new(account)?,
            }
        } else {
            let s = &intent["sign_in"];
            OAuthIntent::SignIn {
                region: store::parse_region(s["region"].as_str()?),
                language: apollo_core::values::Language::parse(s["language"].as_str()?).ok()?,
            }
        };
        Some(OAuthPayload {
            provider: Provider::parse(v["provider"].as_str()?).ok()?,
            pkce_verifier: v["verifier"].as_str()?.to_owned(),
            intent,
        })
    }
}

impl Codec for OAuthHandoff {
    fn encode(p: &OAuthHandoffPayload) -> Value {
        json!({ "account": p.account.get() })
    }
    fn decode(v: &Value) -> Option<OAuthHandoffPayload> {
        Some(OAuthHandoffPayload {
            account: AccountId::new(v["account"].as_u64()?)?,
        })
    }
}

fn new_id() -> CeremonyId {
    CeremonyId::parse(&random_token()).expect("random token is a valid ceremony id")
}

/// 浏览器绑定：HMAC(state) 写进只属于这次握手的 HttpOnly Cookie，回调时核对。
/// 只有发起授权的那个浏览器能完成回调，state 被别人截获也无用。
fn browser_proof(apollo: &Apollo, state: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(apollo.config.keys.cookie.as_bytes()).expect("any key length");
    mac.update(format!("apollo.oauth.browser:{state}").as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn cookie(state: &str, value: &str, max_age: i64) -> String {
    format!("apollo_oauth_{state}={value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}")
}

async fn start(apollo: &Apollo, provider: &str, intent: OAuthIntent) -> AppResult<Response> {
    let provider = Provider::parse(provider).map_err(invalid)?;
    let c = apollo.provider(provider)?;
    let (auth_url, _, _, scope) = endpoints(provider);
    let id = new_id();
    let verifier = random_token();
    let url = authorize_url(
        c.auth_url.as_deref().unwrap_or(auth_url),
        c,
        scope,
        id.as_str(),
        &verifier,
    );
    let account = match &intent {
        OAuthIntent::Link { account } => Some(*account),
        OAuthIntent::SignIn { .. } => None,
    };
    let payload = OAuthPayload {
        provider,
        pkce_verifier: verifier,
        intent,
    };
    store::put_ceremony(
        &apollo.db,
        &Ceremony::<OAuth>::start(id.clone(), apollo.now(), payload),
        account,
    )
    .await?;
    let proof = browser_proof(apollo, id.as_str());
    let mut response = Data(json!({ "url": url })).into_response();
    let headers = response.headers_mut();
    headers.insert(
        SET_COOKIE,
        cookie(id.as_str(), &proof, 300).parse().expect("ascii cookie"),
    );
    headers.insert(CACHE_CONTROL, "no-store".parse().expect("static"));
    Ok(response)
}

// ───────────────────────────── 路由 ─────────────────────────────

#[derive(Deserialize)]
struct ProviderReq {
    provider: String,
}

async fn continue_with(
    State(apollo): State<Arc<Apollo>>,
    ip: ClientIp,
    Body(req): Body<ProviderReq>,
) -> AppResult<Response> {
    let intent = OAuthIntent::SignIn {
        region: apollo.region(&ip),
        language: apollo.language_or_default("")?,
    };
    start(&apollo, &req.provider, intent).await
}

async fn bind(State(apollo): State<Arc<Apollo>>, s: Session, Body(req): Body<ProviderReq>) -> AppResult<Response> {
    start(&apollo, &req.provider, OAuthIntent::Link { account: s.account }).await
}

#[derive(Deserialize)]
struct CallbackQuery {
    state: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    error: String,
}

/// 回调永远以 302 跳回前端：成功带 `handoff`，失败带 `error`，令牌从不出现在 URL 里（FR-13）。
async fn callback(
    State(apollo): State<Arc<Apollo>>,
    Path(provider): Path<String>,
    Query(q): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let outcome = finish(&apollo, &provider, &q, &headers).await;
    let mut target = Url::parse(&apollo.config.frontend_url).expect("frontend_url is validated at startup");
    match &outcome {
        Result::Ok(code) => target.query_pairs_mut().append_pair("handoff", code),
        Err(e) => target.query_pairs_mut().append_pair(
            "error",
            match e {
                AppError::Conflict => "identity_taken",
                AppError::LastCredential => "last_credential",
                AppError::Unavailable(_) => "unavailable",
                _ => "rejected",
            },
        ),
    };
    let expire = cookie(
        &q.state.chars().filter(char::is_ascii_alphanumeric).collect::<String>(),
        "",
        0,
    );
    (
        StatusCode::FOUND,
        [
            (LOCATION, target.to_string()),
            (CACHE_CONTROL, "no-store".into()),
            (SET_COOKIE, expire),
        ],
        [("referrer-policy", "no-referrer")],
    )
        .into_response()
}

async fn finish(apollo: &Apollo, provider: &str, q: &CallbackQuery, headers: &HeaderMap) -> AppResult<String> {
    let provider = Provider::parse(provider).map_err(invalid)?;
    let cookie_name = format!("apollo_oauth_{}", q.state);
    let presented = headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == cookie_name)
        .map(|(_, v)| v.to_owned())
        .ok_or(AppError::Credentials)?;
    if !same(presented.as_bytes(), browser_proof(apollo, &q.state).as_bytes()) {
        return Err(AppError::Credentials);
    }
    let (payload, _) = store::take_ceremony::<OAuth>(&apollo.db, &q.state, apollo.now()).await?;
    if payload.provider != provider || !q.error.is_empty() || q.code.is_empty() || q.code.len() > 4096 {
        return Err(AppError::Credentials);
    }
    let external = fetch_profile(apollo, provider, &q.code, &payload.pkce_verifier).await?;
    let account = resolve(apollo, provider, external, payload.intent).await?;
    let code = new_id();
    let handoff = Ceremony::<OAuthHandoff>::start(code.clone(), apollo.now(), OAuthHandoffPayload { account });
    store::put_ceremony(&apollo.db, &handoff, Some(account)).await?;
    Ok(code.as_str().to_owned())
}

/// 把外部身份落到账户上。永远不按提供方给的邮箱合并账户。
async fn resolve(apollo: &Apollo, provider: Provider, external: External, intent: OAuthIntent) -> AppResult<AccountId> {
    let existing =
        sqlx::query_scalar::<_, i64>("SELECT account_id FROM apollo.identity WHERE provider = $1 AND subject = $2")
            .bind(provider.as_str())
            .bind(external.subject.as_str())
            .fetch_optional(&apollo.db)
            .await?
            .map(store::id)
            .transpose()?;

    let account = match (intent, existing) {
        (OAuthIntent::SignIn { .. }, Some(owner)) => {
            store::touch_login(&apollo.db, owner, apollo.now()).await?;
            owner
        }
        (OAuthIntent::Link { account }, Some(owner)) => {
            if owner != account {
                return Err(AppError::Conflict);
            }
            owner
        }
        (OAuthIntent::Link { account }, None) => {
            let subject = external.subject.clone();
            apollo
                .execute(account, |_| {
                    Ok(CredentialCommand::LinkIdentity {
                        provider,
                        subject: subject.clone(),
                    })
                })
                .await?;
            account
        }
        (OAuthIntent::SignIn { region, language }, None) => {
            let id = store::next_account_id(&apollo.db).await?;
            let profile = apollo_core::account::Account::open(id, region, language);
            let notification = external.email.as_ref().map(|e| apollo.vault.seal_email(e));
            let mut tx = apollo.db.begin().await?;
            store::insert_account(
                &mut tx,
                &profile,
                None,
                Some(&external.name),
                external.avatar.as_deref(),
                notification,
                apollo.now(),
            )
            .await?;
            let method = SignInMethod::Identity {
                provider,
                subject: external.subject.clone(),
            };
            apollo.open(&mut tx, id, CredentialCommand::Open(method)).await?;
            if let Some(email) = &external.email {
                sqlx::query("INSERT INTO apollo.contact (account_id, kind, value, value_index) VALUES ($1, 1, $2, $3)")
                    .bind(id.get() as i64)
                    .bind(apollo.vault.seal_email(email))
                    .bind(apollo.vault.index(&email.canonical()))
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            id
        }
    };
    sqlx::query("UPDATE apollo.identity SET name = $3 WHERE provider = $1 AND subject = $2")
        .bind(provider.as_str())
        .bind(external.subject.as_str())
        .bind(&external.name)
        .execute(&apollo.db)
        .await?;
    Ok(account)
}

#[derive(Deserialize)]
struct HandoffReq {
    code: String,
}

/// FR-13：用一次性交换码换取令牌与资料（与登录接口的 data 相同）。
async fn handoff(State(apollo): State<Arc<Apollo>>, Body(req): Body<HandoffReq>) -> AppResult<Data<Value>> {
    let (payload, _) = store::take_ceremony::<OAuthHandoff>(&apollo.db, &req.code, apollo.now()).await?;
    Ok(Data(login_data(&apollo, payload.account).await?))
}

async fn list(State(apollo): State<Arc<Apollo>>, s: Session) -> AppResult<Data<Value>> {
    let rows = sqlx::query("SELECT id, provider, name FROM apollo.identity WHERE account_id = $1 ORDER BY id")
        .bind(s.account.get() as i64)
        .fetch_all(&apollo.db)
        .await?;
    let accounts: Vec<Value> = rows
        .iter()
        .map(|r| json!({ "id": r.get::<i64, _>("id"), "provider": r.get::<String, _>("provider"), "content": r.get::<String, _>("name") }))
        .collect();
    Ok(Data(json!({ "accounts": accounts })))
}

#[derive(Deserialize)]
struct RemoveReq {
    #[serde(rename = "thirdPartyId")]
    third_party_id: i64,
    #[serde(default)]
    sign_out_everywhere: bool,
}

async fn remove(State(apollo): State<Arc<Apollo>>, s: Session, Body(req): Body<RemoveReq>) -> AppResult<Data<Value>> {
    let provider: String = sqlx::query_scalar("SELECT provider FROM apollo.identity WHERE id = $1 AND account_id = $2")
        .bind(req.third_party_id)
        .bind(s.account.get() as i64)
        .fetch_optional(&apollo.db)
        .await?
        .ok_or(AppError::NotFound)?;
    let provider = Provider::parse(&provider).map_err(invalid)?;
    let sign_out = req.sign_out_everywhere;
    apollo
        .execute(s.account, |_| {
            Ok(CredentialCommand::UnlinkIdentity {
                provider,
                sign_out_everywhere: sign_out,
            })
        })
        .await?;
    apollo.after_credential_change(s.account, sign_out).await
}

#[cfg(test)]
mod tests {
    use super::turnstile_accepts;
    use serde_json::json;

    #[test]
    fn turnstile_checks_success_hostname_and_the_endpoint_action() {
        let ok = json!({"success": true, "hostname": "account.example.com", "action": "login"});
        assert!(turnstile_accepts(&ok, "account.example.com", "login"));
        // 生产事故 2026-12-19：前端传 action="login"，旧代码拿配置里的空串比对，全部拒绝。
        assert!(!turnstile_accepts(&ok, "account.example.com", ""));
        assert!(!turnstile_accepts(&ok, "evil.example.com", "login"));
        let failed = json!({"success": false, "hostname": "account.example.com", "action": "login"});
        assert!(!turnstile_accepts(&failed, "account.example.com", "login"));
    }
}
