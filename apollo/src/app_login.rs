//! 自家手机应用的登录：邮箱与密码填在应用自己的界面里，直接交给 Apollo，换一个一次性的授权码。
//!
//! 应用再把码交给它的子系统（Argus），走与网页一样的 PKCE 换会话；子系统从头到尾见不到密码。
//! 应用里管理账户本身时，同样再输一次密码，换的是与网页登录一样的账户会话（`/v1/account/app/login`）。
//!
//! Turnstile 只能在网页里跑，所以这里改用限次，次数在验密码之前就扣，并发试探绕不过去：
//! - 同一邮箱 15 分钟内 5 次；登录成功就清零。锁住的只是这个入口，网页登录不受影响。
//! - 同一来源 10 分钟 30 次。来源经网页的代理转来，未必可信，只是多一层。
//! - 全部加起来每分钟 60 次：Argon2 很贵，也让铺开来猜很多账户的人慢下来。
//!
//! 计数在内存里，Apollo 只有一个副本；重启就清零。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::json;

use crate::account::{check_password, login_data};
use crate::sso::{AuthorizeReq, issue_code};
use crate::{Apollo, store};
use apollo_core::values::{AuthVersion, Email};
use hermes::http::{AppError, AppResult, Body, ClientIp, Data, activity};
use jus_kernel::AccountId;

pub fn routes() -> Router<Arc<Apollo>> {
    Router::new()
        .route("/v1/sso/password", activity("apollo.login.app", post(sign_in)))
        .route(
            "/v1/account/app/login",
            activity("apollo.login.app_account", post(open_account)),
        )
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Who {
    /// 邮箱的盲索引，内存里也不放明文。
    Email(Vec<u8>),
    /// IPv6 只看前 64 位：一个人手里就有整段。
    From(Option<IpAddr>),
    Everyone,
}

impl Who {
    /// 多久之内最多几次。
    fn limit(&self) -> (u32, Duration) {
        match self {
            Self::Email(_) => (5, Duration::from_secs(900)),
            Self::From(_) => (30, Duration::from_secs(600)),
            Self::Everyone => (60, Duration::from_secs(60)),
        }
    }
}

fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) >> 64 << 64).into()),
        v4 => v4,
    }
}

#[derive(Default)]
pub(crate) struct Attempts(Mutex<HashMap<Who, (u32, Instant)>>);

impl Attempts {
    /// 记下这一次；哪一项超了就说还要等多久，那次也不再计入别的项：一个来源刷满自己的，占不掉所有人的。
    fn spend(&self, email: Vec<u8>, ip: Option<IpAddr>) -> Result<(), Duration> {
        let mut map = self.0.lock().expect("not poisoned");
        map.retain(|who, (_, since)| since.elapsed() < who.limit().1);
        let all = [Who::Email(email), Who::From(ip.map(network)), Who::Everyone];
        for who in &all {
            let (most, span) = who.limit();
            if let Some((n, since)) = map.get(who)
                && *n >= most
            {
                return Err(span.saturating_sub(since.elapsed()));
            }
        }
        for who in all {
            map.entry(who).or_insert((0, Instant::now())).0 += 1;
        }
        Ok(())
    }

    fn forgive(&self, email: Vec<u8>) {
        self.0.lock().expect("not poisoned").remove(&Who::Email(email));
    }
}

#[derive(Deserialize)]
struct Proof {
    email: String,
    password: String,
}

/// 限次之内核对密码；里层的 `Err` 是“太频繁”的回答。两个入口共用一份次数，换个入口猜不多出来。
async fn admit(apollo: &Apollo, ip: ClientIp, p: &Proof) -> AppResult<Result<AccountId, Response>> {
    if p.email.is_empty() || p.password.is_empty() {
        return Err(AppError::Invalid);
    }
    // 写法不同的同一个邮箱算一个；不像邮箱的也照样扣次数
    let name = Email::parse(&p.email).map_or_else(|_| p.email.clone(), |e| e.canonical());
    let email = apollo.vault.index(&name);
    if let Err(wait) = apollo.attempts.spend(email.clone(), ip.0) {
        let wait = [(header::RETRY_AFTER, (wait.as_secs() + 1).to_string())];
        let body = json!({ "code": 429, "message": "too many attempts" });
        return Ok(Err(
            (StatusCode::TOO_MANY_REQUESTS, wait, axum::Json(body)).into_response()
        ));
    }
    let account = check_password(apollo, &p.email, &p.password).await?;
    apollo.attempts.forgive(email);
    Ok(Ok(account))
}

const PRIVATE: [(header::HeaderName, &str); 1] = [(header::CACHE_CONTROL, "no-store")];

#[derive(Deserialize)]
struct SignIn {
    #[serde(flatten)]
    who: Proof,
    #[serde(flatten)]
    client: AuthorizeReq,
}

async fn sign_in(State(apollo): State<Arc<Apollo>>, ip: ClientIp, Body(req): Body<SignIn>) -> AppResult<Response> {
    apollo.check_authorize(&req.client)?;
    let account = match admit(&apollo, ip, &req.who).await? {
        Ok(a) => a,
        Err(wait) => return Ok(wait),
    };
    let version = store::auth_version(&apollo.db, account).await?;
    let version = AuthVersion::new(version.ok_or(AppError::Credentials)?);
    let code = issue_code(&apollo, account, version, req.client).await?;
    Ok((PRIVATE, Data(json!({ "code": code }))).into_response())
}

async fn open_account(State(apollo): State<Arc<Apollo>>, ip: ClientIp, Body(p): Body<Proof>) -> AppResult<Response> {
    Ok(match admit(&apollo, ip, &p).await? {
        Ok(account) => (PRIVATE, Data(login_data(&apollo, account).await?)).into_response(),
        Err(wait) => wait,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto, flow, sso};
    use serde_json::Value;

    #[test]
    fn guessing_runs_out() {
        let a = Attempts::default();
        let ip = |s: &str| Some(s.parse().unwrap());
        for _ in 0..5 {
            assert!(a.spend(vec![1], ip("192.0.2.1")).is_ok());
        }
        assert!(a.spend(vec![1], ip("192.0.2.2")).is_err(), "换来源也不行");
        assert!(a.spend(vec![2], ip("192.0.2.1")).is_ok(), "不连累别的邮箱");
        a.forgive(vec![1]);
        assert!(a.spend(vec![1], ip("192.0.2.1")).is_ok());

        let a = Attempts::default();
        for i in 0..30 {
            assert!(a.spend(vec![i], ip(&format!("2001:db8::{i:x}"))).is_ok());
        }
        assert!(
            a.spend(vec![99], ip("2001:db8::ffff")).is_err(),
            "同一段 IPv6 是一个来源"
        );
        for i in 30..60 {
            assert!(a.spend(vec![i], ip(&format!("192.0.2.{i}"))).is_ok());
        }
        assert!(a.spend(vec![100], ip("198.51.100.1")).is_err(), "总数到顶");
    }

    #[tokio::test]
    async fn the_app_signs_in_without_a_web_page() {
        let Some(c) = flow::Client::new(crate::Config::ephemeral("https://id.test")).await else {
            return;
        };
        let (email, password) = (flow::unique_email(), "Correct-Horse-9");
        let reg = json!({"email": email, "password": password, "confirm_password": password});
        c.ok("/v1/account/registration", None, reg).await;
        let verifier = crypto::random_token();
        let ask = |email: &str, password: &str, to: &str| {
            json!({"email": email, "password": password, "client_id": "hephaestus", "redirect_uri": to,
                   "code_challenge": crypto::pkce_challenge(&verifier)})
        };
        const HOME: &str = "https://h.test/callback";
        let path = "/v1/sso/password";

        let (status, _) = c.call(path, None, ask(&email, password, "https://evil.test/")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "只发给登记过的地址");
        let v: Value = c.ok(path, None, ask(&email, password, HOME)).await;
        let code = v["code"].as_str().unwrap();
        assert!(
            sso::exchange(&c.apollo, "hephaestus", code, HOME, &verifier)
                .await
                .unwrap()
                .account
                .is_some()
        );
        assert!(
            sso::exchange(&c.apollo, "hephaestus", code, HOME, &verifier)
                .await
                .is_err(),
            "只用一次"
        );

        // 管理账户：同样的密码，换来的是账户自己的会话
        let open = "/v1/account/app/login";
        let v: Value = c.ok(open, None, ask(&email, password, HOME)).await;
        c.ok("/v1/account/GetUserInfo", v["token"].as_str(), json!({})).await;

        for path in [path, open, path, open, path] {
            let (status, _) = c.call(path, None, ask(&email, "Wrong-Horse-9", HOME)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, _) = c.call(path, None, ask(&email.to_uppercase(), password, HOME)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "猜多了，对的也要等");
        let (status, _) = c.call(open, None, ask(&email, password, HOME)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "两个入口一起算");
        let login = json!({"email": email, "password": password});
        c.ok("/v1/account/login", None, login).await;
    }
}
