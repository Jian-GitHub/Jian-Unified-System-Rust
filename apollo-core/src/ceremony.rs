//! Ceremony：一次协议握手（WebAuthn、OAuth、SSO）在两次请求之间的短暂状态。
//!
//! 它不是业务实体，只是“握手进行到一半”。INV-03 要求每个挑战只能被消费一次，
//! 且只能被发起它的那种流程消费。这里用两件事保证它：
//!
//! 1. 流程种类是类型参数：`Ceremony<PasskeyLogin>` 永远不能被当作 `Ceremony<PasskeyLink>` 消费。
//! 2. [`Ceremony::consume`] 按值接收 `self`：消费之后，这个值在编译期就不存在了。
//!
//! ```compile_fail
//! use apollo_core::ceremony::*;
//! # fn f(c: Ceremony<PasskeyLogin>, now: jus_kernel::Timestamp) {
//! let _ = c.consume(now);
//! let _ = c.consume(now); // 错误：c 已经被移动，同一个挑战不能消费两次
//! # }
//! ```
//!
//! ```compile_fail
//! use apollo_core::ceremony::*;
//! fn finish_link(c: Ceremony<PasskeyLink>) {}
//! # fn f(c: Ceremony<PasskeyLogin>) {
//! finish_link(c); // 错误：登录流程的挑战不能被绑定流程消费
//! # }
//! ```
//!
//! 内存中的单次消费由类型保证；跨副本的单次消费由外壳的 `DELETE … RETURNING` 保证，
//! 读回的行再经 [`Ceremony::restore`] 核对种类标签。两者互为镜像。

use std::marker::PhantomData;
use std::time::Duration;

use jus_kernel::{AccountId, Timestamp};
use thiserror::Error;

use crate::values::{AuthVersion, Invalid, Label, Language, Provider, Region};

/// 一种握手流程。`TAG` 写进数据库，用来核对“是谁发起的”；一经发布不可改名。
pub trait CeremonyKind {
    const TAG: &'static str;
    const TTL: Duration;
    type Payload;
}

/// 挑战标识：外壳生成的随机串（URL 安全的 Base64），也用作 OAuth 的 state 与各种一次性码。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CeremonyId(String);

impl CeremonyId {
    /// 至少 22 个字符（约 128 位随机性），最多 128 个。
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        let ok =
            (22..=128).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Invalid("ceremony id"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CeremonyError {
    #[error("challenge expired")]
    Expired,
    #[error("challenge belongs to another flow")]
    WrongKind,
}

pub struct Ceremony<K: CeremonyKind> {
    id: CeremonyId,
    expires_at: Timestamp,
    payload: K::Payload,
    _kind: PhantomData<K>,
}

impl<K: CeremonyKind> Ceremony<K> {
    pub fn start(id: CeremonyId, now: Timestamp, payload: K::Payload) -> Self {
        Self {
            id,
            expires_at: now.plus(K::TTL),
            payload,
            _kind: PhantomData,
        }
    }

    /// 从存储读回一行。标签不符说明行被错拿（或被篡改），一律拒绝。
    pub fn restore(
        tag: &str,
        id: CeremonyId,
        expires_at: Timestamp,
        payload: K::Payload,
    ) -> Result<Self, CeremonyError> {
        if tag != K::TAG {
            return Err(CeremonyError::WrongKind);
        }
        Ok(Self {
            id,
            expires_at,
            payload,
            _kind: PhantomData,
        })
    }

    /// 消费挑战，取出握手的上下文。过期的挑战即使存在也不可用。
    pub fn consume(self, now: Timestamp) -> Result<K::Payload, CeremonyError> {
        if now < self.expires_at {
            Ok(self.payload)
        } else {
            Err(CeremonyError::Expired)
        }
    }

    pub fn id(&self) -> &CeremonyId {
        &self.id
    }

    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    pub fn tag(&self) -> &'static str {
        K::TAG
    }

    /// 只读地看一眼上下文（外壳持久化时需要）。
    pub fn payload(&self) -> &K::Payload {
        &self.payload
    }
}

// ───────────────────────────── 七种流程 ─────────────────────────────
// 替代 Go 版的 kind 字符串加 bind bool、mode string 组合。
// `webauthn_state` 与 `pkce_verifier` 由外壳适配器生成和解释，内核只保管。

const FIVE_MINUTES: Duration = Duration::from_secs(5 * 60);

/// 用 Passkey 注册新账户。
pub struct PasskeyRegistration;
pub struct PasskeyRegistrationPayload {
    pub webauthn_state: Vec<u8>,
    pub name: Label,
    pub region: Region,
    pub language: Language,
}
impl CeremonyKind for PasskeyRegistration {
    const TAG: &'static str = "passkey.registration";
    const TTL: Duration = FIVE_MINUTES;
    type Payload = PasskeyRegistrationPayload;
}

/// 已登录账户再绑定一个 Passkey。
pub struct PasskeyLink;
pub struct PasskeyLinkPayload {
    pub account: AccountId,
    pub webauthn_state: Vec<u8>,
    pub name: Label,
}
impl CeremonyKind for PasskeyLink {
    const TAG: &'static str = "passkey.bind";
    const TTL: Duration = FIVE_MINUTES;
    type Payload = PasskeyLinkPayload;
}

/// 可发现凭证登录：发起时还不知道是谁。
pub struct PasskeyLogin;
pub struct PasskeyLoginPayload {
    pub webauthn_state: Vec<u8>,
}
impl CeremonyKind for PasskeyLogin {
    const TAG: &'static str = "passkey.login";
    const TTL: Duration = FIVE_MINUTES;
    type Payload = PasskeyLoginPayload;
}

/// GitHub / Google 登录或绑定。CeremonyId 即 OAuth 的 state。
pub struct OAuth;
pub struct OAuthPayload {
    pub provider: Provider,
    pub pkce_verifier: String,
    pub intent: OAuthIntent,
}
pub enum OAuthIntent {
    SignIn { region: Region, language: Language },
    Link { account: AccountId },
}
impl CeremonyKind for OAuth {
    const TAG: &'static str = "oauth";
    const TTL: Duration = FIVE_MINUTES;
    type Payload = OAuthPayload;
}

/// FR-13：OAuth 回调不再把令牌放进 URL，而是给前端一个一次性交换码，前端再用 POST 换取令牌。
pub struct OAuthHandoff;
pub struct OAuthHandoffPayload {
    pub account: AccountId,
}
impl CeremonyKind for OAuthHandoff {
    const TAG: &'static str = "oauth.handoff";
    const TTL: Duration = Duration::from_secs(60);
    type Payload = OAuthHandoffPayload;
}

/// 为 Hephaestus 连接 Google Sheets 的授权。
pub struct SheetsConnect;
pub struct SheetsConnectPayload {
    pub account: AccountId,
    pub pkce_verifier: String,
}
impl CeremonyKind for SheetsConnect {
    const TAG: &'static str = "google.sheets";
    const TTL: Duration = FIVE_MINUTES;
    type Payload = SheetsConnectPayload;
}

/// 浏览器 SSO 的授权码（与 Go 版一致：90 秒）。
pub struct SsoCode;
pub struct SsoCodePayload {
    pub account: AccountId,
    /// 授权时的认证版本：交换前若用户已全局登出，授权码随之作废（INV-06）。
    pub auth_version: AuthVersion,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
}
impl CeremonyKind for SsoCode {
    const TAG: &'static str = "sso.code";
    const TTL: Duration = Duration::from_secs(90);
    type Payload = SsoCodePayload;
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TAGS: [&str; 7] = [
        PasskeyRegistration::TAG,
        PasskeyLink::TAG,
        PasskeyLogin::TAG,
        OAuth::TAG,
        OAuthHandoff::TAG,
        SheetsConnect::TAG,
        SsoCode::TAG,
    ];

    fn id() -> CeremonyId {
        CeremonyId::parse("abcdefghijklmnopqrstuv").unwrap()
    }

    fn login(tag: &str, expires: i64) -> Result<Ceremony<PasskeyLogin>, CeremonyError> {
        let payload = PasskeyLoginPayload {
            webauthn_state: vec![1, 2, 3],
        };
        Ceremony::restore(tag, id(), Timestamp::from_unix_millis(expires), payload)
    }

    #[test]
    fn tags_are_distinct() {
        let mut tags = TAGS.to_vec();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), TAGS.len());
    }

    #[test]
    fn ceremony_ids_need_enough_entropy() {
        assert!(CeremonyId::parse("short").is_err());
        assert!(CeremonyId::parse("has space in it......!!").is_err());
        assert!(CeremonyId::parse("Zm9vYmFyYmF6cXV4cXV1eA").is_ok());
    }

    proptest! {
        /// INV-03：挑战在到期前可以被消费（且取回的正是存入的上下文），到期后一律不行。
        #[test]
        fn inv03_consumed_only_before_expiry(start in -1_000_000i64..1_000_000, offset in -400_000i64..400_000) {
            let state = vec![7u8; 3];
            let now = Timestamp::from_unix_millis(start);
            let c = Ceremony::<PasskeyLogin>::start(id(), now, PasskeyLoginPayload { webauthn_state: state.clone() });
            prop_assert_eq!(c.expires_at().unix_millis() - start, 300_000);

            let later = Timestamp::from_unix_millis(start + offset);
            match c.consume(later) {
                Ok(payload) => {
                    prop_assert!(offset < 300_000);
                    prop_assert_eq!(payload.webauthn_state, state);
                }
                Err(e) => {
                    prop_assert!(offset >= 300_000);
                    prop_assert_eq!(e, CeremonyError::Expired);
                }
            }
        }

        /// INV-03：从存储读回时，只有发起它的流程能认领；其他任何标签都被拒绝。
        #[test]
        fn inv03_only_the_originating_flow_can_restore(tag in prop::sample::select(TAGS.to_vec()), noise in "[a-z.]{0,16}") {
            prop_assert_eq!(login(tag, 0).is_ok(), tag == PasskeyLogin::TAG);
            if noise != PasskeyLogin::TAG {
                prop_assert_eq!(login(&noise, 0).err(), Some(CeremonyError::WrongKind));
            }
        }
    }
}
