//! Grant：签发给子系统（JQuantum、Argus、Hephaestus）的访问令牌。
//!
//! 令牌是派生的访问凭证，不需要自己的历史，所以用状态存储。
//! 它记住自己是在哪个认证版本下签发的：账户一旦全局登出或带“所有设备退出”改密，
//! 旧令牌立即失效（INV-06）。权限只能是已知位的非空组合（INV-05，由 Scope 保证）。

use std::num::NonZeroU64;
use std::time::Duration;

use jus_kernel::{AccountId, Timestamp};
use thiserror::Error;

use crate::values::{AuthVersion, Label, Scope};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GrantId(NonZeroU64);

impl GrantId {
    pub fn new(raw: u64) -> Option<Self> {
        NonZeroU64::new(raw).map(Self)
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    id: GrantId,
    owner: AccountId,
    name: Label,
    scope: Scope,
    issued_at: Timestamp,
    expires_at: Timestamp,
    issued_under: AuthVersion,
    revoked: bool,
}

/// 令牌为什么不能用。对外一律映射为同一个 401/403，这里的细分只用于日志与测试。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Denied {
    #[error("token was revoked")]
    Revoked,
    #[error("token expired")]
    Expired,
    #[error("account sessions were reset after this token was issued")]
    Stale,
    #[error("token scope does not cover the request")]
    InsufficientScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("grant lifetime must be positive")]
pub struct ZeroLifetime;

impl Grant {
    pub fn issue(
        id: GrantId,
        owner: AccountId,
        name: Label,
        scope: Scope,
        now: Timestamp,
        lifetime: Duration,
        current: AuthVersion,
    ) -> Result<Self, ZeroLifetime> {
        if lifetime.is_zero() {
            return Err(ZeroLifetime);
        }
        let expires_at = now.plus(lifetime);
        Ok(Self {
            id,
            owner,
            name,
            scope,
            issued_at: now,
            expires_at,
            issued_under: current,
            revoked: false,
        })
    }

    /// 从存储重建。存储是可信的，但类型仍然保证每个字段本身合法。
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        id: GrantId,
        owner: AccountId,
        name: Label,
        scope: Scope,
        issued_at: Timestamp,
        expires_at: Timestamp,
        issued_under: AuthVersion,
        revoked: bool,
    ) -> Self {
        Self {
            id,
            owner,
            name,
            scope,
            issued_at,
            expires_at,
            issued_under,
            revoked,
        }
    }

    /// 吊销是单向的：吊销过的令牌不会复活。
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// 令牌此刻能否以 `required` 权限使用。`current` 是账户当前的认证版本。
    pub fn check(&self, now: Timestamp, current: AuthVersion, required: Scope) -> Result<(), Denied> {
        if self.revoked {
            Err(Denied::Revoked)
        } else if now >= self.expires_at {
            Err(Denied::Expired)
        } else if self.issued_under != current {
            Err(Denied::Stale)
        } else if !self.scope.contains(required) {
            Err(Denied::InsufficientScope)
        } else {
            Ok(())
        }
    }

    pub fn id(&self) -> GrantId {
        self.id
    }
    pub fn owner(&self) -> AccountId {
        self.owner
    }
    pub fn name(&self) -> &Label {
        &self.name
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn issued_at(&self) -> Timestamp {
        self.issued_at
    }
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
    pub fn issued_under(&self) -> AuthVersion {
        self.issued_under
    }
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const DAY: Duration = Duration::from_secs(86_400);

    fn grant(scope: u8, version: u64) -> Grant {
        Grant::issue(
            GrantId::new(1).unwrap(),
            AccountId::new(7).unwrap(),
            Label::parse("CI runner").unwrap(),
            Scope::from_bits(scope).unwrap(),
            Timestamp::from_unix_millis(0),
            DAY,
            AuthVersion::new(version),
        )
        .unwrap()
    }

    #[test]
    fn zero_lifetime_is_rejected() {
        let issued = Grant::issue(
            GrantId::new(1).unwrap(),
            AccountId::new(7).unwrap(),
            Label::parse("x").unwrap(),
            Scope::ARGUS,
            Timestamp::from_unix_millis(0),
            Duration::ZERO,
            AuthVersion::default(),
        );
        assert_eq!(issued, Err(ZeroLifetime));
    }

    #[test]
    fn revoked_stays_revoked() {
        let mut g = grant(1, 0);
        g.revoke();
        g.revoke();
        assert_eq!(
            g.check(Timestamp::from_unix_millis(1), AuthVersion::new(0), Scope::JQUANTUM),
            Err(Denied::Revoked)
        );
    }

    proptest! {
        /// INV-05：令牌放行一个请求，当且仅当它的权限位覆盖请求所需的每一位。
        #[test]
        fn inv05_scope_must_cover_request(held in 1u8..8, wanted in 1u8..8) {
            let g = grant(held, 3);
            let result = g.check(Timestamp::from_unix_millis(1), AuthVersion::new(3), Scope::from_bits(wanted).unwrap());
            prop_assert_eq!(result.is_ok(), held & wanted == wanted);
        }

        /// INV-06：认证版本一旦与签发时不同，令牌立即失效，无论是否到期、权限多大。
        #[test]
        fn inv06_grants_die_with_their_auth_version(issued in 0u64..100, current in 0u64..100, at in 0i64..86_400_000) {
            let g = grant(0b111, issued);
            let result = g.check(Timestamp::from_unix_millis(at), AuthVersion::new(current), Scope::JQUANTUM);
            prop_assert_eq!(result.is_ok(), issued == current);
            if issued != current {
                prop_assert_eq!(result, Err(Denied::Stale));
            }
        }

        /// 到期时刻本身已不可用；到期前的每一毫秒都可用。
        #[test]
        fn expiry_is_exclusive(at in -1_000i64..90_000_000) {
            let result = grant(1, 0).check(Timestamp::from_unix_millis(at), AuthVersion::new(0), Scope::JQUANTUM);
            prop_assert_eq!(result.is_ok(), at < 86_400_000);
        }
    }
}
