//! JUS 各上下文之间唯一共享的词汇。
//!
//! 这里只放“所有上下文都必须用同一种方式理解”的东西：账户是谁、此刻是何时。
//! 任何只被一个上下文使用的类型都不属于这里；这个文件越小，上下文之间就越自由。

use std::fmt;
use std::num::NonZeroU64;
use std::time::Duration;

/// 账户标识。由外壳的 ID 生成器（Snowflake）产生，永不为零。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(NonZeroU64);

impl AccountId {
    /// 从数据库或令牌中读出的原始值重建；零不是合法账户。
    pub fn new(raw: u64) -> Option<Self> {
        NonZeroU64::new(raw).map(Self)
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({})", self.0)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// 一个时间点：自 Unix 纪元起的毫秒数（UTC）。
///
/// 内核从不读取时钟，时间总是由外壳作为参数传入。
/// 因此内核的每个函数都是确定的：同样的输入，永远同样的输出。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    pub const fn from_unix_millis(millis: i64) -> Self {
        Self(millis)
    }

    pub const fn unix_millis(self) -> i64 {
        self.0
    }

    /// 向后推移一段时长；溢出时停在可表示的最大时间，而不是回绕到过去。
    pub fn plus(self, span: Duration) -> Self {
        let millis = i64::try_from(span.as_millis()).unwrap_or(i64::MAX);
        Self(self.0.saturating_add(millis))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn zero_is_not_an_account() {
        assert!(AccountId::new(0).is_none());
        assert_eq!(AccountId::new(42).map(AccountId::get), Some(42));
    }

    proptest! {
        /// 时间只会向前：加上任何时长都不会得到更早的时间点。
        #[test]
        fn plus_never_moves_backwards(start in any::<i64>(), secs in any::<u64>()) {
            let t = Timestamp::from_unix_millis(start);
            prop_assert!(t.plus(Duration::from_secs(secs)) >= t);
        }
    }
}
