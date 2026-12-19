//! Apollo 的全部值对象。
//!
//! 每个类型只能经由校验过的构造函数得到，所以“持有一个值”本身就是“它合法”的证明：
//! 下游代码不必再检查，也无从绕过。不变量编号对应 spec/apollo.md。

use std::fmt;
use std::num::NonZeroU8;

use thiserror::Error;
use zeroize::Zeroizing;

/// 值对象构造失败。只带字段名，绝不带原始输入（输入可能是密码或邮箱）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("invalid {0}")]
pub struct Invalid(pub &'static str);

// ───────────────────────────── 邮箱（INV-07） ─────────────────────────────

/// 已校验的邮箱。
///
/// 刻意不实现 `Display`，`Debug` 只输出占位符（INV-07）。
/// 想读出明文，必须显式调用 [`Email::expose`]，而这个调用只应出现在外壳的加密与盲索引适配器里。
///
/// ```compile_fail
/// let email = apollo_core::values::Email::parse("a@example.com").unwrap();
/// println!("{email}"); // Email 没有 Display：明文不能被顺手打印
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Email(Box<str>);

impl Email {
    /// 格式规则与 Go 版一致：总长不超过 254，不去空白。显示值按原样保存；
    /// 身份比较用 [`Email::canonical`]，大小写不同的同一地址是同一个人（Go 版允许重复注册，这里修正）。
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        const INVALID: Invalid = Invalid("email");
        if raw.len() > 254 {
            return Err(INVALID);
        }
        let (local, domain) = raw.split_once('@').ok_or(INVALID)?;
        let local_ok = !local.is_empty() && local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c));
        let (host, tld) = domain.rsplit_once('.').ok_or(INVALID)?;
        let host_ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
        let tld_ok = tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic());
        if local_ok && host_ok && tld_ok {
            Ok(Self(raw.into()))
        } else {
            Err(INVALID)
        }
    }

    /// 用于身份比较与盲索引的规范形式：整体转小写。
    pub fn canonical(&self) -> String {
        self.0.to_ascii_lowercase()
    }

    /// 取出明文。名字故意不叫 `as_str`：每一次调用都应当是一次有意识的决定。
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Email(<redacted>)")
    }
}

// ───────────────────────────── 密码（INV-08） ─────────────────────────────

/// 已通过策略校验的明文密码，离开作用域即被清零。
pub struct Password(Zeroizing<String>);

impl Password {
    pub const MIN_CHARS: usize = 8;
    pub const MAX_CHARS: usize = 128;

    /// 8 到 128 个字符（按 Unicode 字符计，不按字节），且同时包含大写、小写、数字与符号。
    /// Argon2id 没有 bcrypt 的 72 字节上限，所以上限由安全与可用性决定，而不再由算法决定。
    pub fn parse(raw: String) -> Result<Self, Invalid> {
        let raw = Zeroizing::new(raw);
        if satisfies_policy(&raw) {
            Ok(Self(raw))
        } else {
            Err(Invalid("password"))
        }
    }

    /// 只供外壳的哈希适配器读取。
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

fn satisfies_policy(raw: &str) -> bool {
    let chars = raw.chars().count();
    if !(Password::MIN_CHARS..=Password::MAX_CHARS).contains(&chars) {
        return false;
    }
    let has = |pred: fn(char) -> bool| raw.chars().any(pred);
    has(char::is_uppercase)
        && has(char::is_lowercase)
        && has(char::is_numeric)
        && has(|c| c.is_ascii_punctuation() || (!c.is_alphanumeric() && !c.is_whitespace() && !c.is_control()))
}

/// 存储中的密码哈希，PHC 字符串格式。
#[derive(Clone, PartialEq, Eq)]
pub enum PasswordHash {
    Argon2id(String),
    /// 只为迁移存在：用户下次用密码登录成功时，外壳把它重新哈希为 Argon2id。
    LegacyBcrypt(String),
}

impl PasswordHash {
    /// 按前缀识别算法；内核不验证哈希本身，那是外壳哈希适配器的职责。
    pub fn parse(phc: &str) -> Result<Self, Invalid> {
        if phc.starts_with("$argon2id$") {
            Ok(Self::Argon2id(phc.to_owned()))
        } else if ["$2a$", "$2b$", "$2y$"].iter().any(|p| phc.starts_with(p)) {
            Ok(Self::LegacyBcrypt(phc.to_owned()))
        } else {
            Err(Invalid("password hash"))
        }
    }

    pub fn phc(&self) -> &str {
        match self {
            Self::Argon2id(s) | Self::LegacyBcrypt(s) => s,
        }
    }

    pub fn is_legacy(&self) -> bool {
        matches!(self, Self::LegacyBcrypt(_))
    }
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let algo = if self.is_legacy() { "bcrypt" } else { "argon2id" };
        write!(f, "PasswordHash({algo})")
    }
}

// ───────────────────────────── 人与地区 ─────────────────────────────

/// 姓名的一个部分：去过首尾空白、无控制字符、最多 128 个字符。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamePart(String);

impl NamePart {
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        let ok =
            !raw.is_empty() && raw == raw.trim() && raw.chars().count() <= 128 && !raw.chars().any(char::is_control);
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Invalid("name"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 名与姓必填，中间名可选（与前端表单一致）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonName {
    pub given: NamePart,
    pub middle: Option<NamePart>,
    pub family: NamePart,
}

/// 一个真实存在的公历日期，年份 1 到 9999。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CalendarDate {
    year: u16,
    month: u8,
    day: u8,
}

impl CalendarDate {
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, Invalid> {
        let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 0,
        };
        if (1..=9999).contains(&year) && (1..=days_in_month).contains(&day) {
            Ok(Self { year, month, day })
        } else {
            Err(Invalid("date"))
        }
    }

    pub fn parts(self) -> (u16, u8, u8) {
        (self.year, self.month, self.day)
    }
}

/// Go 版用 (0,0,0) 表示“未知”；这里用枚举让“半个生日”无法构造。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Birthday {
    #[default]
    Unknown,
    Known(CalendarDate),
}

/// ISO 3166-1 alpha-2 国家代码，两个大写 ASCII 字母。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        match raw.as_bytes() {
            &[a, b] if a.is_ascii_uppercase() && b.is_ascii_uppercase() => Ok(Self([a, b])),
            _ => Err(Invalid("country")),
        }
    }

    pub fn as_str(&self) -> &str {
        // 构造时已保证是 ASCII，转换不会失败。
        std::str::from_utf8(&self.0).unwrap_or("??")
    }
}

/// GeoIP 不确定时为 Unknown；对外仍序列化为 Go 版的 "UNKNOWN"。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Region {
    Known(CountryCode),
    #[default]
    Unknown,
}

/// 界面语言标签，例如 "zh-CN"。与 Go 版一致：非空、无首尾空白、最多 32 字节。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Language(String);

impl Language {
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        let ok = !raw.is_empty() && raw == raw.trim() && raw.len() <= 32;
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Invalid("language"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 给 Passkey、子系统令牌这类东西起的名字：去空白后非空，最多 128 字节。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label(String);

impl Label {
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        let ok = !raw.trim().is_empty() && raw.len() <= 128;
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Invalid("name"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// ───────────────────────────── 第三方身份（INV-04） ─────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provider {
    GitHub,
    Google,
}

impl Provider {
    pub const ALL: [Provider; 2] = [Provider::GitHub, Provider::Google];

    /// 与 Go 版及数据库中保存的字符串一致。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::Google => "google",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == raw)
            .ok_or(Invalid("provider"))
    }
}

/// 提供方给出的用户标识（GitHub 的数字 id、Google 的 sub），1 到 255 字节。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalSubject(String);

impl ExternalSubject {
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        if !raw.is_empty() && raw.len() <= 255 {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Invalid("subject"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// ───────────────────────────── 子系统权限（INV-05） ─────────────────────────────

/// 子系统权限位集合，只能由已知位组成，且至少有一位（INV-05）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Scope(NonZeroU8);

impl Scope {
    pub const JQUANTUM: Self = Self::bit(1);
    pub const ARGUS: Self = Self::bit(2);
    pub const HEPHAESTUS: Self = Self::bit(4);
    const KNOWN: u8 = 0b111;

    const fn bit(value: u8) -> Self {
        match NonZeroU8::new(value) {
            Some(v) => Self(v),
            None => panic!("scope bit must be non-zero"),
        }
    }

    pub fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::KNOWN != 0 {
            return None;
        }
        NonZeroU8::new(bits).map(Self)
    }

    pub fn bits(self) -> u8 {
        self.0.get()
    }

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// self 是否覆盖 required 中的每一位。
    pub fn contains(self, required: Self) -> bool {
        self.bits() & required.bits() == required.bits()
    }
}

// ───────────────────────────── Passkey（INV-02） ─────────────────────────────

/// WebAuthn 凭证 ID，1 到 1024 字节。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialId(Vec<u8>);

impl CredentialId {
    pub fn new(raw: Vec<u8>) -> Result<Self, Invalid> {
        if !raw.is_empty() && raw.len() <= 1024 {
            Ok(Self(raw))
        } else {
            Err(Invalid("credential id"))
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// WebAuthn 适配器序列化的凭证材料（公钥等）。内核只保管，从不解析。
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyMaterial(pub Vec<u8>);

impl fmt::Debug for PasskeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PasskeyMaterial({} bytes)", self.0.len())
    }
}

/// 认证器签名计数器，只能前进（INV-02）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct SignCount(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("passkey sign count went from {previous} to {next}: possible cloned authenticator")]
pub struct CounterRegression {
    pub previous: u32,
    pub next: u32,
}

impl SignCount {
    pub fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub fn get(self) -> u32 {
        self.0
    }

    /// 新值必须严格更大。唯一例外是双零：许多平台认证器（如 iCloud 钥匙串）从不计数。
    pub fn advance(self, next: u32) -> Result<SignCount, CounterRegression> {
        if next > self.0 || (self.0 == 0 && next == 0) {
            Ok(Self(next))
        } else {
            Err(CounterRegression { previous: self.0, next })
        }
    }
}

// ───────────────────────────── 认证版本（INV-06） ─────────────────────────────

/// 账户的认证版本。每当需要让旧会话全部失效时递增（INV-06）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct AuthVersion(u64);

impl AuthVersion {
    pub fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub fn get(self) -> u64 {
        self.0
    }

    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// 密码策略的“参照实现”：故意写得笨而直白，用来对照 Password::parse。
    fn oracle(raw: &str) -> bool {
        let n = raw.chars().count();
        let symbol =
            |c: char| c.is_ascii_punctuation() || (!c.is_alphanumeric() && !c.is_whitespace() && !c.is_control());
        (8..=128).contains(&n)
            && raw.chars().any(char::is_uppercase)
            && raw.chars().any(char::is_lowercase)
            && raw.chars().any(char::is_numeric)
            && raw.chars().any(symbol)
    }

    #[test]
    fn password_examples() {
        assert!(Password::parse("Abcdef1!".into()).is_ok());
        assert!(Password::parse("Abcdef1".into()).is_err(), "too short, no symbol");
        assert!(Password::parse("abcdefg1!".into()).is_err(), "no uppercase");
        assert!(
            Password::parse(format!("A1!{}", "a".repeat(125))).is_ok(),
            "exactly 128 chars"
        );
        assert!(Password::parse(format!("A1!{}", "a".repeat(126))).is_err(), "129 chars");
        // 80 个汉字远超 bcrypt 的 72 字节，在 Argon2id 下合法。
        assert!(Password::parse(format!("Aa1!{}", "密".repeat(80))).is_ok());
    }

    #[test]
    fn email_examples() {
        assert!(Email::parse("jian@example.co.nz").is_ok());
        assert!(Email::parse("a.b+tag@sub.example.com").is_ok());
        for bad in ["", "@x.com", "a@", "a@x", "a@x.c", "a b@x.com", "a@x.c0m", "a@@x.com"] {
            assert!(Email::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn calendar_dates() {
        assert!(CalendarDate::new(2024, 2, 29).is_ok());
        assert!(CalendarDate::new(2023, 2, 29).is_err());
        assert!(CalendarDate::new(1900, 2, 29).is_err());
        assert!(CalendarDate::new(2000, 2, 29).is_ok());
        assert!(CalendarDate::new(0, 1, 1).is_err());
        assert!(CalendarDate::new(2024, 13, 1).is_err());
    }

    #[test]
    fn scope_constants_match_go_bits() {
        assert_eq!(Scope::JQUANTUM.bits(), 1);
        assert_eq!(Scope::ARGUS.bits(), 2);
        assert_eq!(Scope::HEPHAESTUS.bits(), 4);
    }

    #[test]
    fn password_hash_recognises_algorithms() {
        assert!(
            !PasswordHash::parse("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
                .unwrap()
                .is_legacy()
        );
        assert!(
            PasswordHash::parse("$2a$10$abcdefghijklmnopqrstuv")
                .unwrap()
                .is_legacy()
        );
        assert!(PasswordHash::parse("plain").is_err());
    }

    proptest! {
        /// INV-08：Password::parse 接受一个字符串，当且仅当它满足策略。
        #[test]
        fn inv08_password_policy(raw in r"[a-zA-Z0-9!@#\-_ 密ß\t]{0,140}") {
            prop_assert_eq!(Password::parse(raw.clone()).is_ok(), oracle(&raw));
        }

        /// INV-08：任意 Unicode 输入也不会让策略误判。
        #[test]
        fn inv08_password_policy_any_unicode(raw in any::<String>()) {
            prop_assert_eq!(Password::parse(raw.clone()).is_ok(), oracle(&raw));
        }

        /// INV-02：advance 的结果要么严格更大，要么是双零；否则必然报错。
        #[test]
        fn inv02_sign_count_only_moves_forward(prev in any::<u32>(), next in any::<u32>()) {
            match SignCount::new(prev).advance(next) {
                Ok(advanced) => prop_assert!(advanced.get() > prev || (prev == 0 && next == 0)),
                Err(e) => {
                    prop_assert!(next <= prev && !(prev == 0 && next == 0));
                    prop_assert_eq!(e, CounterRegression { previous: prev, next });
                }
            }
        }

        /// INV-02：沿着任意一串被接受的计数前进，序列单调递增（双零之外严格递增）。
        #[test]
        fn inv02_accepted_counts_are_monotonic(steps in prop::collection::vec(any::<u32>(), 0..50)) {
            let mut count = SignCount::default();
            for next in steps {
                if let Ok(advanced) = count.advance(next) {
                    prop_assert!(advanced >= count);
                    count = advanced;
                }
            }
        }

        /// INV-05：from_bits 成功，当且仅当只含已知位且非空。
        #[test]
        fn inv05_scope_has_only_known_bits(bits in any::<u8>()) {
            let scope = Scope::from_bits(bits);
            prop_assert_eq!(scope.is_some(), bits != 0 && bits & !0b111 == 0);
            if let Some(s) = scope {
                prop_assert_eq!(s.bits(), bits);
            }
        }

        /// INV-05：合法 scope 的并集仍然合法，且包含双方。
        #[test]
        fn inv05_scope_union_stays_valid(a in 1u8..8, b in 1u8..8) {
            let (a, b) = (Scope::from_bits(a).unwrap(), Scope::from_bits(b).unwrap());
            let u = a.union(b);
            prop_assert_eq!(Scope::from_bits(u.bits()), Some(u));
            prop_assert!(u.contains(a) && u.contains(b));
        }

        /// INV-07：Debug 输出与邮箱内容完全无关，是一个固定的占位符；明文只能经 expose 取出。
        #[test]
        fn inv07_email_never_leaks_through_debug(
            local in "[a-z0-9._%+-]{1,20}", host in "[a-z0-9-]{1,20}", tld in "[a-z]{2,6}"
        ) {
            let raw = format!("{local}@{host}.{tld}");
            let email = Email::parse(&raw).unwrap();
            prop_assert_eq!(format!("{email:?}"), "Email(<redacted>)");
            prop_assert_eq!(format!("{:?}", Some(&email)), "Some(Email(<redacted>))");
            prop_assert_eq!(email.expose(), raw.as_str());
        }

        /// INV-07 的姊妹约束：密码与密码哈希的 Debug 同样是固定的，不随内容变化。
        #[test]
        fn inv07_secrets_never_leak_through_debug(tail in "[a-z]{8,20}") {
            let password = Password::parse(format!("Aa1!{tail}")).unwrap();
            prop_assert_eq!(format!("{password:?}"), "Password(<redacted>)");
            let hash = PasswordHash::parse(&format!("$argon2id${tail}")).unwrap();
            prop_assert_eq!(format!("{hash:?}"), "PasswordHash(argon2id)");
        }
    }
}
