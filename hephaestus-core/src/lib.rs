//! Hephaestus 的纯内核：工坊账本（规格见 `spec/hephaestus.md`）。
//!
//! 不碰 async、I/O 与时钟：今天是哪天、数据库里有什么，都由外壳传进来。
//!
//! `entry`：工作条目、修改层、费率卡与概览计算；`sheet`：表格解析、行键与同步计划；
//! `invoice`：发票的状态、编号与行项目；`pdf`：发票 PDF。本文件：错误、日期、金额与文本的小工具。

pub mod entry;
pub mod invoice;
pub mod pdf;
pub mod sheet;

use std::fmt;

/// 业务错误：机器可读的码 + 给人看的话。前端按码分支，按 `message` 显示细节。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("INVALID_ARGUMENT", message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new("CONFLICT", message)
    }
    /// 乐观锁失败：对象在你看到之后变了。
    pub fn stale() -> Self {
        Self::new("VERSION_CONFLICT", "this item has changed since you opened it")
    }
    pub fn not_found() -> Self {
        Self::new("NOT_FOUND", "resource not found")
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// 版本前置条件（If-Match）。缺失是 428，不符是 409。
pub fn check_version(actual: i64, expected: i64) -> Result<()> {
    if expected < 1 {
        return Err(Error::new("PRECONDITION_REQUIRED", "If-Match is required"));
    }
    if actual != expected {
        return Err(Error::stale());
    }
    Ok(())
}

/// 正整数 id 的字符串形式，不接受前导零与符号。
pub fn parse_id(raw: &str) -> Result<i64> {
    match raw.parse::<i64>() {
        Ok(n) if n > 0 && n.to_string() == raw => Ok(n),
        _ => Err(Error::invalid("invalid identifier")),
    }
}

/// 小写并把连续空白折叠成一个空格：费率卡匹配与行键都用它，所以 “POS  Installation” 与 “pos installation” 相同。
pub fn fold(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// 文本字段的统一检查：去掉首尾空白，不许 NUL 与控制字符（换行与制表除外），不超过 `max` 个字符。
pub fn text(raw: &str, max: usize, what: &str) -> Result<String> {
    let t = raw.trim();
    if t.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(Error::invalid(format!("{what} contains control characters")));
    }
    if t.chars().count() > max {
        return Err(Error::invalid(format!("{what} is longer than {max} characters")));
    }
    Ok(t.to_owned())
}

// ───────────────────────────── 金额 ─────────────────────────────

/// 金额一律是整数分。上限约十亿，远大于任何一张发票，又让乘法不会溢出。
pub const MAX_CENTS: i64 = 99_999_999_999;

/// 金额以十进制字符串进出 JSON（int64 在浏览器里会丢精度），null 表示未知。
pub mod cents {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(n) => s.serialize_str(&n.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Number(i64),
        }
        let n = match Option::<Raw>::deserialize(d)? {
            None => return Ok(None),
            Some(Raw::Text(t)) if t.is_empty() => return Ok(None),
            Some(Raw::Number(n)) => n,
            Some(Raw::Text(t)) => t.parse::<i64>().map_err(serde::de::Error::custom)?,
        };
        if !(0..=super::MAX_CENTS).contains(&n) {
            return Err(serde::de::Error::custom("money out of range"));
        }
        Ok(Some(n))
    }
}

/// 同上，但不能为空（发票行、收款）。
pub mod cents_req {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        super::cents::deserialize(d)?.ok_or_else(|| serde::de::Error::custom("money is required"))
    }
}

/// 表格里的金额：`$1,021.00`、`NZ$25.5`、`NZD 160`、`25.5`、`14 km`（取前面的数）。
/// 空串是未知；负数、三位以上小数、乱放的千分位是错误，不猜。
pub fn parse_amount(raw: &str) -> Result<Option<i64>> {
    let mut s = raw.trim();
    for prefix in ["NZD", "NZ$", "AUD", "USD", "$"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
        }
    }
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == ',' || c == '.'))
        .unwrap_or(s.len());
    let (number, unit) = s.split_at(end);
    let unit = unit.trim();
    if number.is_empty() {
        return if unit.is_empty() {
            Ok(None)
        } else {
            Err(Error::invalid(format!("not an amount: {raw}")))
        };
    }
    // 数字后面只许跟一个单位词（km、hrs……），不许再有数字或符号
    if !unit.chars().all(|c| c.is_alphabetic() || c == ' ') {
        return Err(Error::invalid(format!("not an amount: {raw}")));
    }
    let (whole, frac) = number.split_once('.').unwrap_or((number, ""));
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let groups: Vec<&str> = whole.split(',').collect();
    let whole_ok = if groups.len() == 1 {
        digits(whole)
    } else {
        digits(groups[0]) && groups[0].len() <= 3 && groups[1..].iter().all(|g| g.len() == 3 && digits(g))
    };
    let frac_ok = !number.contains('.') || (digits(frac) && frac.len() <= 2);
    if !whole_ok || !frac_ok {
        return Err(Error::invalid(format!("ambiguous amount: {raw}")));
    }
    let whole: i64 = whole
        .replace(',', "")
        .parse()
        .map_err(|_| Error::invalid("amount is too large"))?;
    let frac: i64 = format!("{frac:0<2}").parse().unwrap_or(0);
    let v = whole
        .checked_mul(100)
        .and_then(|w| w.checked_add(frac))
        .filter(|v| *v <= MAX_CENTS)
        .ok_or_else(|| Error::invalid("amount is too large"))?;
    Ok(Some(v))
}

/// `1310.00` 的形式（不带币种、不带千分位）。
pub fn plain_money(cents: i64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// `1,310.00` 的形式，发票用。
pub fn grouped_money(cents: i64) -> String {
    let whole = (cents / 100).to_string();
    let mut out = String::new();
    for (i, c) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    format!("{out}.{:02}", cents % 100)
}

/// 时长：`2`、`1.5`、`0.25` 小时，或分钟；结果是整数分钟。
pub fn parse_duration(raw: &str, hours: bool) -> Result<Option<i64>> {
    let s = raw.trim();
    let s = s
        .strip_suffix("hours")
        .or_else(|| s.strip_suffix("hrs"))
        .or_else(|| s.strip_suffix('h'))
        .or_else(|| s.strip_suffix("min"))
        .unwrap_or(s)
        .trim();
    if s.is_empty() {
        return Ok(None);
    }
    let bad = || Error::invalid(format!("not a duration: {raw}"));
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() && frac.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
        || frac.len() > 2
    {
        return Err(bad());
    }
    let whole: i64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let frac: i64 = format!("{frac:0<2}").parse().unwrap_or(0);
    let minutes = if hours {
        whole * 60 + (frac * 60 + 50) / 100
    } else {
        if frac != 0 {
            return Err(bad());
        }
        whole
    };
    if !(0..=24 * 60).contains(&minutes) {
        return Err(Error::invalid(format!("duration out of range: {raw}")));
    }
    Ok(Some(minutes))
}

// ───────────────────────────── 日期 ─────────────────────────────

/// 公历日期，内部是距 1970-01-01 的天数。业务日期只需要加减天、按月取整，一个小类型足够。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(i32);

impl Day {
    /// 由年月日构造；不存在的日期（2 月 30 日）返回 None。
    pub fn from_ymd(y: i32, m: u32, d: u32) -> Option<Self> {
        if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
            return None;
        }
        // Howard Hinnant 的 days_from_civil。
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m as i32 + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d as i32 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        Some(Self(era * 146_097 + doe - 719_468))
    }

    pub fn ymd(self) -> (i32, u32, u32) {
        let z = self.0 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let y = yoe + era * 400 + i32::from(m <= 2);
        (y, m, d)
    }

    /// 严格的 `YYYY-MM-DD`，年份 1901..=9999。
    pub fn parse(raw: &str) -> Result<Self> {
        let bad = || Error::invalid(format!("invalid date: {raw}"));
        let b = raw.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(bad());
        }
        let num = |s: &str| {
            s.bytes()
                .all(|c| c.is_ascii_digit())
                .then(|| s.parse::<u32>().ok())
                .flatten()
        };
        let (Some(y), Some(m), Some(d)) = (num(&raw[..4]), num(&raw[5..7]), num(&raw[8..])) else {
            return Err(bad());
        };
        if !(1901..=9999).contains(&y) {
            return Err(bad());
        }
        Self::from_ymd(y as i32, m, d).ok_or_else(bad)
    }

    /// 表格里的日期：`iso` 即 `YYYY-MM-DD`；`dmy`/`mdy` 是 `/`、`-` 或 `.` 分隔，日与月一位两位都行。
    pub fn parse_with(raw: &str, format: &str) -> Result<Self> {
        let raw = raw.trim();
        if format == "iso" {
            return Self::parse(raw);
        }
        let bad = || Error::invalid(format!("date does not match {format}: {raw}"));
        let parts: Vec<&str> = raw.split(['/', '-', '.']).collect();
        let [a, b, y] = parts[..] else { return Err(bad()) };
        let ok =
            |p: &str, w: std::ops::RangeInclusive<usize>| w.contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit());
        if !ok(a, 1..=2) || !ok(b, 1..=2) || !ok(y, 4..=4) {
            return Err(bad());
        }
        let (d, m) = match format {
            "dmy" => (a, b),
            "mdy" => (b, a),
            _ => return Err(Error::invalid("date format must be dmy, mdy or iso")),
        };
        let y: i32 = y.parse().map_err(|_| bad())?;
        if !(1901..=9999).contains(&y) {
            return Err(bad());
        }
        Self::from_ymd(y, m.parse().map_err(|_| bad())?, d.parse().map_err(|_| bad())?).ok_or_else(bad)
    }

    pub fn plus_days(self, n: i32) -> Self {
        Self(self.0 + n)
    }

    pub fn month_start(self) -> Self {
        let (y, m, _) = self.ymd();
        Self::from_ymd(y, m, 1).expect("first of month exists")
    }

    /// 下个月的 1 号。
    pub fn next_month(self) -> Self {
        let (y, m, _) = self.ymd();
        let (y, m) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        Self::from_ymd(y, m, 1).expect("first of month exists")
    }

    /// 上个月的 1 号。
    pub fn prev_month(self) -> Self {
        let (y, m, _) = self.ymd();
        let (y, m) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
        Self::from_ymd(y, m, 1).expect("first of month exists")
    }

    /// `YYYY-MM`。
    pub fn month_key(self) -> String {
        let (y, m, _) = self.ymd();
        format!("{y:04}-{m:02}")
    }

    /// `YYYY-MM` → 该月 1 号。
    pub fn parse_month(raw: &str) -> Result<Self> {
        Self::parse(&format!("{raw}-01")).map_err(|_| Error::invalid("month must be YYYY-MM"))
    }

    /// 发票上的写法：`2 Dec 2026`。
    pub fn long(self) -> String {
        let (y, m, d) = self.ymd();
        format!("{d} {} {y}", MONTHS[m as usize - 1])
    }

    /// 服务期间：`1 Nov - 30 Nov 2026`；跨年时两头都写年份。
    pub fn span(self, end: Self) -> String {
        let ((y1, m1, d1), (y2, m2, d2)) = (self.ymd(), end.ymd());
        let (a, b) = (MONTHS[m1 as usize - 1], MONTHS[m2 as usize - 1]);
        if y1 == y2 {
            format!("{d1} {a} - {d2} {b} {y2}")
        } else {
            format!("{d1} {a} {y1} - {d2} {b} {y2}")
        }
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = self.ymd();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

impl serde::Serialize for Day {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Day {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn amounts_from_spreadsheets() {
        for (raw, want) in [
            ("$1,021.00", Some(102_100)),
            ("NZ$25.5", Some(2550)),
            ("NZD 160", Some(16_000)),
            ("25.5", Some(2550)),
            ("14 km", Some(1400)),
            ("0", Some(0)),
            ("", None),
            ("  ", None),
        ] {
            assert_eq!(parse_amount(raw).unwrap(), want, "{raw}");
        }
        for bad in ["12,34", "1.005", "-3", "abc", "1,0000", "3 + 4"] {
            assert!(parse_amount(bad).is_err(), "{bad}");
        }
        assert_eq!(grouped_money(207_210), "2,072.10");
        assert_eq!(grouped_money(5), "0.05");
        assert_eq!(grouped_money(100_000_000), "1,000,000.00");
        assert_eq!(plain_money(7115), "71.15");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("2", true).unwrap(), Some(120));
        assert_eq!(parse_duration("1.5", true).unwrap(), Some(90));
        assert_eq!(parse_duration("0.25h", true).unwrap(), Some(15));
        assert_eq!(parse_duration("45", false).unwrap(), Some(45));
        assert_eq!(parse_duration("", true).unwrap(), None);
        assert!(parse_duration("25", true).is_err());
        assert!(parse_duration("1.5", false).is_err());
        assert!(parse_duration("two", true).is_err());
    }

    #[test]
    fn dates_are_strict_but_spreadsheet_friendly() {
        assert!(Day::parse("2026-02-29").is_err());
        assert!(Day::parse("２０２６-01-01").is_err());
        assert_eq!(Day::parse_with("2/11/2026", "dmy").unwrap().to_string(), "2026-11-02");
        assert_eq!(Day::parse_with("31/07/2026", "dmy").unwrap().to_string(), "2026-07-31");
        assert_eq!(Day::parse_with("11/2/2026", "mdy").unwrap().to_string(), "2026-11-02");
        assert!(Day::parse_with("31/02/2026", "dmy").is_err());
        assert!(Day::parse_with("Example", "dmy").is_err());
        let d = Day::parse("2026-12-02").unwrap();
        assert_eq!(d.long(), "2 Dec 2026");
        assert_eq!(
            Day::parse("2026-11-01")
                .unwrap()
                .span(Day::parse("2026-11-30").unwrap()),
            "1 Nov - 30 Nov 2026"
        );
        assert_eq!(d.month_start().prev_month().month_key(), "2026-11");
        assert_eq!(d.next_month().to_string(), "2027-01-01");
    }

    #[test]
    fn fold_and_text() {
        assert_eq!(fold("  POS   Installation "), "pos installation");
        assert!(text("a\u{0}b", 10, "x").is_err());
        assert_eq!(text("  a\nb ", 10, "x").unwrap(), "a\nb");
        assert!(text("abcdef", 5, "x").is_err());
    }

    proptest! {
        #[test]
        fn day_round_trips(n in -100_000i32..2_000_000) {
            let d = Day(n);
            let (y, m, dd) = d.ymd();
            prop_assert_eq!(Day::from_ymd(y, m, dd), Some(d));
        }

        #[test]
        fn grouped_money_strips_back_to_plain(c in 0i64..MAX_CENTS) {
            prop_assert_eq!(parse_amount(&grouped_money(c)).unwrap(), Some(c));
            prop_assert_eq!(parse_amount(&plain_money(c)).unwrap(), Some(c));
        }
    }
}
