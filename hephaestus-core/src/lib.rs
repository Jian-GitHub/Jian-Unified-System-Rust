//! Hephaestus 的纯内核：收入记录、导入预览、报表计算。
//!
//! 与 apollo-core 一样不碰 async、I/O 与时钟；不同的是这里的记录本来就是 JSON 快照，
//! 并且导入去重依赖 Go 版写下的指纹，所以允许 serde 与 sha2，以便逐字节复现 Go 的哈希。
//!
//! `record`：记录、修改、覆盖、汇总与筛选；`import`：表格映射、预览与提交计划；
//! `aimerhq`：AimerHQ 工资规则；本文件：错误、日期、与 Go 兼容的哈希。

pub mod aimerhq;
pub mod import;
pub mod record;

use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// 业务错误：机器可读的码 + 给人看的话。码与 Go 版一致，前端按码分支。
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
    /// 乐观锁失败：记录或预览在你看到之后变了。
    pub fn stale() -> Self {
        Self::new("VERSION_CONFLICT", "record or preview has changed")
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

// ───────────────────────────── 与 Go 兼容的 JSON 哈希 ─────────────────────────────

/// 与 Go 的 `json.Marshal` 输出逐字节一致的 JSON：结构体字段按声明顺序，
/// 并且像 Go 一样把 `<`、`>`、`&`、U+2028、U+2029 转义。这些字符只可能出现在字符串里，
/// 所以对整段文本替换是安全的。
pub fn go_json<T: Serialize>(value: &T) -> String {
    let raw = serde_json::to_string(value).expect("plain data always serialises");
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Go 版 `domain.Hash`：Go JSON 的 SHA-256 十六进制。导入指纹 `fp:…` 与 AimerHQ 的稳定键都靠它，
/// 所以迁移过来的记录在重新导入时仍能被认出。
pub fn go_hash<T: Serialize>(value: &T) -> String {
    hex(&Sha256::digest(go_json(value).as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ───────────────────────────── 日期 ─────────────────────────────

/// 公历日期，内部是距 1970-01-01 的天数。业务日期只需要加减天、按周按月取整，
/// 一个小类型足够，不必为此引入时间库。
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

    /// 严格的 `YYYY-MM-DD`，年份 1901..=9999（与 Go 版 `domain.Date` 一致）。
    pub fn parse(raw: &str) -> Result<Self> {
        let bad = || Error::invalid("invalid business date");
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
        let (y, m, d) = (num(&raw[..4]), num(&raw[5..7]), num(&raw[8..]));
        let (Some(y), Some(m), Some(d)) = (y, m, d) else {
            return Err(bad());
        };
        if !(1901..=9999).contains(&y) {
            return Err(bad());
        }
        Self::from_ymd(y as i32, m, d).ok_or_else(bad)
    }

    pub fn plus_days(self, n: i32) -> Self {
        Self(self.0 + n)
    }

    /// 0 = 周一 … 6 = 周日。1970-01-01 是周四。
    pub fn weekday(self) -> i32 {
        (self.0 + 3).rem_euclid(7)
    }

    pub fn week_start(self) -> Self {
        self.plus_days(-self.weekday())
    }

    pub fn month_start(self) -> Self {
        let (y, m, _) = self.ymd();
        Self::from_ymd(y, m, 1).expect("first of month exists")
    }

    /// 下个月的 1 号；只对月初调用。
    pub fn next_month(self) -> Self {
        let (y, m, _) = self.ymd();
        let (y, m) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        Self::from_ymd(y, m, 1).expect("first of month exists")
    }

    pub fn days_until(self, other: Self) -> i32 {
        other.0 - self.0
    }
}

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = self.ymd();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

/// `dd/mm/yyyy` 或 `mm/dd/yyyy`；`strict` 时日与月必须两位。
pub(crate) fn slash_date(raw: &str, day_first: bool, strict: bool) -> Option<Day> {
    let parts: Vec<&str> = raw.split('/').collect();
    let [a, b, y] = parts[..] else { return None };
    let width = |p: &str| {
        if strict {
            p.len() == 2
        } else {
            (1..=2).contains(&p.len())
        }
    };
    if !width(a)
        || !width(b)
        || y.len() != 4
        || !(a.bytes().chain(b.bytes()).chain(y.bytes())).all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let (d, m) = if day_first { (a, b) } else { (b, a) };
    Day::from_ymd(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?)
}

/// 业务日期，按映射选定的格式解析，结果是 `YYYY-MM-DD`。
pub fn date(raw: &str, format: &str, date1904: bool) -> Result<String> {
    let day = match format {
        "excel" => {
            let s = raw.strip_suffix(".0").unwrap_or(raw);
            let n: i32 = s.parse().map_err(|_| Error::invalid("invalid Excel date serial"))?;
            if !(0..=2_958_465).contains(&n) || (!date1904 && n == 60) {
                return Err(Error::invalid("invalid Excel date serial"));
            }
            // Excel 把 1900 当成闰年（Lotus 的旧错误），所以 60 号以后的序号要减一。
            if date1904 {
                Day::from_ymd(1904, 1, 1).expect("valid").plus_days(n)
            } else {
                Day::from_ymd(1899, 12, 31)
                    .expect("valid")
                    .plus_days(if n > 60 { n - 1 } else { n })
            }
        }
        "iso" => Day::parse(raw).map_err(|_| Error::invalid("date does not match the selected format"))?,
        "dmy" | "mdy" => slash_date(raw, format == "dmy", true)
            .ok_or_else(|| Error::invalid("date does not match the selected format"))?,
        _ => return Err(Error::invalid("date_format must be iso, dmy, mdy or excel")),
    };
    let text = day.to_string();
    Day::parse(&text)?;
    Ok(text)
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
    fn go_json_escapes_like_go() {
        // Go: json.Marshal([]string{"a<b>&c"}) == `["a\u003cb\u003e\u0026c"]`
        assert_eq!(go_json(&["a<b>&c"]), r#"["a\u003cb\u003e\u0026c"]"#);
        assert_eq!(
            go_hash(&["2026-08-17", "x"]),
            hex(&Sha256::digest(br#"["2026-08-17","x"]"#))
        );
    }

    #[test]
    fn dates_are_strict() {
        assert_eq!(Day::parse("2026-02-28").unwrap().to_string(), "2026-02-28");
        for bad in [
            "2026-02-29",
            "2026-2-01",
            "1900-01-01",
            "2026-13-01",
            "２０２６-01-01",
            "2026-01-01 ",
        ] {
            assert!(Day::parse(bad).is_err(), "{bad}");
        }
        let d = Day::parse("2026-12-19").unwrap();
        assert_eq!(d.weekday(), 5, "2026-12-19 是周六");
        assert_eq!(d.week_start().to_string(), "2026-12-14");
        assert_eq!(d.month_start().next_month().to_string(), "2027-01-01");
    }

    #[test]
    fn spreadsheet_date_formats() {
        assert_eq!(date("46023", "excel", false).unwrap(), "2026-01-01");
        assert_eq!(date("31/12/2026", "dmy", false).unwrap(), "2026-12-31");
        assert!(date("1/2/2026", "dmy", false).is_err());
        assert!(date("60", "excel", false).is_err(), "Excel 不存在的 1900-02-29");
    }

    proptest! {
        #[test]
        fn day_round_trips(n in -100_000i32..2_000_000) {
            let d = Day(n);
            let (y, m, dd) = d.ymd();
            prop_assert_eq!(Day::from_ymd(y, m, dd), Some(d));
            prop_assert_eq!(d.plus_days(1).weekday(), (d.weekday() + 1) % 7);
        }
    }
}
