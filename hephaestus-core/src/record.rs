//! 收入记录：数据、修改、覆盖、工资状态，以及汇总、筛选、周期与 CSV 导出。
//!
//! 一条记录有两层：`base` 是来源给出的事实（手工录入或导入），`overrides` 是对导入记录的人工修正；
//! `data = apply(base, overrides)` 再经过工资规则得到展示与计算用的值。手工记录没有覆盖层，直接改 base。

use serde::{Deserialize, Serialize};

use crate::{Day, Error, Result, aimerhq};

pub const MAX_MONEY: i64 = 99_999_999_999;

/// 金额以“分”的十进制字符串进出 JSON（int64 在浏览器里会丢精度），null 表示未知。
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
        match Option::<Raw>::deserialize(d)? {
            None => Ok(None),
            Some(Raw::Number(n)) => Ok(Some(n)),
            Some(Raw::Text(t)) => super::parse_cents(&t).map_err(serde::de::Error::custom),
        }
    }
}

/// int64 以字符串进出 JSON。
pub mod int_str {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Number(i64),
        }
        match Raw::deserialize(d)? {
            Raw::Number(n) => Ok(n),
            Raw::Text(t) if t.is_empty() => Ok(0),
            Raw::Text(t) => t.parse().map_err(serde::de::Error::custom),
        }
    }
}

/// 非负整数分，`"0"` 或无前导零。
pub fn parse_cents(raw: &str) -> Result<Option<i64>> {
    let digits = !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) && (raw == "0" || !raw.starts_with('0'));
    if !digits {
        return Err(Error::invalid("money must be a nonnegative integer cent string"));
    }
    match raw.parse::<i64>() {
        Ok(n) if n <= MAX_MONEY => Ok(Some(n)),
        _ => Err(Error::invalid("money exceeds limit")),
    }
}

/// `12`、`12.5`、`12.50` → 分；空串是未知。最多两位小数，不接受千分位与符号。
pub fn parse_decimal(raw: &str) -> Result<Option<i64>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let bad = || Error::invalid("expected decimal amount with at most two places");
    let (whole, frac) = raw.split_once('.').unwrap_or((raw, ""));
    let whole_ok =
        !whole.is_empty() && whole.bytes().all(|b| b.is_ascii_digit()) && (whole == "0" || !whole.starts_with('0'));
    let frac_ok =
        frac.bytes().all(|b| b.is_ascii_digit()) && frac.len() <= 2 && (!frac.is_empty() || !raw.contains('.'));
    if !whole_ok || !frac_ok {
        return Err(bad());
    }
    let n: i64 = whole.parse().map_err(|_| Error::invalid("money exceeds limit"))?;
    if n > MAX_MONEY / 100 {
        return Err(Error::invalid("money exceeds limit"));
    }
    let tail: i64 = format!("{frac:0<2}").parse().unwrap_or(0);
    let v = n * 100 + tail;
    if v > MAX_MONEY {
        return Err(Error::invalid("money exceeds limit"));
    }
    Ok(Some(v))
}

pub fn format_money(v: Option<i64>) -> String {
    v.map_or_else(String::new, |n| format!("{}.{:02}", n / 100, n % 100))
}

// ───────────────────────────── 数据 ─────────────────────────────

/// 一次工作的全部事实。字段顺序与 Go 版一致：指纹是这个结构体的 Go JSON 哈希。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Data {
    /// ""（普通）、"company"（公司给出的工资）、"rule_estimate"（按规则估算）。
    pub wage_basis: String,
    pub participants: Option<Vec<String>>,
    pub payment_status: String,
    pub service_date: String,
    pub customer: String,
    pub job_type: String,
    pub detail: String,
    pub note: String,
    pub pricing_category: String,
    pub duration_minutes: i64,
    pub team_size: i64,
    #[serde(rename = "gross_cents", with = "cents")]
    pub gross: Option<i64>,
    #[serde(rename = "expense_cents", with = "cents")]
    pub expense: Option<i64>,
}

fn chars(s: &str) -> usize {
    s.chars().count()
}

impl Data {
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.wage_basis.as_str(), "" | "company" | "rule_estimate") {
            return Err(Error::invalid("invalid wage basis"));
        }
        if self.payment_status.len() > 200 || self.payment_status.contains('\0') {
            return Err(Error::invalid("invalid payment status"));
        }
        Day::parse(&self.service_date)?;
        let texts = [
            &self.customer,
            &self.job_type,
            &self.pricing_category,
            &self.detail,
            &self.note,
        ];
        if texts.iter().any(|s| s.contains('\0')) {
            return Err(Error::invalid("invalid text"));
        }
        if chars(&self.customer) > 200
            || chars(&self.job_type) > 100
            || chars(&self.pricing_category) > 100
            || chars(&self.detail) > 2000
            || chars(&self.note) > 2000
        {
            return Err(Error::invalid("text exceeds limit"));
        }
        if !(0..=1440).contains(&self.duration_minutes) || !(1..=1000).contains(&self.team_size) {
            return Err(Error::invalid("duration must be 0..1440 minutes and team size 1..1000"));
        }
        if [self.gross, self.expense]
            .into_iter()
            .flatten()
            .any(|v| !(0..=MAX_MONEY).contains(&v))
        {
            return Err(Error::invalid("money exceeds limit"));
        }
        Ok(())
    }
}

/// 对一个字段的修改。`clear` 只用于把金额改回“未知”。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Change {
    pub field: String,
    pub value: String,
    pub clear: bool,
}

pub fn apply(base: &Data, changes: &[Change]) -> Result<Data> {
    let mut d = base.clone();
    let mut seen = std::collections::HashSet::new();
    for c in changes {
        if !seen.insert(c.field.as_str()) {
            return Err(Error::invalid("duplicate changed field"));
        }
        if c.clear && !c.value.is_empty() {
            return Err(Error::invalid("clear and value are mutually exclusive"));
        }
        if c.clear && c.field != "gross_cents" && c.field != "expense_cents" {
            return Err(Error::invalid("only unknown monetary values can be cleared"));
        }
        let v = c.value.clone();
        match c.field.as_str() {
            "service_date" => d.service_date = v,
            "customer" => d.customer = v,
            "job_type" => d.job_type = v,
            "detail" => d.detail = v,
            "note" => d.note = v,
            "pricing_category" => d.pricing_category = v,
            "duration_minutes" | "team_size" => {
                let n: i64 = v.parse().map_err(|_| Error::invalid("invalid integer"))?;
                if c.field == "team_size" {
                    if n != d.team_size {
                        d.participants = None;
                    }
                    d.team_size = n;
                } else {
                    d.duration_minutes = n;
                }
            }
            "gross_cents" | "expense_cents" => {
                let amount = if c.clear { None } else { parse_cents(&v)? };
                if c.field == "gross_cents" {
                    d.gross = amount;
                } else {
                    d.expense = amount;
                }
            }
            _ => return Err(Error::invalid("unknown changed field")),
        }
    }
    d.validate()?;
    Ok(d)
}

// ───────────────────────────── 记录 ─────────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Record {
    #[serde(with = "int_str")]
    pub id: i64,
    #[serde(with = "int_str")]
    pub version: i64,
    pub data: Data,
    pub base: Data,
    pub overrides: Vec<Change>,
    #[serde(with = "int_str")]
    pub source_id: i64,
    pub source_key: String,
    pub archived: bool,
    /// "pending"（工资未知）、"confirmed"、"estimated"。
    pub wage_status: String,
}

impl Record {
    pub fn new(base: Data) -> Self {
        Self {
            base,
            ..Self::default()
        }
    }

    pub fn imported(base: Data, source_id: i64, source_key: String) -> Self {
        Self {
            base,
            source_id,
            source_key,
            ..Self::default()
        }
    }

    /// 由 base 与覆盖重新计算 data 和工资状态。保存前总要调用。
    pub fn refresh(&mut self) -> Result<()> {
        let mut d = apply(&self.base, &self.overrides)?;
        match self.base.wage_basis.as_str() {
            // 公司给出的工资不接受人工覆盖。
            "company" => {
                d.gross = self.base.gross;
                d.wage_basis = "company".into();
            }
            "rule_estimate" => {
                d.gross = None;
                d = aimerhq::calculate(d)?;
            }
            _ => {}
        }
        self.wage_status = match (d.gross, d.wage_basis.as_str()) {
            (None, _) => "pending",
            (Some(_), "rule_estimate") => "estimated",
            (Some(_), _) => "confirmed",
        }
        .into();
        self.data = d;
        Ok(())
    }

    /// 编辑：手工记录直接改 base；导入记录写进覆盖层，并且必须给出理由。
    pub fn edit(&mut self, changes: &[Change], reason: &str) -> Result<()> {
        if self.archived {
            return Err(Error::conflict("restore the archived record before editing"));
        }
        if changes.is_empty() || changes.len() > 10 {
            return Err(Error::invalid("provide 1..10 changes"));
        }
        apply(&self.data, changes)?;
        if self.source_id == 0 {
            self.base = apply(&self.base, changes)?;
        } else {
            if reason.trim().is_empty() {
                return Err(Error::invalid("a reason is required for imported record edits"));
            }
            for c in changes {
                if c.field == "gross_cents" && !self.base.wage_basis.is_empty() {
                    return Err(Error::invalid(
                        "AimerHQ wages come from the company or confirmed estimation rules; reimport company wages instead",
                    ));
                }
                match self.overrides.iter_mut().find(|o| o.field == c.field) {
                    Some(o) => *o = c.clone(),
                    None => self.overrides.push(c.clone()),
                }
            }
        }
        self.refresh()
    }

    pub fn clear_override(&mut self, field: &str, reason: &str) -> Result<()> {
        if self.archived {
            return Err(Error::conflict("restore record before editing"));
        }
        if reason.trim().is_empty() {
            return Err(Error::invalid("reason is required"));
        }
        let at = self
            .overrides
            .iter()
            .position(|o| o.field == field)
            .ok_or_else(|| Error::invalid("override does not exist"))?;
        self.overrides.remove(at);
        self.refresh()
    }
}

pub fn check_reason(reason: &str) -> Result<()> {
    if chars(reason) > 1000 {
        return Err(Error::invalid("reason exceeds limit"));
    }
    Ok(())
}

// ───────────────────────────── 汇总 ─────────────────────────────

pub const DEFAULT_RATE_BPS: i64 = 2000;

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    #[serde(rename = "gross_cents", with = "int_str")]
    pub gross: i64,
    #[serde(rename = "tax_estimate_cents", with = "int_str")]
    pub tax: i64,
    #[serde(rename = "net_estimate_cents", with = "int_str")]
    pub net: i64,
    #[serde(rename = "known_expense_cents", with = "int_str")]
    pub expense: i64,
    #[serde(rename = "known_cash_estimate_cents", with = "int_str")]
    pub cash: i64,
    #[serde(rename = "record_count")]
    pub count: i64,
    #[serde(rename = "pending_wage_count")]
    pub pending: i64,
    #[serde(rename = "unknown_expense_count")]
    pub unknown_expense: i64,
    #[serde(rename = "duration_minutes")]
    pub minutes: i64,
    #[serde(rename = "confirmed_duration_minutes")]
    pub confirmed_minutes: i64,
    #[serde(rename = "is_complete")]
    pub complete: bool,
    pub calculation_version: &'static str,
}

/// 税额按万分比四舍五入；AimerHQ 的工资固定按 20% 预估税。
pub fn total(records: &[Record], rate_bps: i64) -> Result<Summary> {
    if !(0..=10_000).contains(&rate_bps) {
        return Err(Error::invalid("rate_bps must be 0..10000"));
    }
    if records.len() > 100_000 {
        return Err(Error::invalid("narrow the reporting range to 100000 records"));
    }
    let mut s = Summary {
        gross: 0,
        tax: 0,
        net: 0,
        expense: 0,
        cash: 0,
        count: 0,
        pending: 0,
        unknown_expense: 0,
        minutes: 0,
        confirmed_minutes: 0,
        complete: true,
        calculation_version: "income-v1",
    };
    for d in records.iter().map(|r| &r.data) {
        s.count += 1;
        if d.wage_basis == "rule_estimate" {
            s.pending += 1;
            s.complete = false;
        }
        s.minutes += d.duration_minutes;
        match d.expense {
            Some(e) => s.expense += e,
            None => {
                s.unknown_expense += 1;
                s.complete = false;
            }
        }
        let Some(gross) = d.gross else {
            s.pending += 1;
            s.complete = false;
            continue;
        };
        let rate = if d.wage_basis.is_empty() { rate_bps } else { 2000 };
        let tax = (gross * rate + 5000) / 10_000;
        s.gross += gross;
        s.tax += tax;
        s.net += gross - tax;
        if d.wage_basis != "rule_estimate" {
            s.confirmed_minutes += d.duration_minutes;
        }
        if let Some(e) = d.expense {
            s.cash += gross - tax + e;
        }
    }
    Ok(s)
}

// ───────────────────────────── 筛选与周期 ─────────────────────────────

/// 列表、汇总、日历、序列与导出共用的查询条件。字段即查询参数名。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Filter {
    pub from: String,
    pub to: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub team: String,
    pub search: String,
    pub sort: String,
    pub archived: String,
    pub cursor: String,
    pub group_by: String,
    pub limit: i64,
    pub rate_bps: Option<i64>,
}

impl Filter {
    pub fn rate(&self) -> i64 {
        self.rate_bps.unwrap_or(DEFAULT_RATE_BPS)
    }

    pub fn limit(&self) -> i64 {
        if self.limit == 0 { 50 } else { self.limit }
    }

    pub fn validate(&self) -> Result<()> {
        let from = (!self.from.is_empty()).then(|| Day::parse(&self.from)).transpose()?;
        let to = (!self.to.is_empty()).then(|| Day::parse(&self.to)).transpose()?;
        if let (Some(f), Some(t)) = (from, to)
            && f > t
        {
            return Err(Error::invalid("from must not be later than to"));
        }
        if !(0..=10_000).contains(&self.rate()) {
            return Err(Error::invalid("rate_bps must be 0..10000"));
        }
        if !(1..=200).contains(&self.limit()) {
            return Err(Error::invalid("limit must be 1..200"));
        }
        let ok = matches!(self.team.as_str(), "" | "all" | "solo" | "team")
            && matches!(
                self.sort.as_str(),
                "" | "date-desc" | "date-asc" | "gross-desc" | "cash-desc"
            )
            && matches!(self.archived.as_str(), "" | "active" | "archived" | "all")
            && matches!(self.group_by.as_str(), "" | "day" | "week" | "month");
        if !ok {
            return Err(Error::invalid("unsupported query option"));
        }
        if self.search.len() > 200 || self.kind.len() > 100 {
            return Err(Error::invalid("query too long"));
        }
        Ok(())
    }

    /// 游标绑定查询条件：换了条件的旧游标直接拒绝，而不是悄悄翻到错误的位置。
    pub fn fingerprint(&self) -> String {
        crate::go_hash(&Self {
            cursor: String::new(),
            ..self.clone()
        })
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Period {
    pub start: String,
    pub end: String,
    pub summary: Summary,
}

/// 按日、周（周一开始）或月分桶，中间没有记录的桶也给出（金额为零）。
/// 日历视图总是按日，并补齐到整周。
pub fn periods(records: &[Record], filter: &Filter, calendar: bool) -> Result<Vec<Period>> {
    let group = if calendar || filter.group_by.is_empty() {
        "day"
    } else {
        filter.group_by.as_str()
    };
    let dates = records
        .iter()
        .map(|r| Day::parse(&r.data.service_date))
        .collect::<Result<Vec<_>>>()?;
    let lowest = dates.iter().min().copied();
    let highest = dates.iter().max().copied();
    let from = match (filter.from.as_str(), lowest) {
        ("", None) => return Ok(vec![]),
        ("", Some(d)) => d,
        (f, d) => d.map_or(Day::parse(f)?, |d| d.min(Day::parse(f).unwrap_or(d))),
    };
    let to = match (filter.to.as_str(), highest) {
        ("", None) => return Ok(vec![]),
        ("", Some(d)) => d,
        (t, d) => d.map_or(Day::parse(t)?, |d| d.max(Day::parse(t).unwrap_or(d))),
    };
    if from.days_until(to) > 3660 {
        return Err(Error::invalid("calendar or series range exceeds ten years"));
    }
    let (from, to) = if calendar {
        (from.week_start(), to.week_start().plus_days(6))
    } else {
        (from, to)
    };
    let bucket = |d: Day| match group {
        "week" => d.week_start(),
        "month" => d.month_start(),
        _ => d,
    };
    let mut groups: std::collections::BTreeMap<Day, Vec<Record>> = Default::default();
    for (r, d) in records.iter().zip(dates) {
        groups.entry(bucket(d)).or_default().push(r.clone());
    }
    let mut out = Vec::new();
    let mut t = bucket(from);
    while t <= to {
        let next = match group {
            "week" => t.plus_days(7),
            "month" => t.next_month(),
            _ => t.plus_days(1),
        };
        let summary = total(groups.get(&t).map_or(&[][..], Vec::as_slice), filter.rate())?;
        out.push(Period {
            start: t.to_string(),
            end: next.plus_days(-1).to_string(),
            summary,
        });
        t = next;
    }
    Ok(out)
}

// ───────────────────────────── 导出 ─────────────────────────────

/// 以 `= + - @` 开头的文本在表格软件里会被当成公式执行，前面补一个单引号。
fn csv_text(s: &str) -> String {
    match s.trim_start_matches([' ', '\t', '\r', '\n']).chars().next() {
        Some('=' | '+' | '-' | '@') => format!("'{s}"),
        _ => s.to_owned(),
    }
}

/// 与 Go `encoding/csv` 相同的引号规则。
fn csv_field(s: &str) -> String {
    let needs = s == r"\." || s.contains([',', '"', '\r', '\n']) || s.chars().next().is_some_and(char::is_whitespace);
    if needs {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

pub const EXPORT_LIMIT: usize = 16 << 20;

pub fn export_csv(records: &[Record], rate_bps: i64) -> Result<String> {
    let mut out = String::new();
    let mut line = |cells: &[String]| {
        out.push_str(&cells.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    };
    let header = [
        "id",
        "service_date",
        "customer",
        "job_type",
        "detail",
        "note",
        "duration_minutes",
        "team_size",
        "gross_nzd",
        "expense_nzd",
        "tax_estimate_nzd",
        "cash_estimate_nzd",
        "wage_status",
    ];
    line(&header.map(String::from));
    for r in records {
        let t = total(std::slice::from_ref(r), rate_bps)?;
        let v = &r.data;
        let (tax, cash) = match v.gross {
            Some(_) => (
                format_money(Some(t.tax)),
                v.expense.map_or(String::new(), |_| format_money(Some(t.cash))),
            ),
            None => (String::new(), String::new()),
        };
        line(&[
            r.id.to_string(),
            v.service_date.clone(),
            csv_text(&v.customer),
            csv_text(&v.job_type),
            csv_text(&v.detail),
            csv_text(&v.note),
            v.duration_minutes.to_string(),
            v.team_size.to_string(),
            format_money(v.gross),
            format_money(v.expense),
            tax,
            cash,
            r.wage_status.clone(),
        ]);
    }
    if out.len() > EXPORT_LIMIT {
        return Err(Error::new("TOO_LARGE", "export exceeds 16 MiB; narrow filters"));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub fn data(date: &str) -> Data {
        Data {
            service_date: date.into(),
            customer: "Cafe".into(),
            job_type: "Repair".into(),
            team_size: 1,
            duration_minutes: 60,
            gross: Some(10_000),
            expense: Some(0),
            ..Data::default()
        }
    }

    fn record(d: Data) -> Record {
        let mut r = Record::new(d);
        r.refresh().unwrap();
        r
    }

    #[test]
    fn fingerprint_matches_go_json() {
        // Go 版 json.Marshal(Data{...}) 的输出，字段顺序、null 与字符串金额都必须一致。
        let d = data("2026-01-02");
        assert_eq!(
            crate::go_json(&d),
            r#"{"wage_basis":"","participants":null,"payment_status":"","service_date":"2026-01-02","customer":"Cafe","job_type":"Repair","detail":"","note":"","pricing_category":"","duration_minutes":60,"team_size":1,"gross_cents":"10000","expense_cents":"0"}"#
        );
        let back: Data = serde_json::from_str(&crate::go_json(&d)).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn money_parsing() {
        assert_eq!(parse_decimal("12.5").unwrap(), Some(1250));
        assert_eq!(parse_decimal("0.05").unwrap(), Some(5));
        assert_eq!(parse_decimal("").unwrap(), None);
        for bad in ["01", "1.", ".5", "1.234", "-1", "1,000", "1e3"] {
            assert!(parse_decimal(bad).is_err(), "{bad}");
        }
        assert!(parse_cents("007").is_err());
        assert_eq!(format_money(Some(1205)), "12.05");
    }

    #[test]
    fn imported_edits_become_overrides_and_need_reason() {
        let mut r = Record::imported(data("2026-01-02"), 7, "key:a".into());
        r.refresh().unwrap();
        let change = Change {
            field: "customer".into(),
            value: "Bakery".into(),
            clear: false,
        };
        assert!(r.edit(std::slice::from_ref(&change), " ").is_err());
        r.edit(std::slice::from_ref(&change), "typo").unwrap();
        assert_eq!((r.base.customer.as_str(), r.data.customer.as_str()), ("Cafe", "Bakery"));
        r.clear_override("customer", "undo").unwrap();
        assert_eq!(r.data.customer, "Cafe");
    }

    #[test]
    fn totals_round_tax_and_track_unknowns() {
        let mut unknown = data("2026-01-03");
        unknown.gross = None;
        unknown.expense = None;
        let rs = [record(data("2026-01-02")), record(unknown)];
        let s = total(&rs, 1750).unwrap();
        assert_eq!((s.gross, s.tax, s.net, s.cash), (10_000, 1750, 8250, 8250));
        assert_eq!((s.pending, s.unknown_expense, s.complete), (1, 1, false));
    }

    #[test]
    fn periods_fill_gaps_and_align_weeks() {
        let rs = [record(data("2026-12-16")), record(data("2026-12-29"))];
        let f = Filter {
            group_by: "week".into(),
            ..Filter::default()
        };
        let p = periods(&rs, &f, false).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!((p[0].start.as_str(), p[0].end.as_str()), ("2026-12-14", "2026-12-20"));
        assert_eq!(p[1].summary.count, 0);
        let cal = periods(&rs, &Filter::default(), true).unwrap();
        assert_eq!(cal.len() % 7, 0);
        assert_eq!(cal[0].start, "2026-12-14");
    }

    #[test]
    fn export_neutralises_formulas() {
        let mut d = data("2026-01-02");
        d.customer = "=HYPERLINK(\"x\")".into();
        let csv = export_csv(&[record(d)], 2000).unwrap();
        assert!(csv.contains(r#""'=HYPERLINK(""x"")""#), "{csv}");
    }

    proptest! {
        /// 手工记录：任意合法修改之后，data 总是 base 加工资规则，且不会出现覆盖层。
        #[test]
        fn manual_edits_never_create_overrides(minutes in 0i64..=1440, team in 1i64..=1000) {
            let mut r = record(data("2026-01-02"));
            let changes = [
                Change { field: "duration_minutes".into(), value: minutes.to_string(), clear: false },
                Change { field: "team_size".into(), value: team.to_string(), clear: false },
            ];
            r.edit(&changes, "").unwrap();
            prop_assert!(r.overrides.is_empty());
            prop_assert_eq!(r.base.duration_minutes, minutes);
            prop_assert_eq!(&r.data, &r.base);
        }
    }
}
