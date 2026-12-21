//! 工作条目：事实、修改层、报酬的来历、费率卡估价，以及概览的计算。
//!
//! 一条条目的有效值 = 来源事实（`base`，表格给的或手工录入的）叠加所有者的修改（`overrides`）。
//! 再次同步只换 base，修改永远保留。报酬有三种来历，永远分开：表格给出（source）、手工（manual）、
//! 按费率卡估算（estimate）。有就用，永不拆分、不重算；只有缺失时才估算。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Day, Error, MAX_CENTS, Result, cents, fold, text};

/// 一次工作的全部事实。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    pub date: Day,
    /// 客户或地点。
    pub title: String,
    /// 工作类型；费率卡按它（折叠后）匹配。
    pub job: String,
    pub detail: String,
    pub minutes: i64,
    /// 同去人数；估价按人数平分。
    pub team: i64,
    #[serde(with = "cents")]
    pub pay: Option<i64>,
    #[serde(with = "cents")]
    pub expense: Option<i64>,
    pub expense_note: String,
}

impl Facts {
    pub fn new(date: Day) -> Self {
        Self {
            date,
            title: String::new(),
            job: String::new(),
            detail: String::new(),
            minutes: 0,
            team: 1,
            pay: None,
            expense: None,
            expense_note: String::new(),
        }
    }

    /// 整理并检查：文本去首尾空白、长度有上限，数值在范围内。
    pub fn checked(mut self) -> Result<Self> {
        self.title = text(&self.title, 200, "title")?;
        self.job = text(&self.job, 100, "job")?;
        self.detail = text(&self.detail, 2000, "detail")?;
        self.expense_note = text(&self.expense_note, 200, "expense note")?;
        if self.title.is_empty() && self.job.is_empty() {
            return Err(Error::invalid("an entry needs a title or a job type"));
        }
        if !(0..=24 * 60).contains(&self.minutes) {
            return Err(Error::invalid("duration must be 0..24 hours"));
        }
        if !(1..=100).contains(&self.team) {
            return Err(Error::invalid("team size must be 1..100"));
        }
        if [self.pay, self.expense]
            .into_iter()
            .flatten()
            .any(|v| !(0..=MAX_CENTS).contains(&v))
        {
            return Err(Error::invalid("money out of range"));
        }
        Ok(self)
    }
}

/// 可以被修改的字段名。值都是字符串：日期 `YYYY-MM-DD`，整数，金额是分（空串 = 未知）。
pub const FIELDS: [&str; 9] = [
    "date",
    "title",
    "job",
    "detail",
    "minutes",
    "team",
    "pay",
    "expense",
    "expense_note",
];

/// 把一组字段修改叠加到事实上。未知字段、格式错误都拒绝。
pub fn apply(base: &Facts, changes: &BTreeMap<String, String>) -> Result<Facts> {
    let mut f = base.clone();
    for (field, v) in changes {
        let int = |what: &str| {
            v.trim()
                .parse::<i64>()
                .map_err(|_| Error::invalid(format!("{what} must be a whole number")))
        };
        let money = || -> Result<Option<i64>> {
            if v.is_empty() {
                return Ok(None);
            }
            match v.parse::<i64>() {
                Ok(n) if (0..=MAX_CENTS).contains(&n) && n.to_string() == *v => Ok(Some(n)),
                _ => Err(Error::invalid("money must be whole cents")),
            }
        };
        match field.as_str() {
            "date" => f.date = Day::parse(v)?,
            "title" => f.title = v.clone(),
            "job" => f.job = v.clone(),
            "detail" => f.detail = v.clone(),
            "minutes" => f.minutes = int("duration")?,
            "team" => f.team = int("team size")?,
            "pay" => f.pay = money()?,
            "expense" => f.expense = money()?,
            "expense_note" => f.expense_note = v.clone(),
            _ => return Err(Error::invalid(format!("unknown field: {field}"))),
        }
    }
    f.checked()
}

/// 事实的一个字段的字符串形式（与 [`apply`] 的输入同一种写法），用于比较与显示差异。
/// 所有者改过、而表格里本来有值的字段：这才叫“与表格不一致”。
/// 表格空着、所有者补上的（同去人数、表里没写的报酬或报销）只是补充，不算。
pub fn conflicts<'a>(
    base: &Facts,
    overrides: &'a BTreeMap<String, String>,
    acked: &BTreeMap<String, String>,
) -> Vec<&'a str> {
    overrides
        .keys()
        .filter(|k| {
            let v = field(base, k);
            !v.is_empty()
                && !(k.as_str() == "team" && base.team == 1)
                && !(k.as_str() == "minutes" && base.minutes == 0)
                // 所有者改的时候表格就是这个值：认过了，不再提；表格后来又变了才算
                && acked.get(k.as_str()) != Some(&v)
        })
        .map(String::as_str)
        .collect()
}

pub fn field(f: &Facts, name: &str) -> String {
    let money = |v: Option<i64>| v.map(|n| n.to_string()).unwrap_or_default();
    match name {
        "date" => f.date.to_string(),
        "title" => f.title.clone(),
        "job" => f.job.clone(),
        "detail" => f.detail.clone(),
        "minutes" => f.minutes.to_string(),
        "team" => f.team.to_string(),
        "pay" => money(f.pay),
        "expense" => money(f.expense),
        "expense_note" => f.expense_note.clone(),
        _ => String::new(),
    }
}

// ───────────────────────────── 报酬 ─────────────────────────────

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// 表格给出。
    Source,
    /// 所有者填写（手工条目，或改写了表格的值）。
    Manual,
    /// 按费率卡估算。
    Estimate,
    /// 未知。
    Pending,
}

impl Basis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Manual => "manual",
            Self::Estimate => "estimate",
            Self::Pending => "pending",
        }
    }
    pub fn parse(raw: &str) -> Self {
        match raw {
            "source" => Self::Source,
            "manual" => Self::Manual,
            "estimate" => Self::Estimate,
            _ => Self::Pending,
        }
    }
}

/// 算出有效事实与报酬的来历。
///
/// - `sourced`：base 来自表格（否则是手工条目，base 就是所有者写的）。
/// - `last_estimate`：这个条目上一次的估价。费率卡给不出估价时沿用它（例如从 v1 迁移来的估价），
///   所以“改了报酬又撤回”不会把估价弄丢。
pub fn resolve(
    base: &Facts,
    overrides: &BTreeMap<String, String>,
    sourced: bool,
    card: &RateCard,
    last_estimate: Option<i64>,
) -> Result<(Facts, Basis)> {
    let mut f = apply(base, overrides)?;
    let basis = if overrides.contains_key("pay") && f.pay.is_some() {
        Basis::Manual
    } else if f.pay.is_some() {
        if sourced { Basis::Source } else { Basis::Manual }
    } else if let Some(p) = card.estimate(&f) {
        f.pay = Some(p);
        Basis::Estimate
    } else if let Some(p) = last_estimate {
        f.pay = Some(p);
        Basis::Estimate
    } else {
        Basis::Pending
    };
    Ok((f, basis))
}

// ───────────────────────────── 费率卡 ─────────────────────────────

/// 一条估价规则。金额是分，时长是分钟。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    /// 折叠后完全相等才匹配；空表匹配任何类型。
    #[serde(rename = "match")]
    pub jobs: Vec<String>,
    /// 从这天起生效；空 = 一直。
    pub since: Option<Day>,
    #[serde(with = "cents")]
    pub flat: Option<i64>,
    #[serde(with = "cents")]
    pub hourly: Option<i64>,
    /// flat 包含的时长，超出部分按 hourly。
    pub included: i64,
    /// 不足按这么多算。
    pub min: i64,
    /// 最多按这么多算（0 = 不封顶）。例如其它现场工作“最少 1 小时、最多 2 小时”。
    pub max: i64,
    /// 这条规则的来历（“对方确认”“按几个月的实付观察”），只给人看。
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RateCard {
    pub rules: Vec<Rule>,
}

impl RateCard {
    pub fn checked(mut self) -> Result<Self> {
        if self.rules.len() > 50 {
            return Err(Error::invalid("a rate card holds at most 50 rules"));
        }
        for r in &mut self.rules {
            if r.flat.is_none() && r.hourly.is_none() {
                return Err(Error::invalid("each rule needs a flat or hourly amount"));
            }
            if [r.included, r.min, r.max].iter().any(|m| !(0..=24 * 60).contains(m)) {
                return Err(Error::invalid("rule minutes must be 0..24 hours"));
            }
            if r.max > 0 && r.max < r.min {
                return Err(Error::invalid("a rule's maximum hours must not be below its minimum"));
            }
            if r.jobs.len() > 50 {
                return Err(Error::invalid("a rule matches at most 50 job types"));
            }
            let mut jobs = Vec::new();
            for j in &r.jobs {
                let j = fold(&text(j, 100, "job type")?);
                if !j.is_empty() && !jobs.contains(&j) {
                    jobs.push(j);
                }
            }
            r.jobs = jobs;
            r.note = text(&r.note, 200, "rule note")?;
        }
        // 数据库里一张费率卡最多 32 KB（留出余量）
        if serde_json::to_vec(&self).map_or(true, |v| v.len() > 16_000) {
            return Err(Error::invalid("the rate card is too large"));
        }
        Ok(self)
    }

    /// 匹配类型且已生效的规则里取生效日最晚的一条；同一天生效时，点名了类型的规则优先于“任何类型”的兜底规则，
    /// 再并列取靠前的。算出每人的报酬（多人一起做时平分）。
    pub fn estimate(&self, f: &Facts) -> Option<i64> {
        let job = fold(&f.job);
        let mut best: Option<&Rule> = None;
        for r in &self.rules {
            let matches = r.jobs.is_empty() || r.jobs.contains(&job);
            if !matches || r.since.is_some_and(|s| s > f.date) {
                continue;
            }
            let rank = |x: &Rule| (x.since, !x.jobs.is_empty());
            if best.is_none_or(|b| rank(r) > rank(b)) {
                best = Some(r);
            }
        }
        let r = best?;
        let minutes = f.minutes.max(r.min);
        let minutes = if r.max > 0 { minutes.min(r.max) } else { minutes };
        let extra = (minutes - r.included).max(0);
        // 分 × 分钟 ÷ 60，四舍五入；i128 防止大额乘法溢出
        let hourly = r.hourly.map_or(0, |h| ((h as i128 * extra as i128 + 30) / 60) as i64);
        if r.flat.is_none() && minutes == 0 {
            return None; // 只有时薪、又不知道时长：估不出来
        }
        let total = r.flat.unwrap_or(0) + hourly;
        let team = f.team.max(1);
        Some(((total + team / 2) / team).min(MAX_CENTS))
    }
}

// ───────────────────────────── 状态与概览 ─────────────────────────────

/// 条目在“定价 → 开票 → 收款”这条链上的位置。
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// 报酬未知。
    Pending,
    /// 报酬已知，不在任何有效发票上。
    Unbilled,
    /// 在一张草稿上。
    Drafted,
    /// 在一张已开出、未收款的发票上。
    Billed,
    /// 发票已收款。
    Paid,
}

impl State {
    pub fn of(basis: Basis, invoice_status: Option<&str>) -> Self {
        match invoice_status {
            Some("draft") => Self::Drafted,
            Some("issued") => Self::Billed,
            Some("paid") => Self::Paid,
            _ if basis == Basis::Pending => Self::Pending,
            _ => Self::Unbilled,
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "pending" => Self::Pending,
            "unbilled" => Self::Unbilled,
            "drafted" => Self::Drafted,
            "billed" => Self::Billed,
            "paid" => Self::Paid,
            _ => return None,
        })
    }
}

/// 概览要的一条条目（外壳从数据库读出，已排除回收站）。
#[derive(Clone, Debug)]
pub struct Line {
    pub date: Day,
    pub minutes: i64,
    pub pay: Option<i64>,
    pub basis: Basis,
    pub expense: Option<i64>,
    pub state: State,
}

/// 一段时间里的数字。金额是分。
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Figures {
    /// 服务报酬（已知的，含估算）。
    #[serde(with = "crate::cents_req")]
    pub services: i64,
    /// 其中估算的部分。
    #[serde(with = "crate::cents_req")]
    pub estimated: i64,
    #[serde(with = "crate::cents_req")]
    pub expenses: i64,
    pub minutes: i64,
    /// 报酬已知的条目的时长：有效时薪 = services ÷ priced_minutes。
    pub priced_minutes: i64,
    pub entries: i64,
    /// 报酬未知的条数。
    pub pending: i64,
}

impl Figures {
    pub fn add(&mut self, l: &Line) {
        self.entries += 1;
        self.minutes += l.minutes;
        self.expenses += l.expense.unwrap_or(0);
        match l.pay {
            Some(p) => {
                self.services += p;
                self.priced_minutes += l.minutes;
                if l.basis == Basis::Estimate {
                    self.estimated += p;
                }
            }
            None => self.pending += 1,
        }
    }

    pub fn of<'a>(lines: impl IntoIterator<Item = &'a Line>) -> Self {
        let mut f = Self::default();
        for l in lines {
            f.add(l);
        }
        f
    }
}

/// 最近 `n` 个月（含 `month`）每月做了多少：按工作日期归月。
pub fn months(lines: &[Line], month: Day, n: usize) -> Vec<(String, Figures)> {
    let mut out: Vec<(Day, Figures)> = Vec::with_capacity(n);
    let mut m = month.month_start();
    for _ in 0..n {
        out.push((m, Figures::default()));
        m = m.prev_month();
    }
    out.reverse();
    for l in lines {
        let key = l.date.month_start();
        if let Some((_, f)) = out.iter_mut().find(|(d, _)| *d == key) {
            f.add(l);
        }
    }
    out.into_iter().map(|(d, f)| (d.month_key(), f)).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn only_overrides_of_filled_cells_conflict() {
        let mut base = Facts::new(Day::parse("2026-08-01").unwrap());
        base.pay = Some(3000);
        let ov: BTreeMap<String, String> = [("team", "2"), ("expense", "0"), ("pay", "2500")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let none = BTreeMap::new();
        assert_eq!(conflicts(&base, &ov, &none), ["pay"]);
        // 改的时候表格写 30.00：认过了
        let acked: BTreeMap<String, String> = [("pay".to_owned(), "3000".to_owned())].into();
        assert!(conflicts(&base, &ov, &acked).is_empty());
        // 表格后来改成 32.00：重新提出来
        base.pay = Some(3200);
        assert_eq!(conflicts(&base, &ov, &acked), ["pay"]);
    }

    pub fn facts(date: &str, job: &str, minutes: i64) -> Facts {
        Facts {
            title: "Shop".into(),
            job: job.into(),
            minutes,
            ..Facts::new(Day::parse(date).unwrap())
        }
    }

    fn card() -> RateCard {
        RateCard {
            rules: vec![
                Rule {
                    jobs: vec!["Big  Install".into()],
                    flat: Some(10_000),
                    hourly: Some(2_000),
                    included: 300,
                    ..Rule::default()
                },
                Rule {
                    jobs: vec!["big install".into()],
                    since: Day::parse("2026-11-01").ok(),
                    flat: Some(12_000),
                    ..Rule::default()
                },
                Rule {
                    hourly: Some(2_000),
                    min: 60,
                    ..Rule::default()
                },
            ],
        }
        .checked()
        .unwrap()
    }

    #[test]
    fn rate_card_picks_the_latest_rule_in_force() {
        let c = card();
        assert_eq!(c.rules[0].jobs, vec!["big install"]);
        // 生效前：flat 100 + 超出 5 小时的 1 小时 × 20
        assert_eq!(c.estimate(&facts("2026-10-31", "BIG INSTALL", 360)), Some(12_000));
        // 生效后：新的 flat
        assert_eq!(c.estimate(&facts("2026-11-01", "big install", 360)), Some(12_000));
        assert_eq!(c.estimate(&facts("2026-11-02", "big install", 60)), Some(12_000));
        // 其它类型：时薪，不足 1 小时按 1 小时
        assert_eq!(c.estimate(&facts("2026-11-02", "repair", 30)), Some(2_000));
        assert_eq!(c.estimate(&facts("2026-11-02", "repair", 90)), Some(3_000));
        // 两人同去：平分，四舍五入
        let mut f = facts("2026-10-01", "big install", 0);
        f.team = 3;
        assert_eq!(c.estimate(&f), Some(3_333));
        // 兜底规则写在前面也不抢点名的规则；其它现场工作最少 1 小时、最多 2 小时
        let c2 = RateCard {
            rules: vec![
                Rule {
                    hourly: Some(3_000),
                    min: 60,
                    max: 120,
                    ..Rule::default()
                },
                Rule {
                    jobs: vec!["pos installation".into()],
                    flat: Some(16_000),
                    hourly: Some(3_000),
                    included: 300,
                    ..Rule::default()
                },
            ],
        }
        .checked()
        .unwrap();
        assert_eq!(c2.estimate(&facts("2026-11-02", "POS Installation", 120)), Some(16_000));
        assert_eq!(c2.estimate(&facts("2026-11-02", "pos installation", 390)), Some(20_500));
        assert_eq!(c2.estimate(&facts("2026-11-02", "printer repair", 30)), Some(3_000));
        assert_eq!(c2.estimate(&facts("2026-11-02", "printer repair", 240)), Some(6_000));
        assert!(
            RateCard {
                rules: vec![Rule {
                    hourly: Some(1),
                    min: 120,
                    max: 60,
                    ..Rule::default()
                }]
            }
            .checked()
            .is_err()
        );
        // 只有时薪、没有时长、也没有下限：估不出
        let hourly_only = RateCard {
            rules: vec![Rule {
                hourly: Some(100),
                ..Rule::default()
            }],
        };
        assert_eq!(hourly_only.estimate(&facts("2026-11-02", "x", 0)), None);
        assert!(
            RateCard {
                rules: vec![Rule::default()]
            }
            .checked()
            .is_err()
        );
    }

    #[test]
    fn pay_keeps_its_origin() {
        let c = card();
        let mut base = facts("2026-11-02", "repair", 120);
        let none = BTreeMap::new();
        // 表格给了就是 source，永不重算
        base.pay = Some(5_000);
        assert_eq!(resolve(&base, &none, true, &c, None).unwrap().1, Basis::Source);
        assert_eq!(resolve(&base, &none, false, &c, None).unwrap().1, Basis::Manual);
        // 表格没给：按费率卡估算
        base.pay = None;
        let (f, b) = resolve(&base, &none, true, &c, None).unwrap();
        assert_eq!((f.pay, b), (Some(4_000), Basis::Estimate));
        // 所有者改写了报酬：manual，且优先于表格
        let mut o = BTreeMap::new();
        o.insert("pay".to_owned(), "7000".to_owned());
        base.pay = Some(5_000);
        let (f, b) = resolve(&base, &o, true, &c, None).unwrap();
        assert_eq!((f.pay, b), (Some(7_000), Basis::Manual));
        // 费率卡给不出时，保留以前的估算
        base.pay = None;
        let empty = RateCard::default();
        let (f, b) = resolve(&base, &none, true, &empty, Some(900)).unwrap();
        assert_eq!((f.pay, b), (Some(900), Basis::Estimate));
        let (f, b) = resolve(&base, &none, true, &empty, None).unwrap();
        assert_eq!((f.pay, b), (None, Basis::Pending));
    }

    #[test]
    fn overrides_are_validated() {
        let base = facts("2026-11-02", "repair", 60);
        let mut o = BTreeMap::new();
        o.insert("minutes".to_owned(), "abc".to_owned());
        assert!(apply(&base, &o).is_err());
        o.clear();
        o.insert("color".to_owned(), "red".to_owned());
        assert!(apply(&base, &o).is_err());
        o.clear();
        o.insert("pay".to_owned(), "012".to_owned());
        assert!(apply(&base, &o).is_err());
        o.clear();
        o.insert("expense".to_owned(), String::new());
        o.insert("title".to_owned(), "  Cafe ".to_owned());
        let f = apply(&base, &o).unwrap();
        assert_eq!((f.expense, f.title.as_str()), (None, "Cafe"));
        for name in FIELDS {
            let mut o = BTreeMap::new();
            o.insert(name.to_owned(), field(&f, name));
            assert_eq!(apply(&f, &o).unwrap(), f, "{name} round-trips");
        }
    }

    #[test]
    fn figures_keep_the_four_kinds_of_money_apart() {
        let day = |s: &str| Day::parse(s).unwrap();
        let line = |d: &str, pay: Option<i64>, basis: Basis, state: State| Line {
            date: day(d),
            minutes: 60,
            pay,
            basis,
            expense: Some(100),
            state,
        };
        let lines = vec![
            line("2026-11-03", Some(3_000), Basis::Source, State::Paid),
            line("2026-11-04", Some(2_000), Basis::Estimate, State::Unbilled),
            line("2026-11-05", None, Basis::Pending, State::Pending),
            line("2026-12-01", Some(1_000), Basis::Manual, State::Billed),
        ];
        let ms = months(&lines, day("2026-12-15"), 3);
        assert_eq!(
            ms.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
            ["2026-10", "2026-11", "2026-12"]
        );
        let nov = &ms[1].1;
        assert_eq!(
            (nov.services, nov.estimated, nov.pending, nov.entries),
            (5_000, 2_000, 1, 3)
        );
        assert_eq!((nov.minutes, nov.priced_minutes, nov.expenses), (180, 120, 300));
        assert_eq!(State::of(Basis::Pending, Some("void")), State::Pending);
        assert_eq!(State::of(Basis::Source, Some("void")), State::Unbilled);
    }
}
