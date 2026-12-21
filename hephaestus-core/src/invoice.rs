//! 发票：行项目怎样从工作生成、草稿怎样随工作刷新、开出时冻结什么、编号怎样分配。
//!
//! 草稿上的“工作行”（每条工作线一行服务、一行报销）金额永远由条目算出，所有者只改它的文字；
//! “其它行”（例如一笔奖励、一项调整）金额由所有者填写。开出时整张发票冻结成 [`Doc`]，
//! 之后条目再怎么变，发票都不变，PDF 永远按这份快照渲染，字节可复现。

use serde::{Deserialize, Serialize};

use crate::{Day, Error, MAX_CENTS, Result, cents_req, text};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Draft,
    Issued,
    Paid,
    Void,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Issued => "issued",
            Self::Paid => "paid",
            Self::Void => "void",
        }
    }
    pub fn parse(raw: &str) -> Result<Self> {
        Ok(match raw {
            "draft" => Self::Draft,
            "issued" => Self::Issued,
            "paid" => Self::Paid,
            "void" => Self::Void,
            _ => return Err(Error::invalid("unknown invoice status")),
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// 某条工作线的服务报酬合计。
    Service,
    /// 某条工作线的报销合计（PDF 上是灰色小字）。
    Expense,
    /// 所有者手填的一行。
    Other,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub kind: Kind,
    /// 工作行所属的工作线；其它行为空。
    #[serde(default, with = "opt_id")]
    pub stream: Option<i64>,
    pub label: String,
    #[serde(with = "cents_req")]
    pub amount: i64,
}

/// 生成工作行要知道的一条工作线。
#[derive(Clone, Debug)]
pub struct StreamLabels {
    pub id: i64,
    pub service: String,
    pub expense: String,
}

/// 生成工作行要知道的一条条目。
#[derive(Clone, Copy, Debug)]
pub struct Work {
    pub stream: i64,
    pub pay: i64,
    pub expense: i64,
}

/// 由条目算出工作行，并与草稿上已有的行合并：工作行保留所有者改过的文字、金额重新计算，
/// 没有条目了的工作行去掉；其它行原样保留在最后。工作线的顺序就是 `streams` 的顺序。
pub fn refresh(lines: &[Line], streams: &[StreamLabels], work: &[Work]) -> Vec<Line> {
    let mut out = Vec::new();
    for s in streams {
        let mine = work.iter().filter(|w| w.stream == s.id);
        let (count, pay, expense) = mine.fold((0, 0i64, 0i64), |(n, p, e), w| (n + 1, p + w.pay, e + w.expense));
        if count == 0 {
            continue;
        }
        let label = |kind: Kind, default: &str| {
            lines
                .iter()
                .find(|l| l.kind == kind && l.stream == Some(s.id))
                .map_or_else(|| default.to_owned(), |l| l.label.clone())
        };
        out.push(Line {
            kind: Kind::Service,
            stream: Some(s.id),
            label: label(Kind::Service, &s.service),
            amount: pay,
        });
        if expense > 0 {
            out.push(Line {
                kind: Kind::Expense,
                stream: Some(s.id),
                label: label(Kind::Expense, &s.expense),
                amount: expense,
            });
        }
    }
    out.extend(lines.iter().filter(|l| l.kind == Kind::Other).cloned());
    out
}

/// 所有者对草稿行的修改：工作行只能改文字（按工作线与种类对应），其它行整体替换。
pub fn edit_lines(current: &[Line], wanted: Vec<Line>) -> Result<Vec<Line>> {
    if wanted.len() > 30 {
        return Err(Error::invalid("an invoice holds at most 30 lines"));
    }
    let mut out = Vec::new();
    for l in current.iter().filter(|l| l.kind != Kind::Other) {
        let label = wanted
            .iter()
            .find(|w| w.kind == l.kind && w.stream == l.stream)
            .map_or_else(|| l.label.clone(), |w| w.label.clone());
        out.push(Line { label, ..l.clone() });
    }
    for w in wanted.into_iter().filter(|w| w.kind == Kind::Other) {
        out.push(Line { stream: None, ..w });
    }
    for l in &mut out {
        l.label = text(&l.label, 200, "line description")?;
        if l.label.is_empty() {
            return Err(Error::invalid("every line needs a description"));
        }
        if !(0..=MAX_CENTS).contains(&l.amount) {
            return Err(Error::invalid("line amount out of range"));
        }
    }
    Ok(out)
}

pub fn total(lines: &[Line]) -> i64 {
    lines.iter().map(|l| l.amount).sum::<i64>().min(MAX_CENTS)
}

// ───────────────────────────── 开出 ─────────────────────────────

/// 发票上的一方：名字加多行地址。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Party {
    pub name: String,
    pub address: String,
}

/// 开出时冻结的整张发票。PDF 只读它。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Doc {
    pub number: String,
    pub issue_date: Day,
    pub due_date: Day,
    pub period_from: Day,
    pub period_to: Day,
    pub from: Party,
    pub bill_to: Party,
    pub lines: Vec<Line>,
    pub terms: String,
    pub currency: String,
    #[serde(with = "cents_req")]
    pub total: i64,
}

/// 开出一张草稿要的全部输入。
pub struct Issue {
    pub number: String,
    pub issue_date: Day,
    pub terms_days: i64,
    pub period_from: Day,
    pub period_to: Day,
    pub from: Party,
    pub bill_to: Party,
    pub lines: Vec<Line>,
    pub currency: String,
}

impl Issue {
    pub fn freeze(self) -> Result<Doc> {
        if self.lines.is_empty() {
            return Err(Error::invalid("the invoice has no lines"));
        }
        if self.period_to < self.period_from {
            return Err(Error::invalid("the service period ends before it starts"));
        }
        if !(0..=365).contains(&self.terms_days) {
            return Err(Error::invalid("payment terms must be 0..365 days"));
        }
        if self.from.name.trim().is_empty() {
            return Err(Error::invalid("fill in your name in Settings before issuing"));
        }
        if self.bill_to.name.trim().is_empty() {
            return Err(Error::invalid("the client needs a name"));
        }
        let terms = if self.terms_days == 0 {
            "Payment is due on receipt.".to_owned()
        } else {
            format!("Payment is due within {} days.", self.terms_days)
        };
        let doc = Doc {
            due_date: self.issue_date.plus_days(self.terms_days as i32),
            total: total(&self.lines),
            number: self.number,
            issue_date: self.issue_date,
            period_from: self.period_from,
            period_to: self.period_to,
            from: self.from,
            bill_to: self.bill_to,
            lines: self.lines,
            terms,
            currency: self.currency,
        };
        if doc.total <= 0 {
            return Err(Error::invalid("the invoice total must be above zero"));
        }
        // PDF 用 PDF 自带的 Helvetica（WinAnsi 编码）：中文等字符画不出来，开出前就说清楚是哪一段
        for (what, s) in doc.texts() {
            if let Some(c) = s.chars().find(|c| crate::pdf::win_ansi(*c).is_none() && *c != '\n') {
                return Err(Error::invalid(format!(
                    "invoices are issued in English; “{c}” in {what} cannot be printed"
                )));
            }
        }
        Ok(doc)
    }
}

impl Doc {
    /// 会印到 PDF 上的每一段文字，以及它是哪一段（报错用）。
    pub fn texts(&self) -> Vec<(&'static str, &str)> {
        let mut v = vec![
            ("the invoice number", self.number.as_str()),
            ("your name", self.from.name.as_str()),
            ("your address", self.from.address.as_str()),
            ("the client name", self.bill_to.name.as_str()),
            ("the client address", self.bill_to.address.as_str()),
            ("the currency", self.currency.as_str()),
        ];
        v.extend(self.lines.iter().map(|l| ("a line description", l.label.as_str())));
        v
    }
}

/// 自动编号：`yyyymmdd` + 当日第几张（3 位）。`used` 是这一天已经用掉的编号（含作废的）。
pub fn next_number(day: Day, used: &[String]) -> Result<String> {
    let (y, m, d) = day.ymd();
    let prefix = format!("{y:04}{m:02}{d:02}");
    let last = used
        .iter()
        .filter_map(|n| n.strip_prefix(&prefix))
        .filter(|s| s.len() == 3)
        .filter_map(|s| s.parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    if last >= 999 {
        return Err(Error::conflict("no invoice numbers left for this day"));
    }
    Ok(format!("{prefix}{:03}", last + 1))
}

/// 手填的编号（补录历史发票）：字母、数字与 `-`，1–30 个字符。
pub fn check_number(raw: &str) -> Result<String> {
    let n = raw.trim();
    if n.is_empty() || n.len() > 30 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(Error::invalid("an invoice number is 1–30 letters, digits or dashes"));
    }
    Ok(n.to_owned())
}

mod opt_id {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(n) => s.serialize_str(&n.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(None),
            Some(t) if t.is_empty() => Ok(None),
            Some(t) => crate::parse_id(&t).map(Some).map_err(serde::de::Error::custom),
        }
    }
}

/// 公司代扣的税：只扣服务报酬（工作行），报销不扣。`bps` 是万分比（2000 = 20%），四舍五入到分。
pub fn withholding(lines: &[Line], bps: i32) -> i64 {
    let services: i64 = lines.iter().filter(|l| l.kind == Kind::Service).map(|l| l.amount).sum();
    let x = i128::from(services) * i128::from(bps);
    ((x + 5_000) / 10_000) as i64
}

#[cfg(test)]
pub(crate) mod tests {

    #[test]
    fn withholding_only_on_services() {
        let line = |kind, amount| Line {
            kind,
            stream: None,
            label: String::new(),
            amount,
        };
        let lines = [
            line(Kind::Service, 176_700),
            line(Kind::Expense, 22_210),
            line(Kind::Other, 1_000),
        ];
        assert_eq!(withholding(&lines, 2000), 35_340);
        assert_eq!(withholding(&[line(Kind::Service, 3)], 2000), 1, "0.6 分进到 1 分");
        assert_eq!(withholding(&lines, 0), 0);
    }
    use super::*;

    pub fn streams() -> Vec<StreamLabels> {
        vec![
            StreamLabels {
                id: 1,
                service: "Installation services".into(),
                expense: "Reimbursable expenses - installation".into(),
            },
            StreamLabels {
                id: 2,
                service: "Flyer distribution services".into(),
                expense: "Reimbursable expenses - flyers".into(),
            },
        ]
    }

    #[test]
    fn work_lines_follow_the_entries() {
        let work = [
            Work {
                stream: 2,
                pay: 4_790,
                expense: 1_990,
            },
            Work {
                stream: 1,
                pay: 16_000,
                expense: 0,
            },
            Work {
                stream: 1,
                pay: 3_000,
                expense: 2_550,
            },
        ];
        let lines = refresh(&[], &streams(), &work);
        let shape: Vec<_> = lines.iter().map(|l| (l.kind, l.stream, l.amount)).collect();
        assert_eq!(
            shape,
            [
                (Kind::Service, Some(1), 19_000),
                (Kind::Expense, Some(1), 2_550),
                (Kind::Service, Some(2), 4_790),
                (Kind::Expense, Some(2), 1_990)
            ]
        );
        assert_eq!(total(&lines), 28_330);

        // 所有者改了一行文字、加了一行奖励；之后条目变了：文字与奖励保留，金额重算，空了的工作线消失
        let mut wanted = lines.clone();
        wanted[0].label = "Installation, repair and replacement".into();
        wanted.push(Line {
            kind: Kind::Other,
            stream: Some(9),
            label: "Demo bonus".into(),
            amount: 3_000,
        });
        let edited = edit_lines(&lines, wanted).unwrap();
        assert_eq!(edited.last().unwrap().stream, None, "其它行不属于工作线");
        let again = refresh(&edited, &streams(), &work[1..]);
        let shape: Vec<_> = again.iter().map(|l| (l.label.as_str(), l.amount)).collect();
        assert_eq!(
            shape,
            [
                ("Installation, repair and replacement", 19_000),
                ("Reimbursable expenses - installation", 2_550),
                ("Demo bonus", 3_000)
            ]
        );
        // 工作行的金额改不了
        let mut cheat = again.clone();
        cheat[0].amount = 1;
        assert_eq!(edit_lines(&again, cheat).unwrap()[0].amount, 19_000);
    }

    fn issue() -> Issue {
        Issue {
            number: "20261202001".into(),
            issue_date: Day::parse("2026-12-02").unwrap(),
            terms_days: 15,
            period_from: Day::parse("2026-11-01").unwrap(),
            period_to: Day::parse("2026-11-30").unwrap(),
            from: Party {
                name: "Sam Example".into(),
                address: "1 Example Rd\nAuckland".into(),
            },
            bill_to: Party {
                name: "Example Ltd".into(),
                address: "New Zealand".into(),
            },
            lines: refresh(
                &[],
                &streams(),
                &[Work {
                    stream: 1,
                    pay: 100,
                    expense: 5,
                }],
            ),
            currency: "NZD".into(),
        }
    }

    #[test]
    fn issuing_freezes_a_printable_document() {
        let doc = issue().freeze().unwrap();
        assert_eq!(doc.due_date.to_string(), "2026-12-17");
        assert_eq!(doc.total, 105);
        assert_eq!(doc.terms, "Payment is due within 15 days.");
        let mut chinese = issue();
        chinese.bill_to.name = "示例公司".into();
        let err = chinese.freeze().unwrap_err();
        assert!(err.message.contains("client name"), "{}", err.message);
        let mut backwards = issue();
        backwards.period_to = Day::parse("2026-10-01").unwrap();
        assert!(backwards.freeze().is_err());
        let mut nameless = issue();
        nameless.from.name = " ".into();
        assert!(nameless.freeze().is_err());
    }

    #[test]
    fn numbers_count_per_day() {
        let d = Day::parse("2026-12-02").unwrap();
        assert_eq!(next_number(d, &[]).unwrap(), "20261202001");
        let used = [
            "20261202001".to_owned(),
            "20261202007".to_owned(),
            "20261203001".to_owned(),
            "x".to_owned(),
        ];
        assert_eq!(next_number(d, &used).unwrap(), "20261202008");
        assert!(check_number("INV-12").is_ok());
        assert!(check_number("12 34").is_err());
    }
}
