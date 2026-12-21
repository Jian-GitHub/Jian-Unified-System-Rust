//! 表格同步：一张工作表 → 事实 → 与已有条目比较 → 计划。
//!
//! 表格是事实的来源，Hephaestus 只读它。表格没有行 id，所以每行的身份是
//! `日期|折叠后的标题|折叠后的类型|第 n 次出现`：对方改明细、时长、金额时仍认得出是同一行。
//! 预览返回计划和它的哈希；应用时重新读表、重新算计划，哈希不同就要求重新预览——应用的永远是看过的那一版。
//!
//! 几种表格形状都靠同一份映射表达：
//! - 多人共用的表：`filters` 只留下满足条件的行（例如“负责人是我”），其余行静默忽略，不算问题。
//! - 没有类型列的表：`job_label` 给每行一个固定的类型（例如“派传单”）。
//! - 没有日期列的表（如奖励登记）：不映射日期列。行键不含日期，新行记为第一次同步那天，
//!   之后同步保留已记下的日期。
//! - 先估后核的表：`fallback` 给金额一组后备列。例如安装表的报销以领导核对后的 Net Wage 为准，
//!   核对前用自己填的 Cost；工资核对前空着，按费率卡估算。
//! - 没写日期的行（例如公司内部活）：归到它所在的块（空行或小计行隔开的一段）里最近一行的日期，
//!   预览里标出“日期是推断的”。
//! - 小计是准数（核对后的实际税前工资）：与各行报酬之和不同时，差额记成一条“小计差额”。
//! - 同一个工作表按不同条件连两次（例如奖励表的“演示”和“签单”两组列），各成一张来源表。

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::entry::{FIELDS, Facts, field};
use crate::{Day, Error, Result, fold, parse_amount, parse_duration, text};

/// 表格读取的上限：再大就不是一个人的工作表了。
pub const MAX_ROWS: usize = 5_000;
pub const MAX_COLS: usize = 60;

/// 映射的目标字段。`detail`、`expense_note` 多列用 “ · ”/“, ” 连接；`pay`、`expense` 多列相加。
pub const TARGETS: [&str; 9] = [
    "date",
    "title",
    "job",
    "detail",
    "duration",
    "team",
    "pay",
    "expense",
    "expense_note",
];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Mapping {
    /// 表头所在的行，从 1 开始；0 表示没有表头。数据从它的下一行开始。
    pub header_row: usize,
    /// `dmy`、`mdy`、`iso`。
    pub date_format: String,
    /// 时长列的单位是小时（否则是分钟）。
    pub hours: bool,
    /// 目标字段 → 列号（从 0 开始）。
    pub columns: BTreeMap<String, Vec<usize>>,
    /// 只导入同时满足这些条件的行（最多 4 条）。
    pub filters: Vec<Filter>,
    /// 没有类型列、或类型格子是空的时候，每行用这个类型。
    pub job_label: String,
    /// 金额的后备列：`pay` 或 `expense` 的主列全空时，改用这些列（相加）。
    pub fallback: BTreeMap<String, Vec<usize>>,
}

/// 行的条件：某一列的值（去掉首尾空白、合并空白、不分大小写）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub column: usize,
    /// `is`、`is_not`、`filled`、`empty`。
    pub op: String,
    #[serde(default)]
    pub value: String,
}

impl Filter {
    fn keeps(&self, cells: &[String]) -> bool {
        let cell = fold(cells.get(self.column).map_or("", String::as_str));
        match self.op.as_str() {
            "is" => cell == fold(&self.value),
            "is_not" => cell != fold(&self.value),
            "filled" => !cell.is_empty(),
            _ => cell.is_empty(),
        }
    }
}

/// 没有日期列的表，行键以它开头（不会与 `YYYY-MM-DD` 开头的键相撞）。
const UNDATED: &str = "undated";

impl Default for Mapping {
    fn default() -> Self {
        Self {
            header_row: 1,
            date_format: "dmy".into(),
            hours: true,
            columns: BTreeMap::new(),
            filters: Vec::new(),
            job_label: String::new(),
            fallback: BTreeMap::new(),
        }
    }
}

impl Mapping {
    pub fn checked(self) -> Result<Self> {
        if self.header_row > 50 {
            return Err(Error::invalid("the header must be within the first 50 rows"));
        }
        if !matches!(self.date_format.as_str(), "dmy" | "mdy" | "iso") {
            return Err(Error::invalid("date format must be dmy, mdy or iso"));
        }
        for (k, cols) in &self.columns {
            if !TARGETS.contains(&k.as_str()) {
                return Err(Error::invalid(format!("unknown target: {k}")));
            }
            let multi = matches!(k.as_str(), "detail" | "pay" | "expense" | "expense_note");
            if cols.len() > if multi { 6 } else { 1 } || cols.iter().any(|c| *c >= MAX_COLS) {
                return Err(Error::invalid(format!("invalid columns for {k}")));
            }
        }
        if self.filters.len() > 4 {
            return Err(Error::invalid("at most 4 row conditions"));
        }
        let mut filters = Vec::with_capacity(self.filters.len());
        for f in &self.filters {
            if f.column >= MAX_COLS || !matches!(f.op.as_str(), "is" | "is_not" | "filled" | "empty") {
                return Err(Error::invalid("invalid row condition"));
            }
            let value = if matches!(f.op.as_str(), "is" | "is_not") {
                text(&f.value, 100, "condition value")?
            } else {
                String::new()
            };
            filters.push(Filter { value, ..f.clone() });
        }
        for (k, cols) in &self.fallback {
            if !matches!(k.as_str(), "pay" | "expense") || cols.len() > 6 || cols.iter().any(|c| *c >= MAX_COLS) {
                return Err(Error::invalid(format!("invalid fallback columns for {k}")));
            }
        }
        let job_label = text(&self.job_label, 100, "job type")?;
        if self.cols("title").is_empty() && self.cols("job").is_empty() && job_label.is_empty() {
            return Err(Error::invalid("map a column to the title or the job type"));
        }
        let columns = self.columns.into_iter().filter(|(_, c)| !c.is_empty()).collect();
        let fallback = self.fallback.into_iter().filter(|(_, c)| !c.is_empty()).collect();
        Ok(Self {
            columns,
            fallback,
            filters,
            job_label,
            ..self
        })
    }

    fn cols(&self, target: &str) -> &[usize] {
        self.columns.get(target).map_or(&[], Vec::as_slice)
    }

    /// 先估后核的表，保存的金额列却不是这个规则（例如早先把核对后的报销也算进了工资）：给出改好的映射。
    /// 只动金额列（工资、报销及其后备列），其它照旧；没有要改的返回 `None`。
    pub fn advise(&self, rows: &[Vec<String>]) -> Option<Self> {
        let g = Self::guess(rows);
        if g.fallback.is_empty() {
            return None;
        }
        let mut m = self.clone();
        for t in ["pay", "expense"] {
            match g.columns.get(t) {
                Some(c) => m.columns.insert(t.into(), c.clone()),
                None => m.columns.remove(t),
            };
        }
        m.fallback = g.fallback;
        (m != *self).then_some(m)
    }

    /// 按表头名字猜一份映射，给所有者确认。只是起点：表头常常名不副实，界面上同时给出样例值。
    pub fn guess(rows: &[Vec<String>]) -> Self {
        let mut m = Self::default();
        // 表头行：前 10 行里认出关键词最多的一行
        let words = |row: &Vec<String>| row.iter().filter(|c| guess_target(&fold(c)).is_some()).count();
        let (best, hits) = rows
            .iter()
            .take(10)
            .enumerate()
            .map(|(i, r)| (i, words(r)))
            .max_by_key(|(i, n)| (*n, std::cmp::Reverse(*i)))
            .unwrap_or((0, 0));
        m.header_row = if hits > 0 { best + 1 } else { 0 };
        if let Some(header) = rows.get(best).filter(|_| hits > 0) {
            for (i, c) in header.iter().enumerate() {
                let Some(t) = guess_target(&fold(c)) else { continue };
                let cols = m.columns.entry(t.into()).or_default();
                let multi = matches!(t, "pay" | "expense");
                // 重复的表头：第二个“Job description”多半是明细
                if !cols.is_empty() && !multi {
                    if t == "job" {
                        m.columns.entry("detail".into()).or_default().push(i);
                    }
                    continue;
                }
                cols.push(i);
            }
        }
        // 先估后核：同时有自己填的 Cost 与核对后的 Net Wage 时，Net Wage 是核对后的报销，Cost 只在它空着时用
        if let Some(header) = rows.get(best).filter(|_| hits > 0) {
            let find = |w: &str| header.iter().position(|c| fold(c).contains(w));
            if let (Some(cost), Some(net)) = (find("cost"), find("net wage")) {
                m.columns.insert("expense".into(), vec![net]);
                m.fallback.insert("expense".into(), vec![cost]);
                if let Some(pay) = m.columns.get_mut("pay") {
                    pay.retain(|c| *c != net);
                }
            }
        }
        // 表头里没有日期：找样例里大多数格子都像日期的那一列（个人页常常只给部分列写表头）
        if m.cols("date").is_empty() {
            let looks = |s: &str| ["dmy", "mdy", "iso"].iter().any(|f| Day::parse_with(s, f).is_ok());
            let data: Vec<&Vec<String>> = rows.iter().skip(m.header_row).take(30).collect();
            let width = data.iter().map(|r| r.len()).max().unwrap_or(0).min(MAX_COLS);
            let best = (0..width)
                .map(|c| {
                    let cells: Vec<&str> = data
                        .iter()
                        .filter_map(|r| r.get(c))
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect();
                    (c, cells.iter().filter(|s| looks(s)).count(), cells.len())
                })
                .filter(|(_, hits, n)| *hits >= 2 && hits * 10 >= n * 8)
                .max_by_key(|(c, hits, _)| (*hits, std::cmp::Reverse(*c)));
            if let Some((c, _, _)) = best {
                m.columns.insert("date".into(), vec![c]);
            }
        }
        // 没有标题也没有类型（个人页常常只给金额列写表头）：用样例认。
        // 大多数格子以字母开头的第一列是标题（地点、客户），其余带字母的列（时段、店数、公里）是明细。
        if m.cols("title").is_empty() && m.cols("job").is_empty() {
            let data: Vec<&Vec<String>> = rows.iter().skip(m.header_row).take(30).collect();
            let width = data.iter().map(|r| r.len()).max().unwrap_or(0).min(MAX_COLS);
            let used: Vec<usize> = m.columns.values().flatten().copied().collect();
            let share = |c: usize, ok: &dyn Fn(&str) -> bool| {
                let cells: Vec<&str> = data
                    .iter()
                    .filter_map(|r| r.get(c))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                let hits = cells.iter().filter(|s| ok(s)).count();
                hits >= 2 && hits * 10 >= cells.len() * 8
            };
            let words = |s: &str| s.chars().next().is_some_and(char::is_alphabetic);
            let lettered = |s: &str| s.chars().any(char::is_alphabetic);
            let free: Vec<usize> = (0..width).filter(|c| !used.contains(c)).collect();
            if let Some(&title) = free.iter().find(|&&c| share(c, &words)) {
                m.columns.insert("title".into(), vec![title]);
                let detail: Vec<usize> = free
                    .iter()
                    .copied()
                    .filter(|&c| c != title && share(c, &lettered))
                    .collect();
                if !detail.is_empty() && m.cols("detail").is_empty() {
                    m.columns.insert("detail".into(), detail);
                }
            }
        }
        // 日期格式：看样例里有没有大于 12 的首段
        let date_col = m.cols("date").first().copied();
        if let Some(c) = date_col {
            let samples = rows
                .iter()
                .skip(m.header_row)
                .filter_map(|r| r.get(c))
                .map(|s| s.trim());
            for s in samples {
                if Day::parse(s).is_ok() {
                    m.date_format = "iso".into();
                    break;
                }
                let first = s.split(['/', '-', '.']).next().and_then(|p| p.parse::<u32>().ok());
                let second = s.split(['/', '-', '.']).nth(1).and_then(|p| p.parse::<u32>().ok());
                if first.is_some_and(|n| n > 12) {
                    m.date_format = "dmy".into();
                    break;
                }
                if second.is_some_and(|n| n > 12) {
                    m.date_format = "mdy".into();
                    break;
                }
            }
        }
        m
    }
}

fn guess_target(h: &str) -> Option<&'static str> {
    let has = |w: &[&str]| w.iter().any(|x| h.contains(x));
    Some(if h.is_empty() {
        return None;
    } else if has(&["date", "日期"]) {
        "date"
    } else if has(&["customer", "client", "客户", "area", "区域", "location", "地点"]) {
        "title"
    } else if has(&["duration", "hours", "时长", "小时"]) {
        "duration"
    } else if has(&["job", "type", "类型", "工作"]) {
        "job"
    } else if has(&["是否"]) {
        // “奖励是否安排”之类是状态，不是金额
        return None;
    } else if has(&["wage", "payment", "pay", "工资", "报酬", "奖励", "reward", "bonus"]) {
        "pay"
    } else if has(&["cost", "expense", "parking", "gas", "fuel", "费用", "停车", "油"]) {
        "expense"
    } else if has(&["note", "备注"]) {
        "expense_note"
    } else if has(&["detail", "description", "明细", "设备"]) {
        "detail"
    } else {
        return None;
    })
}

/// 一行解析的结果。`row` 是表格里的行号（从 1 开始）。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub row: usize,
    pub key: String,
    pub facts: Facts,
    /// 这一行没写日期，日期取自它所在块里的邻行。
    pub date_guessed: bool,
}

/// 一行没能导入：缺日期、日期或金额看不懂……所有者据此手工补录。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub row: usize,
    /// 这一行的标题或类型，方便认出是哪一行。
    pub label: String,
    pub message: String,
}

/// 解析整张表。小计、空行、示例（没有日期也没有标题）与不满足条件的行静默跳过。
/// 没有日期列时，`today` 是新行记下的日期（应用前所有者会在预览里看到）。
pub fn parse(rows: &[Vec<String>], m: &Mapping, today: Day) -> (Vec<Parsed>, Vec<Problem>) {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let undated = m.cols("date").is_empty();
    let text_of = |cells: &Vec<String>, t: &str| {
        m.cols(t)
            .iter()
            .any(|c| cells.get(*c).is_some_and(|s| !s.trim().is_empty()))
    };
    // 每行看得懂的日期；空行与小计行（没有日期、标题、类型）是块的分界
    let dates: Vec<Option<Day>> = rows
        .iter()
        .map(|cells| {
            let raw: Vec<&str> = m
                .cols("date")
                .iter()
                .filter_map(|c| cells.get(*c))
                .map(|s| s.trim())
                .collect();
            Day::parse_with(&raw.join(" "), &m.date_format).ok()
        })
        .collect();
    let separator = |i: usize| {
        let cells = &rows[i];
        !text_of(cells, "date") && !text_of(cells, "title") && !text_of(cells, "job")
    };
    // 没写日期的行：先往下找同一块里第一个有日期的行，没有再往上找
    let guess_date = |i: usize| -> Option<Day> {
        let down = (i + 1..rows.len())
            .take_while(|j| !separator(*j))
            .find_map(|j| dates[j]);
        down.or_else(|| {
            (m.header_row..i)
                .rev()
                .take_while(|j| !separator(*j))
                .find_map(|j| dates[j])
        })
    };
    for (i, cells) in rows.iter().enumerate().skip(m.header_row) {
        if !m.filters.iter().all(|f| f.keeps(cells)) {
            continue;
        }
        let get = |c: &usize| cells.get(*c).map_or("", |s| s.trim());
        let joined = |t: &str, sep: &str| {
            m.cols(t)
                .iter()
                .map(get)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(sep)
        };
        let date = joined("date", " ");
        let title = joined("title", " ");
        let job_cell = joined("job", " ");
        let job = if job_cell.is_empty() {
            m.job_label.clone()
        } else {
            job_cell.clone()
        };
        if undated && title.is_empty() && job_cell.is_empty() {
            continue; // 没有日期列的表：标题和类型都空的是空行或合计
        }
        let guessed = if date.is_empty() && !undated {
            if title.is_empty() {
                continue; // 示例、小计、空行
            }
            match guess_date(i) {
                Some(d) => Some(d),
                None => {
                    problems.push(Problem {
                        row: i + 1,
                        label: title,
                        message: "no date; not imported".into(),
                    });
                    continue;
                }
            }
        } else {
            None
        };
        let label = if title.is_empty() { job.clone() } else { title.clone() };
        let fail = |message: String| Problem {
            row: i + 1,
            label: label.clone(),
            message,
        };
        let day = match (undated, guessed) {
            (true, _) => today,
            (false, Some(d)) => d,
            (false, None) => match Day::parse_with(&date, &m.date_format) {
                Ok(d) => d,
                Err(e) => {
                    problems.push(fail(e.message));
                    continue;
                }
            },
        };
        // 日期看得懂就先占住序号：同一天、同一标题与类型的行里，某一行别的格子暂时写错，不会让后面的行换键
        let when = if undated { UNDATED.to_owned() } else { day.to_string() };
        let stem = format!("{when}|{}|{}", fold(&title), fold(&job));
        let n = seen.entry(stem.clone()).or_insert(0);
        *n += 1;
        let key = format!("{stem}|{n}");
        let add = |cols: &[usize]| -> Result<Option<i64>> {
            let mut total: Option<i64> = None;
            for c in cols {
                if let Some(v) = parse_amount(get(c))? {
                    total = Some(total.unwrap_or(0) + v);
                }
            }
            Ok(total)
        };
        let sum = |t: &str| -> Result<Option<i64>> {
            match add(m.cols(t))? {
                Some(v) => Ok(Some(v)),
                None => add(m.fallback.get(t).map_or(&[], Vec::as_slice)),
            }
        };
        let facts = (|| -> Result<Facts> {
            let team = match joined("team", "") {
                t if t.is_empty() => 1,
                t => t
                    .parse()
                    .map_err(|_| Error::invalid(format!("team size is not a number: {t}")))?,
            };
            Facts {
                title: title.clone(),
                job: job.clone(),
                detail: joined("detail", " · "),
                minutes: parse_duration(&joined("duration", " "), m.hours)?.unwrap_or(0),
                team,
                pay: sum("pay")?,
                expense: sum("expense")?,
                expense_note: joined("expense_note", ", "),
                ..Facts::new(day)
            }
            .checked()
        })();
        match facts {
            Ok(facts) => out.push(Parsed {
                row: i + 1,
                key,
                facts,
                date_guessed: guessed.is_some(),
            }),
            Err(e) => problems.push(fail(e.message)),
        }
    }
    if !undated && m.filters.is_empty() {
        subtotals(rows, m, &separator, &mut out, &mut problems);
    }
    (out, problems)
}

/// 条目标题：小计比各行之和多出来的部分。
pub const SUBTOTAL_TITLE: &str = "小计差额";

/// 小计是准数（领导核对后的实际税前工资）。只有金额、没有日期标题类型的行叫金额行；金额为 0 的是空占位，不算。
/// 报酬列有金额、且上一个金额行之后有工作的金额行是小计，管的就是这些行；它与这些行报酬之和不同时，
/// 差额记成一条“小计差额”（日期取这些行里最晚的一天）。小计少于各行之和记不成条目，报为问题请所有者核对。
/// 紧跟在小计后面的金额行是合计（工资 + 报销），只给人看，忽略。多人共用的表（有条件）不看小计。
fn subtotals(
    rows: &[Vec<String>],
    m: &Mapping,
    separator: &dyn Fn(usize) -> bool,
    out: &mut Vec<Parsed>,
    problems: &mut Vec<Problem>,
) {
    let amount = |cells: &Vec<String>, cols: &[usize]| -> Option<i64> {
        let mut total = None;
        for c in cols {
            if let Ok(Some(v)) = parse_amount(cells.get(*c).map_or("", |s| s.trim())) {
                total = Some(total.unwrap_or(0) + v);
            }
        }
        total.filter(|v| *v != 0)
    };
    let money_cols: Vec<usize> = ["pay", "expense"]
        .iter()
        .flat_map(|t| m.cols(t).iter().chain(m.fallback.get(*t).into_iter().flatten()))
        .copied()
        .collect();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut extra = Vec::new();
    let mut start = m.header_row; // 上一个金额行之后的第一行（0 起）
    for (i, cells) in rows.iter().enumerate().skip(m.header_row) {
        if !separator(i) || amount(cells, &money_cols).is_none() {
            continue;
        }
        let first = start;
        let block: Vec<&Parsed> = out.iter().filter(|p| p.row > first && p.row <= i).collect();
        start = i + 1;
        let (Some(total), Some(last)) = (amount(cells, m.cols("pay")), block.iter().map(|p| p.facts.date).max()) else {
            continue;
        };
        let sum: i64 = block.iter().filter_map(|p| p.facts.pay).sum();
        if total == sum {
            continue;
        }
        // 块里有读不懂的行：差额多半就是那几行，先让所有者改好，免得改好后算两遍
        if problems.iter().any(|p| p.row > first && p.row <= i) {
            problems.push(Problem {
                row: i + 1,
                label: SUBTOTAL_TITLE.into(),
                message: format!(
                    "subtotal {} differs from the rows above ({}); fix the rows that could not be read first",
                    cents(total),
                    cents(sum)
                ),
            });
            continue;
        }
        if total < sum {
            problems.push(Problem {
                row: i + 1,
                label: SUBTOTAL_TITLE.into(),
                message: format!(
                    "subtotal {} is less than the rows above ({}); check the rows",
                    cents(total),
                    cents(sum)
                ),
            });
            continue;
        }
        let stem = format!("{last}|{}|", fold(SUBTOTAL_TITLE));
        let n = seen.entry(stem.clone()).or_insert(0);
        *n += 1;
        extra.push(Parsed {
            row: i + 1,
            key: format!("{stem}|{n}"),
            facts: Facts {
                title: SUBTOTAL_TITLE.into(),
                pay: Some(total - sum),
                ..Facts::new(last)
            },
            date_guessed: false,
        });
    }
    out.extend(extra);
}

fn cents(v: i64) -> String {
    format!("{}.{:02}", v / 100, v % 100)
}

/// 行键去掉序号的部分。迁移 SQL 用同样的规则给 v1 的记录算键（见 migrations/hephaestus）。
pub fn row_stem(f: &Facts) -> String {
    format!("{}|{}|{}", f.date, fold(&f.title), fold(&f.job))
}

// ───────────────────────────── 比较 ─────────────────────────────

/// 一条已有的条目（这张来源表的，或同一工作线里还没有来源表的迁移条目）。
#[derive(Clone, Debug)]
pub struct Existing {
    pub id: i64,
    pub key: String,
    pub base: Facts,
    pub deleted: bool,
    pub missing: bool,
    /// 是否已属于这张来源表（否则是待认领的迁移条目）。
    pub linked: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Diff {
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Update {
    #[serde(with = "id_str")]
    pub id: i64,
    pub row: usize,
    pub key: String,
    pub title: String,
    pub date: Day,
    pub diffs: Vec<Diff>,
    #[serde(skip)]
    pub facts: Facts,
    /// 表格里重新出现（之前标了“已不存在”）。
    pub returned: bool,
    /// 迁移条目第一次被这张来源表认领。
    #[serde(skip)]
    pub adopt: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Gone {
    #[serde(with = "id_str")]
    pub id: i64,
    pub title: String,
    pub date: Day,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub added: Vec<Parsed>,
    pub updated: Vec<Update>,
    pub gone: Vec<Gone>,
    pub unchanged: usize,
    pub problems: Vec<Problem>,
    /// 计划的哈希；应用时必须带回同一个。
    pub hash: String,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.updated.is_empty() && self.gone.is_empty()
    }
}

pub fn plan(parsed: Vec<Parsed>, problems: Vec<Problem>, existing: &[Existing]) -> Plan {
    let by_key: HashMap<&str, &Existing> = existing
        .iter()
        // 同一个键既有已链接的、又有待认领的：只认已链接的
        .fold(HashMap::new(), |mut m, e| {
            let slot = m.entry(e.key.as_str()).or_insert(e);
            if e.linked && !slot.linked {
                *slot = e;
            }
            m
        });
    let mut p = Plan {
        problems,
        ..Plan::default()
    };
    let mut matched = std::collections::HashSet::new();
    for mut row in parsed {
        let Some(e) = by_key.get(row.key.as_str()) else {
            p.added.push(row);
            continue;
        };
        if row.key.starts_with(UNDATED) {
            // 表里没有日期：已记下的日期就是它的日期，不随同步那天变化
            row.facts.date = e.base.date;
        }
        matched.insert(e.id);
        if e.deleted {
            // 回收站里的条目是所有者有意删掉的：不复活，也不更新
            p.unchanged += 1;
            continue;
        }
        let diffs: Vec<Diff> = FIELDS
            .iter()
            .filter_map(|f| {
                let (before, after) = (field(&e.base, f), field(&row.facts, f));
                (before != after).then(|| Diff {
                    field: (*f).into(),
                    before,
                    after,
                })
            })
            .collect();
        if diffs.is_empty() && !e.missing && e.linked {
            p.unchanged += 1;
            continue;
        }
        p.updated.push(Update {
            id: e.id,
            row: row.row,
            key: row.key,
            title: row.facts.title.clone(),
            date: row.facts.date,
            diffs,
            facts: row.facts,
            returned: e.missing,
            adopt: !e.linked,
        });
    }
    for e in existing {
        if e.linked && !e.deleted && !e.missing && !matched.contains(&e.id) {
            p.gone.push(Gone {
                id: e.id,
                title: e.base.title.clone(),
                date: e.base.date,
            });
        }
    }
    p.hash = hash(&p);
    p
}

fn hash(p: &Plan) -> String {
    #[derive(Serialize)]
    struct Shape<'a> {
        added: Vec<(&'a str, &'a Facts)>,
        updated: Vec<(i64, &'a Facts, bool, bool)>,
        gone: Vec<i64>,
    }
    let shape = Shape {
        added: p.added.iter().map(|a| (a.key.as_str(), &a.facts)).collect(),
        updated: p
            .updated
            .iter()
            .map(|u| (u.id, &u.facts, u.returned, u.adopt))
            .collect(),
        gone: p.gone.iter().map(|g| g.id).collect(),
    };
    let json = serde_json::to_vec(&shape).expect("plain data");
    Sha256::digest(&json).iter().map(|b| format!("{b:02x}")).collect()
}

mod id_str {
    use serde::Serializer;
    pub fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> Day {
        Day::parse("2026-12-21").unwrap()
    }

    fn rows(raw: &[&[&str]]) -> Vec<Vec<String>> {
        raw.iter()
            .map(|r| r.iter().map(|c| (*c).to_owned()).collect())
            .collect()
    }

    /// 与真实安装表同形的样例（名字与金额是编的）。
    fn install_sheet() -> Vec<Vec<String>> {
        rows(&[
            &[
                "Date",
                "Customer",
                "Job description",
                "Job description",
                "Job duration",
                "Note",
                "Cost",
                "Net Wage",
                "Payment Status",
            ],
            &["", "", "Kiosk Install", "1xKiosk", "", "Example", "parking fee"],
            &[
                "31/07/2026",
                "Noodle Bar 面馆",
                "Pos Installation",
                "1xPos, 1xPrinter",
                "2",
                "",
                "",
                "",
                "$80.00",
            ],
            &[
                "05/08/2026",
                "Cafe One",
                "Printer Repair",
                "1xPrinter",
                "1",
                "Gas",
                "25.5",
                "25.5",
                "$30.00",
            ],
            &[
                "05/08/2026",
                "Cafe  One",
                "printer repair",
                "1xPrinter",
                "1",
                "Gas",
                "3",
                "3",
                "",
            ],
            &["", "", "", "", "", "", "", "$28.50", "$110.00"],
            &[],
            &["", "Head Office", "Testing and Sorting", "", "12", "", "", "", "360"],
            &[
                "2/11/2026",
                "Cafe Two",
                "Pos Replacement",
                "1xPos",
                "1",
                "Gas",
                "$1,019.60",
                "",
                "30",
            ],
            &["32/11/2026", "Bad Date", "Pos Replacement", "1xPos", "1"],
            &["3/11/2026", "Bad Money", "Pos Replacement", "1xPos", "1", "", "12,34"],
        ])
    }

    fn install_mapping() -> Mapping {
        // 先估后核：Cost 是自己先填的费用，领导核对后填 Net Wage（报销）与 Payment Status（工资）；猜测已认得这种表
        Mapping::guess(&install_sheet()).checked().unwrap()
    }

    #[test]
    fn advises_when_saved_money_columns_break_estimate_then_confirm() {
        let sheet = install_sheet();
        let good = install_mapping();
        assert_eq!(good.advise(&sheet), None);
        // 早先保存的映射：工资把 Net Wage（核对后的报销）也加了进去，报销用的是自己估的 Cost
        let mut old = good.clone();
        old.columns.insert("pay".into(), vec![7, 8]);
        old.columns.insert("expense".into(), vec![6]);
        old.fallback.clear();
        old.job_label = "kept".into();
        let fixed = old.advise(&sheet).unwrap();
        assert_eq!(fixed.cols("pay"), [8]);
        assert_eq!(fixed.cols("expense"), [7]);
        assert_eq!(fixed.fallback.get("expense"), Some(&vec![6]));
        assert_eq!(fixed.job_label, "kept");
        // 不是先估后核的表：不给建议
        let plain = rows(&[&["Date", "Customer", "Pay"], &["1/8/2026", "A", "30"]]);
        assert_eq!(Mapping::guess(&plain).advise(&plain), None);
    }

    #[test]
    fn guesses_a_starting_mapping() {
        let m = Mapping::guess(&install_sheet());
        assert_eq!(m.header_row, 1);
        assert_eq!(m.date_format, "dmy");
        assert_eq!(m.columns["date"], vec![0]);
        assert_eq!(m.columns["title"], vec![1]);
        assert_eq!(m.columns["job"], vec![2]);
        assert_eq!(m.columns["detail"], vec![3]);
        assert_eq!(m.columns["duration"], vec![4]);
        assert_eq!(m.columns["expense_note"], vec![5]);
        assert_eq!(m.columns["pay"], vec![8]);
        assert_eq!(m.columns["expense"], vec![7]);
        assert_eq!(m.fallback["expense"], vec![6]);
    }

    #[test]
    fn parses_a_real_shaped_install_sheet() {
        let (parsed, problems) = parse(&install_sheet(), &install_mapping(), today());
        assert_eq!(parsed.len(), 5);
        let first = &parsed[0];
        assert_eq!(first.key, "2026-07-31|noodle bar 面馆|pos installation|1");
        assert_eq!(
            (first.facts.minutes, first.facts.pay, first.facts.expense),
            (120, Some(8_000), None)
        );
        // 同一天同一客户同一类型：第二次出现
        assert_eq!(parsed[2].key, "2026-08-05|cafe one|printer repair|2");
        assert_eq!(
            (parsed[2].facts.pay, parsed[2].facts.expense_note.as_str()),
            (None, "Gas")
        );
        // 没写日期的公司内部活：归到所在块里下一行的日期，并标出是推断的
        let office = &parsed[3];
        assert_eq!(office.facts.title, "Head Office");
        assert_eq!(
            (
                office.facts.date.to_string(),
                office.date_guessed,
                office.facts.minutes,
                office.facts.pay
            ),
            ("2026-11-02".into(), true, 720, Some(36_000))
        );
        // 还没核对（Net Wage 空着）：报销先用自己填的 Cost
        assert_eq!(parsed[4].facts.expense, Some(101_960));
        assert!(!parsed[4].date_guessed);
        // 示例行、小计行、空行静默跳过；日期、金额看不懂的报告
        let labels: Vec<_> = problems.iter().map(|p| (p.row, p.label.as_str())).collect();
        assert_eq!(labels, [(10, "Bad Date"), (11, "Bad Money")]);
    }

    #[test]
    fn a_broken_cell_does_not_shift_later_keys() {
        let m = Mapping {
            header_row: 0,
            date_format: "iso".into(),
            hours: true,
            columns: [("date", 0), ("title", 1), ("job", 2), ("pay", 3)]
                .into_iter()
                .map(|(t, c)| (t.to_owned(), vec![c]))
                .collect(),
            ..Mapping::default()
        };
        let sheet = rows(&[
            &["2026-03-02", "A", "Repair", "oops"],
            &["2026-03-02", "A", "Repair", "10"],
        ]);
        let (parsed, problems) = parse(&sheet, &m, today());
        assert_eq!(problems.len(), 1);
        assert_eq!(parsed[0].key, "2026-03-02|a|repair|2", "第一行仍占着 |1");
    }

    #[test]
    fn subtotal_is_the_real_pay() {
        let m = install_mapping();
        let row = |s: &Vec<Vec<String>>| s.iter().position(|r| r.get(8).is_some_and(|c| c == "$110.00")).unwrap();
        // 小计与各行相符：不多不少
        let (parsed, problems) = parse(&install_sheet(), &m, today());
        assert!(parsed.iter().all(|p| p.facts.title != SUBTOTAL_TITLE));
        assert!(problems.iter().all(|p| p.label != SUBTOTAL_TITLE));
        // 小计更多：差额记成一条，日期取块里最晚的一天；后面的合计行忽略
        let mut sheet = install_sheet();
        let i = row(&sheet);
        sheet[i][8] = "$125.50".into();
        sheet.insert(i + 1, rows(&[&["", "", "", "", "", "", "", "", "$154.00"]]).remove(0));
        let (parsed, _) = parse(&sheet, &m, today());
        let adj: Vec<_> = parsed.iter().filter(|p| p.facts.title == SUBTOTAL_TITLE).collect();
        assert_eq!(adj.len(), 1);
        assert_eq!(adj[0].facts.pay, Some(1_550));
        assert_eq!(adj[0].facts.date.to_string(), "2026-08-05");
        assert_eq!(adj[0].key, "2026-08-05|小计差额||1");
        // 小计更少：报为问题，不记
        sheet[i][8] = "$100".into();
        let (parsed, problems) = parse(&sheet, &m, today());
        assert!(parsed.iter().all(|p| p.facts.title != SUBTOTAL_TITLE));
        assert!(problems.iter().any(|p| p.label == SUBTOTAL_TITLE && p.row == i + 1));
    }

    #[test]
    fn multi_column_targets_join_and_sum() {
        // 扫街表的形状：第一行是说明，停车费与油费相加，时间段与店数连成明细
        let sheet = rows(&[
            &[
                "Flyer numbers 1-100",
                "",
                "",
                "",
                "km",
                "",
                "",
                "hours",
                "Parking",
                "Payment",
                "Gas",
            ],
            &[
                "19/08/2026",
                "3:00 PM-5:00 PM",
                "Main Rd",
                "13 Stores",
                "14 km",
                "",
                "",
                "2",
                "8",
                "47.9",
                "11.9",
            ],
            &["", "", "", "", "", "", "", "", "", "0"],
            &[
                "12/03/2026",
                "3:00 PM-6:00 PM",
                "Village",
                "25 Stores",
                "33 km",
                "",
                "",
                "3",
                "",
                "",
                "28.05",
            ],
        ]);
        let mut m = Mapping::default();
        for (k, v) in [
            ("date", vec![0]),
            ("title", vec![2]),
            ("detail", vec![1, 3, 4]),
            ("duration", vec![7]),
            ("pay", vec![9]),
            ("expense", vec![8, 10]),
        ] {
            m.columns.insert(k.into(), v);
        }
        let m = m.checked().unwrap();
        let (parsed, problems) = parse(&sheet, &m, today());
        assert!(problems.is_empty());
        assert_eq!(parsed.len(), 2);
        // 0 是空占位，不是小计；后面的小计管它前面所有行
        let mut more = sheet.clone();
        more.insert(
            3,
            rows(&[&["", "", "", "", "", "", "", "", "8", "47.90", "11.9"]]).remove(0),
        );
        more.insert(4, rows(&[&["", "", "", "", "", "", "", "", "", "", "67.70"]]).remove(0));
        let (p2, problems) = parse(&more, &m, today());
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(p2.len(), 2);
        let f = &parsed[0].facts;
        assert_eq!(f.detail, "3:00 PM-5:00 PM · 13 Stores · 14 km");
        assert_eq!((f.minutes, f.pay, f.expense), (120, Some(4_790), Some(1_990)));
        assert_eq!((parsed[1].facts.pay, parsed[1].facts.expense), (None, Some(2_805)));
    }

    #[test]
    fn plan_finds_adds_updates_and_gone_rows() {
        let (parsed, problems) = parse(&install_sheet(), &install_mapping(), today());
        let existing_of = |p: &Parsed, id: i64| Existing {
            id,
            key: p.key.clone(),
            base: p.facts.clone(),
            deleted: false,
            missing: false,
            linked: true,
        };
        let mut existing: Vec<Existing> = parsed.iter().zip(1..).map(|(p, id)| existing_of(p, id)).collect();
        let same = plan(parsed.clone(), problems.clone(), &existing);
        assert!(same.is_empty());
        assert_eq!((same.unchanged, same.problems.len()), (5, 2));

        // 对方补上了工资；一行被删；另有一条已不在表里的条目；一条在回收站；一条待认领的迁移条目
        existing[2].base.pay = Some(1);
        existing.push(Existing {
            id: 99,
            key: "2026-01-01|old|x|1".into(),
            ..existing_of(&parsed[0], 99)
        });
        existing[1].deleted = true;
        existing[3].linked = false;
        let mut rows = parsed.clone();
        rows.remove(0);
        let p = plan(rows, vec![], &existing);
        assert_eq!(p.added.len(), 0);
        let ids: Vec<_> = p.updated.iter().map(|u| (u.id, u.adopt)).collect();
        assert_eq!(ids, [(3, false), (4, true)]);
        assert_eq!(
            p.updated[0].diffs,
            vec![Diff {
                field: "pay".into(),
                before: "1".into(),
                after: String::new()
            }]
        );
        let gone: Vec<_> = p.gone.iter().map(|g| g.id).collect();
        assert_eq!(gone, [1, 99]);
        assert_eq!(p.unchanged, 2, "回收站里的条目不复活（另一条本来就没变）");
        // 哈希随内容变化
        assert_ne!(p.hash, same.hash);
        assert_eq!(p.hash, plan(parsed[1..].to_vec(), vec![], &existing).hash);
    }

    /// 多人共用的奖励登记表的形状（人名、商户、金额都是编的）：没有日期列，一行可能同时有演示与签单两笔奖励。
    fn reward_sheet() -> Vec<Vec<String>> {
        rows(&[
            &[
                "负责人（扫街）",
                "客户",
                "Demo",
                "Demo销售",
                "奖励（Demo$30）",
                "奖励是否安排",
                "签单",
                "签单销售",
                "奖励（签单$70）",
                "奖励是否安排",
            ],
            &["B", "Shop One", "有", "S1", "30", "√"],
            &["Me", "Shop Two", "无"],
            &["me ", "Shop Three", "有", "S2", "30", "√", "已签单", "S2", "70"],
            &[],
            &["C", "Shop Four", "有", "", "30", "", "已签单", "S1", "70"],
            &["Me", "Shop Five", "还没，有意向"],
        ])
    }

    fn reward_mapping(stage: &str) -> Mapping {
        let mut m = Mapping::guess(&reward_sheet());
        m.columns.remove("pay");
        let (pay, flag) = if stage == "demo" { (4, 2) } else { (8, 6) };
        m.columns.insert("pay".into(), vec![pay]);
        m.filters = vec![
            Filter {
                column: 0,
                op: "is".into(),
                value: "ME".into(),
            },
            Filter {
                column: flag,
                op: if stage == "demo" { "is" } else { "filled" }.into(),
                value: if stage == "demo" { "有" } else { "" }.into(),
            },
        ];
        m.job_label = if stage == "demo" {
            "Demo reward"
        } else {
            "Signed reward"
        }
        .into();
        m.checked().unwrap()
    }

    #[test]
    fn a_shared_undated_sheet_keeps_only_my_rows_and_splits_stages() {
        let g = Mapping::guess(&reward_sheet());
        assert_eq!(g.columns.get("title"), Some(&vec![1]), "客户 → 标题");
        assert_eq!(
            g.columns.get("pay"),
            Some(&vec![4, 8]),
            "两列奖励是金额，“是否安排”不是"
        );
        assert!(!g.columns.contains_key("date"), "没有日期列");

        let (demo, problems) = parse(&reward_sheet(), &reward_mapping("demo"), today());
        assert!(problems.is_empty(), "{problems:?}");
        let got: Vec<_> = demo
            .iter()
            .map(|p| (p.facts.title.as_str(), p.facts.pay, p.key.as_str()))
            .collect();
        assert_eq!(got, [("Shop Three", Some(3_000), "undated|shop three|demo reward|1")]);
        assert_eq!(demo[0].facts.date, today(), "新行记为同步那天");

        let (signed, _) = parse(&reward_sheet(), &reward_mapping("signed"), today());
        let got: Vec<_> = signed.iter().map(|p| (p.facts.title.as_str(), p.facts.pay)).collect();
        assert_eq!(got, [("Shop Three", Some(7_000))]);

        // 下次同步（另一天）：已记下的日期不变，计划为“不变”
        let existing = vec![Existing {
            id: 1,
            key: demo[0].key.clone(),
            base: demo[0].facts.clone(),
            deleted: false,
            missing: false,
            linked: true,
        }];
        let (later, _) = parse(
            &reward_sheet(),
            &reward_mapping("demo"),
            Day::parse("2027-01-05").unwrap(),
        );
        let p = plan(later, vec![], &existing);
        assert_eq!((p.unchanged, p.updated.len(), p.added.len()), (1, 0, 0));
    }

    #[test]
    fn guesses_the_date_column_from_values_when_the_header_has_none() {
        let sheet = rows(&[
            &[
                "Flyer numbers 1-100",
                "",
                "",
                "",
                "km",
                "",
                "",
                "hours",
                "Parking",
                "Payment",
                "Gas",
            ],
            &[
                "19/08/2026",
                "3:00 PM-5:00 PM",
                "Main Rd",
                "13 Stores",
                "14 km",
                "",
                "",
                "2",
                "8",
                "47.9",
                "11.9",
            ],
            &[
                "20/08/2026",
                "3:00 PM-5:00 PM",
                "Side St",
                "13 Stores",
                "13 km",
                "",
                "",
                "2",
                "6.5",
                "47.9",
                "11.05",
            ],
            &["", "", "", "", "", "", "", "", "", "0", ""],
            &["", "", "", "", "", "", "", "", "30", "95.8", "22.95"],
            &["", "", "", "", "", "", "", "", "", "", "148.75"],
        ]);
        let m = Mapping::guess(&sheet);
        assert_eq!(m.header_row, 1);
        assert_eq!(m.columns.get("date"), Some(&vec![0]));
        assert_eq!(m.date_format, "dmy");
        assert_eq!(m.columns.get("pay"), Some(&vec![9]));
        assert_eq!(m.columns.get("expense"), Some(&vec![8, 10]));
        assert_eq!(m.columns.get("title"), Some(&vec![2]));
        assert_eq!(m.columns.get("detail"), Some(&vec![1, 3, 4]));
        assert_eq!(m.columns.get("duration"), Some(&vec![7]));
        // 认出来的映射直接能用：两行导入，小计行静默跳过，没有问题
        let (got, problems) = parse(&sheet, &m, Day::parse("2026-12-01").unwrap());
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].facts.title, "Main Rd");
    }

    #[test]
    fn row_conditions_are_checked() {
        let mut m = install_mapping();
        m.filters = vec![Filter {
            column: 0,
            op: "like".into(),
            value: String::new(),
        }];
        assert!(m.clone().checked().is_err());
        m.filters = vec![
            Filter {
                column: 0,
                op: "filled".into(),
                value: "ignored".into()
            };
            5
        ];
        assert!(m.clone().checked().is_err());
        m.filters.truncate(1);
        assert_eq!(m.checked().unwrap().filters[0].value, "", "无需值的条件不存值");
    }
}
