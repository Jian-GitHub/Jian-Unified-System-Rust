//! 导入：把一张表格（CSV、XLSX 或 Google Sheets 的一个区域）变成经过审阅的记录。
//!
//! 流程是 上传 → 映射与预览 → 逐行决定 → 提交。预览不写任何记录；提交只认用户审阅过的那一版
//! （`selection_hash`），期间任何记录变了都整批拒绝。导入历史可以进回收站，但从不回滚已导入的记录。
//!
//! 行的身份：有稳定键（来源表格里的编号或 AimerHQ 的日期+客户+工作）时用 `key:`；否则用数据指纹 `fp:`，
//! 指纹只是候选，必须由人确认是更新、不变、新增还是排除。

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::record::{Data, Record, int_str, parse_decimal};
use crate::{Error, Result, aimerhq, check_version, date, go_hash, slash_date};

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Grid {
    /// 工作表名 → 行 → 单元格文本。
    pub sheets: std::collections::BTreeMap<String, Vec<Vec<String>>>,
    /// XLSX 的 1904 日期系统。
    pub date1904: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Column {
    pub field: String,
    /// 从 0 开始的列号。
    pub column: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Decision {
    /// 从 1 开始的表格行号。
    pub row: i64,
    /// exclude、new、update、unchanged。
    pub action: String,
    #[serde(with = "int_str")]
    pub record_id: i64,
    #[serde(with = "int_str")]
    pub expected_version: i64,
    pub keep_overrides: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Mapping {
    pub rule_profile: String,
    pub wage_column_confirmed: bool,
    pub sheet: String,
    pub header_row: i64,
    /// iso、dmy、mdy、excel。
    pub date_format: String,
    /// minutes、hours、hh:mm。
    pub duration_format: String,
    pub empty_expense_zero: bool,
    pub default_team_size: i64,
    pub columns: Vec<Column>,
    pub decisions: Vec<Decision>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Row {
    pub row: i64,
    pub data: Data,
    pub source_key: String,
    pub fingerprint: String,
    /// insert、update、unchanged、exclude。
    pub action: String,
    #[serde(with = "int_str")]
    pub record_id: i64,
    #[serde(with = "int_str")]
    pub expected_version: i64,
    pub keep_overrides: bool,
    pub errors: Vec<String>,
}

/// 一次导入。整个快照存成 JSON；列表接口不带 grid 与 rows。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Batch {
    pub deleted: bool,
    pub filename: String,
    pub spreadsheet: String,
    pub range: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapping: Option<Mapping>,
    #[serde(with = "int_str")]
    pub id: i64,
    #[serde(with = "int_str")]
    pub source_id: i64,
    /// uploaded、awaiting_review、committed、cancelled。
    pub status: String,
    #[serde(with = "int_str")]
    pub version: i64,
    pub selection_hash: String,
    pub row_count: i64,
    pub error_count: i64,
    pub inserted: i64,
    pub updated: i64,
    pub unchanged: i64,
    pub excluded: i64,
    pub sheets: Vec<String>,
    pub created_at: String,
    pub content_hash: String,
    pub grid: Grid,
    pub rows: Vec<Row>,
}

impl Batch {
    pub fn new(source_id: i64, grid: Grid, content_hash: String, created_at: String) -> Self {
        Self {
            source_id,
            status: "uploaded".into(),
            version: 1,
            sheets: grid.sheets.keys().cloned().collect(),
            content_hash,
            grid,
            created_at,
            ..Self::default()
        }
    }

    pub fn is_terminal(&self) -> bool {
        self.deleted || self.status == "committed" || self.status == "cancelled"
    }

    /// 给前端的形状：去掉原始表格、逐行结果与内容哈希。
    pub fn view(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).expect("batch serialises");
        if let Some(o) = v.as_object_mut() {
            for k in ["grid", "rows", "content_hash"] {
                o.remove(k);
            }
        }
        v
    }

    pub fn cancel(&mut self, expected: i64) -> Result<()> {
        check_version(self.version, expected)?;
        if self.status == "committed" || self.deleted {
            return Err(Error::conflict("committed batch cannot be cancelled"));
        }
        self.status = "cancelled".into();
        self.version += 1;
        Ok(())
    }

    /// 放进或移出回收站。只影响导入历史，已导入的记录不动。
    pub fn trash(&mut self, expected: i64, deleted: bool) -> Result<()> {
        check_version(self.version, expected)?;
        self.deleted = deleted;
        self.version += 1;
        Ok(())
    }
}

/// 预览与提交需要看到的现有记录。外壳按 [`Needs`] 一次查出来交给内核，内核不碰数据库。
#[derive(Default)]
pub struct Known {
    pub records: Vec<Record>,
}

impl Known {
    fn by_id(&self, id: i64) -> Result<&Record> {
        self.records.iter().find(|r| r.id == id).ok_or_else(Error::not_found)
    }
    fn by_source(&self, source: i64, key: &str) -> Option<&Record> {
        self.records
            .iter()
            .find(|r| r.source_id == source && r.source_key == key)
    }
    fn candidates(&self, d: &Data) -> bool {
        self.records
            .iter()
            .any(|r| r.data.service_date == d.service_date && r.data.customer == d.customer)
    }
}

/// 预览要查的现有记录：按 id、按来源键、按日期（找同日同客户的候选）。
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Needs {
    pub ids: Vec<i64>,
    pub source_keys: Vec<String>,
    pub dates: Vec<String>,
}

// ───────────────────────────── 映射与单元格解析 ─────────────────────────────

const FIELDS: [&str; 12] = [
    "service_date",
    "customer",
    "job_type",
    "detail",
    "note",
    "pricing_category",
    "duration",
    "team_size",
    "gross",
    "expense",
    "source_key",
    "payment_status",
];

pub fn validate_mapping(m: &Mapping) -> Result<()> {
    let aimer = match m.rule_profile.as_str() {
        "" => false,
        "aimerhq-v1" => true,
        _ => return Err(Error::invalid("unknown rule profile")),
    };
    if aimer && !m.wage_column_confirmed {
        return Err(Error::invalid(
            "confirm the actual company wage column; this workbook has conflicting Net Wage / Payment Status headers",
        ));
    }
    if !(1..=100).contains(&m.header_row) || !(1..=1000).contains(&m.default_team_size) {
        return Err(Error::invalid("invalid header row or default team size"));
    }
    let sample = match m.date_format.as_str() {
        "iso" => "2026-01-01",
        "dmy" | "mdy" => "01/01/2026",
        "excel" => "46023",
        _ => "",
    };
    date(sample, &m.date_format, false)?;
    if !matches!(m.duration_format.as_str(), "minutes" | "hours" | "hh:mm") {
        return Err(Error::invalid("invalid duration format"));
    }
    let mut seen = HashSet::new();
    for c in &m.columns {
        if !seen.insert(c.field.as_str()) || !(0..=99).contains(&c.column) {
            return Err(Error::invalid("duplicate mapping or invalid zero-based column"));
        }
        if !FIELDS.contains(&c.field.as_str()) {
            return Err(Error::invalid("unknown mapping field"));
        }
    }
    if !seen.contains("service_date") || !seen.contains("gross") {
        return Err(Error::invalid("service_date and gross columns must be mapped"));
    }
    if aimer {
        if ["customer", "job_type", "detail", "duration", "note", "expense"]
            .iter()
            .any(|f| !seen.contains(f))
        {
            return Err(Error::invalid(
                "AimerHQ mapping requires customer, job type, detail, duration, note and Cost",
            ));
        }
        let columns: HashSet<i64> = m.columns.iter().map(|c| c.column).collect();
        if columns.len() != m.columns.len() {
            return Err(Error::invalid("AimerHQ fields must use separate columns"));
        }
    }
    Ok(())
}

/// 时长（分钟）。小时数必须正好是整分钟，例如 1.25 小时可以，1.3 小时不行。
pub fn duration(raw: &str, format: &str) -> Result<i64> {
    if raw.is_empty() {
        return Ok(0);
    }
    match format {
        "minutes" => raw.parse().map_err(|_| Error::invalid("invalid minutes")),
        "hours" => {
            let (whole, frac) = raw.split_once('.').unwrap_or((raw, ""));
            let digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
            if (whole.is_empty() && frac.is_empty()) || !digits(whole) || !digits(frac) || frac.len() > 12 {
                return Err(Error::invalid("invalid hours"));
            }
            let whole: i64 = if whole.is_empty() {
                0
            } else {
                whole.parse().map_err(|_| Error::invalid("invalid hours"))?
            };
            let scale = 10i64.pow(frac.len() as u32);
            let frac: i64 = if frac.is_empty() {
                0
            } else {
                frac.parse().map_err(|_| Error::invalid("invalid hours"))?
            };
            let minutes_scaled = frac * 60;
            if minutes_scaled % scale != 0 {
                return Err(Error::invalid("hours must represent whole minutes"));
            }
            whole
                .checked_mul(60)
                .and_then(|m| m.checked_add(minutes_scaled / scale))
                .ok_or_else(|| Error::invalid("invalid hours"))
        }
        "hh:mm" => {
            let (h, m) = raw.split_once(':').ok_or_else(|| Error::invalid("expected HH:mm"))?;
            match (h.parse::<i64>(), m.parse::<i64>()) {
                (Ok(h), Ok(m)) if (0..=24).contains(&h) && (0..=59).contains(&m) && !raw.contains(['+', '-']) => {
                    Ok(h * 60 + m)
                }
                _ => Err(Error::invalid("invalid HH:mm")),
            }
        }
        _ => Err(Error::invalid("duration_format must be minutes, hours or hh:mm")),
    }
}

fn cell_values<'a>(cells: &[String], m: &'a Mapping) -> HashMap<&'a str, String> {
    m.columns
        .iter()
        .filter_map(|c| {
            cells
                .get(c.column as usize)
                .map(|v| (c.field.as_str(), v.trim().to_owned()))
        })
        .collect()
}

/// 一行单元格 → 数据与稳定键（可能为空）。
pub fn normalize(cells: &[String], m: &Mapping, date1904: bool, rules: &aimerhq::Rules) -> Result<(Data, String)> {
    let values = cell_values(cells, m);
    let get = |k: &str| values.get(k).cloned().unwrap_or_default();
    let aimer = m.rule_profile == "aimerhq-v1";
    let mut d = Data {
        customer: get("customer"),
        job_type: get("job_type"),
        detail: get("detail"),
        note: get("note"),
        pricing_category: get("pricing_category"),
        team_size: m.default_team_size,
        payment_status: get("payment_status"),
        ..Data::default()
    };
    let raw_date = get("service_date");
    d.service_date = if aimer {
        // AimerHQ 的表格里日与月常常不补零。
        match m.date_format.as_str() {
            "dmy" | "mdy" => match slash_date(&raw_date, m.date_format == "dmy", false) {
                Some(day) => day.to_string(),
                None => date(&raw_date, &m.date_format, date1904)?,
            },
            _ => date(&raw_date, &m.date_format, date1904)?,
        }
    } else {
        date(&raw_date, &m.date_format, date1904)?
    };
    d.duration_minutes = duration(&get("duration"), &m.duration_format)?;
    let team = get("team_size");
    if !team.is_empty() {
        d.team_size = team
            .parse::<i64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| Error::invalid("invalid positive integer"))?;
    }
    let money = |s: &str| if aimer { aimerhq::amount(s) } else { parse_decimal(s) };
    d.gross = money(&get("gross"))?;
    let mut expense = get("expense");
    if expense.is_empty() && (m.empty_expense_zero || aimer) {
        expense = "0".into();
    }
    d.expense = money(&expense)?;
    let mut key = get("source_key");
    if aimer {
        d = aimerhq::apply(d, rules)?;
        if key.is_empty() {
            key = format!(
                "aimer:{}",
                go_hash(&[
                    &d.service_date,
                    &aimerhq::fold(&d.customer),
                    &aimerhq::fold(&d.job_type)
                ])
            );
        }
    }
    if key.len() > 100 {
        return Err(Error::invalid("source key exceeds 100 bytes"));
    }
    d.validate()?;
    Ok((d, key))
}

// ───────────────────────────── 预览 ─────────────────────────────

fn sheet<'a>(b: &'a Batch, m: &Mapping) -> Result<&'a Vec<Vec<String>>> {
    match b.grid.sheets.get(&m.sheet) {
        Some(g) if m.header_row as usize <= g.len() => Ok(g),
        _ => Err(Error::invalid("unknown sheet or header row")),
    }
}

fn decisions(m: &Mapping, rows: usize) -> Result<HashMap<i64, Decision>> {
    let mut out = HashMap::new();
    for v in &m.decisions {
        if v.row <= m.header_row || v.row > rows as i64 {
            return Err(Error::invalid("decision row is outside data range"));
        }
        if !matches!(v.action.as_str(), "exclude" | "new" | "update" | "unchanged") {
            return Err(Error::invalid("unsupported row action"));
        }
        if out.insert(v.row, v.clone()).is_some() {
            return Err(Error::invalid("duplicate row decision"));
        }
    }
    Ok(out)
}

/// 预览前要从数据库取哪些记录。
pub fn preview_needs(b: &Batch, m: &Mapping, rules: &aimerhq::Rules) -> Result<Needs> {
    let grid = sheet(b, m)?;
    let mut needs = Needs {
        ids: m.decisions.iter().map(|d| d.record_id).filter(|id| *id > 0).collect(),
        ..Needs::default()
    };
    for cells in grid.iter().skip(m.header_row as usize) {
        if let Ok((d, key)) = normalize(cells, m, b.grid.date1904, rules) {
            needs.source_keys.push(if key.is_empty() {
                format!("fp:{}", go_hash(&d))
            } else {
                format!("key:{key}")
            });
            needs.dates.push(d.service_date);
        }
    }
    needs.dates.sort();
    needs.dates.dedup();
    Ok(needs)
}

/// 生成预览：逐行解析、匹配现有记录、标出需要人来决定的地方。批次版本前进一格。
pub fn preview(b: &mut Batch, expected: i64, m: Mapping, known: &Known, rules: &aimerhq::Rules) -> Result<()> {
    validate_mapping(&m)?;
    check_version(b.version, expected)?;
    if b.is_terminal() {
        return Err(Error::conflict("batch is terminal"));
    }
    let grid = sheet(b, &m)?.clone();
    let decided = decisions(&m, grid.len())?;
    let aimer = m.rule_profile == "aimerhq-v1";
    let mut rows: Vec<Row> = Vec::new();
    let mut keys: HashMap<String, usize> = HashMap::new();
    let mut targets = HashSet::new();
    for (i, cells) in grid.iter().enumerate().skip(m.header_row as usize) {
        let mut row = Row {
            row: i as i64 + 1,
            action: "insert".into(),
            ..Row::default()
        };
        let mut dec = decided.get(&row.row).cloned();
        if aimer && aimerhq::non_work_row(&cell_values(cells, &m)) {
            dec = Some(Decision {
                action: "exclude".into(),
                ..Decision::default()
            });
        }
        let action = dec.as_ref().map(|d| d.action.as_str());
        if action == Some("exclude") {
            row.action = "exclude".into();
            rows.push(row);
            continue;
        }
        let parsed = normalize(cells, &m, b.grid.date1904, rules);
        let (data, stable) = match parsed {
            Ok((d, k)) => (d, Some(k)),
            Err(e) => {
                row.errors.push(e.message);
                (Data::default(), None)
            }
        };
        row.fingerprint = go_hash(&data);
        row.source_key = format!("fp:{}", row.fingerprint);
        let stable_key = stable.clone().unwrap_or_default();
        if !stable_key.is_empty() {
            row.source_key = format!("key:{stable_key}");
        }
        if action == Some("new") && stable_key.is_empty() {
            row.source_key = format!("row:{}:{}", b.id, row.row);
        }
        row.data = data;
        if stable.is_some() {
            let mut existing = known.by_source(b.source_id, &row.source_key);
            if let Some(d) = dec.as_ref().filter(|d| d.action == "update" || d.action == "unchanged") {
                let r = known.by_id(d.record_id)?;
                if r.source_id != b.source_id {
                    return Err(Error::invalid("target must belong to the same source"));
                }
                if !stable_key.is_empty() && r.source_key != row.source_key {
                    return Err(Error::invalid("stable source key cannot be reassigned"));
                }
                if existing.is_some_and(|e| e.id != r.id) {
                    return Err(Error::invalid("source key belongs to a different record"));
                }
                check_version(r.version, d.expected_version)?;
                existing = Some(r);
                row.source_key = r.source_key.clone();
            }
            if let Some(e) = existing {
                classify_match(&mut row, e, dec.as_ref(), stable_key.is_empty());
                if !targets.insert(e.id) {
                    return Err(Error::invalid("multiple input rows target the same record"));
                }
            } else if stable_key.is_empty() && action != Some("new") && known.candidates(&row.data) {
                row.errors
                    .push("possible existing work on the same date; choose new, update or exclude".into());
            }
        }
        match keys.get(&row.source_key) {
            Some(&previous) => {
                let msg = "duplicate source identity inside this batch".to_owned();
                row.errors.push(msg.clone());
                rows[previous].errors.push(msg);
            }
            None => {
                keys.insert(row.source_key.clone(), rows.len());
            }
        }
        rows.push(row);
    }
    b.inserted = 0;
    b.updated = 0;
    b.unchanged = 0;
    b.excluded = rows.iter().filter(|r| r.action == "exclude").count() as i64;
    b.error_count = rows.iter().filter(|r| !r.errors.is_empty()).count() as i64;
    b.row_count = rows.len() as i64;
    b.status = "awaiting_review".into();
    b.selection_hash = go_hash(&rows);
    b.rows = rows;
    b.mapping = Some(m);
    b.version += 1;
    Ok(())
}

/// 行匹配到了现有记录：决定是更新还是不变，并标出需要人确认的情形。
fn classify_match(row: &mut Row, existing: &Record, dec: Option<&Decision>, fingerprint_only: bool) {
    let explicit = dec.is_some();
    let action = dec.map(|d| d.action.as_str());
    row.record_id = existing.id;
    row.expected_version = existing.version;
    row.action = "update".into();
    if existing.archived {
        row.errors
            .push("matched record is archived; restore separately or exclude".into());
    }
    if fingerprint_only && !explicit {
        row.errors
            .push("fingerprint is only a candidate; choose update, unchanged, new or exclude".into());
    }
    if action == Some("new") {
        row.errors.push("stable key already exists; new is not allowed".into());
    }
    if !existing.overrides.is_empty() && !explicit {
        row.errors
            .push("manual overrides exist; explicitly keep or adopt source values".into());
    }
    row.keep_overrides = dec.is_some_and(|d| d.keep_overrides);
    let same = go_hash(&existing.base) == row.fingerprint;
    if same && (action != Some("update") || row.keep_overrides || existing.overrides.is_empty()) {
        row.action = "unchanged".into();
        row.keep_overrides = true;
    }
    if action == Some("unchanged") {
        if !same {
            row.errors.push("source differs; choose update or exclude".into());
        }
        row.action = "unchanged".into();
        row.keep_overrides = true;
    }
}

// ───────────────────────────── 提交 ─────────────────────────────

/// 提交要写的一条记录。`before` 为 None 是新增。
pub struct Write {
    pub before: Option<Record>,
    pub after: Record,
    pub action: &'static str,
}

/// 提交前要锁住并读出的现有记录。
pub fn commit_needs(b: &Batch) -> Needs {
    let live = b.rows.iter().filter(|r| r.action != "exclude");
    let (updates, inserts): (Vec<&Row>, Vec<&Row>) = live.partition(|r| r.record_id != 0);
    Needs {
        ids: updates.iter().map(|r| r.record_id).collect(),
        source_keys: inserts.iter().map(|r| r.source_key.clone()).collect(),
        dates: vec![],
    }
}

/// 提交：只认审阅过的那一版。返回要写的记录；`Ok(None)` 表示这次提交已经成功过（幂等）。
pub fn commit(b: &mut Batch, expected: i64, selection: &str, known: &Known) -> Result<Option<Vec<Write>>> {
    if b.status == "committed" {
        return if b.selection_hash == selection {
            Ok(None)
        } else {
            Err(Error::conflict("batch already committed"))
        };
    }
    check_version(b.version, expected)?;
    if b.deleted || b.status != "awaiting_review" || selection.is_empty() || b.selection_hash != selection {
        return Err(Error::stale());
    }
    if b.error_count > 0 {
        return Err(Error::invalid("resolve or exclude all invalid rows"));
    }
    let mut writes = Vec::new();
    for row in b.rows.iter().filter(|r| r.action != "exclude") {
        if !row.errors.is_empty() {
            return Err(Error::invalid("preview contains errors"));
        }
        if row.record_id != 0 {
            let r = known.by_id(row.record_id)?;
            check_version(r.version, row.expected_version)?;
            if r.archived {
                return Err(Error::stale());
            }
            if row.action == "unchanged" {
                b.unchanged += 1;
                continue;
            }
            let mut after = r.clone();
            after.base = row.data.clone();
            if !row.keep_overrides {
                after.overrides.clear();
            }
            writes.push(Write {
                before: Some(r.clone()),
                after,
                action: "source-updated",
            });
            b.updated += 1;
        } else {
            if known.by_source(b.source_id, &row.source_key).is_some() {
                return Err(Error::stale());
            }
            writes.push(Write {
                before: None,
                after: Record::imported(row.data.clone(), b.source_id, row.source_key.clone()),
                action: "imported",
            });
            b.inserted += 1;
        }
    }
    b.status = "committed".into();
    b.version += 1;
    Ok(Some(writes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aimerhq::Rules;

    fn grid(rows: &[&[&str]]) -> Grid {
        let mut g = Grid::default();
        g.sheets.insert(
            "CSV".into(),
            rows.iter()
                .map(|r| r.iter().map(|c| (*c).to_owned()).collect())
                .collect(),
        );
        g
    }

    fn mapping() -> Mapping {
        let cols = [("service_date", 0), ("customer", 1), ("gross", 2), ("source_key", 3)];
        Mapping {
            sheet: "CSV".into(),
            header_row: 1,
            date_format: "iso".into(),
            duration_format: "minutes".into(),
            empty_expense_zero: true,
            default_team_size: 1,
            columns: cols
                .iter()
                .map(|(f, c)| Column {
                    field: (*f).into(),
                    column: *c,
                })
                .collect(),
            ..Mapping::default()
        }
    }

    fn batch(rows: &[&[&str]]) -> Batch {
        let mut b = Batch::new(9, grid(rows), "h".into(), "2026-12-19T00:00:00Z".into());
        b.id = 1;
        b
    }

    #[test]
    fn preview_then_commit_inserts_and_is_idempotent() {
        let mut b = batch(&[
            &["date", "who", "gross", "id"],
            &["2026-01-02", "Cafe", "100", "A1"],
            &["2026-01-03", "Bar", "12.5", "A2"],
        ]);
        preview(&mut b, 1, mapping(), &Known::default(), &Rules::default()).unwrap();
        assert_eq!((b.row_count, b.error_count, b.version), (2, 0, 2));
        assert_eq!(b.rows[1].data.gross, Some(1250));
        let selection = b.selection_hash.clone();
        assert!(commit(&mut b, 2, "other", &Known::default()).is_err());
        let writes = commit(&mut b, 2, &selection, &Known::default()).unwrap().unwrap();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0].after.source_key, "key:A1");
        assert!(commit(&mut b, 3, &selection, &Known::default()).unwrap().is_none());
    }

    #[test]
    fn rows_without_a_stable_key_need_a_decision() {
        let mut m = mapping();
        m.columns.pop();
        let mut b = batch(&[&["date", "who", "gross"], &["2026-01-02", "Cafe", "100"]]);
        let (d, _) = normalize(&b.grid.sheets["CSV"][1], &m, false, &Rules::default()).unwrap();
        let mut existing = Record::imported(d, 9, String::new());
        existing.id = 5;
        existing.version = 3;
        existing.source_key = format!("fp:{}", go_hash(&existing.base));
        existing.refresh().unwrap();
        let known = Known {
            records: vec![existing],
        };
        preview(&mut b, 1, m.clone(), &known, &Rules::default()).unwrap();
        assert_eq!(b.error_count, 1, "指纹匹配只是候选");
        m.decisions = vec![Decision {
            row: 2,
            action: "unchanged".into(),
            record_id: 5,
            expected_version: 3,
            keep_overrides: false,
        }];
        preview(&mut b, 2, m, &known, &Rules::default()).unwrap();
        assert_eq!((b.error_count, b.rows[0].action.as_str()), (0, "unchanged"));
    }

    #[test]
    fn duplicate_keys_inside_a_batch_are_flagged_on_both_rows() {
        let mut b = batch(&[
            &["d", "c", "g", "k"],
            &["2026-01-02", "A", "1", "X"],
            &["2026-01-03", "B", "2", "X"],
        ]);
        preview(&mut b, 1, mapping(), &Known::default(), &Rules::default()).unwrap();
        assert_eq!(b.error_count, 2);
    }

    #[test]
    fn aimerhq_rows_use_the_configured_rules() {
        let mut m = mapping();
        m.rule_profile = "aimerhq-v1".into();
        m.columns.pop();
        let cells: Vec<String> = ["2026-08-01", "Sample Cafe", "$100"].map(String::from).into();
        let (d, key) = normalize(&cells, &m, false, &crate::aimerhq::tests::rules()).unwrap();
        assert_eq!((d.team_size, d.gross), (2, Some(10_000)));
        assert_eq!(d.participants, Some(vec!["Alex".into(), "Owner".into()]));
        assert!(key.starts_with("aimer:"));
        let (d, _) = normalize(&cells, &m, false, &Rules::default()).unwrap();
        assert_eq!((d.team_size, d.participants), (1, None));
    }

    #[test]
    fn durations() {
        assert_eq!(duration("1.25", "hours").unwrap(), 75);
        assert!(duration("1.3333", "hours").is_err());
        assert_eq!(duration("02:30", "hh:mm").unwrap(), 150);
        assert!(duration("-1:30", "hh:mm").is_err());
    }
}
