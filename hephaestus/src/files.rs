//! 上传文件 → 表格（[`Grid`]）。只接受 UTF-8 CSV 与 XLSX。
//!
//! 文件来自浏览器，按不可信输入对待：大小、行列数、解压后体积都有上限；拒绝宏、外部链接、
//! 不安全的压缩包路径、没有缓存结果的公式与错误单元格。XML 不展开自定义实体。

use std::collections::HashMap;
use std::io::{Cursor, Read};

use hephaestus_core::import::Grid;
use hephaestus_core::{Error, Result};
use quick_xml::events::Event;

pub const MAX_FILE: usize = 10 << 20;
const MAX_EXPANDED: u64 = 50 << 20;
const MAX_ROWS: usize = 10_001;

fn too_large(what: &str) -> Error {
    Error::new("TOO_LARGE", format!("{what} exceeds limit"))
}

pub fn parse(bytes: &[u8], filename: &str) -> Result<Grid> {
    if bytes.len() > MAX_FILE {
        return Err(Error::new("TOO_LARGE", "file exceeds 10 MiB"));
    }
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".csv") {
        csv(bytes)
    } else if lower.ends_with(".xlsx") {
        xlsx(bytes)
    } else {
        Err(Error::invalid("only CSV and XLSX are supported"))
    }
}

fn check_row(row: &[String]) -> Result<()> {
    if row.len() > 100 {
        return Err(Error::invalid("sheet exceeds 100 columns"));
    }
    if row.iter().any(|c| c.len() > 32_768 || c.contains('\0')) {
        return Err(Error::invalid("invalid or oversized cell"));
    }
    Ok(())
}

fn csv(bytes: &[u8]) -> Result<Grid> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::invalid("CSV must be UTF-8 text"))?;
    if text.contains('\0') {
        return Err(Error::invalid("CSV must be UTF-8 text"));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = ::csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut rows = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|_| Error::invalid("invalid CSV quoting or row structure"))?;
        let row: Vec<String> = record.iter().map(str::to_owned).collect();
        check_row(&row)?;
        rows.push(row);
        if rows.len() > MAX_ROWS {
            return Err(Error::invalid("file exceeds 10000 data rows"));
        }
    }
    if rows.is_empty() {
        return Err(Error::invalid("empty CSV"));
    }
    let mut g = Grid::default();
    g.sheets.insert("CSV".into(), rows);
    Ok(g)
}

// ───────────────────────────── XLSX ─────────────────────────────

/// 一个极小的 XML 树：只保留本地名、属性与文本，足够读 OOXML。
#[derive(Default, Debug)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
    text: String,
}

impl Node {
    fn attr(&self, name: &str) -> &str {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }
    /// 自身与所有后代的文本，按文档顺序拼起来（富文本的多个 run）。
    fn deep_text(&self, out: &mut String) {
        out.push_str(&self.text);
        for c in &self.children {
            c.deep_text(out);
        }
    }
}

fn xml(bytes: &[u8], what: &str) -> Result<Node> {
    let bad = || Error::invalid(format!("invalid {what}"));
    let mut reader = quick_xml::Reader::from_reader(bytes);
    reader.config_mut().expand_empty_elements = true;
    let mut stack = vec![Node::default()];
    loop {
        match reader.read_event().map_err(|_| bad())? {
            Event::Start(e) => {
                let mut node = Node {
                    name: String::from_utf8_lossy(e.local_name().as_ref()).into_owned(),
                    ..Node::default()
                };
                for a in e.attributes() {
                    let a = a.map_err(|_| bad())?;
                    let key = String::from_utf8_lossy(a.key.local_name().as_ref()).into_owned();
                    node.attrs
                        .push((key, a.unescape_value().map_err(|_| bad())?.into_owned()));
                }
                stack.push(node);
            }
            Event::End(_) => {
                let node = stack.pop().ok_or_else(bad)?;
                stack.last_mut().ok_or_else(bad)?.children.push(node);
            }
            Event::Text(t) => {
                let text = t.decode().map_err(|_| bad())?;
                stack.last_mut().ok_or_else(bad)?.text.push_str(&text);
            }
            Event::CData(t) => {
                let text = t.decode().map_err(|_| bad())?;
                stack.last_mut().ok_or_else(bad)?.text.push_str(&text);
            }
            Event::GeneralRef(r) => {
                let resolved = if r.is_char_ref() {
                    r.resolve_char_ref().map_err(|_| bad())?.map(String::from)
                } else {
                    let name = r.decode().map_err(|_| bad())?;
                    quick_xml::escape::resolve_predefined_entity(&name).map(str::to_owned)
                };
                stack
                    .last_mut()
                    .ok_or_else(bad)?
                    .text
                    .push_str(&resolved.ok_or_else(bad)?);
            }
            Event::Eof => break,
            _ => {}
        }
    }
    let mut root = stack.pop().filter(|_| stack.is_empty()).ok_or_else(bad)?;
    root.children.pop().filter(|_| root.children.is_empty()).ok_or_else(bad)
}

/// 安全地解开压缩包：路径规范、无重复、总解压体积有上限、拒绝宏与外部链接。
fn entries(bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::invalid("invalid XLSX archive"))?;
    if zip.len() > 2048 {
        return Err(Error::invalid("too many archive entries"));
    }
    let mut out = HashMap::new();
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|_| Error::invalid("invalid archive entry"))?;
        if f.is_dir() {
            continue;
        }
        let name = f
            .name()
            .map_err(|_| Error::invalid("invalid archive entry name"))?
            .into_owned();
        let unsafe_path = name.starts_with('/')
            || name.contains('\\')
            || name.split('/').any(|p| p.is_empty() || p == "." || p == "..");
        if unsafe_path {
            return Err(Error::invalid("unsafe archive path"));
        }
        let lower = name.to_ascii_lowercase();
        if lower.contains("vbaproject") || lower.contains("externallinks") {
            return Err(Error::invalid("macros and external links are not supported"));
        }
        if f.size() > MAX_EXPANDED || total + f.size() > MAX_EXPANDED {
            return Err(too_large("expanded XLSX"));
        }
        // 声明的大小可能撒谎：读取时再限一次。
        let mut data = Vec::new();
        (&mut f)
            .take(MAX_EXPANDED - total + 1)
            .read_to_end(&mut data)
            .map_err(|_| Error::invalid("invalid archive entry"))?;
        total += data.len() as u64;
        if total > MAX_EXPANDED {
            return Err(too_large("expanded XLSX"));
        }
        if name.ends_with(".rels") {
            let rels = xml(&data, "relationships")?;
            if rels
                .all("Relationship")
                .any(|r| r.attr("TargetMode").eq_ignore_ascii_case("external"))
            {
                return Err(Error::invalid("external relationships are not supported"));
            }
        }
        if out.insert(name, data).is_some() {
            return Err(Error::invalid("duplicate archive entry"));
        }
    }
    let types = out
        .get("[Content_Types].xml")
        .map(|b| String::from_utf8_lossy(b).to_lowercase());
    if types.is_some_and(|t| t.contains("macroenabled")) {
        return Err(Error::invalid("macro-enabled workbook is not supported"));
    }
    Ok(out)
}

/// `B12` → (列 1, 行 12)。
fn position(r: &str) -> Option<(usize, usize)> {
    let letters = r.bytes().take_while(u8::is_ascii_uppercase).count();
    if letters == 0 {
        return None;
    }
    let mut col = 0usize;
    for b in r[..letters].bytes() {
        col = col * 26 + usize::from(b - b'A' + 1);
        if col > 100 {
            return None;
        }
    }
    let row: usize = r[letters..].parse().ok()?;
    (1..=MAX_ROWS).contains(&row).then_some((col - 1, row))
}

fn xlsx(bytes: &[u8]) -> Result<Grid> {
    let files = entries(bytes)?;
    let doc = |name: &str, what: &str| -> Result<Node> {
        xml(
            files
                .get(name)
                .ok_or_else(|| Error::invalid(format!("missing {what}")))?,
            what,
        )
    };
    let workbook = doc("xl/workbook.xml", "workbook")?;
    let sheets: Vec<&Node> = workbook
        .child("sheets")
        .map(|s| s.all("sheet").collect())
        .unwrap_or_default();
    if sheets.is_empty() || sheets.len() > 20 {
        return Err(Error::invalid("invalid workbook or too many sheets"));
    }
    let date1904 = workbook
        .child("workbookPr")
        .is_some_and(|p| matches!(p.attr("date1904"), "1" | "true"));
    let mut targets = HashMap::new();
    for r in doc("xl/_rels/workbook.xml.rels", "workbook relationships")?.all("Relationship") {
        let t = r.attr("Target");
        let target = match t.strip_prefix('/') {
            Some(abs) => abs.to_owned(),
            None => format!("xl/{t}"),
        };
        if !target.starts_with("xl/") || target.split('/').any(|p| p == "..") {
            return Err(Error::invalid("unsafe workbook target"));
        }
        targets.insert(r.attr("Id").to_owned(), target);
    }
    let shared: Vec<String> = match files.get("xl/sharedStrings.xml") {
        None => vec![],
        Some(b) => xml(b, "shared strings")?
            .all("si")
            .map(|si| {
                let mut s = String::new();
                si.deep_text(&mut s);
                s
            })
            .collect(),
    };
    if shared.iter().any(|s| s.len() > 32_768) {
        return Err(Error::invalid("shared string too long"));
    }
    let mut g = Grid {
        date1904,
        ..Grid::default()
    };
    let (mut total_rows, mut total_text) = (0usize, 0usize);
    for sheet in sheets {
        let name = sheet.attr("name").to_owned();
        let target = targets
            .get(sheet.attr("id"))
            .ok_or_else(|| Error::invalid("missing worksheet"))?;
        let ws = doc(target, "worksheet XML")?;
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut last = 0usize;
        for row in ws.child("sheetData").into_iter().flat_map(|d| d.all("row")) {
            let n: usize = row
                .attr("r")
                .parse()
                .map_err(|_| Error::invalid("invalid worksheet row index"))?;
            if n <= last || n > MAX_ROWS {
                return Err(Error::invalid("invalid or oversized worksheet row index"));
            }
            last = n;
            rows.resize(n, Vec::new());
            let mut cells: Vec<String> = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for c in row.all("c") {
                let (col, at) = position(c.attr("r")).ok_or_else(|| Error::invalid("invalid cell coordinate"))?;
                if at != n || !seen.insert(col) {
                    return Err(Error::invalid("invalid or duplicate cell coordinate"));
                }
                let value = c.child("v").map(|v| v.text.clone());
                if c.child("f").is_some() && value.as_deref().unwrap_or("").is_empty() {
                    return Err(Error::invalid(
                        "formula has no cached result; recalculate and export again",
                    ));
                }
                let value = value.unwrap_or_default();
                let text = match c.attr("t") {
                    "s" => value
                        .parse::<usize>()
                        .ok()
                        .and_then(|i| shared.get(i).cloned())
                        .ok_or_else(|| Error::invalid("invalid shared string index"))?,
                    "inlineStr" => {
                        let mut s = String::new();
                        if let Some(is) = c.child("is") {
                            is.deep_text(&mut s);
                        }
                        s
                    }
                    "e" => return Err(Error::invalid("worksheet contains an Excel error cell")),
                    "" | "n" | "str" | "b" | "d" => value,
                    _ => return Err(Error::invalid("unsupported cell type")),
                };
                if cells.len() <= col {
                    cells.resize(col + 1, String::new());
                }
                total_text += text.len();
                if total_text > MAX_FILE {
                    return Err(Error::new("TOO_LARGE", "normalized worksheet text exceeds 10 MiB"));
                }
                cells[col] = text;
            }
            check_row(&cells)?;
            rows[n - 1] = cells;
        }
        total_rows += rows.len();
        if total_rows > 10_020 {
            return Err(Error::invalid("workbook exceeds row budget"));
        }
        if g.sheets.insert(name, rows).is_some() {
            return Err(Error::invalid("duplicate sheet name"));
        }
    }
    Ok(g)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    /// 用给定的条目拼一个 XLSX。
    pub fn workbook(extra: &[(&str, &str)], sheet: &str) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let mut files = vec![
            ("[Content_Types].xml", "<Types/>"),
            (
                "xl/workbook.xml",
                r#"<workbook xmlns:r="r"><sheets><sheet name="Jobs" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                r#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#,
            ),
            (
                "xl/sharedStrings.xml",
                r#"<sst><si><t>Date</t></si><si><r><t>Fish &amp; </t></r><r><t>Chips</t></r></si></sst>"#,
            ),
            ("xl/worksheets/sheet1.xml", sheet),
        ];
        files.extend_from_slice(extra);
        for (name, body) in files {
            z.start_file(name, opts).unwrap();
            z.write_all(body.as_bytes()).unwrap();
        }
        z.finish().unwrap();
        buf.into_inner()
    }

    const SHEET: &str = r#"<worksheet><sheetData>
        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Gross</t></is></c></row>
        <row r="3"><c r="A3"><v>46023</v></c><c r="B3" t="s"><v>1</v></c><c r="C3"><f>1+1</f><v>2</v></c></row>
    </sheetData></worksheet>"#;

    #[test]
    fn reads_cells_shared_strings_and_gaps() {
        let g = parse(&workbook(&[], SHEET), "jobs.XLSX").unwrap();
        let rows = &g.sheets["Jobs"];
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], ["Date", "", "Gross"]);
        assert!(rows[1].is_empty());
        assert_eq!(rows[2], ["46023", "Fish & Chips", "2"]);
    }

    #[test]
    fn rejects_dangerous_workbooks() {
        let formula = SHEET.replace("<v>2</v>", "");
        assert!(parse(&workbook(&[], &formula), "a.xlsx").is_err());
        assert!(parse(&workbook(&[("xl/vbaProject.bin", "x")], SHEET), "a.xlsx").is_err());
        let external =
            r#"<Relationships><Relationship Id="x" TargetMode="External" Target="http://x"/></Relationships>"#;
        assert!(
            parse(
                &workbook(&[("xl/worksheets/_rels/sheet1.xml.rels", external)], SHEET),
                "a.xlsx"
            )
            .is_err()
        );
        let error_cell = SHEET.replace(r#"<c r="A3">"#, r#"<c r="A3" t="e">"#);
        assert!(parse(&workbook(&[], &error_cell), "a.xlsx").is_err());
    }

    #[test]
    fn csv_strips_bom_and_rejects_binary() {
        let g = parse("\u{feff}a,b\n1,\"x,y\"\n".as_bytes(), "a.csv").unwrap();
        assert_eq!(g.sheets["CSV"][1], ["1", "x,y"]);
        assert!(parse(b"\xff\xfe", "a.csv").is_err());
        assert!(parse(b"a", "a.txt").is_err());
    }
}
