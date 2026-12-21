//! 发票 PDF：A4，PDF 自带的 Helvetica（不嵌入字体），逐点复刻所有者给的样张（青绿细节的版式）。
//!
//! 不用任何 PDF 库：一张发票只有文字和细线，手写的 PDF 不到 4 KB，字节完全由快照决定
//! （创建时间取开票日，文件 ID 取内容哈希），同一张发票任何时候重新生成都一模一样。
//! 文字是 WinAnsi 编码；画不出来的字符在开出前就被 [`crate::invoice::Issue::freeze`] 拒绝了。

use sha2::{Digest, Sha256};

use crate::grouped_money;
use crate::invoice::Doc;

const PAGE_W: f64 = 595.2756;
const PAGE_H: f64 = 841.8898;
const LEFT: f64 = 68.0;
const RIGHT: f64 = PAGE_W - 68.0;
/// 正文最低处；再往下是页脚（细线 45，文字 27）。
const BOTTOM: f64 = 70.0;
/// 第二栏（BILL TO）的左边。
const COL2: f64 = 338.0;

const INK: &str = ".094118 .133333 .172549";
const MUTED: &str = ".4 .443137 .490196";
/// 青绿色：抬头下的粗线、FROM / BILL TO / 条款的小标题、合计下的线。
const ACCENT: &str = ".101961 .466667 .45098";
const RULE: &str = ".835294 .858824 .878431";
const VOID_RED: &str = ".701961 .101961 .101961";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Font {
    Regular,
    Bold,
}

const HELVETICA: [u16; 224] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833,
    722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556,
    556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
    260, 334, 584, 350, 556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350, 222,
    222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667, 278, 333, 556, 556, 556, 556, 260, 556,
    333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834,
    611, 667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778,
    778, 584, 778, 722, 722, 722, 722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278,
    278, 278, 278, 556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
];
const HELVETICA_BOLD: [u16; 224] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833,
    722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611,
    556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389,
    280, 389, 584, 350, 556, 350, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350, 278,
    278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 350, 500, 667, 278, 333, 556, 556, 556, 556, 280, 556,
    333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834,
    611, 722, 722, 722, 722, 722, 722, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778,
    778, 584, 778, 722, 722, 722, 722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278,
    278, 278, 278, 611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556,
];

/// Unicode → WinAnsi（CP1252）字节；不在表里的字符返回 None。
pub fn win_ansi(c: char) -> Option<u8> {
    let n = c as u32;
    if (32..=126).contains(&n) || (160..=255).contains(&n) {
        return Some(n as u8);
    }
    Some(match c {
        '€' => 0x80,
        '‚' => 0x82,
        'ƒ' => 0x83,
        '„' => 0x84,
        '…' => 0x85,
        '†' => 0x86,
        '‡' => 0x87,
        'ˆ' => 0x88,
        '‰' => 0x89,
        'Š' => 0x8A,
        '‹' => 0x8B,
        'Œ' => 0x8C,
        'Ž' => 0x8E,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        '˜' => 0x98,
        '™' => 0x99,
        'š' => 0x9A,
        '›' => 0x9B,
        'œ' => 0x9C,
        'ž' => 0x9E,
        'Ÿ' => 0x9F,
        '\t' => b' ',
        _ => return None,
    })
}

fn encode(s: &str) -> Vec<u8> {
    s.chars().map(|c| win_ansi(c).unwrap_or(b'?')).collect()
}

/// 一段文字在给定字号下的宽度（点）。
fn width(s: &str, font: Font, size: f64) -> f64 {
    let table = if font == Font::Bold {
        &HELVETICA_BOLD
    } else {
        &HELVETICA
    };
    let units: u32 = encode(s)
        .iter()
        .map(|b| u32::from(table[(*b).max(32) as usize - 32]))
        .sum();
    f64::from(units) * size / 1000.0
}

/// 按词折行，使每行不超过 `max` 点；单个超长的词按字符切开。
fn wrap(s: &str, font: Font, size: f64, max: f64) -> Vec<String> {
    let mut out = Vec::new();
    for para in s.split('\n') {
        let mut line = String::new();
        for word in para.split(' ') {
            let candidate = if line.is_empty() {
                word.to_owned()
            } else {
                format!("{line} {word}")
            };
            if width(&candidate, font, size) <= max {
                line = candidate;
                continue;
            }
            if !line.is_empty() {
                out.push(std::mem::take(&mut line));
            }
            for c in word.chars() {
                if width(&format!("{line}{c}"), font, size) > max && !line.is_empty() {
                    out.push(std::mem::take(&mut line));
                }
                line.push(c);
            }
        }
        out.push(line);
    }
    out
}

/// 一页的绘制指令。
#[derive(Default)]
struct Page {
    ops: Vec<u8>,
}

impl Page {
    fn text(&mut self, x: f64, y: f64, s: &str, font: Font, size: f64, color: &str) {
        let f = if font == Font::Bold { "F2" } else { "F1" };
        let mut escaped = Vec::new();
        for b in encode(s) {
            if matches!(b, b'(' | b')' | b'\\') {
                escaped.push(b'\\');
            }
            escaped.push(b);
        }
        self.ops
            .extend(format!("{color} rg\nBT /{f} {size} Tf 1 0 0 1 {x:.4} {y:.4} Tm (").as_bytes());
        self.ops.extend(escaped);
        self.ops.extend(b") Tj ET\n");
    }

    fn right(&mut self, y: f64, s: &str, font: Font, size: f64, color: &str) {
        self.text(RIGHT - width(s, font, size), y, s, font, size, color);
    }

    fn rule(&mut self, y: f64, weight: f64) {
        self.line(LEFT, RIGHT, y, weight, RULE);
    }

    fn line(&mut self, from: f64, to: f64, y: f64, weight: f64, color: &str) {
        self.ops
            .extend(format!("{color} RG\n{weight} w\nn {from} {y} m {to} {y} l S\n").as_bytes());
    }
}

/// 名字太长时逐级缩小字号（最小 9.5），还放不下才折行。
fn fit(s: &str, size: f64, max: f64) -> (f64, Vec<String>) {
    let mut size = size;
    while size > 9.5 && width(s, Font::Bold, size) > max {
        size -= 0.5;
    }
    (size, wrap(s, Font::Bold, size, max))
}

/// 渲染一张发票。`void` 时在编号下方印上 VOID。
///
/// 版式照所有者给的样张（reportlab 生成）逐点复刻：抬头 INVOICE + 编号、青绿粗线；三列日期；FROM / BILL TO；
/// 明细每行上下细线、金额加粗右对齐；大号合计下一段青绿线；条款；页脚。
pub fn render(doc: &Doc, void: bool) -> Vec<u8> {
    let mut pages: Vec<Page> = vec![Page::default()];
    let p = pages.last_mut().expect("one page");

    // 抬头：左边 INVOICE，右边编号
    p.text(LEFT, 750.0, "INVOICE", Font::Bold, 30.0, INK);
    p.right(772.0, "INVOICE NUMBER", Font::Bold, 7.5, MUTED);
    p.right(750.0, &doc.number, Font::Bold, 11.5, INK);
    if void {
        p.right(733.0, "VOID", Font::Bold, 11.5, VOID_RED);
    }
    p.line(LEFT, RIGHT, 718.0, 1.4, ACCENT);

    // 三列日期
    for (x, label, value) in [
        (LEFT, "ISSUE DATE", doc.issue_date.long()),
        (226.0, "DUE DATE", doc.due_date.long()),
        (384.0, "SERVICE PERIOD", doc.period_from.span(doc.period_to)),
    ] {
        p.text(x, 681.0, label, Font::Bold, 7.2, MUTED);
        p.text(x, 659.0, &value, Font::Regular, 10.5, INK);
    }

    // FROM / BILL TO：两栏各自往下排，明细表放在较低的那一栏下方
    let mut lowest: f64 = 568.0;
    for (x, label, party, max) in [
        (LEFT, "FROM", &doc.from, COL2 - LEFT - 20.0),
        (COL2, "BILL TO", &doc.bill_to, RIGHT - COL2),
    ] {
        p.text(x, 592.0, label, Font::Bold, 7.5, ACCENT);
        let mut y = 568.0;
        let (size, names) = fit(&party.name, 11.5, max);
        for (i, line) in names.iter().enumerate() {
            if i > 0 {
                y -= size + 3.0;
            }
            p.text(x, y, line, Font::Bold, size, INK);
        }
        lowest = lowest.min(y);
        y -= 22.0; // 名字到第一行地址
        for line in party.address.lines().filter(|l| !l.trim().is_empty()) {
            for part in wrap(line.trim(), Font::Regular, 9.5, max) {
                p.text(x, y, &part, Font::Regular, 9.5, MUTED);
                lowest = lowest.min(y);
                y -= 18.0;
            }
        }
    }

    // 明细：表头上下各一条细线；每行文字在上一条线下 29 点，下一条线在最后一行文字下 23 点
    let table_head = |p: &mut Page, top: f64| -> f64 {
        p.rule(top, 0.7);
        p.text(LEFT, top - 22.0, "DESCRIPTION", Font::Bold, 7.5, MUTED);
        p.right(top - 22.0, "AMOUNT", Font::Bold, 7.5, MUTED);
        p.rule(top - 38.0, 0.7);
        top - 38.0
    };
    let mut rule = table_head(p, (lowest - 53.0).min(439.0));
    const SIZE: f64 = 10.2;
    const LEADING: f64 = 13.0;
    let amount_width = 120.0;
    for line in &doc.lines {
        let text = wrap(&line.label, Font::Regular, SIZE, RIGHT - LEFT - amount_width);
        let height = 29.0 + (text.len() as f64 - 1.0) * LEADING + 23.0;
        if rule - height < BOTTOM {
            pages.push(Page::default());
            rule = table_head(pages.last_mut().expect("new page"), 790.0);
        }
        let p = pages.last_mut().expect("page");
        let y = rule - 29.0;
        let amount = format!("{} {}", doc.currency, grouped_money(line.amount));
        p.right(y, &amount, Font::Bold, SIZE, INK);
        for (i, t) in text.iter().enumerate() {
            p.text(LEFT, y - i as f64 * LEADING, t, Font::Regular, SIZE, INK);
        }
        rule -= height;
        p.rule(rule, 0.7);
    }

    // 合计与条款：样张里条款在合计下面（最后一条线往下约 180 点）；放不下时条款挪到合计左边，同一高度起排，
    // 只需约 100 点；再放不下才换页。
    let below = rule - 180.0 >= BOTTOM - 10.0;
    if !below && rule - 100.0 < BOTTOM {
        pages.push(Page::default());
        rule = 790.0;
    }
    let below = below || rule > 700.0;
    let p = pages.last_mut().expect("page");
    p.right(rule - 38.0, "INVOICE TOTAL", Font::Bold, 8.0, MUTED);
    let total = format!("{} {}", doc.currency, grouped_money(doc.total));
    p.right(rule - 75.0, &total, Font::Bold, 21.0, INK);
    p.line(RIGHT - 182.0, RIGHT, rule - 92.0, 1.2, ACCENT);
    let terms = if below { rule - 145.0 } else { rule - 38.0 };
    p.text(LEFT, terms, "TERMS & CONDITIONS", Font::Bold, 7.5, ACCENT);
    p.line(LEFT, 273.0, terms - 13.0, 0.7, RULE);
    for (i, t) in wrap(&doc.terms, Font::Regular, 9.5, 273.0 - LEFT).iter().enumerate() {
        p.text(LEFT, terms - 34.0 - i as f64 * 13.0, t, Font::Regular, 9.5, INK);
    }

    // 页脚：每页都有
    let count = pages.len();
    for (i, p) in pages.iter_mut().enumerate() {
        p.rule(45.0, 0.7);
        p.text(LEFT, 27.0, &doc.from.name, Font::Regular, 8.5, MUTED);
        let tag = if count > 1 {
            format!("Invoice {} · {}/{}", doc.number, i + 1, count)
        } else {
            format!("Invoice {}", doc.number)
        };
        p.right(27.0, &tag, Font::Regular, 8.5, MUTED);
    }
    assemble(doc, &pages)
}

/// 把各页拼成 PDF 文件：目录、页树、两个字体、各页与内容流、信息字典、交叉引用表。
fn assemble(doc: &Doc, pages: &[Page]) -> Vec<u8> {
    let n = pages.len();
    // 对象号：1 目录，2 页树，3 Helvetica，4 Helvetica-Bold，5 信息；之后每页两个（页、内容）
    let page_id = |i: usize| 6 + 2 * i;
    let mut objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!(
            "<< /Type /Pages /Count {n} /Kids [{}] >>",
            (0..n)
                .map(|i| format!("{} 0 R", page_id(i)))
                .collect::<Vec<_>>()
                .join(" ")
        )
        .into_bytes(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_vec(),
    ];
    let (y, m, d) = doc.issue_date.ymd();
    let mut info = b"<< /Title (Invoice ".to_vec();
    info.extend(encode(&doc.number));
    info.extend(b") /Author (");
    for b in encode(&doc.from.name) {
        if matches!(b, b'(' | b')' | b'\\') {
            info.push(b'\\');
        }
        info.push(b);
    }
    info.extend(format!(") /Producer (JUS Hephaestus) /CreationDate (D:{y:04}{m:02}{d:02}000000Z) >>").as_bytes());
    objects.push(info);
    for (i, p) in pages.iter().enumerate() {
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                page_id(i) + 1
            )
            .into_bytes(),
        );
        let mut stream = format!("<< /Length {} >>\nstream\n", p.ops.len()).into_bytes();
        stream.extend(&p.ops);
        stream.extend(b"\nendstream");
        objects.push(stream);
    }

    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend(body);
        out.extend(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for o in offsets {
        out.extend(format!("{o:010} 00000 n \n").as_bytes());
    }
    let id: String = Sha256::digest(&out)
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect();
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R /ID [<{id}> <{id}>] >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Day;
    use crate::invoice::{Kind, Line, Party};

    pub(crate) fn doc(lines: usize) -> Doc {
        let mut ls = Vec::new();
        for i in 0..lines {
            ls.push(Line {
                kind: if i % 2 == 0 { Kind::Service } else { Kind::Expense },
                stream: Some(i as i64 / 2 + 1),
                label: if i % 2 == 0 {
                    format!("Services, group {i} (parking & fuel)")
                } else {
                    "Reimbursable expenses".into()
                },
                amount: 131_000 + i as i64,
            });
        }
        Doc {
            number: "20261202001".into(),
            issue_date: Day::parse("2026-12-02").unwrap(),
            due_date: Day::parse("2026-12-17").unwrap(),
            period_from: Day::parse("2026-11-01").unwrap(),
            period_to: Day::parse("2026-11-30").unwrap(),
            from: Party {
                name: "Sam Example".into(),
                address: "1 Example Rd\nSuburb\nAuckland 1010\nNew Zealand".into(),
            },
            bill_to: Party {
                name: "Example (NZ) Limited".into(),
                address: "New Zealand".into(),
            },
            total: ls.iter().map(|l| l.amount).sum(),
            lines: ls,
            terms: "Payment is due within 15 days.".into(),
            currency: "NZD".into(),
        }
    }

    #[test]
    fn renders_a_small_reproducible_pdf() {
        let a = render(&doc(4), false);
        assert!(a.starts_with(b"%PDF-1.4"));
        assert!(a.ends_with(b"%%EOF\n"));
        assert_eq!(a, render(&doc(4), false), "同一快照字节相同");
        assert!(a.len() < 8_000, "{}", a.len());
        let text = String::from_utf8_lossy(&a);
        assert!(text.contains("(Example \\(NZ\\) Limited) Tj"));
        assert!(text.contains("(NZD 5,240.06) Tj"));
        assert!(text.contains("(1 Nov - 30 Nov 2026) Tj"));
        assert!(text.contains("/Count 1 "), "四行仍是一页");
        assert!(String::from_utf8_lossy(&render(&doc(2), false)).contains("/Count 1 "));
        assert!(!text.contains("VOID"));
        assert!(String::from_utf8_lossy(&render(&doc(4), true)).contains("(VOID) Tj"));
    }

    #[test]
    fn long_invoices_continue_on_new_pages() {
        let pdf = render(&doc(30), false);
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("/Count 2 ") || text.contains("/Count 3 "), "多页");
        let tag = b"(Invoice 20261202001 \xb7 1/";
        assert!(
            pdf.windows(tag.len()).any(|w| w == tag),
            "页脚带页码，· 按 WinAnsi 编码"
        );
    }

    #[test]
    fn widths_and_wrapping_match_helvetica() {
        // 样张（reportlab）里 “AMOUNT”（Helvetica-Bold 7.5）右对齐到 494.3656，金额（Bold 10.2）到 463.7806
        assert!((RIGHT - width("AMOUNT", Font::Bold, 7.5) - 494.3656).abs() < 0.01);
        assert!((RIGHT - width("NZD 1,767.00", Font::Bold, 10.2) - 463.7806).abs() < 0.01);
        let lines = wrap("a b c d e f g h i j k l m n o p", Font::Regular, 11.0, 30.0);
        assert!(lines.len() > 1 && lines.iter().all(|l| width(l, Font::Regular, 11.0) <= 30.0));
        // 长的付款方名字缩到放得下：样张里 34 个字符的公司名是 11 点
        let long = "Advanced Example Software Services Ltd";
        let (size, lines) = fit(long, 11.5, RIGHT - COL2);
        assert!(size < 11.5 && lines.len() == 1 && width(long, Font::Bold, size) <= RIGHT - COL2);
        assert_eq!(fit("Sam Example", 11.5, COL2 - LEFT - 20.0).0, 11.5);
        assert_eq!(win_ansi('é'), Some(0xE9));
        assert_eq!(win_ansi('–'), Some(0x96));
        assert_eq!(win_ansi('门'), None);
    }
}
