//! 发票 PDF：A4，PDF 自带的 Helvetica（不嵌入字体），逐点复刻所有者一直在用的发票版式。
//!
//! 不用任何 PDF 库：一张发票只有文字和细线，手写的 PDF 不到 4 KB，字节完全由快照决定
//! （创建时间取开票日，文件 ID 取内容哈希），同一张发票任何时候重新生成都一模一样。
//! 文字是 WinAnsi 编码；画不出来的字符在开出前就被 [`crate::invoice::Issue::freeze`] 拒绝了。

use sha2::{Digest, Sha256};

use crate::grouped_money;
use crate::invoice::{Doc, Kind};

const PAGE_W: f64 = 595.2756;
const PAGE_H: f64 = 841.8898;
const LEFT: f64 = 68.0;
const RIGHT: f64 = PAGE_W - 68.0;
/// 正文最低的基线；再往下是页脚。
const BOTTOM: f64 = 120.0;

const INK: &str = ".086275 .094118 .109804";
const MUTED: &str = ".290196 .317647 .356863";
const RULE: &str = ".831373 .847059 .866667";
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
        self.ops
            .extend(format!("{RULE} RG\n{weight} w\nn {LEFT} {y} m {RIGHT} {y} l S\n").as_bytes());
    }
}

/// 渲染一张发票。`void` 时在编号下方印上 VOID。
pub fn render(doc: &Doc, void: bool) -> Vec<u8> {
    let mut pages: Vec<Page> = vec![Page::default()];
    let p = pages.last_mut().expect("one page");

    // 抬头：左边 INVOICE，右边编号
    p.text(LEFT, 743.0, "INVOICE", Font::Bold, 38.0, INK);
    p.right(765.0, "INVOICE NUMBER", Font::Bold, 9.0, MUTED);
    p.right(744.0, &doc.number, Font::Bold, 15.0, INK);
    if void {
        p.right(724.0, "VOID", Font::Bold, 15.0, VOID_RED);
    }
    p.rule(718.0, 0.65);

    // 三列日期
    for (x, label, value) in [
        (LEFT, "ISSUE DATE", doc.issue_date.long()),
        (220.0, "DUE DATE", doc.due_date.long()),
        (365.0, "SERVICE PERIOD", doc.period_from.span(doc.period_to)),
    ] {
        p.text(x, 681.0, label, Font::Bold, 9.0, MUTED);
        p.text(x, 660.0, &value, Font::Regular, 12.0, INK);
    }

    // FROM / BILL TO：两栏各自往下排，表头放在较低的那一栏下方
    let mut lowest: f64 = 580.0;
    for (x, label, party) in [(LEFT, "FROM", &doc.from), (320.0, "BILL TO", &doc.bill_to)] {
        p.text(x, 604.0, label, Font::Bold, 9.0, MUTED);
        let mut y = 580.0;
        for line in wrap(&party.name, Font::Bold, 12.0, 200.0) {
            p.text(x, y, &line, Font::Bold, 12.0, INK);
            lowest = lowest.min(y);
            y -= 15.0;
        }
        y -= 1.0; // 名字之后第一行地址比名字低 16 点
        for line in party.address.lines().filter(|l| !l.trim().is_empty()) {
            for part in wrap(line.trim(), Font::Regular, 11.0, 200.0) {
                p.text(x, y, &part, Font::Regular, 11.0, INK);
                lowest = lowest.min(y);
                y -= 16.0;
            }
        }
    }

    // 明细表头
    let table_head = |p: &mut Page, y: f64| {
        p.text(LEFT, y, "DESCRIPTION", Font::Bold, 9.0, MUTED);
        p.right(y, "AMOUNT", Font::Bold, 9.0, MUTED);
        p.rule(y - 14.0, 0.65);
    };
    let mut head = (lowest - 51.0).min(465.0);
    table_head(p, head);
    let mut y = head - 39.0;

    // 分组：一行服务 + 紧跟着的同一工作线的报销是一组；其它行各成一组
    let mut groups: Vec<Vec<&crate::invoice::Line>> = Vec::new();
    for l in &doc.lines {
        let joins = l.kind == Kind::Expense
            && groups
                .last()
                .and_then(|g| g.last())
                .is_some_and(|prev| prev.kind == Kind::Service && prev.stream == l.stream);
        if joins {
            groups.last_mut().expect("checked").push(l);
        } else {
            groups.push(vec![l]);
        }
    }
    let amount_width = 110.0;
    for (gi, group) in groups.iter().enumerate() {
        // 这一组需要的高度；放不下就换页，在新页上重复表头
        let rows: Vec<(Vec<String>, &crate::invoice::Line, f64)> = group
            .iter()
            .map(|l| {
                let size = if l.kind == Kind::Expense { 10.5 } else { 11.0 };
                (
                    wrap(&l.label, Font::Regular, size, RIGHT - LEFT - amount_width),
                    *l,
                    size,
                )
            })
            .collect();
        let need: f64 =
            rows.iter().map(|(t, _, _)| (t.len() as f64 - 1.0) * 13.2).sum::<f64>() + 32.0 * (rows.len() as f64 - 1.0);
        // 组与组之间一条细线；换页时不画（页底不留孤零零的线）
        let gap = if gi == 0 { 0.0 } else { 40.0 };
        if y - gap - need < BOTTOM {
            pages.push(Page::default());
            head = 765.0;
            table_head(pages.last_mut().expect("new page"), head);
            y = head - 39.0;
        } else if gi > 0 {
            pages.last_mut().expect("page").rule(y - 20.0, 0.45);
            y -= 40.0;
        }
        let p = pages.last_mut().expect("page");
        for (ri, (text, line, size)) in rows.iter().enumerate() {
            if ri > 0 {
                y -= 32.0;
            }
            let color = if line.kind == Kind::Expense { MUTED } else { INK };
            p.right(
                y,
                &format!("{} {}", doc.currency, grouped_money(line.amount)),
                Font::Regular,
                *size,
                color,
            );
            for (i, t) in text.iter().enumerate() {
                p.text(LEFT, y - i as f64 * 13.2, t, Font::Regular, *size, color);
            }
            y -= (text.len() as f64 - 1.0) * 13.2;
        }
    }

    // 合计与条款：需要约 150 点
    if y - 25.0 - 150.0 < BOTTOM - 60.0 {
        pages.push(Page::default());
        y = 790.0;
    }
    let p = pages.last_mut().expect("page");
    let rule_y = y - 25.0;
    p.rule(rule_y, 0.65);
    p.right(rule_y - 24.0, "INVOICE TOTAL", Font::Bold, 9.0, MUTED);
    let total = format!("{} {}", doc.currency, grouped_money(doc.total));
    p.right(rule_y - 59.0, &total, Font::Bold, 28.0, INK);
    let terms_y = (rule_y - 128.0).min(169.0);
    p.text(LEFT, terms_y, "TERMS & CONDITIONS", Font::Bold, 9.0, MUTED);
    p.text(LEFT, terms_y - 23.0, &doc.terms, Font::Regular, 11.0, INK);

    // 页脚：每页都有
    let count = pages.len();
    for (i, p) in pages.iter_mut().enumerate() {
        p.rule(86.0, 0.65);
        p.text(LEFT, 66.0, &doc.from.name, Font::Regular, 9.0, MUTED);
        let tag = if count > 1 {
            format!("Invoice {} · {}/{}", doc.number, i + 1, count)
        } else {
            format!("Invoice {}", doc.number)
        };
        p.right(66.0, &tag, Font::Regular, 9.0, MUTED);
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
    use crate::invoice::{Line, Party};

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
        assert!(text.contains("/Count 1 "));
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
        // reportlab 在原发票里把 “AMOUNT”（Helvetica-Bold 9）右对齐到 487.7836
        assert!((RIGHT - width("AMOUNT", Font::Bold, 9.0) - 487.7836).abs() < 0.01);
        assert!((RIGHT - width("NZD 1,310.00", Font::Regular, 11.0) - 458.8006).abs() < 0.01);
        let lines = wrap("a b c d e f g h i j k l m n o p", Font::Regular, 11.0, 30.0);
        assert!(lines.len() > 1 && lines.iter().all(|l| width(l, Font::Regular, 11.0) <= 30.0));
        assert_eq!(win_ansi('é'), Some(0xE9));
        assert_eq!(win_ansi('–'), Some(0x96));
        assert_eq!(win_ansi('门'), None);
    }
}
