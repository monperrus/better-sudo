//! Lays the request out as styled text cells. The font has only ASCII here, so everything else is escaped.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Normal,
    Dim,
    Title,
    Phrase,
    Warn,
    /// A character that is not what it looks like: escapes, and the quotes around an argument.
    Escape,
    Good,
}

pub type Cell = (u8, Style);
pub type Row = Vec<Cell>;

pub fn text(s: &str, style: Style) -> Row {
    let mut row = vec![];
    for c in escape(s.as_bytes()) {
        row.push((c.0, if c.1 == Style::Escape { Style::Escape } else { style }));
    }
    row
}

/// Printable ASCII as is; every other character as a highlighted escape, so no byte can hide, move or restyle text.
pub fn escape(bytes: &[u8]) -> Row {
    let mut row = vec![];
    let mark = |s: String, row: &mut Row| row.extend(s.bytes().map(|b| (b, Style::Escape)));
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                ' '..='~' => row.push((c as u8, Style::Normal)),
                '\n' => mark("\\n".into(), &mut row),
                '\t' => mark("\\t".into(), &mut row),
                _ => mark(format!("\\u{{{:x}}}", c as u32), &mut row),
            }
        }
        for b in chunk.invalid() {
            mark(format!("\\x{b:02x}"), &mut row);
        }
    }
    row
}

/// Wraps `body` after `prefix`; following rows are indented and marked, so a wrap cannot pass for a new line.
pub fn wrap(prefix: &str, body: &[Cell], cols: usize) -> Vec<Row> {
    let width = cols.saturating_sub(prefix.len()).max(1);
    let mut rows = vec![];
    for (i, part) in body.chunks(width).enumerate() {
        let lead = if i == 0 { prefix.to_string() } else { format!("{:>w$}", "> ", w = prefix.len()) };
        let mut row: Row = lead.bytes().map(|b| (b, Style::Dim)).collect();
        row.extend_from_slice(part);
        rows.push(row);
    }
    if rows.is_empty() {
        rows.push(prefix.bytes().map(|b| (b, Style::Dim)).collect());
    }
    rows
}

#[derive(Debug, Clone, Default)]
pub struct Content {
    pub phrase: Option<String>,
    pub argv: Vec<Vec<u8>>,
    pub user: String,
    pub cwd: Vec<u8>,
    pub program: String,
    pub caller: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Review {
    Pending,
    None,
    Done { risk: String, effect: String, warnings: Vec<String> },
}

pub const HEADER_ROWS: usize = 3;
pub const REVIEW_ROWS: usize = 6;
pub const FOOTER_ROWS: usize = 1;

pub fn body(c: &Content, cols: usize) -> Vec<Row> {
    let mut rows = vec![];
    rows.extend(wrap("as user    ", &text(&c.user, if c.user == "root" { Style::Normal } else { Style::Good }), cols));
    rows.extend(wrap("directory  ", &escape(&c.cwd), cols));
    rows.extend(wrap("program    ", &text(&c.program, Style::Normal), cols));
    rows.extend(wrap("asked by   ", &text(&format!("{} (claimed)", c.caller), Style::Dim), cols));
    rows.push(vec![]);
    for (i, arg) in c.argv.iter().enumerate() {
        let mut quoted: Row = vec![(b'"', Style::Escape)];
        quoted.extend(escape(arg));
        quoted.push((b'"', Style::Escape));
        rows.extend(wrap(&format!("{:>9}  ", format!("[{i}]")), &quoted, cols));
    }
    rows.push(vec![]);
    for w in &c.warnings {
        rows.extend(wrap("  WARNING  ", &text(w, Style::Warn), cols));
    }
    rows
}

pub fn pages(c: &Content, cols: usize, rows: usize) -> usize {
    let room = rows.saturating_sub(HEADER_ROWS + REVIEW_ROWS + FOOTER_ROWS).max(1);
    body(c, cols).len().div_ceil(room).max(1)
}

/// The whole screen: always exactly `rows` rows of at most `cols` cells.
pub fn screen(c: &Content, review: &Review, footer: &str, page: usize, cols: usize, rows: usize) -> Vec<Row> {
    let room = rows.saturating_sub(HEADER_ROWS + REVIEW_ROWS + FOOTER_ROWS).max(1);
    let total = pages(c, cols, rows);
    let mut out: Vec<Row> = vec![];
    let count = if total > 1 { format!("   page {}/{total}", page + 1) } else { String::new() };
    out.push(text(&format!("SUDO REQUEST{count}"), Style::Title));
    out.push(match &c.phrase {
        Some(p) => text(&format!("your phrase: {p}"), Style::Phrase),
        None => text("NO PHRASE SET: this screen cannot be told from a fake", Style::Warn),
    });
    out.push(vec![]);
    out.extend(body(c, cols).into_iter().skip(page * room).take(room));
    out.resize(HEADER_ROWS + room, vec![]);
    let mut box_rows = vec![text("--- LLM advice: can be wrong ---", Style::Dim)];
    match review {
        Review::Pending => box_rows.push(text("waiting for the review; you need not wait", Style::Dim)),
        Review::None => box_rows.push(text("no review", Style::Dim)),
        Review::Done { risk, effect, warnings } => {
            let style = if risk == "low" { Style::Normal } else { Style::Warn };
            box_rows.extend(wrap(&format!("{:<8}", format!("{risk}:")), &text(effect, style), cols));
            for w in warnings {
                box_rows.extend(wrap("      - ", &text(w, Style::Normal), cols));
            }
        }
    }
    box_rows.resize(REVIEW_ROWS, vec![]);
    out.extend(box_rows);
    out.push(text(footer, Style::Title));
    out.truncate(rows);
    for row in &mut out {
        row.truncate(cols);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(row: &Row) -> String {
        row.iter().map(|c| c.0 as char).collect()
    }
    fn content(argv: Vec<Vec<u8>>) -> Content {
        Content { phrase: Some("p".into()), argv, user: "root".into(), cwd: b"/".to_vec(), ..Default::default() }
    }

    #[test]
    fn escapes_everything_but_printable_ascii() {
        let row = escape("a\n\u{202e}\u{e9}\x1b[2J".as_bytes());
        assert_eq!(plain(&row), "a\\n\\u{202e}\\u{e9}\\u{1b}[2J");
        assert_eq!(plain(&escape(b"\xff\xfe")), "\\xff\\xfe");
        assert!(row.iter().all(|c| (0x20..0x7f).contains(&c.0)));
        // a typed backslash-n and a real newline differ by style
        assert_ne!(escape(b"\\n"), escape(b"\n"));
    }

    #[test]
    fn empty_and_space_arguments_are_visible() {
        let rows: Vec<String> = body(&content(vec![b"".to_vec(), b" ".to_vec()]), 80).iter().map(plain).collect();
        assert!(rows.contains(&"      [0]  \"\"".to_string()));
        assert!(rows.contains(&"      [1]  \" \"".to_string()));
    }

    #[test]
    fn every_byte_of_a_long_argv_is_on_some_page() {
        let arg: Vec<u8> = (0..100_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let c = content(vec![b"sudo".to_vec(), arg.clone()]);
        let (cols, rows) = (80, 25);
        let mut seen = String::new();
        for page in 0..pages(&c, cols, rows) {
            let s = screen(&c, &Review::Pending, "f", page, cols, rows);
            assert_eq!(s.len(), rows);
            assert!(s.iter().all(|r| r.len() <= cols));
            for row in &s[HEADER_ROWS..rows - REVIEW_ROWS - FOOTER_ROWS] {
                seen.extend(row.iter().skip(11).filter(|c| c.1 == Style::Normal).map(|c| c.0 as char));
            }
        }
        assert!(seen.contains(std::str::from_utf8(&arg).unwrap()));
    }

    #[test]
    fn an_argument_cannot_start_a_row_of_its_own() {
        let c = content(vec![format!("x{}\n  WARNING  none", " ".repeat(68)).into_bytes()]);
        for row in body(&c, 80).iter().map(plain) {
            assert!(!row.starts_with("  WARNING"), "{row}");
        }
    }

    #[test]
    fn a_long_review_stays_in_its_box() {
        let r = Review::Done { risk: "low".into(), effect: "x".repeat(5000), warnings: vec!["y".repeat(5000)] };
        let s = screen(&content(vec![]), &r, "footer", 0, 80, 25);
        assert_eq!((s.len(), plain(&s[24]).as_str()), (25, "footer"));
        assert_eq!(plain(&s[HEADER_ROWS + 25 - 10]), "--- LLM advice: can be wrong ---");
    }
}
