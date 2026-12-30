//! An approval asked over a socket by another daemon (pigeond, unambientd), shown on the same trusted screen as a sudo
//! command. Pure: the request is parsed and laid out here; the socket, the peer check, the display and the touch are in
//! `main`. The asker's identity is the socket peer's uid, never a field of the payload, so a client cannot claim to be
//! another. The payload's `kind`, `title` and `text` are data: escaped and paged exactly as a sudo argument is, so no
//! byte can hide, move or restyle what is approved.
use crate::view::{self, Row, Style};

/// The most of the payload we read: a request past this is refused, not truncated, so nothing is approved half-shown.
pub const MAX_PAYLOAD: usize = 256 * 1024;
/// How much of the body one screen may hold is set by the panel; this only bounds the single-line fields.
const LINE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// A short word for the sort of thing, shown as a heading: "message", "mailbox", "trust"…
    pub kind: String,
    /// One line summarising it.
    pub title: String,
    /// The whole text to read before approving.
    pub text: String,
}

/// Parses one request frame. `Err` with a reason that is safe to log; the daemon turns it into a refusal.
pub fn parse(payload: &[u8]) -> Result<Approval, String> {
    if payload.len() > MAX_PAYLOAD {
        return Err(format!("payload is {} bytes, over the {MAX_PAYLOAD} limit", payload.len()));
    }
    let v: serde_json::Value = serde_json::from_slice(payload).map_err(|e| format!("not JSON: {e}"))?;
    let field = |name: &str, max: usize, required: bool| -> Result<String, String> {
        match &v[name] {
            serde_json::Value::Null if !required => Ok(String::new()),
            serde_json::Value::String(s) if s.len() <= max => Ok(s.clone()),
            serde_json::Value::String(s) => Err(format!("{name} is {} bytes, over {max}", s.len())),
            _ => Err(format!("{name} must be a string")),
        }
    };
    let text = field("text", MAX_PAYLOAD, true)?;
    if text.is_empty() {
        return Err("text is empty: nothing to approve".into());
    }
    Ok(Approval { kind: field("kind", LINE, false)?, title: field("title", LINE, false)?, text })
}

/// What the log and the YubiKey keep for this approval, as a sudo request keeps its argv: every piece reads back exactly.
pub fn argv(a: &Approval) -> Vec<Vec<u8>> {
    vec![a.kind.clone().into_bytes(), a.title.clone().into_bytes(), a.text.clone().into_bytes()]
}

/// The lines of the request, before paging. `asker`: the peer's name, from its uid (not the payload).
pub fn body(asker: &str, a: &Approval, cols: usize) -> Vec<Row> {
    let mut rows = vec![];
    rows.extend(view::wrap("asked by   ", &view::text(asker, Style::Good), cols));
    if !a.kind.is_empty() {
        rows.extend(view::wrap("kind       ", &view::text(&a.kind, Style::Normal), cols));
    }
    if !a.title.is_empty() {
        rows.extend(view::wrap("summary    ", &view::text(&a.title, Style::Title), cols));
    }
    rows.push(vec![]);
    rows.extend(a.text.split('\n').flat_map(|line| view::wrap("  ", &view::escape(line.as_bytes()), cols)));
    rows
}

pub const HEADER_ROWS: usize = 2;
pub const FOOTER_ROWS: usize = 1;

fn room(rows: usize) -> usize {
    rows.saturating_sub(HEADER_ROWS + FOOTER_ROWS).max(1)
}

pub fn pages(asker: &str, a: &Approval, cols: usize, rows: usize) -> usize {
    body(asker, a, cols).len().div_ceil(room(rows)).max(1)
}

/// The whole screen: always exactly `rows` rows of at most `cols` cells, like the sudo screen. No LLM review box: an
/// approval is a message of a stranger's, so a model's reading of it would be worth nothing.
pub fn screen(asker: &str, a: &Approval, footer: &str, page: usize, cols: usize, rows: usize) -> Vec<Row> {
    let room = room(rows);
    let total = pages(asker, a, cols, rows);
    let mut out: Vec<Row> = vec![];
    let count = if total > 1 { format!("   page {}/{total}", page + 1) } else { String::new() };
    out.push(view::text(&format!("APPROVAL REQUEST{count}"), Style::Title));
    out.push(vec![]);
    out.extend(body(asker, a, cols).into_iter().skip(page * room).take(room));
    out.resize(HEADER_ROWS + room, vec![]);
    out.push(view::text(footer, Style::Title));
    out.truncate(rows);
    for row in &mut out {
        row.truncate(cols);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(text: &str) -> Approval {
        Approval { kind: "message".into(), title: "to boss@corp".into(), text: text.into() }
    }

    fn plain(row: &Row) -> String {
        row.iter().map(|c| c.0 as char).collect()
    }

    #[test]
    fn parse_takes_a_good_request_and_defaults_the_options() {
        let p = parse(br#"{"text":"hello"}"#).unwrap();
        assert_eq!(p, Approval { kind: String::new(), title: String::new(), text: "hello".into() });
        let q = parse(br#"{"kind":"mailbox","title":"t","text":"body"}"#).unwrap();
        assert_eq!(q, Approval { kind: "mailbox".into(), title: "t".into(), text: "body".into() });
    }

    #[test]
    fn parse_refuses_the_bad() {
        assert!(parse(b"not json").is_err());
        assert!(parse(br#"{"text":""}"#).is_err(), "empty text");
        assert!(parse(br#"{"text":123}"#).is_err(), "text not a string");
        assert!(parse(br#"{"kind":5,"text":"x"}"#).is_err(), "kind not a string");
        assert!(parse(br#"{"title":"t"}"#).is_err(), "no text");
        let big = format!(r#"{{"text":"{}"}}"#, "x".repeat(MAX_PAYLOAD));
        assert!(parse(big.as_bytes()).is_err(), "over the payload limit");
    }

    #[test]
    fn argv_reproduces_every_piece() {
        let p = Approval { kind: "k".into(), title: "t".into(), text: "the\nbody".into() };
        assert_eq!(argv(&p), vec![b"k".to_vec(), b"t".to_vec(), b"the\nbody".to_vec()]);
    }

    #[test]
    fn the_screen_is_always_exactly_the_grid() {
        for (cols, rows) in [(80, 25), (100, 40), (40, 10)] {
            for page in 0..pages("pigeon", &a(&"x".repeat(9000)), cols, rows) {
                let s = screen("pigeon", &a(&"x".repeat(9000)), "foot", page, cols, rows);
                assert_eq!(s.len(), rows);
                assert!(s.iter().all(|r| r.len() <= cols));
                assert_eq!(plain(&s[rows - 1]), "foot");
            }
        }
    }

    #[test]
    fn every_byte_of_a_long_text_is_on_some_page() {
        let text: String = (0..60_000u32).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        let (cols, rows) = (80, 25);
        let mut seen = String::new();
        for page in 0..pages("pigeon", &a(&text), cols, rows) {
            for row in &screen("pigeon", &a(&text), "f", page, cols, rows)[HEADER_ROWS..rows - FOOTER_ROWS] {
                // the body text is indented by the "  " lead (Dim); its own cells are Normal
                seen.extend(row.iter().filter(|c| c.1 == Style::Normal).map(|c| c.0 as char));
            }
        }
        assert!(seen.contains(&text), "some of the text never appeared");
    }

    #[test]
    fn control_bytes_in_the_text_cannot_hide_or_restyle() {
        let s = screen("pigeon", &a("line1\n\u{202e}\x1b[2Jline2"), "f", 0, 80, 25);
        let shown: String = s.iter().map(|r| plain(r)).collect::<Vec<_>>().join("\n");
        assert!(shown.contains("\\u{202e}") && shown.contains("\\u{1b}[2J"), "escapes shown: {shown}");
        // no raw escape or newline leaked into a cell
        assert!(s.iter().flatten().all(|c| (0x20..0x7f).contains(&c.0)));
    }

    #[test]
    fn a_text_line_cannot_pose_as_a_field_label() {
        // A body line that looks like the "asked by" header must still be clearly in the body (indented, escaped).
        let s = screen("pigeon", &a("asked by   root"), "f", 0, 80, 25);
        let body_rows: Vec<String> = s[HEADER_ROWS..25 - FOOTER_ROWS].iter().map(plain).collect();
        assert!(body_rows.iter().any(|r| r.starts_with("  asked by")), "{body_rows:?}");
    }
}
