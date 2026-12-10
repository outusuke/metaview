//! mbox mailboxes (mboxo/mboxrd): message count, date range, senders and attachments. Message bodies and subjects are not shown.
use crate::model::*;
use mail_parser::{Address, MessageParser};
use std::collections::BTreeMap;

const MAX_MESSAGES: usize = 50_000;
const MAX_BYTES: usize = 256 << 20;

fn is_separator(l: &[u8]) -> bool {
    l.starts_with(b"From ") && l.len() < 300 && std::str::from_utf8(l).is_ok_and(|s| s.split_whitespace().count() >= 3 && s.contains(':') || s.split_whitespace().count() == 2)
}

pub fn sniff(d: &[u8]) -> bool {
    let head = &d[..d.len().min(2048)];
    let first = head.split(|&b| b == b'\n').next().unwrap_or(&[]);
    is_separator(first.strip_suffix(b"\r").unwrap_or(first)) && head.windows(2).any(|w| w == b":\x20" || w == b":\t") && head.split(|&b| b == b'\n').nth(1).is_some_and(|l| l.contains(&b':') && !l.starts_with(b" "))
}

pub fn label() -> &'static str { "mbox mailbox" }

fn split(d: &[u8]) -> Vec<&[u8]> {
    let (mut out, mut start, mut pos, mut prev_blank) = (Vec::new(), 0usize, 0usize, true);
    for line in d.split_inclusive(|&b| b == b'\n') {
        let t = line.strip_suffix(b"\n").unwrap_or(line);
        let t = t.strip_suffix(b"\r").unwrap_or(t);
        if prev_blank && is_separator(t) && pos > 0 { out.push(&d[start..pos]); start = pos; if out.len() >= MAX_MESSAGES { return out } }
        prev_blank = t.is_empty();
        pos += line.len();
    }
    if pos > start || d.is_empty() { out.push(&d[start..pos]) }
    out
}

fn first_addr(a: Option<&Address>) -> Option<String> {
    match a? { Address::List(l) => l.first(), Address::Group(g) => g.first().and_then(|g| g.addresses.first()) }?.address.as_ref().map(|s| s.to_ascii_lowercase().chars().filter(|c| !c.is_control()).take(120).collect())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.len() > MAX_BYTES { return Err("mailbox is too large to analyse".into()) }
    if !sniff(d) { return Err("not an mbox file".into()) }
    let msgs = split(d);
    let parser = MessageParser::default();
    let (mut senders, mut rcpt) = (BTreeMap::<String, usize>::new(), std::collections::BTreeSet::new());
    let (mut dates, mut with_att, mut att_count, mut unparsed) = (Vec::new(), 0usize, 0usize, 0usize);
    for m in &msgs {
        let body = m.iter().position(|&b| b == b'\n').map_or(&m[..0], |i| &m[i + 1..]);
        let Some(msg) = parser.parse(body) else { unparsed += 1; continue };
        if let Some(a) = first_addr(msg.from()) { *senders.entry(a).or_default() += 1 }
        for a in msg.to().into_iter().chain(msg.cc()) { if let Address::List(l) = a { for x in l.iter().take(50) { if let Some(s) = &x.address { if rcpt.len() < 10_000 { rcpt.insert(s.to_ascii_lowercase()); } } } } }
        if let Some(t) = msg.date().map(|d| d.to_timestamp()) { dates.push(t) }
        let n = msg.attachments().count();
        if n > 0 { with_att += 1; att_count += n }
    }
    let mut s = Section::new("Mailbox");
    s.kv("Messages", msgs.len());
    if unparsed > 0 { s.kv("Unparseable messages", unparsed); }
    if let (Some(a), Some(b)) = (dates.iter().min(), dates.iter().max()) { s.kv("Oldest message", fmt_unix(*a)).kv("Newest message", fmt_unix(*b)); }
    s.kv("Distinct senders", senders.len()).kv("Distinct recipients", rcpt.len());
    s.kv("Messages with attachments", with_att).kv("Attachments", att_count);
    let mut top: Vec<_> = senders.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    s.list("Top senders", top.into_iter().take(15).map(|(a, n)| format!("{a}: {n}")).collect());
    if msgs.len() >= MAX_MESSAGES { s.kv("Note", format!("only the first {MAX_MESSAGES} messages were read")); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: &[u8] = include_bytes!("testdata/mail_test.mbox");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_python_mailbox() {
        assert!(sniff(MB) && label() == "mbox mailbox" && !sniff(b"From: a@b.test\nTo: c\n\nbody") && !sniff(b"hello world"));
        let s = parse(MB).unwrap();
        assert_eq!(kv(&s, "Messages"), "4");
        assert_eq!(kv(&s, "Oldest message"), fmt_unix(1767225540));
        assert_eq!(kv(&s, "Newest message"), fmt_unix(1772443800));
        assert_eq!((kv(&s, "Distinct senders").as_str(), kv(&s, "Distinct recipients").as_str(), kv(&s, "Messages with attachments").as_str(), kv(&s, "Attachments").as_str()), ("3", "1", "2", "2"));
        assert_eq!(kv(&s, "Top senders"), "ada@example.test: 2 | carol@example.test: 1 | dan@example.test: 1");
    }

    #[test]
    fn body_lines_starting_with_from_do_not_split_and_damage_is_safe() {
        assert_eq!(split(MB).len(), 4);
        for cut in (0..MB.len()).step_by(37) { let _ = sniff(&MB[..cut]); let _ = parse(&MB[..cut]); }
        let crlf = String::from_utf8_lossy(MB).replace('\n', "\r\n");
        assert_eq!(kv(&parse(crlf.as_bytes()).unwrap(), "Messages"), "4");
    }
}
