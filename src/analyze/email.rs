//! Email messages (.eml, RFC 5322 / MIME): headers, delivery path, authentication results and attachments. Parsing is done by mail-parser.
use crate::model::*;
use mail_parser::{Address, MessageParser, MimeHeaders};

const MAX_PARSE: usize = 64 << 20;

pub fn sniff(d: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&d[..d.len().min(4096)]);
    let first = head.lines().next().unwrap_or("");
    let is_header = |l: &str| l.split_once(':').is_some_and(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if !is_header(first) { return false }
    let has = |names: &[&str]| head.lines().any(|l| l.split_once(':').is_some_and(|(k, _)| names.iter().any(|n| k.eq_ignore_ascii_case(n))));
    has(&["From", "Received", "Return-Path", "Delivered-To"]) && has(&["Date", "Subject", "Message-ID", "MIME-Version", "To"])
}

pub fn label() -> &'static str { "Email message (.eml)" }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

fn people(a: Option<&Address>) -> Vec<String> {
    let Some(a) = a else { return Vec::new() };
    let list: Vec<_> = match a {
        Address::List(l) => l.iter().collect(),
        Address::Group(g) => g.iter().flat_map(|g| g.addresses.iter()).collect(),
    };
    list.into_iter().take(200).map(|x| match (&x.name, &x.address) {
        (Some(n), Some(m)) => format!("{} <{}>", clip(n, 100), clip(m, 200)),
        (None, Some(m)) | (Some(m), None) => clip(m, 200),
        _ => "?".into(),
    }).collect()
}

fn domain(s: &str) -> Option<String> {
    let at = s.rfind('@')?;
    Some(s[at + 1..].trim_end_matches('>').trim().to_ascii_lowercase()).filter(|d| !d.is_empty())
}

fn unfold(v: &str) -> String { v.split_whitespace().collect::<Vec<_>>().join(" ") }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.len() > MAX_PARSE { return Err("message is too large to read".into()) }
    let m = MessageParser::default().parse(d).ok_or("not a readable email message")?;
    let mut s = Section::new("Email");
    if let Some(v) = m.subject() { s.kv("Subject", clip(v, 300)); }
    let from = people(m.from());
    if let Some(f) = from.first() { s.kv("From", f.clone()); }
    s.list("To", people(m.to())).list("Cc", people(m.cc())).list("Reply-To", people(m.reply_to()));
    if let Some(dt) = m.date() { s.kv("Date", dt.to_rfc3339()); }
    if let Some(id) = m.message_id() { s.kv("Message-ID", clip(id, 200)); }

    let raw: Vec<(String, String)> = m.headers_raw().take(2000).map(|(k, v)| (k.to_ascii_lowercase(), unfold(v))).collect();
    let all = |name: &str| -> Vec<&str> { raw.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect() };
    if let Some(v) = all("x-mailer").first().or(all("user-agent").first()) { s.kv("Sent with", clip(v, 150)); }
    if let Some(v) = all("return-path").first() { s.kv("Return-Path", clip(v, 200)); }
    if let Some(v) = all("x-originating-ip").first() { s.kv("Originating IP", clip(v, 60)); }
    if let Some(v) = all("in-reply-to").first() { s.kv("In reply to", clip(v, 200)); }
    s.kv("Headers", raw.len());

    let mut out = vec![s];

    let mut body = Section::new("Content");
    body.kv("Plain-text parts", m.text_body_count()).kv("HTML parts", m.html_body_count());
    let atts: Vec<String> = m.attachments().take(500).map(|p| {
        let ty = p.content_type().map_or("?".to_string(), |c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("?")));
        let name = p.attachment_name().map_or("(unnamed)".to_string(), |n| clip(n, 150));
        format!("{name}  ({ty}, {})", human_size(p.len() as u64))
    }).collect();
    body.kv("Attachments", atts.len()).list("Attachment list", atts);
    out.push(body);

    let hops: Vec<String> = all("received").into_iter().take(50).map(|v| clip(v, 300)).collect();
    if !hops.is_empty() {
        let mut p = Section::new("Delivery path");
        p.kv("Hops", all("received").len());
        p.list("Received (newest first)", hops);
        out.push(p);
    }

    let auth = all("authentication-results");
    let dkim: Vec<String> = all("dkim-signature").iter().filter_map(|v| {
        let tag = |t: &str| v.split(';').find_map(|x| x.trim().strip_prefix(&format!("{t}=")).map(str::to_string));
        Some(format!("{} (selector {})", clip(&tag("d")?, 100), clip(&tag("s").unwrap_or_default(), 50)))
    }).collect();
    let mut notes = Vec::new();
    if !auth.is_empty() || !dkim.is_empty() {
        let mut a = Section::new("Authentication");
        let verdicts: Vec<String> = auth.iter().flat_map(|v| v.split(';')).filter_map(|p| {
            let p = p.trim();
            let (k, rest) = p.split_once('=')?;
            matches!(k, "spf" | "dkim" | "dmarc" | "arc").then(|| format!("{k}: {}", rest.split_whitespace().next().unwrap_or("?")))
        }).collect();
        for v in &verdicts { if v.ends_with(": fail") || v.ends_with(": softfail") { notes.push(format!("{} reported by the receiving server", v.replace(": ", " "))) } }
        a.list("Results", verdicts).list("DKIM signatures", dkim);
        out.push(a);
    }

    let from_dom = from.first().and_then(|f| domain(f));
    if let (Some(fd), Some(r)) = (&from_dom, people(m.reply_to()).first().and_then(|r| domain(r))) { if *fd != r { notes.push(format!("Reply-To goes to {r}, but the message is from {fd}")) } }
    if let (Some(fd), Some(rp)) = (&from_dom, all("return-path").first().and_then(|r| domain(r))) { if *fd != rp { notes.push(format!("Return-Path domain ({rp}) differs from the From domain ({fd})")) } }
    if !notes.is_empty() { let mut n = Section::new("Notes"); n.list("Observations", notes); out.push(n); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EML: &[u8] = include_bytes!("testdata/mail_test.eml");

    fn find<'a>(s: &'a [Section], title: &str, key: &str) -> &'a Value {
        s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v).unwrap_or_else(|| panic!("{title}/{key}"))
    }
    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str { match find(s, title, key) { Value::Text(t) => t, v => panic!("{v:?}") } }
    fn list<'a>(s: &'a [Section], title: &str, key: &str) -> &'a [String] { match find(s, title, key) { Value::List(l) => l, v => panic!("{v:?}") } }

    #[test]
    fn headers_are_decoded() {
        assert!(sniff(EML) && sniff(include_bytes!("testdata/mail_plain.eml")));
        let s = parse(EML).unwrap();
        assert_eq!(text(&s, "Email", "Subject"), "Olá, ação rápida: relatório");
        assert_eq!(text(&s, "Email", "From"), "Ada Lovelace <ada@example.org>");
        assert_eq!(list(&s, "Email", "To"), ["Bob <bob@example.com>", "carol@example.net"]);
        assert_eq!(text(&s, "Email", "Date"), "2026-03-04T10:30:00-03:00");
        assert_eq!((text(&s, "Email", "Message-ID"), text(&s, "Email", "Sent with")), ("abc123@example.org", "MetaTest Mailer 1.0"));
    }

    #[test]
    fn attachments_and_delivery_path() {
        let s = parse(EML).unwrap();
        assert_eq!((text(&s, "Content", "Attachments"), text(&s, "Content", "HTML parts"), text(&s, "Content", "Plain-text parts")), ("2", "1", "1"));
        let a = list(&s, "Content", "Attachment list");
        assert_eq!(a[0], "relatório.pdf  (application/pdf, 1.27 KiB)");
        assert_eq!(a[1], "data.bin  (application/octet-stream, 50 B)");
        assert_eq!(text(&s, "Delivery path", "Hops"), "2");
        assert!(list(&s, "Delivery path", "Received")[0].starts_with("from mail.example.org (mail.example.org [203.0.113.5]) by mx.example.com"));
    }

    #[test]
    fn authentication_and_warnings() {
        let s = parse(EML).unwrap();
        assert_eq!(list(&s, "Authentication", "Results"), ["spf: pass", "dkim: pass", "dmarc: fail"]);
        assert_eq!(list(&s, "Authentication", "DKIM signatures"), ["example.org (selector sel1)"]);
        let n = list(&s, "Notes", "Observations");
        assert!(n.iter().any(|x| x == "Reply-To goes to other-domain.test, but the message is from example.org"), "{n:?}");
        assert!(n.iter().any(|x| x.starts_with("Return-Path domain (mailer.example.org)")));
        assert!(n.iter().any(|x| x == "dmarc fail reported by the receiving server"));
    }

    #[test]
    fn plain_message_has_no_extra_sections() {
        let s = parse(include_bytes!("testdata/mail_plain.eml")).unwrap();
        assert!(s.iter().all(|x| x.title != "Authentication" && x.title != "Delivery path" && x.title != "Notes"));
        assert_eq!(text(&s, "Content", "Attachments"), "0");
    }

    #[test]
    fn non_mail_and_damaged_input() {
        assert!(!sniff(b"Name: value\nother: thing\n"));
        assert!(!sniff(b"From: me\n"));
        assert!(!sniff(b"{\"From\": 1}"));
        for cut in (0..EML.len()).step_by(41) { let _ = parse(&EML[..cut]); }
        let mut bad = EML.to_vec();
        for i in (0..bad.len()).step_by(11) { bad[i] ^= 0x2b; }
        let _ = parse(&bad);
    }
}
