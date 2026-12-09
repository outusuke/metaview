//! Rich Text Format documents: the \info block, generator, page and word counts, and risky features (embedded objects, remote templates). Body text is not read.
use crate::model::*;

const INFO_TEXT: [(&str, &str); 8] = [("title", "Title"), ("subject", "Subject"), ("author", "Author"), ("operator", "Last saved by"), ("company", "Company"), ("manager", "Manager"), ("keywords", "Keywords"), ("comment", "Comment")];
const INFO_NUM: [(&str, &str); 4] = [("version", "Revision"), ("nofpages", "Pages"), ("nofwords", "Words"), ("nofchars", "Characters")];

pub fn sniff(d: &[u8]) -> bool { d.starts_with(b"{\\rtf") && d.len() > 8 }

pub fn label() -> &'static str { "Rich Text Format (RTF)" }

fn group<'a>(t: &'a str, name: &str) -> Option<&'a str> {
    let pat = format!("{{\\{name}");
    let mut from = 0;
    while let Some(i) = t[from..].find(&pat) {
        let start = from + i;
        let after = t[start + pat.len()..].chars().next();
        if after.is_some_and(|c| c.is_ascii_alphabetic()) { from = start + pat.len(); continue }
        let (mut depth, mut end) = (0i32, None);
        for (j, c) in t[start..].char_indices() { match c { '{' => depth += 1, '}' => { depth -= 1; if depth == 0 { end = Some(start + j); break } } _ => {} } }
        return Some(&t[start + pat.len()..end.unwrap_or(t.len())]);
    }
    None
}

fn plain(g: &str) -> String {
    let (mut out, mut it) = (String::new(), g.trim_start().chars().peekable());
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.peek().copied() {
                Some('\'') => { it.next(); let h: String = it.by_ref().take(2).collect(); if let Ok(b) = u8::from_str_radix(&h, 16) { out.push(windows_1252(b)) } }
                Some(n) if n.is_ascii_alphabetic() => { while it.peek().is_some_and(|c| c.is_ascii_alphabetic()) { it.next(); } if it.peek() == Some(&'-') { it.next(); } while it.peek().is_some_and(|c| c.is_ascii_digit()) { it.next(); } if it.peek() == Some(&' ') { it.next(); } }
                Some(n) => { it.next(); out.push(n) }
                None => {}
            },
            '{' | '}' => {}
            c if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out.trim().chars().take(200).collect()
}

fn windows_1252(b: u8) -> char { match b { 0x80 => '€', 0x93 => '“', 0x94 => '”', 0x96 => '–', 0x97 => '—', 0xa0..=0xff => b as char, b if b < 0x80 => b as char, _ => '?' } }

fn date(g: &str) -> Option<String> {
    let n = |k: &str| -> Option<u32> { let i = g.find(&format!("\\{k}"))? + k.len() + 1; g[i..].chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok() };
    Some(format!("{:04}-{:02}-{:02} {:02}:{:02}", n("yr")?, n("mo")?, n("dy")?, n("hr").unwrap_or(0), n("min").unwrap_or(0)))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not an RTF file".into()) }
    let t = String::from_utf8_lossy(&d[..d.len().min(64 << 20)]).into_owned();
    let mut s = Section::new("RTF document");
    if let Some(n) = t.find("\\ansicpg").and_then(|i| t[i + 8..].chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>().ok()) { s.kv("Code page", n); }
    if let Some(g) = group(&t, "*\\generator") { s.kv("Generator", plain(g).trim_end_matches(';').to_string()); }
    s.kv("Fonts declared", group(&t, "fonttbl").map_or(0, |g| g.matches("{\\f").count()));
    if let Some(info) = group(&t, "info") {
        for (k, name) in INFO_TEXT { if let Some(g) = group(info, k) { let v = plain(g); if !v.is_empty() { s.kv(name, v); } } }
        for (k, name) in [("creatim", "Created"), ("revtim", "Last revised"), ("printim", "Last printed")] { if let Some(v) = group(info, k).and_then(date) { s.kv(name, v); } }
        for (k, name) in INFO_NUM { if let Some(g) = group(info, k) { let v = plain(g); if !v.is_empty() { s.kv(name, v); } } }
    }
    let mut notes = Vec::new();
    if let Some(g) = group(&t, "*\\template") { let v = plain(g); if v.contains("://") || v.starts_with("\\\\") { notes.push(format!("Attached template is loaded from a remote location: {v}")) } else if !v.is_empty() { notes.push(format!("Attached template: {v}")) } }
    let objs = t.matches("{\\object").count();
    if objs > 0 {
        let classes: Vec<String> = t.match_indices("\\objclass").map(|(i, _)| plain(&t[i + 9..].chars().take_while(|&c| c != '}').collect::<String>())).take(10).collect();
        notes.push(format!("{objs} embedded or linked object(s){}", if classes.is_empty() { String::new() } else { format!(": {}", classes.join(", ")) }));
    }
    if t.contains("\\objautlink") || t.contains("\\objlink") { notes.push("Contains linked objects that can fetch content from elsewhere".into()) }
    if t.contains("\\objupdate") { notes.push("An object is set to update automatically when the document opens".into()) }
    let mut out = vec![s];
    if !notes.is_empty() { let mut f = Section::new("Findings"); f.list("Notes", notes); out.push(f); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTF: &[u8] = include_bytes!("testdata/doc_test.rtf");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn info_block_and_risky_features() {
        assert!(sniff(RTF) && !sniff(b"{\\rtf") && !sniff(b"plain"));
        let s = parse(RTF).unwrap();
        let t = "RTF document";
        assert_eq!((kv(&s, t, "Title").as_str(), kv(&s, t, "Author").as_str(), kv(&s, t, "Last saved by").as_str(), kv(&s, t, "Company").as_str(), kv(&s, t, "Keywords").as_str()), ("Quarterly Report", "Ada Lovelace", "B. Babbage", "Acme Corp", "q3, budget"));
        assert_eq!((kv(&s, t, "Created").as_str(), kv(&s, t, "Last revised").as_str(), kv(&s, t, "Pages").as_str(), kv(&s, t, "Words").as_str(), kv(&s, t, "Revision").as_str()), ("2026-03-04 05:06", "2026-03-09 10:11", "3", "120", "7"));
        assert_eq!((kv(&s, t, "Generator").as_str(), kv(&s, t, "Code page").as_str(), kv(&s, t, "Fonts declared").as_str()), ("Msftedit 5.41.21.2510", "1252", "2"));
        let f = kv(&s, "Findings", "Notes");
        for w in ["remote location: http://evil.example.test/macro.dotm", "2 embedded or linked object(s): Package, Excel.Sheet.12", "linked objects", "update automatically"] { assert!(f.contains(w), "{w}: {f}"); }
        assert!(!format!("{s:?}").contains("body text"));
    }

    #[test]
    fn escapes_and_damage() {
        assert_eq!(plain("Jos\\'e9 \\par x"), "José x");
        for cut in 0..RTF.len() { let _ = sniff(&RTF[..cut]); let _ = parse(&RTF[..cut]); }
    }
}
