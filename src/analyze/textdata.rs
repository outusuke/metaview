//! Plain-text data files: HTML pages, JSON and JSON Lines, XML and CSV/TSV. Structure and header names are reported; cell values and JSON values never are.
use crate::model::*;
use std::collections::{BTreeMap, BTreeSet};

const MAX: usize = 64 << 20;

#[derive(PartialEq, Clone, Copy)]
enum F { Html, Json, Jsonl, Xml, Csv }

fn bom(d: &[u8]) -> &[u8] { d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d) }

fn utf8_head(d: &[u8], n: usize) -> Option<&str> {
    let h = &d[..d.len().min(n)];
    match std::str::from_utf8(h) { Ok(s) => Some(s), Err(e) if e.error_len().is_none() => std::str::from_utf8(&h[..e.valid_up_to()]).ok(), _ => None }
}

fn csv_records(t: &str, delim: char, max: usize) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut f, mut q) = (vec![], vec![], String::new(), false);
    let mut it = t.chars().peekable();
    while let Some(c) = it.next() {
        if q { if c == '"' { if it.peek() == Some(&'"') { f.push('"'); it.next(); } else { q = false } } else { f.push(c) } continue }
        match c {
            '"' if f.is_empty() => q = true,
            c if c == delim => row.push(std::mem::take(&mut f)),
            '\r' => {}
            '\n' => { row.push(std::mem::take(&mut f)); rows.push(std::mem::take(&mut row)); if rows.len() >= max { return rows } }
            c => f.push(c),
        }
    }
    if !f.is_empty() || !row.is_empty() { row.push(f); rows.push(row); }
    rows
}

fn csv_delim(d: &[u8]) -> Option<char> {
    let t = utf8_head(bom(d), 65536)?;
    if t.contains('\0') { return None }
    let t = if d.len() > 65536 { &t[..t.rfind('\n')?] } else { t };
    [',', '\t', ';', '|'].into_iter().find(|&c| {
        let r = csv_records(t, c, 200);
        let n = r.first().map_or(0, |x| x.len());
        r.len() >= 3 && n >= 2 && r.iter().filter(|x| x.len() == n).count() * 10 >= r.len() * 9 && r[0].iter().all(|h| !h.is_empty() && h.len() < 100)
    })
}

fn kind(d: &[u8]) -> Option<F> {
    let b = bom(d);
    let h = utf8_head(b, 4096)?;
    let t = h.trim_start();
    let l = t.get(..t.len().min(2048))?.to_ascii_lowercase();
    if l.starts_with("<!doctype html") || l.starts_with("<html") || (l.starts_with('<') && (l.contains("<html") || l.contains("<head>")) && l.contains("<body")) { return Some(F::Html) }
    if l.starts_with("<?xml") { return Some(F::Xml) }
    if l.starts_with('<') && l[1..].starts_with(|c: char| c.is_ascii_alphabetic()) && b.len() <= 1 << 20 && b.trim_ascii_end().ends_with(b">") && std::str::from_utf8(b).ok().and_then(|s| roxmltree::Document::parse_with_options(s, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() }).ok()).is_some_and(|doc| doc.descendants().filter(|n| n.is_element()).count() >= 3) { return Some(F::Xml) }
    if (t.starts_with('{') || t.starts_with('[')) && b.trim_ascii_end().last().is_some_and(|c| *c == b'}' || *c == b']') {
        if t.starts_with('{') { let mut ls = t.lines().filter(|x| !x.trim().is_empty()); if let (Some(a), Some(c)) = (ls.next(), ls.next()) { if serde_json::from_str::<serde_json::Value>(a).is_ok_and(|v| v.is_object()) && serde_json::from_str::<serde_json::Value>(c).is_ok_and(|v| v.is_object()) { return Some(F::Jsonl) } } }
        return Some(F::Json);
    }
    csv_delim(d).map(|_| F::Csv)
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match kind(d) { Some(F::Html) => "HTML document", Some(F::Json) => "JSON data", Some(F::Jsonl) => "JSON Lines data", Some(F::Xml) => "XML document", Some(F::Csv) => if csv_delim(d) == Some('\t') { "TSV table" } else { "CSV table" }, None => "Text data" }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_string() }

fn ty(v: &serde_json::Value) -> &'static str { use serde_json::Value::*; match v { Null => "null", Bool(_) => "bool", Number(_) => "number", String(_) => "string", Array(_) => "array", Object(_) => "object" } }

fn depth(v: &serde_json::Value, n: &mut u64) -> u32 {
    *n += 1;
    if *n > 5_000_000 { return 0 }
    match v { serde_json::Value::Array(a) => 1 + a.iter().map(|x| depth(x, n)).max().unwrap_or(0), serde_json::Value::Object(o) => 1 + o.values().map(|x| depth(x, n)).max().unwrap_or(0), _ => 0 }
}

fn json(d: &[u8], s: &mut Section) -> Result<(), String> {
    if d.len() > MAX { return Err("file too large to summarise".into()) }
    let v: serde_json::Value = serde_json::from_slice(bom(d)).map_err(|e| format!("invalid JSON: {}", e.classify() as u8 * 0 + e.line() as u8 * 0).replace(": 0", "")).or_else(|_: String| Err("invalid JSON".to_string()))?;
    let mut n = 0;
    let dp = depth(&v, &mut n);
    s.kv("Top level", ty(&v)).kv("Nesting depth", dp).kv("Values", n);
    match &v {
        serde_json::Value::Object(o) => { s.kv("Keys", o.len()); s.list("Key names", cap(o.iter().map(|(k, v)| format!("{}: {}", clip(k, 60), ty(v))).collect(), 30)); }
        serde_json::Value::Array(a) => {
            s.kv("Items", a.len());
            let t: BTreeSet<&str> = a.iter().take(1000).map(ty).collect();
            s.kv("Item types", t.into_iter().collect::<Vec<_>>().join(", "));
            let mut keys = BTreeMap::<String, usize>::new();
            for o in a.iter().take(1000).filter_map(|x| x.as_object()) { for k in o.keys() { *keys.entry(clip(k, 60)).or_default() += 1; } }
            s.list("Item keys", cap(keys.into_iter().map(|(k, n)| format!("{k} ({n})")).collect(), 30));
        }
        _ => {}
    }
    Ok(())
}

fn jsonl(d: &[u8], s: &mut Section) {
    let t = String::from_utf8_lossy(bom(&d[..d.len().min(MAX)]));
    let (mut n, mut bad, mut keys) = (0u64, 0u64, BTreeMap::<String, u64>::new());
    for l in t.lines().filter(|l| !l.trim().is_empty()) {
        n += 1;
        match serde_json::from_str::<serde_json::Value>(l) { Ok(serde_json::Value::Object(o)) => { if n <= 500 { for k in o.keys() { *keys.entry(clip(k, 60)).or_default() += 1; } } } _ => bad += 1 }
    }
    s.kv("Records", n).kv("Invalid lines", bad);
    s.list("Keys (records in first 500)", cap(keys.into_iter().map(|(k, c)| format!("{k} ({c})")).collect(), 30));
}

fn xml(d: &[u8], s: &mut Section) -> Result<(), String> {
    if d.len() > 32 << 20 { return Err("file too large to summarise".into()) }
    let t = std::str::from_utf8(bom(d)).map_err(|_| "XML is not UTF-8")?;
    if let Some(h) = t.trim_start().strip_prefix("<?xml") { let h = &h[..h.find("?>").unwrap_or(h.len().min(200))]; for k in ["version", "encoding", "standalone"] { if let Some(p) = h.find(&format!("{k}=")) { let Some(r) = h.get(p + k.len() + 2..) else { continue }; if let Some(e) = r.find(['"', '\'']) { s.kv(&format!("Declared {k}"), clip(&r[..e], 20)); } } } }
    let doc = roxmltree::Document::parse_with_options(t, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() }).map_err(|e| format!("invalid XML: {e}"))?;
    let r = doc.root_element();
    s.kv("Root element", clip(r.tag_name().name(), 80));
    if let Some(ns) = r.tag_name().namespace() { s.kv("Root namespace", clip(ns, 120)); }
    let ns: Vec<String> = r.namespaces().map(|n| format!("{}={}", n.name().unwrap_or("(default)"), clip(n.uri(), 100))).collect();
    s.list("Namespaces", cap(ns, 15));
    let (mut n, mut at, mut mx, mut names) = (0u64, 0u64, 0usize, BTreeMap::<String, u64>::new());
    for e in doc.descendants().filter(|e| e.is_element()) { n += 1; at += e.attributes().len() as u64; mx = mx.max(e.ancestors().count()); if names.len() < 500 { *names.entry(clip(e.tag_name().name(), 60)).or_default() += 1; } }
    s.kv("Elements", n).kv("Attributes", at).kv("Nesting depth", mx);
    let mut v: Vec<_> = names.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    s.list("Most common elements", cap(v.into_iter().map(|(k, c)| format!("{k}: {c}")).collect(), 12));
    Ok(())
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let l = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(p) = l[from..].find(name) {
        let i = from + p;
        let before_ok = i == 0 || l.as_bytes()[i - 1].is_ascii_whitespace() || l.as_bytes()[i - 1] == b'"' || l.as_bytes()[i - 1] == b'\'';
        let rest = tag[i + name.len()..].trim_start();
        if before_ok && rest.starts_with('=') {
            let r = rest[1..].trim_start();
            return Some(match r.chars().next() { Some(q @ ('"' | '\'')) => r[1..].split(q).next().unwrap_or("").to_string(), _ => r.split(|c: char| c.is_whitespace() || c == '>').next().unwrap_or("").to_string() });
        }
        from = i + name.len();
    }
    None
}

fn host(u: &str) -> Option<String> { let r = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://")).or_else(|| u.strip_prefix("//"))?; Some(clip(r.split(['/', '?', '#', ':']).next()?, 80)) }

fn html(d: &[u8], s: &mut Section) {
    let t = String::from_utf8_lossy(bom(&d[..d.len().min(4 << 20)])).into_owned();
    let (mut counts, mut meta, mut og, mut hosts, mut title, mut p) = (BTreeMap::<&str, u64>::new(), vec![], vec![], BTreeSet::new(), None, 0usize);
    let low = t.to_ascii_lowercase();
    while let Some(i) = low[p..].find('<') {
        let a = p + i;
        let Some(e) = low[a..].find('>') else { break };
        let tag = &t[a + 1..a + e];
        let name: String = low[a + 1..a + e].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        p = a + e + 1;
        match name.as_str() {
            "title" if title.is_none() => { if let Some(c) = low[p..].find("</title") { title = Some(clip(&t[p..p + c], 200)); } }
            "script" | "style" => { if let Some(c) = low[p..].find(&format!("</{name}")) { if name == "script" { *counts.entry("Scripts").or_default() += 1; if let Some(h) = attr(tag, "src").as_deref().and_then(host) { hosts.insert(h); } } p += c; } }
            "html" => { if let Some(l) = attr(tag, "lang") { s.kv("Language", clip(&l, 20)); } }
            "meta" => {
                if let Some(c) = attr(tag, "charset") { s.kv("Charset", clip(&c, 20)); }
                let (n, c) = (attr(tag, "name").or_else(|| attr(tag, "property")), attr(tag, "content"));
                if let (Some(n), Some(c)) = (n, c) { let n = n.to_ascii_lowercase(); if n.starts_with("og:") || n.starts_with("twitter:") { og.push(format!("{n}: {}", clip(&c, 100))) } else if ["description", "author", "generator", "keywords", "viewport", "robots", "theme-color"].contains(&n.as_str()) { meta.push((n, clip(&c, 200))) } }
            }
            "link" => {
                let rel = attr(tag, "rel").unwrap_or_default().to_ascii_lowercase();
                if rel == "canonical" { if let Some(h) = attr(tag, "href") { s.kv("Canonical URL", clip(&h, 200)); } }
                if rel.contains("stylesheet") { *counts.entry("Stylesheets").or_default() += 1 }
                if let Some(h) = attr(tag, "href").as_deref().and_then(host) { hosts.insert(h); }
            }
            "img" => *counts.entry("Images").or_default() += 1,
            "a" => *counts.entry("Links").or_default() += 1,
            "form" => *counts.entry("Forms").or_default() += 1,
            "table" => *counts.entry("Tables").or_default() += 1,
            "iframe" => { *counts.entry("Iframes").or_default() += 1; if let Some(h) = attr(tag, "src").as_deref().and_then(host) { hosts.insert(h); } }
            n if n.len() == 2 && n.starts_with('h') && n.as_bytes()[1].is_ascii_digit() => *counts.entry("Headings").or_default() += 1,
            _ => {}
        }
    }
    if let Some(t) = title { s.kv("Title", t); }
    for (k, v) in meta { s.kv(&humanize(&k), v); }
    for k in ["Headings", "Links", "Images", "Scripts", "Stylesheets", "Forms", "Tables", "Iframes"] { if let Some(n) = counts.get(k) { s.kv(k, n); } }
    s.list("Open Graph / Twitter card", cap(og, 20));
    s.list("External hosts referenced", cap(hosts.into_iter().collect(), 15));
}

fn humanize(k: &str) -> String { let mut c = k.replace('-', " "); if let Some(f) = c.get_mut(..1) { f.make_ascii_uppercase(); } c }

fn csv(d: &[u8], s: &mut Section) -> Result<(), String> {
    let delim = csv_delim(d).ok_or("not a delimited table")?;
    let t = String::from_utf8_lossy(bom(&d[..d.len().min(MAX)])).into_owned();
    let recs = csv_records(&t, delim, 2_000_000);
    let cols = recs.first().map_or(0, Vec::len);
    let num = |x: &str| x.trim().parse::<f64>().is_ok();
    let isdate = |x: &str| x.len() >= 10 && x.as_bytes()[..4].iter().all(u8::is_ascii_digit) && x.as_bytes()[4] == b'-' && x.as_bytes()[7] == b'-';
    let hdr = recs[0].iter().all(|h| !h.is_empty() && !num(h) && !isdate(h) && !h.eq_ignore_ascii_case("true") && !h.eq_ignore_ascii_case("false")) && recs[0].iter().collect::<BTreeSet<_>>().len() == cols;
    let body = &recs[hdr as usize..];
    s.kv("Delimiter", match delim { ',' => "comma", '\t' => "tab", ';' => "semicolon", _ => "pipe" }).kv("Line endings", if t.contains("\r\n") { "CRLF" } else { "LF" }).kv("Header row", yn(hdr)).kv("Columns", cols).kv("Data rows", body.len());
    let odd = body.iter().filter(|r| r.len() != cols).count();
    if odd > 0 { s.kv("Rows with a different column count", odd); }
    let mut out = vec![];
    for c in 0..cols.min(60) {
        let (mut empty, mut kinds) = (0usize, BTreeSet::new());
        for r in body { match r.get(c).map(|x| x.trim()) { None | Some("") => empty += 1, Some(x) => { kinds.insert(if x.parse::<i64>().is_ok() { "integer" } else if num(x) { "number" } else if x.eq_ignore_ascii_case("true") || x.eq_ignore_ascii_case("false") { "boolean" } else if isdate(x) { "date" } else { "text" }); } } }
        let ty = match kinds.len() { 0 => "empty".to_string(), 1 => kinds.iter().next().unwrap().to_string(), _ if kinds.iter().all(|k| *k == "integer" || *k == "number") => "number".into(), _ => "mixed".into() };
        let name = if hdr { clip(&recs[0][c], 60) } else { format!("column {}", c + 1) };
        out.push(format!("{name}: {ty}{}", if empty > 0 { format!(", {empty} empty") } else { String::new() }));
    }
    s.list("Columns", out);
    if d.len() > MAX { s.kv("Note", "statistics cover the first 64 MiB only"); }
    Ok(())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let k = kind(d).ok_or("not a recognised text data file")?;
    let mut s = Section::new(label(d));
    match k { F::Html => html(d, &mut s), F::Json => json(d, &mut s)?, F::Jsonl => jsonl(d, &mut s), F::Xml => xml(d, &mut s)?, F::Csv => csv(d, &mut s)? }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn csv_matches_pandas() {
        let c = include_bytes!("testdata/txt_people.csv");
        assert_eq!(label(c), "CSV table");
        assert_eq!((kv(c, "Columns").as_str(), kv(c, "Data rows").as_str(), kv(c, "Header row").as_str(), kv(c, "Delimiter").as_str()), ("6", "4", "yes", "comma"));
        assert_eq!(kv(c, "Columns (6)"), "id: integer | name: text | score: number, 1 empty | joined: date | active: boolean | notes: text, 1 empty");
        assert!(!format!("{:?}", parse(c).unwrap()).contains("Ann"));
        let t = include_bytes!("testdata/txt_table.tsv");
        assert_eq!((label(t), kv(t, "Delimiter").as_str(), kv(t, "Data rows").as_str()), ("TSV table", "tab", "3"));
        let sm = include_bytes!("testdata/txt_semi.csv");
        assert_eq!((kv(sm, "Delimiter").as_str(), kv(sm, "Columns").as_str()), ("semicolon", "3"));
    }

    #[test]
    fn json_jsonl_xml() {
        let j = include_bytes!("testdata/txt_obj.json");
        assert_eq!((kv(j, "Top level").as_str(), kv(j, "Keys").as_str(), kv(j, "Nesting depth").as_str()), ("object", "5", "4"));
        assert_eq!(kv(j, "Key names"), "flag: bool | items: array | meta: object | rev: string | title: string");
        assert!(!format!("{:?}", parse(j).unwrap()).contains("sample"));
        let l = include_bytes!("testdata/txt_lines.ndjson");
        assert_eq!((label(l), kv(l, "Records").as_str(), kv(l, "Keys (records in first 500)").as_str()), ("JSON Lines data", "3", "extra (1) | level (3) | msg (3) | ts (3)"));
        let x = include_bytes!("testdata/txt_doc.xml");
        assert_eq!((kv(x, "Root element").as_str(), kv(x, "Root namespace").as_str(), kv(x, "Elements").as_str(), kv(x, "Declared encoding").as_str()), ("catalog", "urn:test:cat", "6", "UTF-8"));
        assert_eq!(kv(x, "Most common elements"), "book: 2 | title: 2 | catalog: 1 | note: 1");
    }

    #[test]
    fn html_page() {
        let h = include_bytes!("testdata/txt_page.html");
        assert_eq!((kv(h, "Title").as_str(), kv(h, "Language").as_str(), kv(h, "Charset").as_str(), kv(h, "Author").as_str(), kv(h, "Description").as_str()), ("Test Page", "pt-BR", "utf-8", "Some Author", "A test description"));
        assert_eq!((kv(h, "Images").as_str(), kv(h, "Links").as_str(), kv(h, "Scripts").as_str(), kv(h, "Canonical URL").as_str(), kv(h, "Open Graph / Twitter card").as_str()), ("2", "3", "2", "https://example.com/p", "og:title: OG Title | og:type: article"));
    }

    #[test]
    fn prose_and_damage() {
        for t in [&b"plain text"[..], b"Hello, world. This is a sentence, with commas.\nAnother line, here, with more.\nThird; line\n", b"[not json at all", b"<b>bold</b>", b"a,b\n1,2\n"] { assert!(!sniff(t), "{}", String::from_utf8_lossy(t)); }
        for f in [&include_bytes!("testdata/txt_people.csv")[..], include_bytes!("testdata/txt_obj.json"), include_bytes!("testdata/txt_doc.xml"), include_bytes!("testdata/txt_page.html"), include_bytes!("testdata/txt_lines.ndjson")] { assert!(sniff(f)); for c in 0..f.len() { if sniff(&f[..c]) { let _ = parse(&f[..c]); } } }
        assert!(parse(b"{\"a\": }").is_err() || !sniff(b"{\"a\": }"));
    }
}
