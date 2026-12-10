//! WARC web archives (.warc and per-record .warc.gz): record types, captured hosts, HTTP status mix and crawl dates.
use crate::model::*;
use flate2::read::{GzDecoder, MultiGzDecoder};
use std::collections::BTreeMap;
use std::io::Read;

const MAX_INFLATED: u64 = 512 << 20;
const MAX_RECORDS: usize = 2_000_000;

fn gz_head(d: &[u8]) -> bool {
    if !d.starts_with(&[0x1f, 0x8b]) { return false }
    let mut b = [0u8; 8];
    GzDecoder::new(d).read_exact(&mut b).is_ok() && b.starts_with(b"WARC/")
}

pub fn sniff(d: &[u8]) -> bool { (d.starts_with(b"WARC/") && d.len() > 20) || gz_head(d) }

pub fn label(d: &[u8]) -> &'static str { if d.starts_with(&[0x1f, 0x8b]) { "WARC web archive (gzip)" } else { "WARC web archive" } }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a WARC file".into()) }
    let gz = d.starts_with(&[0x1f, 0x8b]);
    let mut buf = Vec::new();
    let plain: &[u8] = if gz {
        MultiGzDecoder::new(d).take(MAX_INFLATED).read_to_end(&mut buf).map_err(|e| format!("gzip error: {e}"))?;
        &buf
    } else { d };
    let (mut p, mut n, mut truncated) = (0usize, 0usize, false);
    let (mut types, mut hosts, mut statuses): (BTreeMap<String, usize>, BTreeMap<String, usize>, BTreeMap<String, usize>) = Default::default();
    let (mut dates, mut software, mut version, mut bytes) = (Vec::<String>::new(), None::<String>, None::<String>, 0u64);
    while p < plain.len() && n < MAX_RECORDS {
        let Some(rest) = plain.get(p..) else { break };
        if !rest.starts_with(b"WARC/") { if rest.iter().all(|b| b.is_ascii_whitespace()) { break } truncated = true; break }
        let Some(he) = rest.windows(4).position(|w| w == b"\r\n\r\n") else { truncated = true; break };
        let head = String::from_utf8_lossy(&rest[..he]).into_owned();
        let mut h = head.lines();
        let v = h.next().unwrap_or("").trim_start_matches("WARC/").to_string();
        version.get_or_insert(clip(&v, 10));
        let field = |k: &str| head.lines().skip(1).find_map(|l| l.split_once(':').filter(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, b)| b.trim().to_string()));
        let len = field("Content-Length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
        let body_start = he + 4;
        let body = rest.get(body_start..body_start.saturating_add(len).min(rest.len())).unwrap_or(&[]);
        if body_start + len > rest.len() { truncated = true }
        let ty = field("WARC-Type").unwrap_or_else(|| "unknown".into());
        *types.entry(clip(&ty, 30)).or_default() += 1;
        if let Some(dt) = field("WARC-Date") { if dates.len() < 2_000_000 { dates.push(clip(&dt, 30)) } }
        if ty == "warcinfo" && software.is_none() { software = String::from_utf8_lossy(body).lines().find_map(|l| l.strip_prefix("software:").map(|s| clip(s.trim(), 100))) }
        if matches!(ty.as_str(), "response" | "resource" | "revisit") { bytes += len as u64; if let Some(u) = field("WARC-Target-URI") { let host = u.split_once("://").map_or(u.as_str(), |(_, r)| r).split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("").to_string(); *hosts.entry(clip(&host, 100)).or_default() += 1; } }
        if ty == "response" && body.starts_with(b"HTTP/") { let code = String::from_utf8_lossy(&body[..body.len().min(20)]).split_whitespace().nth(1).map(|c| c.to_string()).unwrap_or_default(); if !code.is_empty() { *statuses.entry(format!("{}xx", clip(&code, 3).chars().next().unwrap_or('?'))).or_default() += 1; } }
        n += 1;
        p += he + 4 + len + 4;
        if !truncated && plain.get(p - 4..p).is_some_and(|t| t != b"\r\n\r\n") && p <= plain.len() { truncated = true }
        if truncated { break }
    }
    let mut s = Section::new("WARC archive");
    s.kv("WARC version", version.unwrap_or_default()).kv("Records", n);
    if let Some(sw) = software { s.kv("Written by", sw); }
    dates.sort();
    if let (Some(a), Some(b)) = (dates.first(), dates.last()) { s.kv("First record", a).kv("Last record", b); }
    let list = |m: BTreeMap<String, usize>, top: usize| { let mut v: Vec<_> = m.into_iter().collect(); v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0))); v.into_iter().take(top).map(|(k, c)| format!("{k}: {c}")).collect::<Vec<_>>() };
    s.list("Record types", list(types, 20));
    s.kv("Captured content", human_size(bytes));
    s.list("Hosts captured", list(hosts, 25));
    s.list("HTTP status classes", list(statuses, 10));
    if gz { s.kv("Uncompressed size", human_size(plain.len() as u64)); }
    if truncated { s.kv("Note", "the archive ends inside a record or has an invalid record boundary"); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: &[u8] = include_bytes!("testdata/web_test.warc");
    const WGZ: &[u8] = include_bytes!("testdata/web_test.warc.gz");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn plain_and_gzip_match_warcio() {
        assert!(sniff(W) && sniff(WGZ) && label(WGZ).contains("gzip") && !sniff(b"WARC/") && !sniff(b"\x1f\x8b\x08\0\0\0\0\0\0\0"));
        for f in [W, WGZ] {
            let s = parse(f).unwrap();
            assert_eq!((kv(&s, "WARC version").as_str(), kv(&s, "Records").as_str(), kv(&s, "Written by").as_str()), ("1.0", "6", "testcrawler/1.0"));
            assert_eq!(kv(&s, "Record types"), "response: 3 | request: 1 | resource: 1 | warcinfo: 1");
            assert_eq!(kv(&s, "Hosts captured"), "example.test: 3 | cdn.example.net: 1");
            assert_eq!(kv(&s, "HTTP status classes"), "2xx: 2 | 4xx: 1");
            assert!(kv(&s, "First record").starts_with("2026-12-10T"));
        }
    }

    #[test]
    fn truncation_is_flagged_and_damage_is_safe() {
        assert!(kv(&parse(&W[..W.len() - 40]).unwrap(), "Note").contains("ends inside a record"));
        for f in [W, WGZ] { for cut in (0..f.len()).step_by(17) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
    }
}
