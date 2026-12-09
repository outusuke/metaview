//! HTTP Archive (.har) browser captures: what was requested, from where, and what credentials the capture exposes. Values are never shown.
use crate::model::*;
use serde_json::Value as J;
use std::collections::{BTreeMap, BTreeSet};

const MAX_SIZE: usize = 256 << 20;
const AUTH_HEADERS: [&str; 5] = ["authorization", "proxy-authorization", "x-api-key", "x-auth-token", "x-csrf-token"];
const CREDENTIAL_WORDS: [&str; 10] = ["token", "password", "passwd", "secret", "apikey", "api_key", "api-key", "session", "sid", "jwt"];

fn load(d: &[u8]) -> Option<J> {
    if d.len() > MAX_SIZE || !d.trim_ascii_start().starts_with(b"{") { return None }
    let t = std::str::from_utf8(d).ok()?;
    if !t.contains("\"entries\"") || !t.contains("\"log\"") { return None }
    let j: J = serde_json::from_str(t).ok()?;
    (j["log"]["entries"].is_array() && j["log"].is_object()).then_some(j)
}

pub fn sniff(d: &[u8]) -> bool { load(d).is_some() }

pub fn label() -> &'static str { "HTTP Archive (HAR)" }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

fn tally(items: impl Iterator<Item = String>, top: usize) -> Vec<String> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for i in items { *m.entry(i).or_default() += 1 }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.into_iter().take(top).map(|(k, n)| format!("{k}: {n}")).collect()
}

fn split_url(u: &str) -> (&str, &str, &str, &str) {
    let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
    let (hostport, path) = rest.find(['/', '?']).map_or((rest, ""), |i| (&rest[..i], &rest[i..]));
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    (scheme, hostport, path, query.split('#').next().unwrap_or(""))
}

fn credential_like(name: &str) -> bool { let n = name.to_ascii_lowercase(); CREDENTIAL_WORDS.iter().any(|w| n.contains(w)) }

fn header_names(v: &J) -> Vec<String> { v.as_array().into_iter().flatten().filter_map(|h| h["name"].as_str()).map(str::to_ascii_lowercase).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let j = load(d).ok_or("not a HAR file")?;
    let log = &j["log"];
    let entries: Vec<&J> = log["entries"].as_array().map(|a| a.iter().take(500_000).collect()).unwrap_or_default();
    let mut s = Section::new("HAR capture");
    s.kv("Format version", clip(log["version"].as_str().unwrap_or("?"), 20));
    if let Some(n) = log["creator"]["name"].as_str() { s.kv("Recorded by", format!("{} {}", clip(n, 60), clip(log["creator"]["version"].as_str().unwrap_or(""), 30)).trim().to_string()); }
    if let Some(n) = log["browser"]["name"].as_str() { s.kv("Browser", format!("{} {}", clip(n, 60), clip(log["browser"]["version"].as_str().unwrap_or(""), 30)).trim().to_string()); }
    let pages: Vec<String> = log["pages"].as_array().into_iter().flatten().take(100).map(|p| clip(p["title"].as_str().unwrap_or("(untitled)"), 120)).collect();
    s.kv("Pages", pages.len()).kv("Requests", entries.len());
    s.list("Page titles", pages);

    let times: Vec<&str> = entries.iter().filter_map(|e| e["startedDateTime"].as_str()).collect();
    if let (Some(a), Some(b)) = (times.iter().min(), times.iter().max()) { s.kv("First request", clip(a, 40)).kv("Last request started", clip(b, 40)); }
    let urls: Vec<&str> = entries.iter().filter_map(|e| e["request"]["url"].as_str()).collect();
    s.list("Hosts", tally(urls.iter().map(|u| clip(split_url(u).1, 100)), 25));
    s.list("Methods", tally(entries.iter().map(|e| clip(e["request"]["method"].as_str().unwrap_or("?"), 10)), 10));
    s.list("Status", tally(entries.iter().map(|e| match e["response"]["status"].as_i64().unwrap_or(0) { 0 => "no response".to_string(), c => format!("{}xx", c / 100) }), 10));
    s.list("Content types", tally(entries.iter().filter_map(|e| e["response"]["content"]["mimeType"].as_str()).map(|m| clip(m.split(';').next().unwrap_or(""), 60)), 10));
    let body: i64 = entries.iter().map(|e| e["response"]["content"]["size"].as_i64().unwrap_or(0).max(0)).sum();
    s.kv("Response body size", human_size(body as u64));
    let failed: Vec<String> = entries.iter().filter(|e| e["response"]["status"].as_i64().unwrap_or(0) >= 400 || e["response"]["status"].as_i64() == Some(0)).take(25).map(|e| format!("{} {} -> {}", clip(e["request"]["method"].as_str().unwrap_or("?"), 10), clip(e["request"]["url"].as_str().unwrap_or("?"), 150), e["response"]["status"].as_i64().unwrap_or(0))).collect();
    s.list("Failed requests", failed);

    let first_host = urls.first().map(|u| split_url(u).1.to_string());
    let third: BTreeSet<String> = urls.iter().map(|u| split_url(u).1.to_string()).filter(|h| Some(h) != first_host.as_ref()).take(50).map(|h| clip(&h, 100)).collect();
    if !third.is_empty() { s.list("Other hosts contacted", third.into_iter().collect()); }

    let mut notes = Vec::new();
    let (mut auth, mut cookies_sent, mut cookies_set) = (BTreeSet::new(), 0usize, 0usize);
    let (mut url_params, mut body_fields, mut plain_http) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for e in &entries {
        let req = &e["request"];
        let (scheme, host, path, query) = split_url(req["url"].as_str().unwrap_or(""));
        for h in header_names(&req["headers"]) { if AUTH_HEADERS.contains(&h.as_str()) { auth.insert(format!("{h} to {}", clip(host, 80))); } }
        cookies_sent += req["cookies"].as_array().map_or(0, Vec::len);
        cookies_set += e["response"]["cookies"].as_array().map_or(0, Vec::len);
        for p in query.split('&').filter(|p| !p.is_empty()) { let k = p.split('=').next().unwrap_or(""); if credential_like(k) { url_params.insert(format!("{} in {}{}", clip(k, 40), clip(host, 80), clip(path, 60))); } }
        if let Some(t) = req["postData"]["text"].as_str() {
            if let Ok(J::Object(o)) = serde_json::from_str::<J>(t) { for k in o.keys().filter(|k| credential_like(k)) { body_fields.insert(format!("{} sent to {}{}", clip(k, 40), clip(host, 80), clip(path, 60))); } }
        }
        for p in req["postData"]["params"].as_array().into_iter().flatten() { if let Some(k) = p["name"].as_str().filter(|k| credential_like(k)) { body_fields.insert(format!("{} sent to {}{}", clip(k, 40), clip(host, 80), clip(path, 60))); } }
        let local = host.starts_with("127.") || host.starts_with("localhost") || host.starts_with("[::1]");
        if scheme == "http" && !local { plain_http.insert(clip(host, 100)); }
    }
    if !auth.is_empty() { notes.push(format!("Credentials in request headers: {}", auth.into_iter().take(10).collect::<Vec<_>>().join("; "))); }
    if cookies_sent + cookies_set > 0 { notes.push(format!("{cookies_sent} cookie(s) sent and {cookies_set} set; session cookies in this file could be reused to impersonate the account")); }
    if !url_params.is_empty() { notes.push(format!("Credential-like query parameters in URLs: {}", url_params.into_iter().take(10).collect::<Vec<_>>().join("; "))); }
    if !body_fields.is_empty() { notes.push(format!("Credential-like fields in request bodies: {}", body_fields.into_iter().take(10).collect::<Vec<_>>().join("; "))); }
    if !plain_http.is_empty() { notes.push(format!("Unencrypted http:// requests to: {}", plain_http.into_iter().take(10).collect::<Vec<_>>().join(", "))); }
    if !notes.is_empty() { notes.push("Values are not shown here, but they are stored in the file: treat it as sensitive before sharing".into()); }
    let mut out = vec![s];
    if !notes.is_empty() { let mut n = Section::new("Sensitive data"); n.list("Findings", notes); out.push(n); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HAR: &[u8] = include_bytes!("testdata/net_test.har");

    fn find<'a>(s: &'a [Section], title: &str, key: &str) -> &'a Value {
        s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v).unwrap_or_else(|| panic!("{title}/{key}"))
    }
    fn text<'a>(s: &'a [Section], k: &str) -> &'a str { match find(s, "HAR capture", k) { Value::Text(x) => x, v => panic!("{v:?}") } }
    fn list<'a>(s: &'a [Section], t: &str, k: &str) -> &'a [String] { match find(s, t, k) { Value::List(x) => x, v => panic!("{v:?}") } }

    #[test]
    fn capture_summary_matches_the_recording() {
        assert!(sniff(HAR) && !sniff(b"{\"log\": 1}") && !sniff(b"{\"entries\": []}"));
        let s = parse(HAR).unwrap();
        assert_eq!((text(&s, "Requests"), text(&s, "Pages"), text(&s, "Format version"), text(&s, "Recorded by")), ("5", "1", "1.2", "Playwright 1.63.0"));
        assert_eq!(text(&s, "Browser"), "chromium 158.0.8127.88");
        assert_eq!(list(&s, "HAR capture", "Page titles"), ["HAR test"]);
        assert_eq!(list(&s, "HAR capture", "Methods"), ["GET: 4", "POST: 1"]);
        assert_eq!(list(&s, "HAR capture", "Status"), ["2xx: 4", "4xx: 1"]);
        assert_eq!(text(&s, "Response body size"), "718 B");
        assert_eq!(list(&s, "HAR capture", "Failed requests"), ["GET http://127.0.0.1:8765/missing -> 404"]);
        assert_eq!(text(&s, "First request"), "2026-12-09T00:43:06.418Z");
    }

    #[test]
    fn credentials_are_reported_by_name_never_by_value() {
        let s = parse(HAR).unwrap();
        let f = list(&s, "Sensitive data", "Findings");
        assert!(f.iter().any(|x| x == "Credentials in request headers: authorization to 127.0.0.1:8765"), "{f:?}");
        assert!(f.iter().any(|x| x.starts_with("Credential-like query parameters in URLs: token in 127.0.0.1:8765/api/login")));
        assert!(f.iter().any(|x| x.starts_with("Credential-like fields in request bodies: password sent to 127.0.0.1:8765/api/login")));
        assert!(f.iter().any(|x| x.starts_with("4 cookie(s) sent and 1 set")));
        let all = format!("{s:?}");
        for secret in ["secret-token-value", "hunter2", "abc123", "xyz789"] { assert!(!all.contains(secret), "{secret} leaked"); }
    }

    #[test]
    fn plain_http_to_remote_hosts_and_third_parties() {
        let har = br#"{"log":{"version":"1.2","entries":[
          {"startedDateTime":"2026-01-01T00:00:00Z","request":{"method":"GET","url":"https://a.example/","headers":[],"cookies":[]},"response":{"status":200,"content":{"size":10,"mimeType":"text/html"}}},
          {"startedDateTime":"2026-01-01T00:00:01Z","request":{"method":"GET","url":"http://tracker.test/p?api_key=1","headers":[],"cookies":[]},"response":{"status":0,"content":{"size":-1}}}]}}"#;
        let s = parse(har).unwrap();
        assert_eq!(list(&s, "HAR capture", "Other hosts contacted"), ["tracker.test"]);
        let f = list(&s, "Sensitive data", "Findings");
        assert!(f.iter().any(|x| x == "Unencrypted http:// requests to: tracker.test") && f.iter().any(|x| x.contains("api_key in tracker.test/p")), "{f:?}");
        assert_eq!(list(&s, "HAR capture", "Status"), ["2xx: 1", "no response: 1"]);
    }

    #[test]
    fn damaged_input_never_panics() {
        for cut in (0..HAR.len()).step_by(101) { let _ = sniff(&HAR[..cut]); let _ = parse(&HAR[..cut]); }
        let _ = parse(br#"{"log":{"entries":[1,null,{"request":5,"response":[]}]}}"#);
    }
}
