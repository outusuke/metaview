//! Internet shortcuts: Windows .url, macOS .webloc / .inetloc. The target and any remote icon paths are checked for tricks that leak credentials or run code.
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool {
    let t = d.get(..d.len().min(8192)).unwrap_or(d);
    let t = String::from_utf8_lossy(t);
    let t = t.trim_start_matches('\u{feff}').trim_start();
    t.to_ascii_lowercase().starts_with("[internetshortcut]") || (t.starts_with("<?xml") && t.contains("<key>URL</key>") && t.contains("<plist") && d.len() < 8192)
}

pub fn label(d: &[u8]) -> &'static str { if String::from_utf8_lossy(&d[..d.len().min(200)]).to_ascii_lowercase().contains("internetshortcut") { "Windows internet shortcut (.url)" } else { "macOS web location (.webloc)" } }

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(300).collect() }

fn scheme(u: &str) -> String { u.split_once(':').map_or(String::new(), |(s, _)| s.to_ascii_lowercase()) }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not an internet shortcut".into()) }
    let t = String::from_utf8_lossy(&d[..d.len().min(8192)]).into_owned();
    let (mut url, mut icon, mut extra) = (String::new(), String::new(), Vec::new());
    if t.to_ascii_lowercase().contains("[internetshortcut]") {
        for l in t.lines().map(str::trim) {
            let Some((k, v)) = l.split_once('=') else { continue };
            match k.trim().to_ascii_lowercase().as_str() { "url" => url = v.trim().to_string(), "iconfile" => icon = v.trim().to_string(), "workingdirectory" | "hotkey" | "iconindex" | "showcommand" => extra.push(format!("{} = {}", k.trim(), clip(v.trim()))), _ => {} }
        }
    } else if let Some(i) = t.find("<key>URL</key>") {
        let rest = &t[i + 14..];
        if let (Some(a), Some(b)) = (rest.find("<string>"), rest.find("</string>")) { if a < b { url = rest[a + 8..b].replace("&amp;", "&") } }
    }
    if url.is_empty() { return Err("shortcut has no URL".into()) }
    let mut s = Section::new("Internet shortcut");
    s.kv("Target", clip(&url)).kv("Scheme", scheme(&url));
    if let Some(h) = url.split_once("://").map(|(_, r)| r.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("").to_string()).filter(|h| !h.is_empty()) { s.kv("Host", clip(&h)); }
    if !icon.is_empty() { s.kv("Icon file", clip(&icon)); }
    s.list("Other settings", extra);
    let mut notes = Vec::new();
    let sc = scheme(&url);
    if matches!(sc.as_str(), "file" | "javascript" | "data" | "vbscript" | "ms-msdt" | "search-ms" | "ms-officecmd" | "smb") { notes.push(format!("The {sc}: scheme can open local files or run code rather than just browse a website")) }
    if url.starts_with("\\\\") { notes.push("The target is a network share (UNC path); opening it sends the user's Windows credentials to that host".into()) }
    if icon.starts_with("\\\\") || icon.to_ascii_lowercase().starts_with("http") || icon.to_ascii_lowercase().starts_with("file://") { notes.push("The icon is loaded from a remote location; viewing the file in Explorer can leak the user's Windows credentials to that host".into()) }
    if url.contains('@') && url.split("://").nth(1).is_some_and(|r| r.split('/').next().unwrap_or("").contains('@')) { notes.push("The URL contains embedded credentials or a misleading user part before the host".into()) }
    if url.len() > 2000 { notes.push("Unusually long URL".into()) }
    let mut out = vec![s];
    if !notes.is_empty() { let mut f = Section::new("Findings"); f.list("Notes", notes); out.push(f); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn url_file_with_remote_icon() {
        let f = b"[InternetShortcut]\r\nURL=https://user@docs.example.test/page?x=1\r\nIconFile=\\\\198.51.100.7\\share\\i.ico\r\nIconIndex=1\r\n";
        assert!(sniff(f) && label(f) == "Windows internet shortcut (.url)");
        let s = parse(f).unwrap();
        assert_eq!((kv(&s, "Internet shortcut", "Scheme").as_str(), kv(&s, "Internet shortcut", "Host").as_str()), ("https", "docs.example.test"));
        let n = kv(&s, "Findings", "Notes");
        assert!(n.contains("icon is loaded from a remote location") && n.contains("embedded credentials"), "{n}");
    }

    #[test]
    fn webloc_and_dangerous_schemes() {
        let w = b"<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>URL</key><string>file:///Applications/Calculator.app</string></dict></plist>";
        assert!(sniff(w) && label(w) == "macOS web location (.webloc)");
        assert!(kv(&parse(w).unwrap(), "Findings", "Notes").contains("file: scheme"));
        let plain = b"[InternetShortcut]\nURL=https://example.test/\n";
        assert_eq!(parse(plain).unwrap().len(), 1);
        assert!(!sniff(b"<?xml version=\"1.0\"?><plist><dict><key>Name</key></dict></plist>") && !sniff(b"hello") && parse(b"[InternetShortcut]\nFoo=1\n").is_err());
        for cut in 0..w.len() { let _ = sniff(&w[..cut]); let _ = parse(&w[..cut]); }
    }
}
