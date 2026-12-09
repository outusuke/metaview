//! Windows Registry export files (.reg), both the UTF-16 "Version 5.00" and the legacy ANSI "REGEDIT4" forms.
use crate::model::*;
use std::collections::{BTreeMap, BTreeSet};

const PERSISTENCE: [(&str, &str); 7] = [
    ("\\currentversion\\run", "autorun entry"), ("\\currentversion\\runonce", "run-once entry"), ("\\image file execution options\\", "debugger hijack point (IFEO)"),
    ("\\winlogon", "Winlogon setting"), ("\\currentcontrolset\\services\\", "service definition"), ("\\appinit_dlls", "AppInit DLLs"), ("\\currentversion\\policies\\explorer\\run", "policy autorun entry"),
];

fn decode(d: &[u8]) -> Option<String> {
    if d.len() > 64 << 20 { return None }
    if d.starts_with(&[0xff, 0xfe]) {
        let u: Vec<u16> = d[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16(&u).ok();
    }
    let d = d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d);
    if d.contains(&0) { return None }
    Some(String::from_utf8_lossy(d).into_owned())
}

fn header(t: &str) -> Option<&str> { let l = t.lines().next()?.trim(); (l == "Windows Registry Editor Version 5.00" || l == "REGEDIT4" || l == "Windows Registry Editor Version 5.1").then_some(l) }

pub fn sniff(d: &[u8]) -> bool { d.len() < 40 << 20 && (d.starts_with(&[0xff, 0xfe]) || d.starts_with(b"Windows Registry") || d.starts_with(b"REGEDIT4") || d.starts_with(b"\xef\xbb\xbfWindows")) && decode(&d[..d.len().min(256).max(2) & !1]).is_some_and(|t| header(t.trim_start_matches('\u{feff}').trim_start()).is_some() || t.trim_start_matches('\u{feff}').starts_with("Windows Registry Editor") || t.starts_with("REGEDIT4"))
}

pub fn label() -> &'static str { "Windows registry export (.reg)" }

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(150).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let text = decode(d).ok_or("not a text registry export")?;
    let text = text.trim_start_matches('\u{feff}');
    let version = header(text).ok_or("missing registry export header")?;
    let (mut keys, mut deleted_keys, mut values, mut deleted_values) = (BTreeSet::new(), 0usize, 0usize, 0usize);
    let (mut types, mut roots): (BTreeMap<&str, usize>, BTreeMap<String, usize>) = (BTreeMap::new(), BTreeMap::new());
    let (mut cur, mut findings, mut pending) = (String::new(), BTreeSet::new(), String::new());
    for raw in text.lines().skip(1) {
        let line = raw.trim();
        let line = if !pending.is_empty() { pending.push_str(line); std::mem::take(&mut pending) } else { line.to_string() };
        if line.ends_with('\\') && line.contains("=hex") { pending = line.trim_end_matches('\\').to_string(); continue }
        if line.is_empty() || line.starts_with(';') { continue }
        if let Some(k) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if let Some(k) = k.strip_prefix('-') { deleted_keys += 1; cur.clear(); findings.insert(format!("Deletes key {}", clip(k))); continue }
            cur = k.to_string();
            if keys.len() < 500_000 { keys.insert(cur.to_ascii_lowercase()); }
            *roots.entry(clip(k.split('\\').next().unwrap_or(k))).or_default() += 1;
            continue
        }
        if cur.is_empty() { continue }
        let Some((name, val)) = line.split_once('=') else { continue };
        values += 1;
        if val == "-" { deleted_values += 1; continue }
        let ty = if val.starts_with('"') { "string" } else if val.starts_with("dword:") { "dword" } else if val.starts_with("hex(7)") { "multi-string" } else if val.starts_with("hex(2)") { "expandable string" } else if val.starts_with("hex(b)") { "qword" } else if val.starts_with("hex") { "binary" } else { "other" };
        *types.entry(ty).or_default() += 1;
        let lk = format!("{}\\", cur.to_ascii_lowercase());
        if let Some((_, what)) = PERSISTENCE.iter().find(|(p, _)| lk.contains(p) || lk.ends_with(&format!("{p}\\"))) {
            if what.starts_with("service") && !(name.eq_ignore_ascii_case("\"ImagePath\"")) { continue }
            findings.insert(format!("Sets {what}: {} in {}", clip(name), clip(cur.rsplit('\\').next().unwrap_or(&cur))));
        }
    }
    let mut s = Section::new("Registry export");
    s.kv("Header", version).kv("Keys", keys.len()).kv("Values set", values - deleted_values);
    if deleted_keys + deleted_values > 0 { s.kv("Deletions", format!("{deleted_keys} keys, {deleted_values} values")); }
    s.list("Root keys", roots.into_iter().map(|(k, n)| format!("{k}: {n}")).collect());
    s.list("Value types", types.into_iter().map(|(k, n)| format!("{k}: {n}")).collect());
    let mut out = vec![s];
    if !findings.is_empty() { let mut f = Section::new("Findings"); f.list("Notable changes", findings.into_iter().take(50).collect()); out.push(f); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const V5: &[u8] = include_bytes!("testdata/reg_test.reg");
    const V4: &[u8] = include_bytes!("testdata/reg_old.reg");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn utf16_export_is_summarised_with_persistence_findings() {
        assert!(sniff(V5) && sniff(V4) && !sniff(b"hello") && !sniff(&[0xff, 0xfe, b'a', 0]));
        let s = parse(V5).unwrap();
        assert_eq!(kv(&s, "Registry export", "Header"), "Windows Registry Editor Version 5.00");
        assert_eq!((kv(&s, "Registry export", "Keys").as_str(), kv(&s, "Registry export", "Values set").as_str()), ("3", "7"));
        assert_eq!(kv(&s, "Registry export", "Deletions"), "1 keys, 1 values");
        assert_eq!(kv(&s, "Registry export", "Value types"), "binary: 1 | dword: 1 | multi-string: 1 | string: 4");
        let f = kv(&s, "Findings", "Notable changes");
        for want in ["Sets autorun entry: \"Updater\" in Run", "debugger hijack point (IFEO): \"Debugger\"", "Deletes key HKEY_CURRENT_USER\\Software\\OldDemo"] { assert!(f.contains(want), "{want}: {f}"); }
    }

    #[test]
    fn legacy_ansi_form_and_damage() {
        let s = parse(V4).unwrap();
        assert_eq!((kv(&s, "Registry export", "Header").as_str(), kv(&s, "Registry export", "Root keys").as_str()), ("REGEDIT4", "HKEY_CLASSES_ROOT: 1"));
        assert!(s.len() == 1);
        for f in [V5, V4] { for cut in 0..f.len() { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
    }
}
