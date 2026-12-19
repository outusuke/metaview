//! Go build information embedded in Go executables (ELF, PE and Mach-O).
use crate::model::*;

const MAGIC: &[u8; 14] = b"\xff Go buildinf:";
const SHOWN: [&str; 10] = ["-buildmode", "-compiler", "-trimpath", "-tags", "CGO_ENABLED", "GOOS", "GOARCH", "GOAMD64", "vcs", "vcs.modified"];

fn uvarint(d: &[u8], p: &mut usize) -> Option<usize> {
    let (mut v, mut shift) = (0usize, 0u32);
    for _ in 0..9 {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 { return Some(v) }
        shift += 7;
    }
    None
}

fn string<'a>(d: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let n = uvarint(d, p)?;
    if n > 1 << 22 { return None }
    let b = d.get(*p..*p + n)?;
    *p += n;
    Some(b)
}

fn find(d: &[u8]) -> Option<usize> { (0..d.len().saturating_sub(32)).step_by(16).find(|&p| d[p..].starts_with(MAGIC) && d[p + 15] & 2 != 0) }

fn clean(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(200).collect() }

pub fn sections(d: &[u8]) -> Vec<Section> {
    let Some(p0) = find(d) else { return Vec::new() };
    let mut p = p0 + 32;
    let (Some(version), Some(info)) = (string(d, &mut p), string(d, &mut p)) else { return Vec::new() };
    let version = String::from_utf8_lossy(version);
    let info = String::from_utf8_lossy(if info.len() > 32 { &info[16..info.len() - 16] } else { info }).to_string();
    let mut s = Section::new("Go build information");
    s.kv("Go version", clean(&version)).kv("Pointer size", format!("{} bytes", d[p0 + 14]));
    let (mut deps, mut settings, mut replaced) = (Vec::new(), Vec::new(), 0usize);
    let mut ldflags = false;
    for line in info.lines().take(5000) {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["path", p] => { s.kv("Main package", clean(p)); }
            ["mod", m, v, ..] => { s.kv("Main module", format!("{} {}", clean(m), clean(v)).trim().to_string()); }
            ["dep", m, v, ..] => deps.push(format!("{} {}", clean(m), clean(v)).trim().to_string()),
            ["=>", m, ..] => { replaced += 1; if !(m.starts_with('.') || m.starts_with('/') || m.contains(":\\")) { if let Some(l) = deps.last_mut() { l.push_str(&format!(" => {}", clean(m))) } } else if let Some(l) = deps.last_mut() { l.push_str(" (replaced locally)") } }
            ["build", kv] => {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                if k.contains("ldflags") || k.contains("gcflags") || k.contains("asmflags") || k.starts_with("CGO_") && k != "CGO_ENABLED" { ldflags = true }
                else if SHOWN.contains(&k) { settings.push(format!("{k}={}", clean(v))) }
                else if k == "vcs.revision" { settings.push(format!("{k}={}", clean(&v.chars().take(40).collect::<String>()))) }
                else if k == "vcs.time" { settings.push(format!("{k}={}", clean(v))) }
            }
            _ => {}
        }
    }
    s.kv("Dependencies", deps.len());
    if replaced > 0 { s.kv("Replaced modules", replaced); }
    s.kv("Compiler flags recorded", if ldflags { "yes (values not shown)" } else { "no" });
    let mut out = vec![s];
    if !deps.is_empty() { let mut l = Section::new("Go modules"); l.list("Dependencies", cap(deps, 150)); out.push(l); }
    if !settings.is_empty() { let mut l = Section::new("Go build settings"); l.list("Settings", settings); out.push(l); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const BIN: &[u8] = include_bytes!("testdata/go_demo.elf");

    fn row(d: &[u8], sec: &str, key: &str) -> String {
        let s = sections(d);
        match s.iter().find(|s| s.title == sec).and_then(|s| s.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            None => panic!("{key}"),
        }
    }

    #[test]
    fn matches_go_version_m() {
        let g = |k| row(BIN, "Go build information", k);
        assert_eq!((g("Go version").as_str(), g("Main package").as_str(), g("Main module").as_str(), g("Dependencies").as_str()), ("go1.24.7", "example.com/demo", "example.com/demo (devel)", "1"));
        assert_eq!(row(BIN, "Go modules", "Dependencies"), "example.org/helper v1.2.3 (replaced locally)");
        assert!(row(BIN, "Go build settings", "Settings").contains("GOARCH=amd64 | GOOS=linux"));
    }

    #[test]
    fn flag_values_and_local_paths_are_not_shown() {
        let dump = format!("{:?}", sections(BIN).iter().map(|s| s.rows.clone()).collect::<Vec<_>>());
        assert!(!dump.contains("hunter2") && !dump.contains("../dep"));
    }

    #[test]
    fn not_a_go_binary() {
        assert!(sections(include_bytes!("testdata/net_app.exe")).is_empty());
        for n in (0..BIN.len().min(6000)).step_by(37) { let _ = sections(&BIN[..n]); }
    }
}
