//! Dependency list embedded by cargo-auditable in Rust ELF executables.
use crate::model::*;
use std::io::Read;

fn payload(d: &[u8]) -> Option<&[u8]> {
    let elf = goblin::elf::Elf::parse(d).ok()?;
    let sh = elf.section_headers.iter().find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(".dep-v0"))?;
    let off = sh.sh_offset as usize;
    d.get(off..off.checked_add(sh.sh_size as usize)?)
}

pub fn sections(d: &[u8]) -> Vec<Section> {
    let Some(raw) = payload(d) else { return Vec::new() };
    let mut json = Vec::new();
    if flate2::read::ZlibDecoder::new(raw).take(8 << 20).read_to_end(&mut json).is_err() { return Vec::new() }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&json) else { return Vec::new() };
    let Some(pkgs) = v.get("packages").and_then(|p| p.as_array()) else { return Vec::new() };
    let text = |p: &serde_json::Value, k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(100).collect::<String>();
    let (mut runtime, mut build, mut foreign) = (Vec::new(), Vec::new(), 0usize);
    let mut root = None;
    for p in pkgs.iter().take(20_000) {
        let entry = format!("{} {}", text(p, "name"), text(p, "version"));
        if p.get("root").and_then(|r| r.as_bool()) == Some(true) { root = Some(entry); continue }
        if !matches!(text(p, "source").as_str(), "crates.io" | "local" | "") { foreign += 1 }
        if text(p, "kind") == "build" { build.push(entry) } else { runtime.push(entry) }
    }
    let mut s = Section::new("Rust dependencies (cargo-auditable)");
    if let Some(r) = root { s.kv("Crate", r); }
    s.kv("Packages", pkgs.len()).kv("Runtime dependencies", runtime.len()).kv("Build-only dependencies", build.len());
    if foreign > 0 { s.kv("From git or custom registries", foreign); }
    let mut out = vec![s];
    for (title, list) in [("Runtime dependencies", runtime), ("Build-only dependencies", build)] {
        if !list.is_empty() { let mut l = Section::new(title); l.list(title, cap(list, 200)); out.push(l); }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const BIN: &[u8] = include_bytes!("testdata/rust_audit.elf");

    fn row(sec: &str, key: &str) -> String {
        match sections(BIN).iter().find(|s| s.title == sec).and_then(|s| s.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            None => panic!("{key}"),
        }
    }

    #[test]
    fn matches_embedded_json() {
        let t = "Rust dependencies (cargo-auditable)";
        assert_eq!((row(t, "Crate").as_str(), row(t, "Packages").as_str(), row(t, "Runtime dependencies").as_str(), row(t, "Build-only dependencies").as_str()), ("sample_tool 0.1.0", "6", "2", "3"));
        assert_eq!(row("Runtime dependencies", "Runtime dependencies"), "itoa 1.0.19 | memchr 2.8.4");
        assert!(row("Build-only dependencies", "Build-only dependencies").starts_with("cc "));
    }

    #[test]
    fn other_binaries_and_damage_are_quiet() {
        assert!(sections(include_bytes!("testdata/go_demo.elf")).is_empty());
        for n in (0..BIN.len()).step_by(1999) { let _ = sections(&BIN[..n]); }
        let mut b = BIN.to_vec();
        for i in (0..b.len()).step_by(4099) { b[i] ^= 0xff; let _ = sections(&b); }
    }
}
