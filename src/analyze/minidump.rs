//! Windows minidump (.dmp) crash dumps: OS, architecture, crashing exception and module names. Memory, command line and file paths are never shown.
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 32 && d.starts_with(b"MDMP") && le16(d, 4) == Some(0xA793) && le32(d, 8).is_some_and(|n| n > 0 && n < 4096) }

pub fn label(_: &[u8]) -> &'static str { "Windows minidump" }

fn base(p: &str) -> String { p.rsplit(['\\', '/']).next().unwrap_or(p).chars().filter(|c| !c.is_control()).take(80).collect() }

fn utf16(d: &[u8], rva: usize) -> Option<String> {
    let n = le32(d, rva)? as usize;
    let b = d.get(rva + 4..rva.checked_add(4)?.checked_add(n.min(1024))?)?;
    String::from_utf16(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).ok()
}

fn exception(code: u32) -> String {
    let n = match code {
        0xC0000005 => "access violation", 0xC00000FD => "stack overflow", 0xC0000094 => "integer divide by zero", 0xC000001D => "illegal instruction", 0xC0000374 => "heap corruption", 0xC0000409 => "stack buffer overrun / fail-fast",
        0xC0000096 => "privileged instruction", 0xC000013A => "Ctrl+C", 0x80000003 => "breakpoint", 0x80000004 => "single step", 0xE06D7363 => "C++ exception", 0xE0434352 => ".NET exception", 0xC0000025 => "non-continuable exception", 0xC0000017 => "no memory", 0xC0000142 => "DLL initialisation failed",
        _ => return format!("0x{code:08X}"),
    };
    format!("0x{code:08X} ({n})")
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a minidump".into()) }
    let (n, dir) = (le32(d, 8).unwrap() as usize, le32(d, 12).ok_or("truncated")? as usize);
    let (ts, flags) = (le32(d, 20).unwrap_or(0), le64(d, 24).unwrap_or(0));
    let mut s = Section::new("Windows minidump");
    if ts > 0 { s.kv("Dump time", fmt_unix(ts as i64)); }
    let mut kinds = vec![];
    if flags & 2 != 0 { kinds.push("full memory") }
    if flags & 4 != 0 { kinds.push("handle data") }
    if flags & 0x1000 != 0 { kinds.push("thread info") }
    s.kv("Dump contents", if kinds.is_empty() { "minimal".to_string() } else { kinds.join(", ") });
    let streams: Vec<(u32, usize, usize)> = (0..n).filter_map(|i| { let o = dir.checked_add(i * 12)?; Some((le32(d, o)?, le32(d, o + 4)? as usize, le32(d, o + 8)? as usize)) }).collect();
    let get = |t: u32| streams.iter().find(|x| x.0 == t).map(|x| (x.2, x.1));
    if let Some((o, _)) = get(7) {
        if let (Some(arch), Some(maj), Some(min), Some(build)) = (le16(d, o), le32(d, o + 8), le32(d, o + 12), le32(d, o + 16)) {
            s.kv("Architecture", match arch { 0 => "x86", 5 => "ARM", 6 => "Itanium", 9 => "x64", 12 => "ARM64", _ => "other" });
            s.kv("Windows version", format!("{maj}.{min} build {build}")).kv("Processors", d.get(o + 6).copied().unwrap_or(0));
            s.kv("Product type", match d.get(o + 7) { Some(1) => "workstation", Some(2) => "domain controller", Some(3) => "server", _ => "unknown" });
        }
    }
    let mut mods: Vec<(u64, u64, String)> = vec![];
    if let Some((o, _)) = get(4) {
        for i in 0..le32(d, o).unwrap_or(0).min(4096) as usize {
            let m = o + 4 + i * 108;
            if let (Some(b), Some(sz), Some(nr)) = (le64(d, m), le32(d, m + 8), le32(d, m + 20)) { mods.push((b, sz as u64, utf16(d, nr as usize).map(|p| base(&p)).unwrap_or_default())); }
        }
    }
    if let Some(m) = mods.first() { s.kv("Executable", &m.2); }
    if let Some((o, _)) = get(3) { s.kv("Threads", le32(d, o).unwrap_or(0)); }
    s.kv("Modules", mods.len());
    if let Some((o, _)) = get(6) {
        if let (Some(tid), Some(code), Some(addr)) = (le32(d, o), le32(d, o + 8), le64(d, o + 24)) {
            s.kv("Exception", exception(code)).kv("Crashing thread ID", tid).kv("Exception address", format!("0x{addr:X}"));
            if let Some(m) = mods.iter().find(|m| addr >= m.0 && addr < m.0 + m.1) { s.kv("Crashing module", format!("{} + 0x{:X}", m.2, addr - m.0)); }
        }
    }
    if let Some((o, _)) = get(15) { if let Some(pid) = le32(d, o + 8) { s.kv("Process ID", pid); if le32(d, o + 4).is_some_and(|f| f & 2 != 0) { if let Some(t) = le32(d, o + 12) { s.kv("Process started", fmt_unix(t as i64)); } } } }
    s.list("Modules loaded", cap(mods.iter().map(|m| m.2.clone()).collect(), 40));
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const D: &[u8] = include_bytes!("testdata/win_crash.dmp");

    fn kv(key: &str) -> String {
        let s = parse(D).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_independent_parser() {
        assert!(sniff(D));
        assert_eq!((kv("Architecture").as_str(), kv("Windows version").as_str(), kv("Processors").as_str(), kv("Executable").as_str(), kv("Modules").as_str(), kv("Threads").as_str()), ("x64", "10.0 build 19045", "8", "demo.exe", "2", "2"));
        assert_eq!((kv("Exception").as_str(), kv("Crashing thread ID").as_str(), kv("Exception address").as_str(), kv("Crashing module").as_str(), kv("Process ID").as_str()), ("0xC0000005 (access violation)", "4242", "0x140001234", "demo.exe + 0x1234", "5151"));
        assert_eq!(kv("Modules loaded"), "demo.exe | ntdll.dll");
        assert!(!format!("{:?}", parse(D).unwrap()).contains("someone"));
    }

    #[test]
    fn damage_is_safe() {
        for c in 0..D.len() { if sniff(&D[..c]) { let _ = parse(&D[..c]); } }
        let mut m = D.to_vec(); for i in (12..m.len()).step_by(5) { m[i] = 0xff; } if sniff(&m) { let _ = parse(&m); }
        assert!(!sniff(b"MDMP") && !sniff(&[0u8; 100]));
    }
}
