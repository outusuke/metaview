//! Windows Prefetch (.pf): program name, run count, last run times, volumes and the files loaded at start-up.
use crate::model::*;

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u).chars().filter(|c| !c.is_control()).collect()
}

fn ft(t: u64) -> Option<String> {
    let s = (t / 10_000_000) as i64 - 11_644_473_600;
    (t != 0 && (0..=4_102_444_800).contains(&s)).then(|| fmt_unix(s))
}

fn version(d: &[u8]) -> Option<u32> { le32(d, 0).filter(|v| matches!(v, 17 | 23 | 26 | 30) && d.get(4..8) == Some(b"SCCA")) }

fn mam(d: &[u8]) -> bool { d.len() > 8 && d.starts_with(b"MAM\x04") }

pub fn sniff(d: &[u8]) -> bool { version(d).is_some() || mam(d) }

pub fn label(_: &[u8]) -> &'static str { "Windows Prefetch file" }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Prefetch");
    if mam(d) {
        s.kv("Format", "Windows 10/11 compressed prefetch (MAM, XPRESS Huffman)");
        if let Some(n) = le32(d, 4) { s.kv("Uncompressed size", human_size(n as u64)); }
        s.kv("Note", "the contents are compressed, so only the container is described");
        return Ok(vec![s]);
    }
    let v = version(d).ok_or("not a Prefetch file")?;
    s.kv("Format version", format!("{v} ({})", match v { 17 => "Windows XP / 2003", 23 => "Windows Vista / 7", 26 => "Windows 8 / 8.1", _ => "Windows 10 / 11" }));
    s.kv("Program", utf16(d.get(16..76).unwrap_or(&[])));
    if let Some(h) = le32(d, 76) { s.kv("Path hash", format!("{h:08X}")); }
    let (times_at, nt, run_at) = match v { 17 => (120, 1, Some(144)), 23 => (128, 1, Some(152)), 26 => (128, 8, Some(208)), _ => (128, 8, None) };
    if let Some(r) = run_at.and_then(|o| le32(d, o)) { s.kv("Run count", r); }
    let times: Vec<String> = (0..nt).filter_map(|i| ft(le64(d, times_at + i * 8)?)).collect();
    s.list("Last run times", times);
    let g = |o| le32(d, o).unwrap_or(0) as usize;
    let (fn_off, fn_len, vol_off, vol_n) = (g(100), g(104), g(108), g(112));
    if let Some(b) = fn_off.checked_add(fn_len).and_then(|e| d.get(fn_off..e)) {
        let files: Vec<String> = b.chunks(2).collect::<Vec<_>>().split(|c| c == &[0u8, 0u8]).map(|p| utf16(&p.concat())).filter(|x| !x.is_empty()).collect();
        s.kv("Files referenced", files.len());
        s.list("Loaded files", cap(files, 60));
    }
    let esz = match v { 17 => 40, 30 => 96, _ => 104 };
    let mut vols = Vec::new();
    for i in 0..vol_n.min(16) {
        let Some(e) = vol_off.checked_add(i * esz) else { break };
        let (po, pl) = (le32(d, e).unwrap_or(0) as usize, le32(d, e + 4).unwrap_or(0) as usize);
        let path = vol_off.checked_add(po).and_then(|a| d.get(a..a.checked_add(pl.min(512) * 2)?)).map(utf16).unwrap_or_default();
        let made = le64(d, e + 8).and_then(ft).unwrap_or_default();
        vols.push(format!("{path}  serial {:08X}  created {made}", le32(d, e + 16).unwrap_or(0)));
    }
    s.list("Volumes", vols);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const V23: &[u8] = include_bytes!("testdata/prog_v23.pf");
    const V26: &[u8] = include_bytes!("testdata/prog_v26.pf");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn versions_match_independent_parser() {
        for (f, n) in [(V23, 1), (V26, 3)] {
            assert!(sniff(f));
            let s = parse(f).unwrap();
            assert_eq!((kv(&s, "Program").as_str(), kv(&s, "Path hash").as_str(), kv(&s, "Run count").as_str()), ("TESTAPP.EXE", "8F1E2D3C", "7"));
            assert_eq!(kv(&s, "Files referenced"), "3");
            assert_eq!(kv(&s, "Last run times").split(" | ").count(), n);
            assert!(kv(&s, "Loaded files").contains("KERNEL32.DLL"));
            assert!(kv(&s, "Volumes").contains("serial 1A2B3C4D  created 2023-11-14 22:13:20"));
        }
        assert!(kv(&parse(V26).unwrap(), "Last run times").starts_with(&fmt_unix(1796000000)));
    }

    #[test]
    fn compressed_and_damaged() {
        let m = [b"MAM\x04".to_vec(), 4096u32.to_le_bytes().to_vec(), vec![0; 16]].concat();
        assert!(sniff(&m) && kv(&parse(&m).unwrap(), "Uncompressed size").contains("4.0"));
        assert!(!sniff(b"SCCA") && !sniff(&[0; 100]));
        for f in [V23, V26] { for c in 0..f.len() { let _ = parse(&f[..c]); } }
    }
}
