//! Windows event logs (.evtx): format version, record count, time span and state flags (header and chunk headers only).
use crate::model::*;

const CHUNK: usize = 65536;
const HEAD: usize = 4096;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 128 && d.starts_with(b"ElfFile\0") }

pub fn label(_: &[u8]) -> &'static str { "Windows event log (EVTX)" }

fn ft(d: &[u8], at: usize) -> Option<String> {
    (d.get(at..at + 4)? == b"**\0\0").then_some(())?;
    let s = (le64(d, at + 16)? / 10_000_000) as i64 - 11_644_473_600;
    (0..=4_102_444_800).contains(&s).then(|| fmt_unix(s))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not an EVTX file".into()) }
    let mut s = Section::new("Event log");
    s.kv("Format version", format!("{}.{}", le16(d, 38).unwrap_or(0), le16(d, 36).unwrap_or(0)));
    let declared = le16(d, 42).unwrap_or(0) as usize;
    let present = (d.len().saturating_sub(HEAD) / CHUNK).min(declared.max(1) * 4);
    s.kv("Chunks", format!("{declared} declared, {} present", present.min(declared)));
    let flags = le32(d, 120).unwrap_or(0);
    s.kv("State", match (flags & 1 != 0, flags & 2 != 0) { (true, true) => "Dirty, full", (true, false) => "Dirty (not closed cleanly)", (false, true) => "Full", _ => "Clean" });
    if let (Some(sum), Some(calc)) = (le32(d, 124), d.get(..120).map(crc32)) { s.kv("Header checksum", if sum == calc { "valid" } else { "mismatch" }); }
    if let Some(n) = le64(d, 24) { s.kv("Next record ID", n); }
    let (mut records, mut oldest, mut newest) = (0u64, None, None);
    for i in 0..present.min(declared) {
        let at = HEAD + i * CHUNK;
        let Some(c) = d.get(at..at + CHUNK) else { break };
        if !c.starts_with(b"ElfChnk\0") { continue }
        let (a, b) = (le64(c, 8).unwrap_or(0), le64(c, 16).unwrap_or(0));
        if b >= a && b - a < 1_000_000 { records += b - a + 1; }
        if oldest.is_none() { oldest = ft(c, 512); }
        if let Some(t) = le32(c, 44).and_then(|o| ft(c, o as usize)) { newest = Some(t); }
    }
    s.kv("Records", records);
    if let Some(t) = oldest { s.kv("Oldest record", t); }
    if let Some(t) = newest { s.kv("Newest record", t); }
    if d.len() < HEAD + declared * CHUNK { s.kv("Note", "the file is shorter than its header declares"); }
    Ok(vec![s])
}

fn crc32(b: &[u8]) -> u32 {
    let mut c = !0u32;
    for &x in b { c ^= x as u32; for _ in 0..8 { c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 } } }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;
    const L: &[u8] = include_bytes!("testdata/log_two_chunks.evtx");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key).map(|(_, v)| v) { Some(Value::Text(t)) => t.clone(), o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn header_and_chunks() {
        assert!(sniff(L));
        let s = parse(L).unwrap();
        assert_eq!((kv(&s, "Format version").as_str(), kv(&s, "Chunks").as_str(), kv(&s, "State").as_str()), ("3.1", "2 declared, 2 present", "Clean"));
        assert_eq!((kv(&s, "Records").as_str(), kv(&s, "Header checksum").as_str(), kv(&s, "Next record ID").as_str()), ("5", "valid", "6"));
        assert_eq!(kv(&s, "Oldest record"), fmt_unix(1796000000));
        assert_eq!(kv(&s, "Newest record"), fmt_unix(1796000360));
    }

    #[test]
    fn truncated_and_damaged() {
        assert!(kv(&parse(&L[..HEAD + CHUNK + 100]).unwrap(), "Note").contains("shorter"));
        for c in (0..L.len()).step_by(997) { let _ = parse(&L[..c]); }
        let mut m = L.to_vec(); m[10] = 0xff; m[44] = 0xff; let _ = parse(&m);
    }
}
