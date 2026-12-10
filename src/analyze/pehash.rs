//! PE fingerprints used in malware triage: the import hash (imphash) and the decoded Rich header that records the build toolchain.
use crate::model::*;
use md5::{Digest, Md5};

const ORDINAL_TABLE_DLLS: [&str; 3] = ["ws2_32", "wsock32", "oleaut32"];

fn rotl(v: u32, n: u32) -> u32 { v.rotate_left(n % 32) }

fn toolset(build: u32) -> Option<&'static str> {
    match build { 50727 => Some("Visual Studio 2005"), 21022 => Some("Visual Studio 2008"), 30729 => Some("Visual Studio 2008 SP1"), 30319 => Some("Visual Studio 2010 / 2012 / 2013 family"), 40219 => Some("Visual Studio 2010 SP1"), _ => None }
}

/// Import hash as defined by pefile: md5 of "dll.function" pairs, lower-cased, in import-table order.
pub fn imphash(imports: &[(String, String, Option<u16>)]) -> Option<String> {
    if imports.is_empty() { return None }
    let mut parts = Vec::new();
    for (dll, name, ordinal) in imports {
        let lower = dll.to_ascii_lowercase();
        let stem = ["ocx", "sys", "dll"].iter().find_map(|e| lower.strip_suffix(&format!(".{e}"))).unwrap_or(&lower).to_string();
        match ordinal {
            Some(o) if ORDINAL_TABLE_DLLS.contains(&stem.as_str()) => { let _ = o; return None }
            Some(o) => parts.push(format!("{stem}.ord{o}")),
            None => parts.push(format!("{stem}.{}", name.to_ascii_lowercase())),
        }
    }
    Some(hex(&Md5::digest(parts.join(",").as_bytes())))
}

pub fn sections(data: &[u8], imports: &[(String, String, Option<u16>)]) -> Vec<Section> {
    let mut s = Section::new("PE fingerprints");
    if let Some(h) = imphash(imports) { s.kv("Import hash (imphash)", h); }
    if let Some(sec) = rich(data) { for (k, v) in sec { s.rows.push((k, v)); } }
    if s.is_empty() { vec![] } else { vec![s] }
}

fn rich(d: &[u8]) -> Option<Vec<(String, Value)>> {
    let lfanew = le32(d, 0x3c)? as usize;
    let end = d.get(0x80..lfanew.min(d.len()))?.chunks_exact(4).position(|c| c == b"Rich")? * 4 + 0x80;
    let key = le32(d, end + 4)?;
    let mut start = end;
    while start >= 0x84 && le32(d, start - 4)? ^ key != 0x536e6144 { start -= 4 }
    if start < 0x84 { return None }
    let start = start - 4;
    let mut entries = Vec::new();
    for q in (start + 16..end).step_by(8).take(200) {
        let (comp, count) = (le32(d, q)? ^ key, le32(d, q + 4)? ^ key);
        entries.push((comp >> 16, comp & 0xffff, count, comp));
    }
    let mut cs = start as u32;
    for (k, b) in d.get(..start)?.iter().enumerate() { if !(0x3c..0x40).contains(&k) { cs = cs.wrapping_add(rotl(*b as u32, k as u32)) } }
    for (_, _, count, comp) in &entries { cs = cs.wrapping_add(rotl(*comp, *count)) }
    let newest = entries.iter().filter(|(id, build, ..)| *id > 1 && *build > 0).map(|e| e.1).max();
    let mut out = vec![("Rich header entries".to_string(), Value::Text(entries.len().to_string()))];
    out.push(("Rich header key".into(), Value::Text(format!("{key:08x}"))));
    out.push(("Rich header intact".into(), Value::Text(if cs == key { "yes (checksum matches)".into() } else { "no (checksum mismatch: header was edited or stripped and rebuilt)".into() })));
    if let Some(b) = newest { out.push(("Newest tool build".into(), Value::Text(match toolset(b as u32) { Some(t) => format!("{b} ({t})"), None => b.to_string() }))); }
    out.push(("Build tools (product id / build: object count)".into(), Value::List(entries.iter().map(|(id, build, count, _)| format!("{id} / {build}: {count}")).collect())));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &[u8] = include_bytes!("testdata/pe32-msvc-launcher.exe");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn imphash_and_rich_header_match_pefile() {
        let pe = goblin::pe::PE::parse(EXE).unwrap();
        let imports: Vec<(String, String, Option<u16>)> = pe.imports.iter().map(|i| (i.dll.to_string(), i.name.to_string(), if i.name.starts_with("ORDINAL ") { Some(i.ordinal) } else { None })).collect();
        let s = sections(EXE, &imports);
        assert_eq!(kv(&s, "Import hash (imphash)"), "5e24f42b46c247f13d78f0f21a4a2bf7");
        assert_eq!(kv(&s, "Rich header entries"), "9");
        assert_eq!(kv(&s, "Rich header key"), "25a310c8");
        assert!(kv(&s, "Rich header intact").starts_with("yes"));
        assert_eq!(kv(&s, "Newest tool build"), "40219 (Visual Studio 2010 SP1)");
        assert_eq!(kv(&s, "Build tools (product id / build: object count)"), "152 / 20115: 1 | 171 / 40219: 33 | 158 / 40219: 15 | 170 / 40219: 121 | 147 / 30729: 5 | 1 / 0: 95 | 174 / 40219: 1 | 154 / 40219: 1 | 157 / 40219: 1");
    }

    #[test]
    fn tampered_rich_header_is_reported_and_plain_pe_has_none() {
        let mut b = EXE.to_vec();
        b[0x80 + 16] ^= 1;
        let s = sections(&b, &[]);
        assert!(kv(&s, "Rich header intact").starts_with("no"));
        assert!(sections(include_bytes!("testdata/pe64-rsa-sha256.exe"), &[]).is_empty());
        for cut in (0..EXE.len().min(4096)).step_by(13) { let _ = sections(&EXE[..cut], &[]); }
        assert_eq!(imphash(&[("WS2_32.dll".into(), "x".into(), Some(3))]), None);
        assert_eq!(imphash(&[("KERNEL32.DLL".into(), "ExitProcess".into(), None)]).unwrap().len(), 32);
    }
}
