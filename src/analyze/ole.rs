//! Legacy Office (.doc/.xls/.ppt) and other OLE compound files via cfb: property sets, macros, embedded objects.
use crate::model::*;
use cfb::CompoundFile;
use std::io::{Cursor, Read};

pub fn sniff(d: &[u8]) -> bool { d.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) }

enum Prop { Text(String), Int(i64), Time(i64) }

fn u16le(d: &[u8], o: usize) -> Option<u16> { d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) }

fn decode(b: &[u8], codepage: u32) -> String {
    let b = b.split(|&c| c == 0).next().unwrap_or(&[]);
    let s = if codepage == 65001 { String::from_utf8_lossy(b).into_owned() } else { b.iter().map(|&c| c as char).collect() };
    s.chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect()
}

/// Parses the first property set of a (Document)SummaryInformation stream.
fn propset(d: &[u8]) -> Vec<(u32, Prop)> {
    let mut out = Vec::new();
    let Some(base) = le32(d, 44).map(|o| o as usize) else { return out };
    let Some(n) = le32(d, base + 4).map(|n| n.min(64) as usize) else { return out };
    let mut codepage = 1252;
    for i in 0..n {
        let (Some(id), Some(off)) = (le32(d, base + 8 + i * 8), le32(d, base + 12 + i * 8)) else { break };
        let p = base + off as usize;
        let Some(ty) = u16le(d, p) else { continue };
        let v = match ty {
            2 => u16le(d, p + 4).map(|v| Prop::Int(v as i64)),
            3 => le32(d, p + 4).map(|v| Prop::Int(v as i32 as i64)),
            30 => le32(d, p + 4).and_then(|l| d.get(p + 8..p + 8 + (l as usize).min(4096))).map(|b| Prop::Text(decode(b, codepage))),
            31 => le32(d, p + 4).and_then(|l| d.get(p + 8..p + 8 + (l as usize).min(2048) * 2)).map(|b| {
                let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
                Prop::Text(String::from_utf16_lossy(&w).chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect())
            }),
            64 => le64(d, p + 4).map(|t| Prop::Time(t as i64)),
            _ => None,
        };
        if id == 1 { if let Some(Prop::Int(c)) = v { codepage = c as u32 & 0xffff; continue } }
        if let Some(v) = v { out.push((id, v)) }
    }
    out
}

fn filetime(t: i64) -> Option<String> {
    let secs = t / 10_000_000 - 11_644_473_600;
    (t > 0).then(|| fmt_unix(secs))
}

fn read(cf: &mut CompoundFile<Cursor<&[u8]>>, name: &str) -> Option<Vec<u8>> {
    let mut s = cf.open_stream(name).ok()?;
    let mut v = Vec::new();
    s.by_ref().take(1 << 20).read_to_end(&mut v).ok()?;
    Some(v)
}

pub fn kind_label(d: &[u8]) -> &'static str {
    let Ok(cf) = CompoundFile::open(Cursor::new(d)) else { return "OLE compound file" };
    let has = |n: &str| cf.exists(n);
    if has("/WordDocument") { "Word 97-2003 document" }
    else if has("/Workbook") || has("/Book") { "Excel 97-2003 workbook" }
    else if has("/PowerPoint Document") { "PowerPoint 97-2003 presentation" }
    else if has("/EncryptedPackage") { "Encrypted Office document (OOXML)" }
    else { "OLE compound file" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut cf = CompoundFile::open(Cursor::new(d)).map_err(|e| e.to_string())?;
    let paths: Vec<String> = cf.walk().map(|e| e.path().to_string_lossy().into_owned()).collect();
    let mut s = Section::new("Document properties");
    if let Some(b) = read(&mut cf, "/\u{5}SummaryInformation") {
        for (id, v) in propset(&b) {
            let label = match id { 2 => "Title", 3 => "Subject", 4 => "Author", 5 => "Keywords", 6 => "Comments", 7 => "Template", 8 => "Last saved by", 9 => "Revision", 12 => "Created", 13 => "Last saved", 14 => "Pages", 15 => "Words", 16 => "Characters", 18 => "Application", _ => continue };
            match v {
                Prop::Text(t) if !t.is_empty() => { s.kv(label, t); }
                Prop::Time(t) => { if let Some(f) = filetime(t) { s.kv(label, f); } }
                Prop::Int(i) if id != 9 || i > 0 => { s.kv(label, i); }
                _ => {}
            }
        }
    }
    if let Some(b) = read(&mut cf, "/\u{5}DocumentSummaryInformation") {
        for (id, v) in propset(&b) {
            let label = match id { 2 => "Category", 14 => "Manager", 15 => "Company", _ => continue };
            if let Prop::Text(t) = v { if !t.is_empty() { s.kv(label, t); } }
        }
    }
    let any = |f: &dyn Fn(&str) -> bool| paths.iter().any(|p| f(p));
    let mut c = Section::new("Embedded content");
    c.kv("Macros (VBA)", yn(any(&|p| p.contains("/VBA/") || p.contains("_VBA_PROJECT") || p.starts_with("/Macros"))));
    c.kv("Embedded objects", yn(any(&|p| p.starts_with("/ObjectPool") || p.starts_with("/\u{1}Ole"))));
    c.kv("Encrypted", yn(any(&|p| p.contains("EncryptedPackage") || p.contains("EncryptionInfo"))));
    c.kv("Streams", paths.len());
    Ok(vec![s, c])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match secs.iter().find(|s| s.title == title).and_then(|s| s.rows.iter().find(|(k, _)| k == key)) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn word_97_properties() {
        let d = include_bytes!("testdata/legacy_test.doc");
        assert_eq!(kind_label(d), "Word 97-2003 document");
        let s = parse(d).unwrap();
        assert_eq!(text(&s, "Document properties", "Title"), "Legacy Report");
        assert_eq!(text(&s, "Document properties", "Subject"), "Testing");
        assert_eq!(text(&s, "Embedded content", "Macros (VBA)"), "no");
        assert!(s[0].rows.iter().any(|(k, _)| k == "Created"));
    }

    #[test]
    fn excel_97_properties() {
        let d = include_bytes!("testdata/legacy_test.xls");
        assert_eq!(kind_label(d), "Excel 97-2003 workbook");
        assert_eq!(text(&parse(d).unwrap(), "Document properties", "Title"), "Legacy Book");
    }

    #[test]
    fn damaged_files_never_panic() {
        let d = include_bytes!("testdata/legacy_test.doc");
        for cut in [8, 600, 2000, d.len() / 2] { let _ = parse(&d[..cut]); let _ = kind_label(&d[..cut]); }
        let mut bad = d.to_vec();
        for i in (512..bad.len()).step_by(17) { bad[i] ^= 0x7f; }
        let _ = parse(&bad);
    }
}
