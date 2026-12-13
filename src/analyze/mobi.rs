//! Kindle / Mobipocket e-books (.mobi, .azw, .azw3): title and EXTH metadata, KF8 or classic format, and whether the text is DRM-encrypted.
use crate::model::*;

fn rec0(d: &[u8]) -> Option<usize> {
    if d.get(60..68)? != b"BOOKMOBI" && d.get(60..68)? != b"TEXtREAd" { return None }
    let n = be16(d, 76)? as usize;
    if n == 0 { return None }
    let o = be32(d, 78)? as usize;
    (d.get(o + 16..o + 20)? == b"MOBI").then_some(o)
}

pub fn sniff(d: &[u8]) -> bool { d.len() > 100 && &d[60..68] == b"BOOKMOBI" && rec0(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { match rec0(d).and_then(|o| be32(d, o + 16 + 0x14)) { Some(8) => "Kindle KF8 e-book (AZW3)", _ => "Mobipocket / Kindle e-book" } }

fn text(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(300).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let o = rec0(d).ok_or("not a MOBI file")?;
    let mut s = Section::new("Kindle / Mobipocket e-book");
    let m = o + 16;
    let hl = be32(d, m + 4).ok_or("truncated header")? as usize;
    let (comp, textlen, recs, enc) = (be16(d, o).unwrap_or(0), be32(d, o + 4).unwrap_or(0), be16(d, o + 8).unwrap_or(0), be16(d, o + 12).unwrap_or(0));
    s.kv("Format version", be32(d, m + 0x14).unwrap_or(0)).kv("Text encoding", match be32(d, m + 0xc) { Some(65001) => "UTF-8".to_string(), Some(1252) => "Windows-1252".to_string(), Some(x) => x.to_string(), None => "?".into() });
    s.kv("Compression", match comp { 1 => "none", 2 => "PalmDOC", 17480 => "HUFF/CDIC", _ => "other" }).kv("Text size", human_size(textlen as u64)).kv("Text records", recs);
    s.kv("DRM encrypted", match enc { 0 => "no", 1 => "yes (old Mobipocket)", 2 => "yes (Mobipocket)", _ => "unknown" });
    if let (Some(fo), Some(fl)) = (be32(d, m + 0x44), be32(d, m + 0x48)) {
        if let Some(t) = d.get(o + fo as usize..(o + fo as usize).saturating_add(fl as usize).min(d.len())) { s.kv("Title", text(t)); }
    }
    let flags = be32(d, m + 0x70).unwrap_or(0);
    if flags & 0x40 != 0 {
        let e = m + hl;
        if d.get(e..e + 4) == Some(b"EXTH") {
            let (n, mut p) = (be32(d, e + 8).unwrap_or(0).min(200), e + 12);
            let mut subjects = vec![];
            for _ in 0..n {
                let (Some(t), Some(l)) = (be32(d, p), be32(d, p + 4)) else { break };
                let l = l as usize;
                if l < 8 { break }
                let Some(v) = d.get(p + 8..p + l) else { break };
                match t {
                    100 => { s.kv("Author", text(v)); }
                    101 => { s.kv("Publisher", text(v)); }
                    103 => { s.kv("Description", text(v)); }
                    104 => { s.kv("ISBN", text(v)); }
                    105 => subjects.push(text(v)),
                    106 => { s.kv("Published", text(v)); }
                    113 | 504 => { s.kv("ASIN", text(v)); }
                    501 => { s.kv("Document type", match v { b"EBOK" => "e-book", b"PDOC" => "personal document", _ => "other" }); }
                    503 => { s.kv("Updated title", text(v)); }
                    524 => { s.kv("Language", text(v)); }
                    _ => {}
                }
                p += l;
            }
            s.list("Subjects", subjects);
        }
    }
    if let (Some(c), Some(m2)) = (be32(d, 36), be32(d, 40)) { if c > 0 { s.kv("Created", fmt_unix(c as i64 - 2_082_844_800)); } let _ = m2; }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const B: &[u8] = include_bytes!("testdata/cmx_book.mobi");
    const L: &[u8] = include_bytes!("testdata/cmx_locked.azw3");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key).map(|(_, v)| v) { Some(Value::Text(t)) => t.clone(), o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn reads_exth() {
        assert_eq!((label(B), label(L)), ("Mobipocket / Kindle e-book", "Kindle KF8 e-book (AZW3)"));
        assert_eq!((kv(B, "Title").as_str(), kv(B, "Author").as_str(), kv(B, "ISBN").as_str(), kv(B, "ASIN").as_str(), kv(B, "Language").as_str(), kv(B, "Format version").as_str()), ("Test Book", "Author One", "9780000000002", "B000TEST00", "en", "6"));
        assert_eq!((kv(B, "Document type").as_str(), kv(B, "Compression").as_str(), kv(B, "Text encoding").as_str(), kv(B, "DRM encrypted").as_str()), ("e-book", "PalmDOC", "UTF-8", "no"));
        assert_eq!(kv(L, "DRM encrypted"), "yes (Mobipocket)");
    }

    #[test]
    fn damage_is_safe() {
        for f in [B, L] { assert!(sniff(f)); for c in 0..f.len() { if sniff(&f[..c]) { let _ = parse(&f[..c]); } } let mut m = f.to_vec(); for i in (78..m.len()).step_by(3) { m[i] = 0xff; } if sniff(&m) { let _ = parse(&m); } }
        assert!(!sniff(&[0u8; 200]));
    }
}
