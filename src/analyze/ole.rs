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
    else if has("/__properties_version1.0") { "Outlook message (.msg)" }
    else { "OLE compound file" }
}

fn msg_text(cf: &mut CompoundFile<Cursor<&[u8]>>, base: &str, tag: &str) -> Option<String> {
    let clean = |s: String| s.chars().filter(|c| !c.is_control()).take(300).collect::<String>();
    if let Some(b) = read(cf, &format!("{base}/__substg1.0_{tag}001F")) {
        let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return Some(clean(String::from_utf16_lossy(&w)));
    }
    read(cf, &format!("{base}/__substg1.0_{tag}001E")).map(|b| clean(b.iter().map(|&c| c as char).collect()))
}

fn stream_len(cf: &CompoundFile<Cursor<&[u8]>>, p: &str) -> Option<u64> { cf.entry(p).ok().map(|e| e.len()) }

fn outlook(cf: &mut CompoundFile<Cursor<&[u8]>>, paths: &[String]) -> Vec<Section> {
    let mut s = Section::new("Outlook message");
    let class = msg_text(cf, "", "001A");
    if let Some(c) = &class { s.kv("Message class", c); }
    if let Some(c) = &class { if c.contains("SMIME") || c.contains(".Secure") { s.kv("Signed or encrypted", "yes (S/MIME message class)"); } }
    for (k, tag) in [("Subject", "0037")] { if let Some(v) = msg_text(cf, "", tag) { s.kv(k, v); } }
    let (name, mail) = (msg_text(cf, "", "0C1A"), msg_text(cf, "", "5D01").or_else(|| msg_text(cf, "", "0C1F")));
    match (name, mail) {
        (Some(n), Some(m)) if !m.is_empty() => { s.kv("From", format!("{n} <{m}>")); }
        (Some(n), _) => { s.kv("From", n); }
        _ => {}
    }
    if let Some(v) = msg_text(cf, "", "0E04") { s.kv("To (display)", v); }
    if let Some(v) = msg_text(cf, "", "0E03") { s.kv("Cc (display)", v); }
    if let Some(b) = read(cf, "/__properties_version1.0") {
        for i in 0..(b.len().saturating_sub(32) / 16).min(500) {
            let o = 32 + i * 16;
            let (Some(tag), Some(v)) = (le32(&b, o), le64(&b, o + 8)) else { break };
            match tag {
                0x0039_0040 => { if let Some(t) = filetime(v as i64) { s.kv("Sent", t); } }
                0x0E06_0040 => { if let Some(t) = filetime(v as i64) { s.kv("Received", t); } }
                0x0E07_0003 => { let f = v as u32; s.kv("Flags", [(1, "read"), (8, "unsent draft"), (0x10, "has attachments")].iter().filter(|(m, _)| f & m != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(", ")); }
                _ => {}
            }
        }
    }
    let body = |n: &str| stream_len(cf, &format!("/__substg1.0_{n}"));
    let mut parts = Vec::new();
    if let Some(n) = body("1000001F").or_else(|| body("1000001E")) { parts.push(format!("plain text ({})", human_size(n))); }
    if let Some(n) = body("10130102") { parts.push(format!("HTML ({})", human_size(n))); }
    if let Some(n) = body("10090102") { parts.push(format!("compressed RTF ({})", human_size(n))); }
    s.kv("Body", if parts.is_empty() { "none".to_string() } else { parts.join(", ") });
    s.kv("Transport headers", yn(cf.exists("/__substg1.0_007D001F") || cf.exists("/__substg1.0_007D001E")));
    let dirs = |pre: &str| { let mut v: Vec<String> = paths.iter().filter(|p| p.starts_with(pre) && !p[1..].contains('/')).cloned().collect(); v.sort(); v.truncate(200); v };
    let mut rec = Vec::new();
    for p in dirs("/__recip_version1.0_#") {
        let n = msg_text(cf, &p, "3001").unwrap_or_default();
        let a = msg_text(cf, &p, "39FE").or_else(|| msg_text(cf, &p, "3003")).unwrap_or_default();
        let ty = read(cf, &format!("{p}/__properties_version1.0")).and_then(|b| (0..(b.len().saturating_sub(8) / 16).min(100)).find_map(|i| (le32(&b, 8 + i * 16)? == 0x0C15_0003).then(|| le32(&b, 16 + i * 16)).flatten())).map(|t| match t { 1 => "To", 2 => "Cc", 3 => "Bcc", _ => "?" }).unwrap_or("?");
        rec.push(if a.is_empty() { format!("{n} ({ty})") } else { format!("{n} <{a}> ({ty})") });
    }
    s.list("Recipients", cap(rec, 50));
    let mut att = Vec::new();
    for p in dirs("/__attach_version1.0_#") {
        let n = msg_text(cf, &p, "3707").or_else(|| msg_text(cf, &p, "3704")).unwrap_or_else(|| "(unnamed)".into());
        let mime = msg_text(cf, &p, "370E").unwrap_or_default();
        let size = stream_len(cf, &format!("{p}/__substg1.0_37010102"));
        let embedded = paths.iter().any(|q| q.starts_with(&format!("{p}/__substg1.0_3701000D")));
        let detail = [if embedded { Some("embedded message".to_string()) } else { None }, (!mime.is_empty()).then_some(mime), size.map(human_size)].into_iter().flatten().collect::<Vec<_>>().join(", ");
        att.push(if detail.is_empty() { n } else { format!("{n} ({detail})") });
    }
    s.list("Attachments", cap(att, 100));
    vec![s]
}

fn xls_sheets(cf: &mut CompoundFile<Cursor<&[u8]>>) -> Vec<String> {
    let Some(b) = read(cf, "/Workbook").or_else(|| read(cf, "/Book")) else { return vec![] };
    let (mut p, mut out, mut first) = (0usize, vec![], true);
    while let (Some(id), Some(len)) = (u16le(&b, p), u16le(&b, p + 2)) {
        let (a, e) = (p + 4, p + 4 + len as usize);
        let Some(r) = b.get(a..e) else { break };
        match id {
            0x0809 if first => { first = false; if r.len() < 2 || u16::from_le_bytes([r[0], r[1]]) != 0x0600 { return vec![] } }
            0x0085 if r.len() > 8 => {
                let (state, kind, cch, wide) = (r[4], r[5], r[6] as usize, r[7] & 1 != 0);
                let raw = r.get(8..8 + if wide { cch * 2 } else { cch }).unwrap_or(&[]);
                let name: String = if wide { String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { raw.iter().map(|&c| c as char).collect() };
                let tag = match (state, kind) { (1, _) => " [hidden]", (2, _) => " [very hidden]", (_, 2) => " [chart]", (_, 6) => " [macro sheet]", _ => "" };
                out.push(format!("{}{tag}", name.chars().filter(|c| !c.is_control()).take(60).collect::<String>()));
            }
            0x000A => break,
            _ => {}
        }
        p = e;
        if out.len() > 500 { break }
    }
    out
}

fn word_review(cf: &mut CompoundFile<Cursor<&[u8]>>) -> Option<Section> {
    let w = read(cf, "/WordDocument")?;
    if u16le(&w, 0)? != 0xA5EC { return None }
    let flags = u16le(&w, 10)?;
    let mut s = Section::new("Review");
    if flags & 0x100 != 0 { s.kv("Encrypted", "yes"); return Some(s) }
    let t = read(cf, if flags & 0x200 != 0 { "/1Table" } else { "/0Table" })?;
    let pair = |i: usize| -> Option<(usize, usize)> {
        let o = 154 + 8 * i;
        let n = u16le(&w, 152)? as usize;
        if i >= n { return None }
        Some((u32::from_le_bytes(w.get(o..o + 4)?.try_into().ok()?) as usize, u32::from_le_bytes(w.get(o + 4..o + 8)?.try_into().ok()?) as usize))
    };
    let xst = |b: &[u8], p: usize| -> Option<(String, usize)> {
        let n = u16le(b, p)? as usize;
        let raw = b.get(p + 2..p + 2 + n * 2)?;
        Some((String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()), p + 2 + n * 2))
    };
    if let Some((_, l)) = pair(4) { if l >= 4 { s.kv("Comments", (l - 4) / 34); } }
    if let Some((fc, l)) = pair(36) {
        let b = t.get(fc..fc.checked_add(l)?)?;
        let (mut p, mut v) = (0, vec![]);
        while let Some((n, e)) = xst(b, p) { v.push(n); p = e; if v.len() > 200 { break } }
        if !v.is_empty() { s.kv("Comment authors", cap(v, 50).join(" | ")); }
    }
    if let Some((fc, l)) = pair(51) {
        let b = t.get(fc..fc.checked_add(l)?)?;
        if u16le(b, 0) == Some(0xFFFF) {
            let (cnt, extra) = (u16le(b, 2)? as usize, u16le(b, 4)? as usize);
            let (mut p, mut v) = (6, vec![]);
            for _ in 0..cnt.min(200) { let Some((n, e)) = xst(b, p) else { break }; v.push(n); p = e + extra; }
            if !v.is_empty() { s.kv("Revision authors", cap(v, 50).join(" | ")); }
        }
    }
    (!s.is_empty()).then_some(s)
}

fn ppt_slides(cf: &mut CompoundFile<Cursor<&[u8]>>) -> Option<Section> {
    let d = read(cf, "/PowerPoint Document")?;
    let (mut p, mut slides) = (0usize, 0usize);
    while let (Some(ty), Some(len)) = (u16le(&d, p + 2), d.get(p + 4..p + 8).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)) {
        if ty == 0x03EE { slides += 1 }
        p = p.checked_add(8)?.checked_add(len)?;
    }
    let mut s = Section::new("Presentation");
    if slides > 0 { s.kv("Slides", slides); }
    (!s.is_empty()).then_some(s)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut cf = CompoundFile::open(Cursor::new(d)).map_err(|e| e.to_string())?;
    let paths: Vec<String> = cf.walk().map(|e| e.path().to_string_lossy().into_owned()).collect();
    if paths.iter().any(|p| p == "/__properties_version1.0") { return Ok(outlook(&mut cf, &paths)); }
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
    let mut out = vec![s, c];
    if paths.iter().any(|p| p == "/WordDocument") { out.extend(word_review(&mut cf)); }
    if paths.iter().any(|p| p == "/PowerPoint Document") { out.extend(ppt_slides(&mut cf)); }
    if paths.iter().any(|p| p == "/Workbook" || p == "/Book") { let sh = xls_sheets(&mut cf); if !sh.is_empty() { let mut w = Section::new("Sheets"); w.list("Sheets", sh); out.push(w); } }
    Ok(out)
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
    fn outlook_message_matches_extract_msg() {
        let d = include_bytes!("testdata/mail_note.msg");
        assert_eq!(kind_label(d), "Outlook message (.msg)");
        let s = parse(d).unwrap();
        let v = |k: &str| match s[0].rows.iter().find(|(r, _)| r == k || r.starts_with(&format!("{k} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{k}: {o:?}"),
        };
        assert_eq!(v("Message class"), "IPM.Note");
        assert_eq!(v("Subject"), "Quarterly report draft");
        assert_eq!(v("From"), "Alex Example <alex@example.test>");
        assert_eq!(v("Sent"), fmt_unix(1796000000));
        assert_eq!(v("Flags"), "read, has attachments");
        assert_eq!(v("Recipients"), "Sam Sample <sam@example.test> (To) | Pat Placeholder <pat@example.test> (Cc)");
        assert_eq!(v("Attachments"), "report.pdf (application/pdf, 2.00 KiB) | notes.txt (text/plain, 300 B)");
        assert!(v("Body").starts_with("plain text") && v("Body").contains("HTML"));
        assert!(!s[0].rows.iter().any(|(_, x)| format!("{x:?}").contains("draft is attached")));
    }

    #[test]
    fn legacy_excel_sheet_states() {
        let s = parse(include_bytes!("testdata/off_review.xls")).unwrap();
        let rows = &s.iter().find(|x| x.title == "Sheets").unwrap().rows;
        assert!(matches!(&rows[0].1, Value::List(l) if l == &["Data", "Hidden [hidden]", "VeryHidden [hidden]"]));
    }

    #[test]
    fn legacy_word_and_powerpoint_review() {
        let s = parse(include_bytes!("testdata/off_review.doc")).unwrap();
        let r = s.iter().find(|x| x.title == "Review").unwrap();
        let v = |k: &str| format!("{:?}", r.rows.iter().find(|(n, _)| n == k).unwrap().1);
        assert!(v("Comments").contains('2') && v("Comment authors").contains("Reviewer A | Reviewer B"));
        assert!(v("Revision authors").contains("Editor One") && v("Revision authors").contains("Editor Two"));
        assert!(!format!("{s:?}").contains("first comment") && !format!("{s:?}").contains("added words"));
        let p = parse(include_bytes!("testdata/off_review.ppt")).unwrap();
        let r = p.iter().find(|x| x.title == "Presentation").unwrap();
        assert!(format!("{:?}", r.rows[0].1).contains('3'));
    }

    #[test]
    fn damaged_files_never_panic() {
        let m = include_bytes!("testdata/mail_note.msg");
        for cut in (0..m.len()).step_by(331) { let _ = parse(&m[..cut]); }
        let mut bad = m.to_vec();
        for i in (512..bad.len()).step_by(13) { bad[i] ^= 0x55; }
        let _ = parse(&bad);
        let d = include_bytes!("testdata/legacy_test.doc");
        for cut in [8, 600, 2000, d.len() / 2] { let _ = parse(&d[..cut]); let _ = kind_label(&d[..cut]); }
        let mut bad = d.to_vec();
        for i in (512..bad.len()).step_by(17) { bad[i] ^= 0x7f; }
        let _ = parse(&bad);
    }
}
