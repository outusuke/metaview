//! PDF metadata via lopdf: Info dictionary, page count, encryption, active-content markers, signature fields.
use crate::model::*;
use lopdf::{Dictionary, Document, Object};
use std::collections::BTreeMap;

const FEATURES: [&str; 12] = ["JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "SubmitForm", "GoToR", "RichMedia", "XFA", "AcroForm"];
const ACTIVE: [&str; 5] = ["JavaScript", "JS", "OpenAction", "AA", "Launch"];

fn pdf_text(b: &[u8]) -> String {
    let s = if b.starts_with(&[0xfe, 0xff]) {
        String::from_utf16_lossy(&b[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else if b.starts_with(&[0xef, 0xbb, 0xbf]) {
        String::from_utf8_lossy(&b[3..]).into_owned()
    } else {
        b.iter().map(|&c| c as char).collect()
    };
    s.chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect()
}

fn pdf_date(s: &str) -> String {
    let t = s.strip_prefix("D:").unwrap_or(s);
    let dg = |a: usize, n: usize| t.get(a..a + n).filter(|x| x.bytes().all(|c| c.is_ascii_digit()));
    let Some(y) = dg(0, 4) else { return s.into() };
    let mut o = format!("{y}-{}-{} {}:{}:{}", dg(4, 2).unwrap_or("01"), dg(6, 2).unwrap_or("01"), dg(8, 2).unwrap_or("00"), dg(10, 2).unwrap_or("00"), dg(12, 2).unwrap_or("00"));
    match t.as_bytes().get(14) {
        Some(b'Z') => o.push_str(" UTC"),
        Some(&c @ (b'+' | b'-')) => o.push_str(&format!(" {}{}:{}", c as char, dg(15, 2).unwrap_or("00"), dg(18, 2).unwrap_or("00"))),
        _ => {}
    }
    o
}

fn count(o: &Object, found: &mut BTreeMap<&'static str, usize>, sigs: &mut usize) {
    let dict = |d: &Dictionary, found: &mut BTreeMap<&'static str, usize>, sigs: &mut usize| {
        for (k, v) in d.iter() {
            if let Some(f) = FEATURES.iter().find(|f| f.as_bytes() == k.as_slice()) { *found.entry(f).or_insert(0) += 1 }
            if let Object::Name(n) = v { if let Some(f) = FEATURES.iter().find(|f| f.as_bytes() == n.as_slice()) { *found.entry(f).or_insert(0) += 1 } }
            if k == b"ByteRange" { *sigs += 1 }
            count(v, found, sigs);
        }
    };
    match o {
        Object::Dictionary(d) => dict(d, found, sigs),
        Object::Stream(s) => dict(&s.dict, found, sigs),
        Object::Array(a) => a.iter().for_each(|x| count(x, found, sigs)),
        _ => {}
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let head = &d[..d.len().min(1024)];
    let at = head.windows(5).position(|w| w == b"%PDF-").ok_or("missing %PDF- header")?;
    let mut s = Section::new("PDF document");
    s.kv("Header version", String::from_utf8_lossy(&head[at + 5..(at + 8).min(head.len())]));
    s.kv("Linearized", yn(head.windows(11).any(|w| w == b"/Linearized")));
    s.kv("Revisions", d.windows(5).filter(|w| w == b"%%EOF").count().max(1));

    let doc = match Document::load_mem(d) {
        Ok(doc) => doc,
        Err(e) => {
            s.kv("Encrypted", yn(d.windows(8).any(|w| w == b"/Encrypt")));
            s.kv("Structure", format!("not readable: {e}"));
            return Ok(vec![s]);
        }
    };
    let enc = doc.is_encrypted();
    s.kv("Encrypted", yn(enc));
    s.kv("Pages", doc.get_pages().len());
    let mut out = vec![];
    if enc {
        let mut e = Section::new("Encryption");
        if let Ok(ed) = doc.get_encrypted() {
            for (k, label) in [(&b"Filter"[..], "Filter"), (b"V", "V"), (b"R", "R"), (b"Length", "Key length (bits)")] {
                match ed.get(k) {
                    Ok(Object::Name(n)) => { e.kv(label, String::from_utf8_lossy(n)); }
                    Ok(Object::Integer(i)) => { e.kv(label, i); }
                    _ => {}
                }
            }
        }
        if let Some(pv) = doc.get_encrypted().ok().and_then(|ed| ed.get(b"P").ok()).and_then(|o| o.as_i64().ok()) {
            for (bit, label) in [(2, "Printing allowed"), (4, "Copying allowed"), (3, "Modifying allowed"), (5, "Annotating allowed")] { e.kv(label, yn(pv & (1 << bit) != 0)); }
        }
        out.push(e);
    } else if let Some(info) = doc.trailer.get(b"Info").ok().and_then(|o| match o {
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        Object::Dictionary(d) => Some(d),
        _ => None,
    }) {
        for (k, label) in [("Title", "Title"), ("Author", "Author"), ("Subject", "Subject"), ("Keywords", "Keywords"), ("Creator", "Creator"), ("Producer", "Producer"), ("CreationDate", "Created"), ("ModDate", "Modified")] {
            if let Ok(Object::String(b, _)) = info.get(k.as_bytes()) {
                let t = pdf_text(b);
                s.kv(label, if k.ends_with("Date") { pdf_date(&t) } else { t });
            }
        }
    }

    let (mut found, mut sigs) = (BTreeMap::new(), 0usize);
    for o in doc.objects.values() { count(o, &mut found, &mut sigs) }
    let mut f = Section::new("Features");
    f.kv("Active content", yn(ACTIVE.iter().any(|a| found.contains_key(a))));
    f.kv("Signature fields", format!("{sigs} (signatures are not verified)"));
    f.list("Found", found.iter().map(|(k, v)| format!("/{k}  ×{v}")).collect());
    if !enc { out.extend(super::pdfstruct::sections(&doc)); }
    out.insert(0, s);
    out.push(f);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val<'a>(secs: &'a [Section], title: &str, key: &str) -> Option<&'a Value> {
        secs.iter().find(|s| s.title == title)?.rows.iter().find(|(k, _)| k.starts_with(key)).map(|(_, v)| v)
    }
    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match val(secs, title, key) { Some(Value::Text(t)) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    const DOC: &str = "PDF document";
    const PLAIN: &[u8] = include_bytes!("testdata/pdf_plain.pdf");

    #[test]
    fn info_strings_and_dates() {
        let s = parse(PLAIN).unwrap();
        assert_eq!(text(&s, DOC, "Title"), "Annual (Report) \\ 2021");
        assert_eq!(text(&s, DOC, "Author"), "Ada Lovelace");
        assert_eq!(text(&s, DOC, "Pages"), "3");
        assert_eq!(text(&s, DOC, "Created"), "2000-01-01 00:00:00 +00:00");
        assert_eq!(text(&s, DOC, "Revisions"), "1");
    }

    #[test]
    fn info_inside_object_stream() {
        let s = parse(include_bytes!("testdata/pdf_objstm.pdf")).unwrap();
        assert_eq!((text(&s, DOC, "Header version"), text(&s, DOC, "Author"), text(&s, DOC, "Pages")), ("1.5", "Ada Lovelace", "3"));
    }

    #[test]
    fn linearized_and_incremental() {
        let l = parse(include_bytes!("testdata/pdf_lin.pdf")).unwrap();
        assert_eq!(text(&l, DOC, "Linearized"), "yes");
        let i = parse(include_bytes!("testdata/pdf_incr.pdf")).unwrap();
        assert_eq!((text(&i, DOC, "Title"), text(&i, DOC, "Revisions")), ("Edited later", "2"));
    }

    #[test]
    fn permissions_from_p_value() {
        let all = parse(include_bytes!("testdata/pdf_enc.pdf")).unwrap();
        assert_eq!((text(&all, "Encryption", "Printing"), text(&all, "Encryption", "Copying")), ("yes", "yes"));
        let lim = parse(include_bytes!("testdata/pdf_enc_limited.pdf")).unwrap();
        assert_eq!((text(&lim, "Encryption", "Printing"), text(&lim, "Encryption", "Copying"), text(&lim, "Encryption", "Modifying")), ("no", "no", "yes"));
    }

    #[test]
    fn encrypted_hides_info() {
        let s = parse(include_bytes!("testdata/pdf_enc.pdf")).unwrap();
        assert_eq!(text(&s, DOC, "Encrypted"), "yes");
        assert!(val(&s, DOC, "Title").is_none());
    }

    #[test]
    fn javascript_and_signatures_are_flagged() {
        let s = parse(include_bytes!("testdata/pdf_js.pdf")).unwrap();
        assert_eq!(text(&s, "Features", "Active content"), "yes");
        assert_eq!(text(&parse(PLAIN).unwrap(), "Features", "Active content"), "no");
        assert!(text(&parse(include_bytes!("testdata/pdf_signed.pdf")).unwrap(), "Features", "Signature fields").starts_with('1'));
    }

    #[test]
    fn damaged_input_never_panics() {
        for cut in [5, 20, 200, PLAIN.len() / 2] { let _ = parse(&PLAIN[..cut]); }
        let mut bad = PLAIN.to_vec();
        for i in (40..bad.len()).step_by(11) { bad[i] ^= 0x5a; }
        let _ = parse(&bad);
    }
}
