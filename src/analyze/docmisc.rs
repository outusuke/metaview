//! Gnumeric workbooks, AbiWord documents and SoundFont banks.
use crate::model::*;
use std::io::Read;

#[derive(PartialEq, Clone, Copy, Debug)]
enum F { Gnumeric, Abiword, Sf2 }

const MAX_XML: u64 = 64 << 20;

fn head_text(d: &[u8], gz: bool) -> Vec<u8> {
    if gz {
        let mut v = Vec::new();
        let _ = flate2::read::GzDecoder::new(d).take(2048).read_to_end(&mut v);
        v
    } else {
        d[..d.len().min(2048)].to_vec()
    }
}

fn which(d: &[u8]) -> Option<F> {
    if d.len() >= 20 && d.starts_with(b"RIFF") && &d[8..12] == b"sfbk" { return Some(F::Sf2) }
    let gz = d.starts_with(&[0x1f, 0x8b, 8]);
    if !gz && !d.starts_with(b"<?xml") && !d.starts_with(b"<abiword") { return None }
    let h = head_text(d, gz);
    let has = |n: &[u8]| h.windows(n.len()).any(|w| w == n);
    if has(b"<gnm:Workbook") { Some(F::Gnumeric) } else if !gz && (has(b"<abiword") || has(b"DOCTYPE abiword")) { Some(F::Abiword) } else { None }
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) { Some(F::Gnumeric) => "Gnumeric workbook", Some(F::Abiword) => "AbiWord document", Some(F::Sf2) => sf_label(d), None => "Document" }
}

fn sf_label(d: &[u8]) -> &'static str {
    match info_version(d) { Some(v) if v >= 3 => "SoundFont 3 bank (SF3)", _ => "SoundFont bank (SF2)" }
}

fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> { n.children().find(|c| c.is_element() && c.tag_name().name() == name) }
fn kids<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> { n.children().filter(move |c| c.is_element() && c.tag_name().name() == name) }
fn txt(n: roxmltree::Node) -> String { n.text().unwrap_or("").trim().chars().filter(|c| !c.is_control()).collect() }

fn load_xml(d: &[u8]) -> Result<String, String> {
    let mut v = Vec::new();
    if d.starts_with(&[0x1f, 0x8b]) { flate2::read::GzDecoder::new(d).take(MAX_XML).read_to_end(&mut v).map_err(|e| e.to_string())?; } else { v = d.iter().take(MAX_XML as usize).copied().collect(); }
    String::from_utf8(v).map_err(|_| "not valid UTF-8".to_string())
}

fn parse_xml(x: &str) -> Result<roxmltree::Document<'_>, String> {
    roxmltree::Document::parse_with_options(x, roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() }).map_err(|e| e.to_string())
}

fn gnumeric(d: &[u8]) -> Result<Vec<Section>, String> {
    let x = load_xml(d)?;
    let doc = parse_xml(&x)?;
    let root = doc.root_element();
    let mut s = Section::new("Gnumeric workbook");
    if let Some(v) = child(root, "Version") { if let Some(f) = v.attribute("Full") { s.kv("Gnumeric version", f); } }
    let mut sheets = Vec::new();
    let (mut cells, mut charts, mut comments) = (0usize, 0usize, 0usize);
    if let Some(list) = child(root, "Sheets") {
        for sh in kids(list, "Sheet").take(5000) {
            let name = child(sh, "Name").map(txt).unwrap_or_default();
            let n = child(sh, "Cells").map_or(0, |c| kids(c, "Cell").count());
            cells += n;
            if let Some(o) = child(sh, "Objects") {
                for ob in o.children().filter(|c| c.is_element()) {
                    match ob.tag_name().name() { "SheetObjectGraph" => charts += 1, "CellComment" => comments += 1, _ => {} }
                }
            }
            let hidden = child(sh, "Visibility").is_some_and(|v| txt(v) != "GNM_SHEET_VISIBILITY_VISIBLE");
            sheets.push(format!("{name} ({n} cells){}", if hidden { " [hidden]" } else { "" }));
        }
    }
    s.kv("Sheets", sheets.len()).kv("Cells", cells);
    if charts > 0 { s.kv("Charts", charts); }
    if comments > 0 { s.kv("Cell comments", comments); }
    if let Some(n) = child(root, "Names") { s.kv("Defined names", kids(n, "Name").count()); }
    let mut out = vec![s];
    if !sheets.is_empty() { let mut l = Section::new("Sheets"); l.list("Sheets", cap(sheets, 100)); out.push(l); }
    if let Some(sm) = child(root, "Summary") {
        let mut p = Section::new("Properties");
        for it in kids(sm, "Item") {
            let (Some(k), Some(v)) = (child(it, "name"), child(it, "val-string")) else { continue };
            let (k, v) = (txt(k), txt(v));
            if v.is_empty() { continue }
            match k.as_str() { "title" | "author" | "application" | "subject" | "company" => { p.kv(&format!("{}{}", k[..1].to_uppercase(), &k[1..]), v); } _ => {} }
        }
        if !p.is_empty() { out.push(p); }
    }
    Ok(out)
}

fn abiword(d: &[u8]) -> Result<Vec<Section>, String> {
    let x = load_xml(d)?;
    let doc = parse_xml(&x)?;
    let root = doc.root_element();
    let mut s = Section::new("AbiWord document");
    if let Some(v) = root.attribute("version") { s.kv("AbiWord version", v); }
    if let Some(v) = root.attribute("fileformat") { s.kv("File format", v); }
    s.kv("Template", yn(root.attribute("template") == Some("true")));
    let mut meta = Section::new("Properties");
    if let Some(m) = child(root, "metadata") {
        for e in kids(m, "m") {
            let (Some(k), v) = (e.attribute("key"), txt(e)) else { continue };
            let label = match k { "dc.title" => "Title", "dc.creator" => "Author", "dc.subject" => "Subject", "dc.language" => "Language", "dc.date" => "Date", "abiword.generator" => "Generator", "dc.publisher" => "Publisher", _ => continue };
            if !v.is_empty() { meta.kv(label, v); }
        }
    }
    if let Some(p) = child(root, "pagesize") {
        s.kv("Page", format!("{} {} ({} x {} {})", p.attribute("pagetype").unwrap_or("?"), p.attribute("orientation").unwrap_or(""), p.attribute("width").unwrap_or("?").trim_end_matches('0').trim_end_matches('.'), p.attribute("height").unwrap_or("?").trim_end_matches('0').trim_end_matches('.'), p.attribute("units").unwrap_or("")).trim().to_string());
    }
    let count = |n: &str| root.descendants().filter(|c| c.is_element() && c.tag_name().name() == n).count();
    s.kv("Sections", count("section")).kv("Paragraphs", count("p")).kv("Tables", count("table")).kv("Embedded images", child(root, "data").map_or(0, |dd| kids(dd, "d").filter(|e| e.attribute("mime-type").is_some_and(|m| m.starts_with("image/"))).count()));
    s.kv("Styles", child(root, "styles").map_or(0, |st| kids(st, "s").count())).kv("Lists", child(root, "lists").map_or(0, |l| kids(l, "l").count())).kv("Revisions recorded", yn(child(root, "revisions").is_some()));
    let mut out = vec![s];
    if !meta.is_empty() { out.push(meta); }
    Ok(out)
}

fn riff_chunks(d: &[u8], mut p: usize, end: usize) -> Vec<(&[u8], &[u8])> {
    let mut v = Vec::new();
    while p + 8 <= end.min(d.len()) && v.len() < 1000 {
        let n = le32(d, p + 4).unwrap_or(0) as usize;
        let Some(b) = d.get(p + 8..(p + 8).saturating_add(n).min(end.min(d.len()))) else { break };
        v.push((&d[p..p + 4], b));
        p = p + 8 + n + (n & 1);
    }
    v
}

fn info_version(d: &[u8]) -> Option<u16> {
    for (t, b) in riff_chunks(d, 12, d.len()) {
        if t == b"LIST" && b.starts_with(b"INFO") {
            for (t2, b2) in riff_chunks(b, 4, b.len()) { if t2 == b"ifil" { return le16(b2, 0) } }
        }
    }
    None
}

fn fstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

fn soundfont(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new(sf_label(d));
    let (mut presets, mut insts, mut samples, mut smpl, mut rates) = (Vec::new(), 0usize, 0usize, 0usize, Vec::new());
    let mut bits24 = false;
    for (t, b) in riff_chunks(d, 12, d.len()) {
        if t != b"LIST" || b.len() < 4 { continue }
        match &b[..4] {
            b"INFO" => for (t2, b2) in riff_chunks(b, 4, b.len()) {
                match t2 {
                    b"ifil" => { s.kv("Version", format!("{}.{:02}", le16(b2, 0).unwrap_or(0), le16(b2, 2).unwrap_or(0))); }
                    b"isng" => { s.kv("Sound engine", fstr(b2)); }
                    b"INAM" => { s.kv("Bank name", fstr(b2)); }
                    b"irom" => { s.kv("ROM", fstr(b2)); }
                    b"ICRD" => { s.kv("Creation date", fstr(b2)); }
                    b"IENG" => { s.kv("Engineers", fstr(b2)); }
                    b"IPRD" => { s.kv("Product", fstr(b2)); }
                    b"ICOP" => { s.kv("Copyright", fstr(b2)); }
                    b"ICMT" => { s.kv("Comment", fstr(b2)); }
                    b"ISFT" => { s.kv("Tool", fstr(b2)); }
                    _ => {}
                }
            },
            b"sdta" => for (t2, b2) in riff_chunks(b, 4, b.len()) {
                if t2 == b"smpl" { smpl = b2.len() } else if t2 == b"sm24" { bits24 = true }
            },
            b"pdta" => for (t2, b2) in riff_chunks(b, 4, b.len()) {
                match t2 {
                    b"phdr" => for e in b2.chunks_exact(38).take(1000).collect::<Vec<_>>().split_last().map_or(&[][..], |(_, r)| r) {
                        presets.push(format!("{:03}:{:03} {}", le16(e, 22).unwrap_or(0), le16(e, 20).unwrap_or(0), fstr(&e[..20])));
                    },
                    b"inst" => insts = (b2.len() / 22).saturating_sub(1),
                    b"shdr" => {
                        samples = (b2.len() / 46).saturating_sub(1);
                        rates = b2.chunks_exact(46).take(samples).filter_map(|e| le32(e, 36)).collect();
                    }
                    _ => {}
                }
            },
            _ => {}
        }
    }
    s.kv("Presets", presets.len()).kv("Instruments", insts).kv("Samples", samples).kv("Sample data", human_size(smpl as u64));
    if bits24 { s.kv("Bit depth", "24-bit extension present"); }
    if let (Some(lo), Some(hi)) = (rates.iter().min(), rates.iter().max()) { s.kv("Sample rates", if lo == hi { format!("{lo} Hz") } else { format!("{lo}-{hi} Hz") }); }
    let mut out = vec![s];
    if !presets.is_empty() {
        presets.sort();
        let mut l = Section::new("Presets");
        l.list("Presets (bank:program)", cap(presets, 128));
        out.push(l);
    }
    Ok(out)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    match which(d).ok_or("not a recognised document")? { F::Gnumeric => gnumeric(d), F::Abiword => abiword(d), F::Sf2 => soundfont(d) }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GNM: &[u8] = include_bytes!("testdata/sheet_book.gnumeric");
    const ABW: &[u8] = include_bytes!("testdata/doc_page.abw");
    const SF: &[u8] = include_bytes!("testdata/snd_bank.sf2");

    fn all(d: &[u8]) -> Vec<(String, Value)> { parse(d).unwrap().into_iter().flat_map(|s| s.rows).collect() }
    fn kv(d: &[u8], key: &str) -> String {
        match all(d).into_iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t,
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn gnumeric_workbook() {
        assert_eq!(label(GNM), "Gnumeric workbook");
        assert_eq!((kv(GNM, "Sheets").as_str(), kv(GNM, "Cells").as_str()), ("2", "12"));
        assert_eq!(kv(GNM, "Sheets (2)"), "book.csv (8 cells) | extra.csv (4 cells)");
    }

    #[test]
    fn gnumeric_plain_xml_and_no_values() {
        let mut x = Vec::new();
        flate2::read::GzDecoder::new(GNM).read_to_end(&mut x).unwrap();
        assert_eq!(which(&x), Some(F::Gnumeric));
        let dump = format!("{:?}", all(GNM));
        assert!(!dump.contains("Qty"));
    }

    #[test]
    fn abiword_document() {
        assert_eq!(label(ABW), "AbiWord document");
        assert_eq!((kv(ABW, "Title").as_str(), kv(ABW, "Tables").as_str(), kv(ABW, "Sections").as_str()), ("Doc Title", "1", "2"));
        assert!(kv(ABW, "Page").starts_with("A4 portrait"));
        assert!(!format!("{:?}", all(ABW)).contains("Some words"));
    }

    #[test]
    fn soundfont_bank() {
        assert_eq!(label(SF), "SoundFont bank (SF2)");
        assert_eq!((kv(SF, "Version").as_str(), kv(SF, "Bank name").as_str(), kv(SF, "Presets").as_str(), kv(SF, "Instruments").as_str(), kv(SF, "Samples").as_str()), ("2.01", "Test Bank", "2", "2", "3"));
        assert_eq!(kv(SF, "Sample rates"), "22050-44100 Hz");
        assert_eq!(kv(SF, "Presets (bank:program)"), "000:000 Grand Piano | 128:000 Kick Drum");
        let mut v3 = SF.to_vec();
        let p = v3.windows(4).position(|w| w == b"ifil").unwrap();
        v3[p + 8] = 3;
        assert_eq!(label(&v3), "SoundFont 3 bank (SF3)");
    }

    #[test]
    fn damaged_input_does_not_panic() {
        for f in [GNM, ABW, SF] {
            for n in (0..f.len().min(600)).step_by(5) { let _ = parse(&f[..n]); }
            let mut b = f.to_vec();
            for i in (0..b.len().min(700)).step_by(7) { b[i] ^= 0xff; let _ = parse(&b); }
        }
    }
}
