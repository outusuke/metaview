//! TrueType / OpenType / TTC fonts via ttf-parser, plus WOFF / WOFF2 web font headers.
use crate::model::*;
use ttf_parser::{fonts_in_collection, name_id, Face};

pub fn sniff(d: &[u8]) -> bool {
    d.starts_with(&[0, 1, 0, 0]) || d.starts_with(b"OTTO") || d.starts_with(b"true") || d.starts_with(b"ttcf") || d.starts_with(b"wOFF") || d.starts_with(b"wOF2")
}

pub fn label(d: &[u8]) -> &'static str {
    if d.starts_with(b"wOFF") { "WOFF web font" } else if d.starts_with(b"wOF2") { "WOFF2 web font" } else { "TrueType / OpenType font" }
}

fn woff(d: &[u8]) -> Result<Vec<Section>, String> {
    let v2 = d.starts_with(b"wOF2");
    let mut s = Section::new("Web font");
    let flavor = d.get(4..8).ok_or("truncated header")?;
    s.kv("Outline flavor", match flavor { b"OTTO" => "CFF (PostScript)", [0, 1, 0, 0] | b"true" => "TrueType (glyf)", _ => "unknown" });
    s.kv("Tables", be16(d, 12).ok_or("truncated header")?);
    s.kv("Uncompressed font size", human_size(be32(d, 16).unwrap_or(0) as u64));
    let (maj, min) = if v2 { (be16(d, 24), be16(d, 26)) } else { (be16(d, 20), be16(d, 22)) };
    s.kv("Font version", format!("{}.{}", maj.unwrap_or(0), min.unwrap_or(0)));
    let (meta_off, meta_len) = if v2 { (be32(d, 28), be32(d, 32)) } else { (be32(d, 24), be32(d, 28)) };
    s.kv("Extended metadata block", yn(meta_len.unwrap_or(0) > 0 && meta_off.unwrap_or(0) > 0));
    let mut out = Vec::new();
    if !v2 {
        let n = be16(d, 12).unwrap_or(0) as usize;
        for i in 0..n.min(64) {
            let e = 44 + i * 20;
            if d.get(e..e + 4) != Some(b"name") { continue }
            let (off, comp, orig) = (be32(d, e + 4).unwrap_or(0) as usize, be32(d, e + 8).unwrap_or(0) as usize, be32(d, e + 12).unwrap_or(0) as usize);
            let Some(raw) = off.checked_add(comp).and_then(|end| d.get(off..end)) else { break };
            let table = if comp < orig {
                let mut o = Vec::new();
                if std::io::Read::read_to_end(&mut std::io::Read::take(flate2::read::ZlibDecoder::new(raw), 1 << 20), &mut o).is_err() { break }
                o
            } else { raw.to_vec() };
            if let Some(t) = ttf_parser::name::Table::parse(&table) {
                for (id, label) in [(name_id::FAMILY, "Family"), (name_id::SUBFAMILY, "Style name"), (name_id::FULL_NAME, "Full name"), (name_id::VERSION, "Version"), (name_id::COPYRIGHT_NOTICE, "Copyright"), (name_id::LICENSE, "License")] {
                    if let Some(v) = t.names.into_iter().filter(|n| n.name_id == id).find_map(|n| n.to_string()) { s.kv(label, v.chars().filter(|c| !c.is_control()).take(300).collect::<String>()); }
                }
            }
        }
    } else {
        s.kv("Name table", "not read (WOFF2 tables are Brotli-compressed)");
    }
    out.insert(0, s);
    Ok(out)
}

fn name(f: &Face, id: u16) -> Option<String> {
    let s = f.names().into_iter().filter(|n| n.name_id == id).filter_map(|n| n.to_string()).find(|s| !s.trim().is_empty())?;
    Some(s.chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.starts_with(b"wOFF") || d.starts_with(b"wOF2") { return woff(d) }
    let count = fonts_in_collection(d);
    let f = Face::parse(d, 0).map_err(|e| e.to_string())?;
    let mut s = Section::new("Font");
    for (id, label) in [
        (name_id::FAMILY, "Family"), (name_id::SUBFAMILY, "Style name"), (name_id::FULL_NAME, "Full name"), (name_id::POST_SCRIPT_NAME, "PostScript name"),
        (name_id::VERSION, "Version"), (name_id::MANUFACTURER, "Manufacturer"), (name_id::DESIGNER, "Designer"), (name_id::COPYRIGHT_NOTICE, "Copyright"),
        (name_id::TRADEMARK, "Trademark"), (name_id::LICENSE, "License"), (name_id::LICENSE_URL, "License URL"), (name_id::DESCRIPTION, "Description"),
    ] {
        if let Some(v) = name(&f, id) { s.kv(label, v); }
    }
    if let Some(n) = count { s.kv("Fonts in collection", n); }
    s.kv("Outlines", if f.tables().cff.is_some() || f.tables().cff2.is_some() { "CFF (PostScript)" } else { "TrueType (glyf)" });
    s.kv("Glyphs", f.number_of_glyphs());
    s.kv("Units per em", f.units_per_em());
    s.kv("Weight", f.weight().to_number());
    s.kv("Italic", yn(f.is_italic()));
    s.kv("Monospaced", yn(f.is_monospaced()));
    if let Some(p) = f.permissions() { s.kv("Embedding permissions", format!("{p:?}")); }
    let mut out = vec![s];
    if f.is_variable() {
        let mut v = Section::new("Variation axes");
        v.list("Axes", f.variation_axes().into_iter().map(|a| format!("{}: {} – {} (default {})", a.tag, a.min_value, a.max_value, a.def_value)).collect());
        out.push(v);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(secs: &'a [Section], key: &str) -> &'a str {
        match secs[0].rows.iter().find(|(k, _)| k == key) { Some((_, Value::Text(t))) => t, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn truetype_names_and_metrics() {
        let d = include_bytes!("testdata/font_test.ttf");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert_eq!(text(&s, "Family"), "MetaView Test");
        assert_eq!(text(&s, "Outlines"), "TrueType (glyf)");
        assert_eq!(text(&s, "Glyphs"), "3");
    }

    #[test]
    fn opentype_cff() {
        let s = parse(include_bytes!("testdata/font_test.otf")).unwrap();
        assert_eq!(text(&s, "Outlines"), "CFF (PostScript)");
    }

    #[test]
    fn woff_reads_names_and_woff2_reads_header() {
        let w = include_bytes!("testdata/font_test.woff");
        assert!(sniff(w));
        let s = parse(w).unwrap();
        let t = |k: &str| match s[0].rows.iter().find(|(x, _)| x == k) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t("Family").as_str(), t("Outline flavor").as_str()), ("MetaView Test", "TrueType (glyf)"));
        let w2 = parse(include_bytes!("testdata/font_test.woff2")).unwrap();
        assert!(matches!(w2[0].rows.iter().find(|(k, _)| k == "Name table"), Some((_, Value::Text(_)))));
        assert_eq!(label(include_bytes!("testdata/font_test.woff2")), "WOFF2 web font");
        for cut in [4, 20, 50, 100] { let _ = parse(&w[..cut]); }
    }

    #[test]
    fn truncated_font_is_an_error_not_a_panic() {
        let d = include_bytes!("testdata/font_test.ttf");
        for cut in [4, 12, 40, d.len() / 2] { let _ = parse(&d[..cut]); }
    }
}
