//! TrueType / OpenType / TTC fonts via ttf-parser.
use crate::model::*;
use ttf_parser::{fonts_in_collection, name_id, Face};

pub fn sniff(d: &[u8]) -> bool {
    d.starts_with(&[0, 1, 0, 0]) || d.starts_with(b"OTTO") || d.starts_with(b"true") || d.starts_with(b"ttcf")
}

fn name(f: &Face, id: u16) -> Option<String> {
    let s = f.names().into_iter().filter(|n| n.name_id == id).filter_map(|n| n.to_string()).find(|s| !s.trim().is_empty())?;
    Some(s.chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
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
    fn truncated_font_is_an_error_not_a_panic() {
        let d = include_bytes!("testdata/font_test.ttf");
        for cut in [4, 12, 40, d.len() / 2] { let _ = parse(&d[..cut]); }
    }
}
