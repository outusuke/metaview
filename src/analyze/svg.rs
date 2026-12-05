//! SVG images via roxmltree: size, title, and active / external content markers.
use crate::model::*;
use roxmltree::{Document, ParsingOptions};

pub fn sniff(d: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&d[..d.len().min(2048)]);
    let t = head.trim_start_matches('\u{feff}').trim_start();
    t.starts_with("<svg") || ((t.starts_with("<?xml") || t.starts_with("<!--") || t.starts_with("<!DOCTYPE svg")) && t.contains("<svg"))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let t = String::from_utf8_lossy(d);
    let dtd = t.contains("<!ENTITY");
    let doc = Document::parse_with_options(t.trim_start_matches('\u{feff}'), ParsingOptions { allow_dtd: true, ..Default::default() }).map_err(|e| e.to_string())?;
    let r = doc.root_element();
    let mut s = Section::new("SVG image");
    for (a, label) in [("width", "Width"), ("height", "Height"), ("viewBox", "viewBox"), ("version", "Version")] {
        if let Some(v) = r.attribute(a) { s.kv(label, v.chars().take(100).collect::<String>()); }
    }
    let first = |name: &str| r.descendants().find(|n| n.is_element() && n.tag_name().name() == name).and_then(|n| n.text()).map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
    if let Some(v) = first("title") { s.kv("Title", v.chars().take(200).collect::<String>()); }
    if let Some(v) = first("desc") { s.kv("Description", v.chars().take(300).collect::<String>()); }
    s.kv("Elements", r.descendants().filter(|n| n.is_element()).count());
    let count = |f: &dyn Fn(&roxmltree::Node) -> bool| r.descendants().filter(|n| n.is_element()).filter(|n| f(n)).count();
    let scripts = count(&|n| n.tag_name().name() == "script");
    let handlers = r.descendants().filter(|n| n.is_element()).flat_map(|n| n.attributes()).filter(|a| a.name().starts_with("on")).count();
    let fo = count(&|n| n.tag_name().name() == "foreignObject");
    let href = |a: &roxmltree::Attribute| a.name() == "href";
    let external = r.descendants().filter(|n| n.is_element()).flat_map(|n| n.attributes()).filter(|a| href(a) && (a.value().starts_with("http") || a.value().starts_with("//"))).count();
    let embedded = r.descendants().filter(|n| n.is_element()).flat_map(|n| n.attributes()).filter(|a| href(a) && a.value().starts_with("data:")).count();
    let mut f = Section::new("Active content");
    f.kv("Script elements", scripts);
    f.kv("Event handler attributes", handlers);
    f.kv("foreignObject elements", fo);
    f.kv("External references", external);
    f.kv("Embedded data: URIs", embedded);
    f.kv("Entity declarations", yn(dtd));
    f.kv("Can run script", yn(scripts + handlers + fo > 0));
    Ok(vec![s, f])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match secs.iter().find(|s| s.title == title).and_then(|s| s.rows.iter().find(|(k, _)| k == key)) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn plain_and_active_svg() {
        let p = include_bytes!("testdata/svg_plain.svg");
        assert!(sniff(p));
        let s = parse(p).unwrap();
        assert_eq!((text(&s, "SVG image", "Width"), text(&s, "SVG image", "Title")), ("64", "Circle"));
        assert_eq!(text(&s, "Active content", "Can run script"), "no");
        let a = parse(include_bytes!("testdata/svg_active.svg")).unwrap();
        assert_eq!((text(&a, "Active content", "Script elements"), text(&a, "Active content", "Event handler attributes"), text(&a, "Active content", "External references")), ("1", "1", "2"));
        assert_eq!(text(&a, "Active content", "Can run script"), "yes");
    }

    #[test]
    fn not_svg() {
        assert!(!sniff(b"<html><body>x</body></html>"));
        assert!(parse(b"<svg").is_err());
    }
}
