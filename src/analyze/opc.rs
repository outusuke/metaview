//! Visio drawings, XPS documents and other Open Packaging Convention files: core properties, plus page counts for Visio and XPS.
use crate::model::*;
use std::io::{Cursor, Read};

type Zip<'a> = zip::ZipArchive<Cursor<&'a [u8]>>;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Fmt { Visio, Xps }

pub fn kind<'a>(names: impl Iterator<Item = &'a str>) -> Option<Fmt> {
    let mut xps = false;
    for n in names {
        if n.eq_ignore_ascii_case("visio/document.xml") { return Some(Fmt::Visio) }
        let l = n.to_ascii_lowercase();
        if l.ends_with(".fdseq") || l.ends_with(".fpage") { xps = true }
    }
    xps.then_some(Fmt::Xps)
}

pub fn label(d: &[u8]) -> &'static str {
    match zip::ZipArchive::new(Cursor::new(d)).ok().and_then(|z| kind(z.file_names().map(|s| s.to_string()).collect::<Vec<_>>().iter().map(|s| s.as_str()))) {
        Some(Fmt::Visio) => "Visio drawing (VSDX)", _ => "XPS document",
    }
}

fn read(z: &mut Zip, name: &str) -> Option<String> {
    let f = z.by_name(name).ok()?;
    if f.size() > 4 << 20 { return None }
    let mut b = String::new();
    f.take(4 << 20).read_to_string(&mut b).ok()?;
    Some(b)
}

fn field(doc: &roxmltree::Document, tag: &str) -> Option<String> {
    doc.descendants().find(|n| n.is_element() && n.tag_name().name() == tag).and_then(|n| n.text()).map(|t| t.trim().chars().filter(|c| !c.is_control()).take(200).collect::<String>()).filter(|t| !t.is_empty())
}

/// Core and extended properties, found under the standard docProps path or XPS's metadata/core-properties part.
pub fn properties(z: &mut Zip, names: &[String]) -> Option<Section> {
    let core = names.iter().find(|n| n.eq_ignore_ascii_case("docProps/core.xml") || (n.to_ascii_lowercase().starts_with("package/services/metadata/core-properties/") && n.ends_with(".psmdcp")) || n.to_ascii_lowercase().ends_with(".psmdcp"))?.clone();
    let mut s = Section::new("Document properties");
    if let Some(t) = read(z, &core) {
        if let Ok(doc) = roxmltree::Document::parse(&t) {
            for (tag, label) in [("title", "Title"), ("subject", "Subject"), ("creator", "Author"), ("lastModifiedBy", "Last modified by"), ("keywords", "Keywords"), ("category", "Category"), ("revision", "Revision"), ("created", "Created"), ("modified", "Modified")] {
                if let Some(v) = field(&doc, tag) { s.kv(label, v); }
            }
        }
    }
    if let Some(t) = read(z, "docProps/app.xml") {
        if let Ok(doc) = roxmltree::Document::parse(&t) {
            for (tag, label) in [("Application", "Application"), ("AppVersion", "Application version"), ("Company", "Company"), ("Template", "Template")] {
                if let Some(v) = field(&doc, tag) { s.kv(label, v); }
            }
        }
    }
    (!s.is_empty()).then_some(s)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = zip::ZipArchive::new(Cursor::new(d)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().map(|s| s.to_string()).collect();
    let fmt = kind(names.iter().map(|s| s.as_str())).ok_or("not a Visio or XPS package")?;
    let count = |pred: &dyn Fn(&str) -> bool| names.iter().filter(|n| pred(&n.to_ascii_lowercase())).count();
    let mut s;
    match fmt {
        Fmt::Visio => {
            s = Section::new("Visio drawing");
            let numbered = |n: &str, dir: &str, stem: &str| n.strip_prefix(dir).and_then(|r| r.strip_prefix(stem)).and_then(|r| r.strip_suffix(".xml")).is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()));
            s.kv("Pages", count(&|n| numbered(n, "visio/pages/", "page")));
            s.kv("Masters (stencil shapes)", count(&|n| numbered(n, "visio/masters/", "master")));
            s.kv("Macro-enabled", yn(names.iter().any(|n| n.ends_with("vbaProject.bin"))));
            s.kv("Embedded media", count(&|n| n.starts_with("visio/media/")));
        }
        Fmt::Xps => {
            s = Section::new("XPS document");
            s.kv("Documents", count(&|n| n.ends_with(".fdoc")));
            s.kv("Pages", count(&|n| n.ends_with(".fpage")));
            s.kv("Embedded fonts", count(&|n| n.ends_with(".odttf")));
            s.kv("Images", count(&|n| n.contains("/images/") || n.contains("/resources/images")));
            s.kv("Digitally signed", yn(names.iter().any(|n| n.to_ascii_lowercase().starts_with("_xmlsignatures/") || n.to_ascii_lowercase().contains("origin.psdsor"))));
        }
    }
    let mut out = vec![s];
    out.extend(properties(&mut z, &names));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], t: &str, k: &str) -> String { format!("{:?}", s.iter().find(|x| x.title == t).unwrap().rows.iter().find(|(n, _)| n == k).unwrap().1) }

    #[test]
    fn visio_pages_and_properties() {
        let d = include_bytes!("testdata/opc_sample.vsdx");
        assert_eq!(label(d), "Visio drawing (VSDX)");
        let s = parse(d).unwrap();
        assert!(val(&s, "Visio drawing", "Pages").contains('2') && val(&s, "Visio drawing", "Masters (stencil shapes)").contains('1') && val(&s, "Visio drawing", "Macro-enabled").contains("no"));
        assert!(val(&s, "Document properties", "Title").contains("Network diagram") && val(&s, "Document properties", "Author").contains("Example Author") && val(&s, "Document properties", "Application").contains("Microsoft Visio"));
    }

    #[test]
    fn xps_pages_and_core_properties() {
        let d = include_bytes!("testdata/opc_sample.xps");
        assert_eq!(label(d), "XPS document");
        let s = parse(d).unwrap();
        assert!(val(&s, "XPS document", "Pages").contains('2') && val(&s, "XPS document", "Documents").contains('1') && val(&s, "XPS document", "Embedded fonts").contains('1'));
        assert!(val(&s, "Document properties", "Title").contains("Sample XPS") && val(&s, "Document properties", "Created").contains("2024-03-01"));
    }

    #[test]
    fn plain_zip_and_damage_are_safe() {
        assert!(kind(["a.txt", "b/c.xml"].into_iter()).is_none());
        for f in [&include_bytes!("testdata/opc_sample.vsdx")[..], &include_bytes!("testdata/opc_sample.xps")[..]] {
            for n in [0, 20, 100, f.len() / 2, f.len() - 3] { let _ = parse(&f[..n]); let _ = label(&f[..n]); }
        }
    }
}
