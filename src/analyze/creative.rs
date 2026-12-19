//! FictionBook e-books, Krita and OpenRaster paintings, and Apple iWork documents (Pages, Numbers, Keynote). Annotations, layer names, descriptions and document content are never shown.
use super::plist::{self, Pv};
use crate::model::*;
use std::io::{Cursor, Read};

const MAX: u64 = 64 << 20;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Fmt { Krita, Ora, Sketch, Figma, Pages, Numbers, Keynote }

pub fn zip_kind<'a>(names: impl Iterator<Item = &'a str>) -> Option<Fmt> {
    let n: Vec<&str> = names.collect();
    let has = |x: &str| n.iter().any(|f| f.eq_ignore_ascii_case(x));
    if has("maindoc.xml") && has("documentinfo.xml") { return Some(Fmt::Krita) }
    if has("document.json") && has("meta.json") && n.iter().any(|f| f.starts_with("pages/")) { return Some(Fmt::Sketch) }
    if has("canvas.fig") && has("meta.json") { return Some(Fmt::Figma) }
    if has("stack.xml") && (has("mergedimage.png") || n.iter().any(|f| f.starts_with("data/"))) { return Some(Fmt::Ora) }
    if n.iter().any(|f| f.starts_with("Index/") && f.ends_with(".iwa")) {
        return Some(if n.iter().any(|f| f.starts_with("Index/Slide") && f.ends_with(".iwa")) { Fmt::Keynote } else if has("Index/CalculationEngine.iwa") { Fmt::Numbers } else { Fmt::Pages });
    }
    None
}

pub fn sniff_fb2(d: &[u8]) -> bool {
    let h = String::from_utf8_lossy(&d[..d.len().min(2048)]);
    h.trim_start_matches('\u{feff}').trim_start().starts_with('<') && h.contains("<FictionBook")
}

pub fn label(d: &[u8]) -> &'static str {
    if sniff_fb2(d) { return "FictionBook e-book (FB2)" }
    match zip::ZipArchive::new(Cursor::new(d)).ok().and_then(|z| zip_kind(z.file_names().map(|s| s.to_string()).collect::<Vec<_>>().iter().map(|s| s.as_str()))) {
        Some(Fmt::Krita) => "Krita document", Some(Fmt::Ora) => "OpenRaster image", Some(Fmt::Sketch) => "Sketch document", Some(Fmt::Figma) => "Figma design file", Some(Fmt::Pages) => "Apple Pages document", Some(Fmt::Numbers) => "Apple Numbers spreadsheet", Some(Fmt::Keynote) => "Apple Keynote presentation", _ => "Creative document",
    }
}

fn clean(s: &str, n: usize) -> String { s.trim().chars().filter(|c| !c.is_control()).take(n).collect() }
fn child<'a>(n: roxmltree::Node<'a, 'a>, name: &str) -> Option<roxmltree::Node<'a, 'a>> { n.children().find(|c| c.is_element() && c.tag_name().name() == name) }
fn text(n: roxmltree::Node, path: &[&str]) -> Option<String> {
    let mut cur = n;
    for p in path { cur = child(cur, p)? }
    cur.text().map(|t| clean(t, 120)).filter(|t| !t.is_empty())
}

fn read(z: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str) -> Option<Vec<u8>> {
    let mut f = z.by_name(name).ok()?;
    if f.size() > MAX { return None }
    let mut b = vec![];
    f.by_ref().take(MAX).read_to_end(&mut b).ok()?;
    Some(b)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if sniff_fb2(d) { return fb2(d) }
    let mut z = zip::ZipArchive::new(Cursor::new(d)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().map(|s| s.to_string()).collect();
    match zip_kind(names.iter().map(|s| s.as_str())).ok_or("not a recognised document")? {
        Fmt::Krita => krita(&mut z),
        Fmt::Ora => ora(&mut z, &names),
        Fmt::Sketch => sketch(&mut z, &names),
        Fmt::Figma => figma(&mut z, &names),
        f => iwork(&mut z, &names, f),
    }
}

fn fb2(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.len() as u64 > MAX { return Err("file too large to scan".into()) }
    let t = String::from_utf8_lossy(d);
    let doc = roxmltree::Document::parse(t.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    let desc = child(root, "description").ok_or("no description element")?;
    let mut s = Section::new("FictionBook");
    if let Some(ti) = child(desc, "title-info") {
        if let Some(t) = text(ti, &["book-title"]) { s.kv("Title", t); }
        let authors: Vec<String> = ti.children().filter(|c| c.is_element() && c.tag_name().name() == "author").map(|a| ["first-name", "middle-name", "last-name"].iter().filter_map(|k| text(a, &[k])).collect::<Vec<_>>().join(" ")).filter(|a| !a.is_empty()).take(10).collect();
        if !authors.is_empty() { s.kv("Authors", authors.join(" | ")); }
        let genres: Vec<String> = ti.children().filter(|c| c.is_element() && c.tag_name().name() == "genre").filter_map(|g| g.text().map(|t| clean(t, 40))).take(10).collect();
        if !genres.is_empty() { s.kv("Genres", genres.join(", ")); }
        if let Some(t) = text(ti, &["lang"]) { s.kv("Language", t); }
        if let Some(t) = text(ti, &["date"]) { s.kv("Date", t); }
        if let Some(q) = child(ti, "sequence") { s.kv("Series", format!("{}{}", q.attribute("name").map(|n| clean(n, 80)).unwrap_or_default(), q.attribute("number").map(|n| format!(" #{}", clean(n, 10))).unwrap_or_default())); }
    }
    if let Some(p) = child(desc, "publish-info") {
        if let Some(t) = text(p, &["publisher"]) { s.kv("Publisher", t); }
        if let Some(t) = text(p, &["year"]) { s.kv("Year", t); }
        if let Some(t) = text(p, &["isbn"]) { s.kv("ISBN", t); }
    }
    if let Some(di) = child(desc, "document-info") {
        if let Some(t) = text(di, &["program-used"]) { s.kv("Created with", t); }
        if let Some(t) = text(di, &["version"]) { s.kv("Document version", t); }
        if let Some(t) = text(di, &["date"]) { s.kv("Document date", t); }
    }
    let bodies = root.children().filter(|c| c.is_element() && c.tag_name().name() == "body").count();
    let sections = root.descendants().filter(|n| n.is_element() && n.tag_name().name() == "section").count();
    s.kv("Bodies", bodies);
    s.kv("Sections", sections);
    let bins: Vec<&str> = root.children().filter(|c| c.is_element() && c.tag_name().name() == "binary").filter_map(|b| b.attribute("content-type")).collect();
    s.kv("Embedded images", bins.len());
    Ok(vec![s])
}

fn json(z: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str) -> Option<serde_json::Value> { serde_json::from_slice(&read(z, name)?).ok() }

fn jtext(v: &serde_json::Value, k: &str) -> Option<String> {
    match v.get(k)? { serde_json::Value::String(s) => Some(clean(s, 60)), serde_json::Value::Number(n) => Some(n.to_string()), serde_json::Value::Bool(b) => Some(b.to_string()), _ => None }.filter(|s| !s.is_empty())
}

fn sketch(z: &mut zip::ZipArchive<Cursor<&[u8]>>, names: &[String]) -> Result<Vec<Section>, String> {
    let meta = json(z, "meta.json").ok_or("meta.json is missing or unreadable")?;
    let mut s = Section::new("Sketch document");
    if let Some(v) = jtext(&meta, "appVersion") { s.kv("Saved with Sketch", v); }
    if let Some(v) = jtext(&meta, "build") { s.kv("Build", v); }
    if let Some(v) = jtext(&meta, "variant") { s.kv("Variant", v); }
    if let Some(v) = jtext(&meta, "version") { s.kv("File format version", v); }
    if let Some(v) = jtext(&meta, "compatibilityVersion") { s.kv("Compatibility version", v); }
    if let Some(c) = meta.get("created") { if let Some(v) = jtext(c, "appVersion") { s.kv("Created with Sketch", v); } }
    if let Some(h) = meta.get("saveHistory").and_then(|h| h.as_array()) { s.kv("Save history entries", h.len()); }
    let pages = meta.get("pagesAndArtboards").and_then(|p| p.as_object());
    s.kv("Pages", pages.map_or_else(|| names.iter().filter(|n| n.starts_with("pages/") && n.ends_with(".json")).count(), |p| p.len()));
    if let Some(p) = pages { s.kv("Artboards", p.values().map(|v| v.get("artboards").and_then(|a| a.as_object()).map_or(0, |a| a.len())).sum::<usize>()); }
    if let Some(f) = meta.get("fonts").and_then(|f| f.as_array()) { s.list("Fonts used", cap(f.iter().filter_map(|x| x.as_str()).map(|x| clean(x, 60)).collect(), 50)); }
    s.kv("Images", names.iter().filter(|n| n.starts_with("images/") && !n.ends_with('/')).count()).kv("Preview image", yn(names.iter().any(|n| n.starts_with("previews/"))));
    if let Some(doc) = json(z, "document.json") {
        let n = |k: &str| doc.get(k).and_then(|x| x.as_array()).map_or(0, |a| a.len());
        s.kv("Shared layer styles", doc.get("layerStyles").and_then(|x| x.get("objects")).and_then(|x| x.as_array()).map_or(0, |a| a.len())).kv("Shared text styles", doc.get("layerTextStyles").and_then(|x| x.get("objects")).and_then(|x| x.as_array()).map_or(0, |a| a.len()));
        s.kv("Imported library symbols", n("foreignSymbols")).kv("Colour swatches", doc.get("sharedSwatches").and_then(|x| x.get("objects")).and_then(|x| x.as_array()).map_or(0, |a| a.len()));
    }
    Ok(vec![s])
}

fn figma(z: &mut zip::ZipArchive<Cursor<&[u8]>>, names: &[String]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Figma design file");
    if let Some(meta) = json(z, "meta.json") {
        if let Some(v) = jtext(&meta, "file_name") { s.kv("File name", v); }
        if let Some(v) = jtext(&meta, "exported_at") { s.kv("Exported", v); }
        if let Some(v) = jtext(&meta, "version") { s.kv("Format version", v); }
        if let Some(t) = meta.get("thumbnail_size") { if let (Some(w), Some(h)) = (jtext(t, "width"), jtext(t, "height")) { s.kv("Thumbnail size", format!("{w} x {h}")); } }
    }
    if let Some(c) = read(z, "canvas.fig") {
        if c.starts_with(b"fig-kiwi") || c.starts_with(b"fig-jam.") { s.kv("Canvas encoding", clean(&String::from_utf8_lossy(&c[..8]), 8)); if let Some(v) = le32(&c, 8) { s.kv("Canvas version", v); } }
        s.kv("Canvas size", human_size(c.len() as u64));
    }
    s.kv("Images", names.iter().filter(|n| n.starts_with("images/") && !n.ends_with('/')).count()).kv("Thumbnail", yn(names.iter().any(|n| n.starts_with("thumbnail"))));
    Ok(vec![s])
}

fn krita(z: &mut zip::ZipArchive<Cursor<&[u8]>>) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Krita document");
    let main = read(z, "maindoc.xml").ok_or("maindoc.xml is missing or too large")?;
    let t = String::from_utf8_lossy(&main);
    let doc = roxmltree::Document::parse(&t).map_err(|e| e.to_string())?;
    if let Some(img) = doc.descendants().find(|n| n.is_element() && n.tag_name().name() == "IMAGE") {
        if let (Some(w), Some(h)) = (img.attribute("width"), img.attribute("height")) { s.kv("Dimensions", format!("{} × {} px", clean(w, 10), clean(h, 10))); }
        if let Some(c) = img.attribute("colorspacename") { s.kv("Colour model", clean(c, 30)); }
        if let (Some(x), Some(y)) = (img.attribute("x-res"), img.attribute("y-res")) { s.kv("Resolution", format!("{} × {} dpi", clean(x, 10), clean(y, 10))); }
        if let Some(v) = doc.root_element().attribute("kritaVersion").or_else(|| doc.root_element().attribute("syntaxVersion")) { s.kv("Saved by Krita", clean(v, 20)); }
    }
    let layers: Vec<_> = doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "layer").collect();
    s.kv("Layers", layers.len());
    let hidden = layers.iter().filter(|l| l.attribute("visible") == Some("0")).count();
    if hidden > 0 { s.kv("Hidden layers", hidden); }
    let mut kinds: Vec<String> = layers.iter().filter_map(|l| l.attribute("nodetype")).map(|k| clean(k, 30)).collect();
    kinds.sort(); kinds.dedup();
    if !kinds.is_empty() { s.kv("Layer types", kinds.join(", ")); }
    if let Some(info) = read(z, "documentinfo.xml") {
        if let Ok(doc) = roxmltree::Document::parse(&String::from_utf8_lossy(&info)) {
            let r = doc.root_element();
            if let Some(a) = child(r, "about") {
                if let Some(t) = text(a, &["title"]) { s.kv("Title", t); }
                if let Some(t) = text(a, &["creation-date"]) { s.kv("Created", t); }
                if let Some(t) = text(a, &["date"]) { s.kv("Last saved", t); }
                if let Some(t) = text(a, &["editing-cycles"]) { s.kv("Editing cycles", t); }
                if let Some(t) = text(a, &["editing-time"]) { s.kv("Editing time", format!("{t} s")); }
            }
            if let Some(t) = child(r, "author").and_then(|a| text(a, &["full-name"])) { s.kv("Author", t); }
        }
    }
    s.kv("Preview image", yn(z.by_name("preview.png").is_ok()));
    Ok(vec![s])
}

fn ora(z: &mut zip::ZipArchive<Cursor<&[u8]>>, names: &[String]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("OpenRaster image");
    let b = read(z, "stack.xml").ok_or("stack.xml is missing or too large")?;
    let t = String::from_utf8_lossy(&b);
    let doc = roxmltree::Document::parse(&t).map_err(|e| e.to_string())?;
    let r = doc.root_element();
    if let (Some(w), Some(h)) = (r.attribute("w"), r.attribute("h")) { s.kv("Dimensions", format!("{} × {} px", clean(w, 10), clean(h, 10))); }
    if let (Some(x), Some(y)) = (r.attribute("xres"), r.attribute("yres")) { s.kv("Resolution", format!("{} × {} dpi", clean(x, 10), clean(y, 10))); }
    let layers: Vec<_> = doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "layer").collect();
    s.kv("Layers", layers.len());
    let hidden = layers.iter().filter(|l| l.attribute("visibility") == Some("hidden")).count();
    if hidden > 0 { s.kv("Hidden layers", hidden); }
    s.kv("Groups", doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "stack").count().saturating_sub(1));
    s.kv("Merged image", yn(names.iter().any(|n| n == "mergedimage.png")));
    s.kv("Thumbnail", yn(names.iter().any(|n| n.starts_with("Thumbnails/"))));
    Ok(vec![s])
}

fn iwork(z: &mut zip::ZipArchive<Cursor<&[u8]>>, names: &[String], f: Fmt) -> Result<Vec<Section>, String> {
    let mut s = Section::new(match f { Fmt::Numbers => "Numbers spreadsheet", Fmt::Keynote => "Keynote presentation", _ => "Pages document" });
    if let Some(p) = read(z, "Metadata/Properties.plist").and_then(|b| plist::parse(&b).ok()) {
        if let Some(Pv::Str(v)) = p.get("fileFormatVersion") { s.kv("File format version", clean(v, 20)); }
        if let Some(Pv::Bool(b)) = p.get("isMultiPage") { s.kv("Multi-page layout", yn(*b)); }
        if let Some(Pv::Int(r)) = p.get("revision").or_else(|| p.get("fileRevision")) { s.kv("Revision", *r); }
    }
    if let Some(Pv::Arr(a)) = read(z, "Metadata/BuildVersionHistory.plist").and_then(|b| plist::parse(&b).ok()) {
        let v: Vec<String> = a.iter().filter_map(|x| if let Pv::Str(t) = x { Some(clean(t, 60)) } else { None }).collect();
        s.kv("Saved with versions", v.len());
        if let Some(l) = v.iter().rev().find(|t| !t.starts_with("Template")) { s.kv("Latest build", l.clone()); }
        if let Some(t) = v.iter().find(|t| t.starts_with("Template")) { s.kv("Template", t.trim_start_matches("Template:").trim().to_string()); }
    }
    let media: Vec<&String> = names.iter().filter(|n| n.starts_with("Data/") && !n.ends_with('/')).collect();
    s.kv("Media files", media.len());
    s.kv("Preview image", yn(names.iter().any(|n| n.starts_with("preview"))));
    s.kv("Parts in package", names.len());
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], k: &str) -> String { format!("{:?}", s[0].rows.iter().find(|(n, _)| n == k).unwrap().1) }
    fn kind(d: &[u8]) -> Option<Fmt> { let z = zip::ZipArchive::new(Cursor::new(d)).ok()?; zip_kind(z.file_names().map(|s| s.to_string()).collect::<Vec<_>>().iter().map(|s| s.as_str())) }

    #[test]
    fn fictionbook_fields() {
        let d = include_bytes!("testdata/book_sample.fb2");
        assert!(sniff_fb2(d) && label(d) == "FictionBook e-book (FB2)");
        let s = parse(d).unwrap();
        assert!(val(&s, "Title").contains("Sample Story") && val(&s, "Authors").contains("Ana Maria Silva") && val(&s, "Genres").contains("sf") && val(&s, "Language").contains("pt"));
        assert!(val(&s, "Series").contains("Example Cycle #2") && val(&s, "Publisher").contains("Example Press") && val(&s, "Created with").contains("ExampleWriter"));
        assert!(val(&s, "Sections").contains('3') && val(&s, "Embedded images").contains('1'));
        assert!(!format!("{s:?}").contains("secret annotation"));
        assert!(!sniff_fb2(b"<html><body/></html>"));
    }

    #[test]
    fn krita_and_openraster() {
        let k = include_bytes!("testdata/paint_sample.kra");
        assert_eq!(kind(k), Some(Fmt::Krita));
        let s = parse(k).unwrap();
        assert!(val(&s, "Dimensions").contains("800 × 600") && val(&s, "Colour model").contains("RGBA") && val(&s, "Layers").contains('3') && val(&s, "Hidden layers").contains('1'));
        assert!(val(&s, "Author").contains("Example Artist") && val(&s, "Editing cycles").contains('4') && val(&s, "Preview image").contains("yes"));
        assert!(!format!("{s:?}").contains("Secret layer name") && !format!("{s:?}").contains("private description"));
        let o = include_bytes!("testdata/paint_sample.ora");
        assert_eq!(kind(o), Some(Fmt::Ora));
        let s = parse(o).unwrap();
        assert!(val(&s, "Dimensions").contains("64 × 48") && val(&s, "Layers").contains('3') && val(&s, "Hidden layers").contains('1') && val(&s, "Groups").contains('1'));
        assert!(!format!("{s:?}").contains("Secret layer name"));
    }

    #[test]
    fn iwork_apps_and_build_history() {
        let p = include_bytes!("testdata/iwork_pages.pages");
        let n = include_bytes!("testdata/iwork_numbers.numbers");
        assert_eq!((kind(p), kind(n)), (Some(Fmt::Pages), Some(Fmt::Numbers)));
        assert_eq!(label(p), "Apple Pages document");
        let s = parse(p).unwrap();
        assert!(val(&s, "File format version").contains("14.1") && val(&s, "Saved with versions").contains('2') && val(&s, "Latest build").contains("M14.1-7035"));
        assert!(val(&s, "Template").contains("Blank") && val(&s, "Media files").contains('1') && val(&s, "Preview image").contains("yes"));
        assert_eq!(parse(n).unwrap()[0].title, "Numbers spreadsheet");
        assert_eq!(kind(include_bytes!("testdata/iwork_keynote.key")), Some(Fmt::Keynote));
    }

    #[test]
    fn sketch_and_figma() {
        let k = include_bytes!("testdata/design_sample.sketch");
        assert_eq!((kind(k), label(k)), (Some(Fmt::Sketch), "Sketch document"));
        let s = parse(k).unwrap();
        assert!(val(&s, "Saved with Sketch").contains("99.1") && val(&s, "Pages").contains('2') && val(&s, "Artboards").contains('2') && val(&s, "Colour swatches").contains('3') && val(&s, "Images").contains('1'));
        assert!(!format!("{s:?}").contains("Secret"));
        let f = include_bytes!("testdata/design_sample.fig");
        assert_eq!((kind(f), label(f)), (Some(Fmt::Figma), "Figma design file"));
        let s = parse(f).unwrap();
        assert!(val(&s, "File name").contains("Marketing board") && val(&s, "Canvas encoding").contains("fig-kiwi") && val(&s, "Canvas version").contains("101") && val(&s, "Images").contains('1'));
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [&include_bytes!("testdata/book_sample.fb2")[..], &include_bytes!("testdata/paint_sample.kra")[..], &include_bytes!("testdata/paint_sample.ora")[..], &include_bytes!("testdata/iwork_pages.pages")[..], &include_bytes!("testdata/design_sample.sketch")[..], &include_bytes!("testdata/design_sample.fig")[..]] {
            for n in [0, 10, 100, f.len() / 2, f.len() - 4] { let _ = parse(&f[..n]); let _ = label(&f[..n]); }
        }
        assert!(parse(b"plain").is_err());
    }
}
