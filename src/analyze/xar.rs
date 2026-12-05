//! macOS installer packages (.pkg) and other XAR archives: table of contents, scripts, signature, package metadata.
use crate::model::*;
use flate2::read::ZlibDecoder;
use roxmltree::{Document, Node};
use std::io::Read;

pub fn sniff(d: &[u8]) -> bool { d.starts_with(b"xar!") && d.len() >= 28 }

struct Entry { path: String, dir: bool, offset: usize, len: usize, gzip: bool }

fn inflate(b: &[u8], limit: u64) -> Option<Vec<u8>> {
    let mut o = Vec::new();
    ZlibDecoder::new(b).take(limit).read_to_end(&mut o).ok()?;
    Some(o)
}

fn child<'a, 'b>(n: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> { n.children().find(|c| c.is_element() && c.tag_name().name() == name) }

fn num(n: Node, name: &str) -> usize { child(n, name).and_then(|c| c.text()).and_then(|t| t.trim().parse().ok()).unwrap_or(0) }

fn walk(n: Node, prefix: &str, out: &mut Vec<Entry>) {
    for f in n.children().filter(|c| c.is_element() && c.tag_name().name() == "file") {
        let name = child(f, "name").and_then(|c| c.text()).unwrap_or("?").replace('\u{0}', "");
        let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        let data = child(f, "data");
        out.push(Entry {
            dir: child(f, "type").and_then(|t| t.text()) == Some("directory"),
            offset: data.map_or(0, |x| num(x, "offset")),
            len: data.map_or(0, |x| num(x, "length")),
            gzip: data.and_then(|x| child(x, "encoding")).and_then(|e| e.attribute("style")).map_or(false, |s| s.ends_with("gzip")),
            path: path.clone(),
        });
        walk(f, &path, out);
    }
}

struct Toc { xml: String, heap: usize }

fn toc(d: &[u8]) -> Option<Toc> {
    if d.len() < 28 { return None }
    let hs = u16::from_be_bytes([d[4], d[5]]) as usize;
    let comp = u64::from_be_bytes(d.get(8..16)?.try_into().ok()?) as usize;
    let xml = inflate(d.get(hs..hs.checked_add(comp)?)?, 16 << 20)?;
    Some(Toc { xml: String::from_utf8(xml).ok()?, heap: hs + comp })
}

fn entries(t: &Toc) -> Option<Vec<Entry>> {
    let doc = Document::parse_with_options(&t.xml, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() }).ok()?;
    let mut v = Vec::new();
    walk(child(doc.root_element(), "toc")?, "", &mut v);
    Some(v)
}

fn file(d: &[u8], t: &Toc, e: &Entry) -> Option<String> {
    let b = d.get(t.heap + e.offset..t.heap.checked_add(e.offset)?.checked_add(e.len)?)?;
    let raw = if e.gzip { inflate(b, 4 << 20)? } else { b.to_vec() };
    String::from_utf8(raw).ok()
}

pub fn label(d: &[u8]) -> &'static str {
    let Some(es) = toc(d).and_then(|t| entries(&t)) else { return "XAR archive" };
    if es.iter().any(|e| e.path == "Distribution") { "macOS installer package (product archive)" }
    else if es.iter().any(|e| e.path == "PackageInfo" || e.path == "Payload") { "macOS installer package (component)" }
    else { "XAR archive" }
}

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let t = toc(d).ok_or("unreadable XAR table of contents")?;
    let es = entries(&t).ok_or("malformed XAR table of contents")?;
    let doc = Document::parse(&t.xml).map_err(|e| e.to_string())?;
    let tocn = child(doc.root_element(), "toc").ok_or("no toc")?;
    let mut s = Section::new("XAR / installer package");
    s.kv("Type", label(d));
    s.kv("TOC checksum", match u32::from_be_bytes(d[24..28].try_into().unwrap()) { 0 => "none", 1 => "SHA-1", 2 => "MD5", 3 => "SHA-256", 4 => "SHA-512", _ => "other" });
    if let Some(c) = child(tocn, "creation-time").and_then(|c| c.text()) { s.kv("Created", clip(c)); }
    let certs = child(tocn, "signature").map(|sg| sg.descendants().filter(|n| n.tag_name().name() == "X509Certificate").count());
    s.kv("Signed", match certs { Some(n) => format!("yes, {n} certificate(s) (not verified)"), None => "no".into() });
    s.kv("Entries", es.len());
    let any = |f: &dyn Fn(&str) -> bool| es.iter().any(|e| f(&e.path));
    s.kv("Install scripts", yn(any(&|p| p.rsplit('/').next().map_or(false, |n| n == "Scripts" || n.starts_with("preinstall") || n.starts_with("postinstall")))));
    s.kv("Payload", yn(any(&|p| p.rsplit('/').next() == Some("Payload"))));
    let mut out = vec![s];

    let mut p = Section::new("Package metadata");
    if let Some(e) = es.iter().find(|e| e.path == "Distribution") {
        let text = file(d, &t, e).unwrap_or_default();
        if let Ok(dd) = Document::parse(&text) {
            if let Some(v) = dd.descendants().find(|n| n.tag_name().name() == "title").and_then(|n| n.text()) { p.kv("Title", clip(v)); }
            if let Some(n) = dd.descendants().find(|n| n.tag_name().name() == "product") { p.kv("Product", format!("{} {}", n.attribute("id").unwrap_or("?"), n.attribute("version").unwrap_or(""))); }
            if let Some(n) = dd.descendants().find(|n| n.tag_name().name() == "options") { if let Some(a) = n.attribute("hostArchitectures") { p.kv("Host architectures", clip(a)); } }
            p.kv("Contains installer JavaScript", yn(dd.descendants().any(|n| n.tag_name().name() == "script")));
        }
    }
    let mut infos = Vec::new();
    for e in es.iter().filter(|e| e.path.rsplit('/').next() == Some("PackageInfo")).take(10) {
        let Some(x) = file(d, &t, e) else { continue };
        let Ok(dd) = Document::parse(&x) else { continue };
        let r = dd.root_element();
        let mut l = format!("{}  {}", r.attribute("identifier").unwrap_or("?"), r.attribute("version").unwrap_or(""));
        if let Some(loc) = r.attribute("install-location") { l.push_str(&format!("  → {}", clip(loc))); }
        if let Some(a) = r.attribute("auth") { l.push_str(&format!("  [auth={a}]")); }
        infos.push(l);
    }
    p.list("Packages", infos);
    if !p.is_empty() { out.push(p); }
    let mut f = Section::new("Archive contents");
    f.list("Files", es.iter().take(200).map(|e| format!("{}{}", e.path.chars().filter(|c| !c.is_control()).collect::<String>(), if e.dir { "/" } else { "" })).collect());
    out.push(f);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKG: &[u8] = include_bytes!("testdata/pkg_test.pkg");

    #[test]
    fn product_archive_metadata() {
        assert!(sniff(PKG));
        assert_eq!(label(PKG), "macOS installer package (product archive)");
        let s = parse(PKG).unwrap();
        let t = |sec: usize, k: &str| match s[sec].rows.iter().find(|(x, _)| x == k) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t(0, "Install scripts").as_str(), t(0, "Payload").as_str(), t(0, "Signed").as_str()), ("yes", "yes", "no"));
        assert_eq!(t(1, "Title"), "Test Installer");
        assert!(matches!(s[1].rows.iter().find(|(k, _)| k.starts_with("Packages")), Some((_, Value::List(l))) if l[0].starts_with("com.metaview.test  1.2.3") && l[0].contains("/Applications")));
    }

    #[test]
    fn damaged_archive_never_panics() {
        for cut in [4, 28, 60, PKG.len() / 2] { let _ = parse(&PKG[..cut]); let _ = label(&PKG[..cut]); }
        let mut bad = PKG.to_vec();
        for i in (30..bad.len()).step_by(9) { bad[i] ^= 0x33; }
        let _ = parse(&bad);
    }
}
