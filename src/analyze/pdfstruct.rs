//! PDF structure beyond the Info dictionary: page sizes, fonts, images, bookmarks, attachments, links, form fields and tagging. Field values and page text are never read.
use crate::model::*;
use lopdf::{Dictionary, Document, Object};
use std::collections::{BTreeMap, BTreeSet};

fn clip(b: &[u8], n: usize) -> String {
    let s = if b.starts_with(&[0xfe, 0xff]) { String::from_utf16_lossy(&b[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { b.iter().map(|&c| c as char).collect() };
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

fn deref<'a>(doc: &'a Document, o: &'a Object) -> Option<&'a Object> { doc.dereference(o).ok().map(|x| x.1) }

fn dict<'a>(doc: &'a Document, o: &'a Object) -> Option<&'a Dictionary> { match deref(doc, o)? { Object::Dictionary(d) => Some(d), Object::Stream(s) => Some(&s.dict), _ => None } }

fn num(doc: &Document, o: &Object) -> Option<f64> { match deref(doc, o)? { Object::Integer(i) => Some(*i as f64), Object::Real(r) => Some(*r as f64), _ => None } }

fn inherited<'a>(doc: &'a Document, page: &'a Dictionary, key: &[u8]) -> Option<&'a Object> {
    let mut cur = page;
    for _ in 0..32 {
        if let Ok(v) = cur.get(key) { return Some(v) }
        cur = dict(doc, cur.get(b"Parent").ok()?)?;
    }
    None
}

fn paper(w: f64, h: f64) -> Option<&'static str> {
    let (a, b) = if w <= h { (w, h) } else { (h, w) };
    [("A5", 419.5, 595.3), ("A4", 595.3, 841.9), ("A3", 841.9, 1190.6), ("Letter", 612.0, 792.0), ("Legal", 612.0, 1008.0), ("Tabloid", 792.0, 1224.0)].iter().find(|p| (p.1 - a).abs() < 2.0 && (p.2 - b).abs() < 2.0).map(|p| p.0)
}

fn sizes(doc: &Document, s: &mut Section) {
    let mut m = BTreeMap::<String, usize>::new();
    for (_, id) in doc.get_pages().into_iter().take(20_000) {
        let Ok(page) = doc.get_dictionary(id) else { continue };
        let Some(Object::Array(b)) = inherited(doc, page, b"MediaBox").and_then(|o| deref(doc, o)) else { continue };
        let v: Vec<f64> = b.iter().filter_map(|x| num(doc, x)).collect();
        if v.len() != 4 { continue }
        let (mut w, mut h) = ((v[2] - v[0]).abs(), (v[3] - v[1]).abs());
        let rot = inherited(doc, page, b"Rotate").and_then(|o| num(doc, o)).unwrap_or(0.0) as i64;
        if rot.rem_euclid(180) == 90 { std::mem::swap(&mut w, &mut h) }
        let name = paper(w, h).map(|p| format!(" ({p}{})", if w > h { ", landscape" } else { "" })).unwrap_or_default();
        *m.entry(format!("{:.0} × {:.0} pt{name}", w, h)).or_default() += 1;
    }
    s.list("Page sizes", m.into_iter().map(|(k, n)| format!("{k}: {n} page(s)")).collect());
}

fn fonts(doc: &Document, s: &mut Section) {
    let mut seen = BTreeMap::<String, String>::new();
    for (_, id) in doc.get_pages().into_iter().take(2000) {
        let Ok(fs) = doc.get_page_fonts(id) else { continue };
        for f in fs.values() {
            let base = match f.get(b"BaseFont") { Ok(Object::Name(n)) => String::from_utf8_lossy(n).into_owned(), _ => continue };
            let name = match base.split_once('+') { Some((p, r)) if p.len() == 6 && p.chars().all(|c| c.is_ascii_uppercase()) => r.to_string(), _ => base };
            let ty = match f.get(b"Subtype") { Ok(Object::Name(n)) => String::from_utf8_lossy(n).into_owned(), _ => "?".into() };
            let fd = if ty == "Type0" { f.get(b"DescendantFonts").ok().and_then(|o| deref(doc, o)).and_then(|o| o.as_array().ok()).and_then(|a| a.first()).and_then(|o| dict(doc, o)).and_then(|d| d.get(b"FontDescriptor").ok()).and_then(|o| dict(doc, o)) } else { f.get(b"FontDescriptor").ok().and_then(|o| dict(doc, o)) };
            let emb = fd.is_some_and(|d| [&b"FontFile"[..], b"FontFile2", b"FontFile3"].iter().any(|k| d.has(k)));
            if seen.len() < 60 { seen.entry(name.chars().take(60).collect()).or_insert(format!("{ty}, {}", if emb { "embedded" } else { "not embedded" })); }
        }
    }
    s.list("Fonts", seen.into_iter().map(|(k, v)| format!("{k} ({v})")).collect());
}

fn outline(doc: &Document, s: &mut Section) {
    let Some(first) = doc.catalog().ok().and_then(|c| c.get(b"Outlines").ok()).and_then(|o| dict(doc, o)).and_then(|o| o.get(b"First").ok()) else { return };
    let (mut tops, mut total, mut stack, mut seen) = (vec![], 0usize, vec![(first, 0u8)], BTreeSet::new());
    while let Some((o, depth)) = stack.pop() {
        let Some(d) = dict(doc, o) else { continue };
        if let Object::Reference(r) = o { if !seen.insert(*r) || seen.len() > 5000 { continue } }
        total += 1;
        if let Ok(n) = d.get(b"Next") { stack.push((n, depth)) }
        if depth < 8 { if let Ok(f) = d.get(b"First") { stack.push((f, depth + 1)) } }
    }
    let mut cur = Some(first);
    for _ in 0..30 {
        let Some(d) = cur.and_then(|o| dict(doc, o)) else { break };
        if let Some(Object::String(t, _)) = d.get(b"Title").ok().and_then(|t| deref(doc, t)) { tops.push(clip(t, 100)); }
        cur = d.get(b"Next").ok();
    }
    s.kv("Bookmarks", total);
    s.list("Top-level bookmarks", tops);
}

fn names_tree(doc: &Document, node: &Object, out: &mut Vec<(String, Object)>, depth: u8) {
    let Some(d) = dict(doc, node) else { return };
    if let Ok(Object::Array(a)) = d.get(b"Names").map(|o| deref(doc, o).unwrap_or(o)) { for p in a.chunks(2) { if let [Object::String(n, _), v] = p { out.push((clip(n, 100), v.clone())) } } }
    if depth < 8 { if let Ok(Object::Array(k)) = d.get(b"Kids").map(|o| deref(doc, o).unwrap_or(o)) { for x in k.iter().take(500) { names_tree(doc, x, out, depth + 1) } } }
}

fn attachments(doc: &Document, s: &mut Section) {
    let Some(ef) = doc.catalog().ok().and_then(|c| c.get(b"Names").ok()).and_then(|o| dict(doc, o)).and_then(|n| n.get(b"EmbeddedFiles").ok()) else { return };
    let mut v = vec![];
    names_tree(doc, ef, &mut v, 0);
    let rows: Vec<String> = v.iter().take(50).map(|(n, spec)| {
        let size = dict(doc, spec).and_then(|d| d.get(b"EF").ok()).and_then(|o| dict(doc, o)).and_then(|d| d.get(b"F").ok()).and_then(|o| match deref(doc, o) { Some(Object::Stream(st)) => st.dict.get(b"Params").ok().and_then(|p| dict(doc, p)).and_then(|p| p.get(b"Size").ok()).and_then(|x| num(doc, x)).map(|x| x as u64).or(Some(st.content.len() as u64)), _ => None });
        match size { Some(z) => format!("{n} ({})", human_size(z)), None => n.clone() }
    }).collect();
    s.kv("Embedded files", v.len());
    s.list("Attachments", rows);
}

fn hosts(doc: &Document, s: &mut Section) {
    let (mut n, mut hosts, mut mail) = (0usize, BTreeSet::new(), 0usize);
    for (_, id) in doc.get_pages().into_iter().take(20_000) {
        let Some(Object::Array(an)) = doc.get_dictionary(id).ok().and_then(|p| p.get(b"Annots").ok()).and_then(|o| deref(doc, o)) else { continue };
        for act in an.iter().take(5000).filter_map(|a| dict(doc, a)).filter_map(|a| a.get(b"A").ok().and_then(|o| dict(doc, o))) {
            if !matches!(act.get(b"S"), Ok(Object::Name(x)) if x == b"URI") { continue }
            let Ok(Object::String(u, _)) = act.get(b"URI") else { continue };
            n += 1;
            let u = clip(u, 300);
            if u.starts_with("mailto:") { mail += 1 } else if let Some(h) = u.split("://").nth(1).and_then(|r| r.split(['/', '?', '#', ':']).next()) { if hosts.len() < 20 { hosts.insert(h.to_string()); } }
        }
    }
    if n > 0 { s.kv("Link annotations (URI)", n); if mail > 0 { s.kv("Mail links", mail); } s.list("Linked hosts", hosts.into_iter().collect()); }
}

fn fields(doc: &Document, s: &mut Section) {
    let Some(af) = doc.catalog().ok().and_then(|c| c.get(b"AcroForm").ok()).and_then(|o| dict(doc, o)) else { return };
    let Some(Object::Array(root)) = af.get(b"Fields").ok().and_then(|o| deref(doc, o)) else { return };
    let (mut types, mut names, mut filled, mut n) = (BTreeMap::<String, usize>::new(), vec![], 0usize, 0usize);
    let mut stack: Vec<(&Object, Option<String>, String)> = root.iter().map(|o| (o, None, String::new())).collect();
    while let Some((o, ft, prefix)) = stack.pop() {
        n += 1;
        if n > 20_000 { break }
        let Some(d) = dict(doc, o) else { continue };
        let ft = match d.get(b"FT") { Ok(Object::Name(x)) => Some(String::from_utf8_lossy(x).into_owned()), _ => ft };
        let name = match d.get(b"T") { Ok(Object::String(t, _)) => { let t = clip(t, 60); if prefix.is_empty() { t } else { format!("{prefix}.{t}") } } _ => prefix.clone() };
        let kids = d.get(b"Kids").ok().and_then(|k| deref(doc, k)).and_then(|k| k.as_array().ok());
        let field_kids = kids.is_some_and(|k| k.iter().any(|x| dict(doc, x).is_some_and(|kd| kd.has(b"T"))));
        if field_kids { for k in kids.unwrap() { stack.push((k, ft.clone(), name.clone())) } continue }
        if let Some(t) = ft {
            *types.entry(match t.as_str() { "Tx" => "text", "Btn" => "button / checkbox", "Ch" => "choice", "Sig" => "signature", _ => "other" }.to_string()).or_default() += 1;
            if d.get(b"V").ok().and_then(|v| deref(doc, v)).is_some_and(|v| !matches!(v, Object::Null) && !matches!(v, Object::String(s, _) if s.is_empty()) && !matches!(v, Object::Name(n) if n == b"Off")) { filled += 1 }
            if names.len() < 40 { names.push(name) }
        }
    }
    s.kv("Form fields", types.values().sum::<usize>()).kv("Filled fields", filled);
    s.list("Field types", types.into_iter().map(|(k, v)| format!("{k}: {v}")).collect());
    names.sort();
    s.list("Field names", names);
}

pub fn sections(doc: &Document) -> Vec<Section> {
    let mut s = Section::new("Document structure");
    sizes(doc, &mut s);
    fonts(doc, &mut s);
    let imgs: Vec<(i64, i64)> = doc.objects.values().filter_map(|o| match o { Object::Stream(st) if matches!(st.dict.get(b"Subtype"), Ok(Object::Name(n)) if n == b"Image") => Some((st.dict.get(b"Width").ok()?.as_i64().ok()?, st.dict.get(b"Height").ok()?.as_i64().ok()?)), _ => None }).collect();
    if !imgs.is_empty() { s.kv("Images", imgs.len()).kv("Largest image", imgs.iter().max_by_key(|x| x.0 * x.1).map(|x| format!("{} × {} px", x.0, x.1)).unwrap_or_default()); }
    outline(doc, &mut s);
    attachments(doc, &mut s);
    hosts(doc, &mut s);
    fields(doc, &mut s);
    if let Ok(c) = doc.catalog() {
        s.kv("Tagged (accessible structure)", yn(c.get(b"MarkInfo").ok().and_then(|o| dict(doc, o)).is_some_and(|m| matches!(m.get(b"Marked"), Ok(Object::Boolean(true))))));
        if let Ok(Object::String(l, _)) = c.get(b"Lang") { s.kv("Language", clip(l, 20)); }
        s.kv("Page labels", yn(c.has(b"PageLabels")));
        if let Some(Object::Stream(x)) = c.get(b"Metadata").ok().and_then(|o| deref(doc, o)) {
            let t = x.decompressed_content().unwrap_or_else(|_| x.content.clone());
            s.kv("XMP metadata", "present");
            let t = String::from_utf8_lossy(&t[..t.len().min(1 << 20)]).into_owned();
            if let Some(p) = t.find("pdfaid:part") { let v: String = t[p..].chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect(); if !v.is_empty() { s.kv("PDF/A", format!("part {v}")); } }
        }
    }
    if s.is_empty() { vec![] } else { vec![s] }
}

#[cfg(test)]
mod tests {
    use super::*;
    const RICH: &[u8] = include_bytes!("testdata/pdf_rich.pdf");

    fn kv(s: &[Section], key: &str) -> String {
        match s.first().and_then(|s| s.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn structure_matches_poppler_and_pypdf() {
        let s = sections(&Document::load_mem(RICH).unwrap());
        assert_eq!(kv(&s, "Page sizes"), "595 × 842 pt (A4): 1 page(s) | 612 × 792 pt (Letter): 2 page(s)");
        assert_eq!((kv(&s, "Images").as_str(), kv(&s, "Largest image").as_str(), kv(&s, "Bookmarks").as_str(), kv(&s, "Top-level bookmarks").as_str()), ("1", "80 × 60 px", "3", "Intro | Third"));
        assert_eq!((kv(&s, "Embedded files").as_str(), kv(&s, "Attachments").as_str(), kv(&s, "Language").as_str()), ("1", "att.txt (11 B)", "en-US"));
        assert_eq!((kv(&s, "Form fields").as_str(), kv(&s, "Field names").as_str(), kv(&s, "Field types").as_str(), kv(&s, "Filled fields").as_str()), ("3", "agree | fullname | pick", "button / checkbox: 1 | choice: 1 | text: 1", "0"));
        assert_eq!((kv(&s, "Link annotations (URI)").as_str(), kv(&s, "Linked hosts").as_str(), kv(&s, "Mail links").as_str()), ("3", "docs.example.org | example.com", "1"));
        let f = kv(&s, "Fonts");
        assert!(f.contains("CMBX12 (Type1, embedded)") && f.contains("CMTT10 (Type1, embedded)"), "{f}");
    }

    #[test]
    fn damage_is_safe() {
        for c in (0..RICH.len()).step_by(997) { if let Ok(d) = Document::load_mem(&RICH[..c]) { let _ = sections(&d); } }
        let mut m = RICH.to_vec(); for i in (200..m.len()).step_by(1301) { m[i] ^= 0x55; }
        if let Ok(d) = Document::load_mem(&m) { let _ = sections(&d); }
    }
}
