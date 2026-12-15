//! Review and hidden content in OOXML documents: comments, tracked changes, hidden text and sheets, defined names, notes, protection and custom property names. Text, cell values and comment bodies are never shown.
use super::bundles::{read, Zip};
use crate::model::*;
use roxmltree::Document;
use std::collections::BTreeSet;

const MAX: u64 = 32 << 20;

fn parse(z: &mut Zip, name: &str) -> Option<String> { read(z, name, MAX).map(|b| String::from_utf8_lossy(&b).trim_start_matches('\u{feff}').to_string()) }

fn count(t: &str, pats: &[&str]) -> usize { pats.iter().map(|p| t.matches(p).count()).sum() }

fn authors(t: &str, el: &str) -> BTreeSet<String> {
    let Ok(doc) = Document::parse(t) else { return BTreeSet::new() };
    doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == el).filter_map(|n| n.attributes().find(|a| a.name() == "author").map(|a| a.value().chars().take(60).collect())).collect()
}

fn word(z: &mut Zip, names: &[String], s: &mut Section) {
    if let Some(t) = parse(z, "word/document.xml") {
        if let Ok(doc) = Document::parse(&t) {
            let (mut ins, mut del, mut mv, mut fmt, mut vanish) = (0, 0, 0, 0, 0);
            let (mut who, mut dates) = (BTreeSet::new(), BTreeSet::new());
            for n in doc.descendants().filter(|n| n.is_element()) {
                let tracked = match n.tag_name().name() { "ins" => { ins += 1; true } "del" => { del += 1; true } "moveFrom" | "moveTo" => { mv += 1; true } "rPrChange" | "pPrChange" | "sectPrChange" | "tblPrChange" => { fmt += 1; true } "vanish" => { if !matches!(n.attributes().find(|a| a.name() == "val").map(|a| a.value()), Some("0" | "false")) { vanish += 1 } false } _ => false };
                if tracked { if let Some(a) = n.attributes().find(|a| a.name() == "author") { who.insert(a.value().chars().take(60).collect::<String>()); } if let Some(a) = n.attributes().find(|a| a.name() == "date") { dates.insert(a.value().chars().take(10).collect::<String>()); } }
            }
            if ins + del + mv + fmt > 0 {
                s.kv("Tracked changes", format!("{} ({ins} insertions, {del} deletions, {mv} moves, {fmt} formatting)", ins + del + mv + fmt));
                s.list("Tracked change authors", who.into_iter().collect());
                if let (Some(a), Some(b)) = (dates.iter().next(), dates.iter().next_back()) { s.kv("Tracked change dates", if a == b { a.clone() } else { format!("{a} to {b}") }); }
            }
            if vanish > 0 { s.kv("Hidden text runs", vanish); }
        }
    }
    if let Some(t) = parse(z, "word/comments.xml") {
        let n = count(&t, &["<w:comment ", "<comment "]);
        if n > 0 { s.kv("Comments", n); s.list("Comment authors", authors(&t, "comment").into_iter().collect()); }
    }
    for (part, label) in [("word/footnotes.xml", "Footnotes"), ("word/endnotes.xml", "Endnotes")] {
        if let Some(t) = parse(z, part) { if let Ok(doc) = Document::parse(&t) { let n = doc.descendants().filter(|n| n.is_element() && (n.tag_name().name() == "footnote" || n.tag_name().name() == "endnote") && n.attributes().all(|a| a.name() != "type")).count(); if n > 0 { s.kv(label, n); } } }
    }
    if let Some(t) = parse(z, "word/settings.xml") {
        if let Ok(doc) = Document::parse(&t) {
            if doc.descendants().any(|n| n.tag_name().name() == "trackRevisions") { s.kv("Track changes is on", "yes"); }
            if let Some(p) = doc.descendants().find(|n| n.tag_name().name() == "documentProtection" && matches!(n.attributes().find(|a| a.name() == "enforcement").map(|a| a.value()), Some("1" | "true"))) { s.kv("Editing restriction", p.attributes().find(|a| a.name() == "edit").map_or("enforced", |a| a.value()).to_string()); }
        }
    }
    let n = |p: &str| names.iter().filter(|x| x.starts_with(p) && x.ends_with(".xml")).count();
    let (h, f) = (n("word/header"), n("word/footer"));
    if h + f > 0 { s.kv("Headers / footers", format!("{h} / {f}")); }
    let m = names.iter().filter(|x| x.starts_with("word/media/")).count();
    if m > 0 { s.kv("Images", m); }
}

fn excel(z: &mut Zip, names: &[String], s: &mut Section) {
    let Some(wb) = parse(z, "xl/workbook.xml") else { return };
    let rels = parse(z, "xl/_rels/workbook.xml.rels").unwrap_or_default();
    let (Ok(w), Ok(r)) = (Document::parse(&wb), Document::parse(&rels)) else { return };
    let mut rows = vec![];
    for sh in w.descendants().filter(|n| n.is_element() && n.tag_name().name() == "sheet") {
        let rid = sh.attributes().find(|a| a.name() == "id").map(|a| a.value());
        let target = r.descendants().find(|n| n.attribute("Id") == rid && rid.is_some()).and_then(|n| n.attribute("Target")).map(|t| format!("xl/{}", t.trim_start_matches("/xl/").trim_start_matches('/')));
        let mut d = vec![];
        if let Some(x) = target.as_ref().and_then(|t| read(z, t, MAX)) {
            let t = String::from_utf8_lossy(&x);
            if let Some(p) = t.find("<dimension ref=\"") { d.push(t[p + 16..].split('"').next().unwrap_or("").to_string()); }
            let f = count(&t, &["<f>", "<f ", "<f/>"]);
            if f > 0 { d.push(format!("{f} formulas")); }
            if t.contains("<sheetProtection") && t.contains("sheet=\"1\"") { d.push("protected".into()); }
        }
        let state = sh.attribute("state").filter(|s| *s != "visible").map(|s| format!(" [{s}]")).unwrap_or_default();
        rows.push(format!("{}{state}: {}", sh.attribute("name").unwrap_or("?").chars().take(60).collect::<String>(), if d.is_empty() { "empty".into() } else { d.join(", ") }));
    }
    s.list("Sheet details", rows);
    let dn: Vec<String> = w.descendants().filter(|n| n.is_element() && n.tag_name().name() == "definedName" && !n.attribute("name").unwrap_or("").starts_with("_xlnm")).map(|n| format!("{}{}", n.attribute("name").unwrap_or("?").chars().take(60).collect::<String>(), if matches!(n.attribute("hidden"), Some("1" | "true")) { " [hidden]" } else { "" })).collect();
    s.list("Defined names", cap(dn, 50));
    if w.descendants().any(|n| n.tag_name().name() == "workbookProtection" && matches!(n.attribute("lockStructure"), Some("1" | "true"))) { s.kv("Workbook structure", "locked"); }
    let (mut c, mut who) = (0, BTreeSet::new());
    for p in names.iter().filter(|n| n.starts_with("xl/comments") && n.ends_with(".xml")) { if let Some(t) = parse(z, p) { c += count(&t, &["<comment "]); if let Ok(d) = Document::parse(&t) { for a in d.descendants().filter(|n| n.is_element() && n.tag_name().name() == "author") { if let Some(x) = a.text() { who.insert(x.chars().take(60).collect::<String>()); } } } } }
    if c > 0 { s.kv("Comments", c); s.list("Comment authors", who.into_iter().collect()); }
    let n = |p: &str| names.iter().filter(|x| x.starts_with(p) && x.ends_with(".xml")).count();
    for (p, l) in [("xl/externalLinks/externalLink", "External workbook links"), ("xl/pivotTables/", "Pivot tables"), ("xl/charts/chart", "Charts"), ("xl/threadedComments/", "Threaded comments")] { let c = n(p); if c > 0 { s.kv(l, c); } }
    if let Some(t) = parse(z, "xl/connections.xml") { let c = count(&t, &["<connection "]); if c > 0 { s.kv("Data connections", c); } }
}

fn slides(z: &mut Zip, names: &[String], s: &mut Section) {
    let (mut total, mut hidden) = (0, 0);
    for n in names.iter().filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml")) {
        total += 1;
        if let Some(t) = read(z, n, MAX) { if String::from_utf8_lossy(&t[..t.len().min(2000)]).contains(" show=\"0\"") { hidden += 1 } }
    }
    s.kv("Slides", total).kv("Hidden slides", hidden);
    let mut notes = 0;
    for n in names.iter().filter(|n| n.starts_with("ppt/notesSlides/notesSlide") && n.ends_with(".xml")) {
        if let Some(t) = parse(z, n) { if let Ok(d) = Document::parse(&t) { if d.descendants().any(|x| x.tag_name().name() == "t" && x.text().is_some_and(|t| !t.trim().is_empty() && !t.trim().chars().all(|c| c.is_ascii_digit()))) { notes += 1 } } }
    }
    if notes > 0 { s.kv("Slides with speaker notes", notes); }
    let c: usize = names.iter().filter(|n| n.starts_with("ppt/comments/") && n.ends_with(".xml")).filter_map(|n| parse(z, n)).map(|t| count(&t, &["<p:cm ", "<p188:cm "])).sum();
    if c > 0 { s.kv("Comments", c); }
    if let Some(t) = parse(z, "ppt/commentAuthors.xml") { if let Ok(d) = Document::parse(&t) { s.list("Comment authors", d.descendants().filter(|n| n.is_element() && n.tag_name().name() == "cmAuthor").filter_map(|n| n.attribute("name").map(|x| x.chars().take(60).collect())).collect()); } }
    let m = names.iter().filter(|x| x.starts_with("ppt/media/")).count();
    if m > 0 { s.kv("Media files", m); }
}

pub fn sections(z: &mut Zip, names: &[String], main: &str) -> Vec<Section> {
    let mut s = Section::new("Review and hidden content");
    match main { "word/document.xml" => word(z, names, &mut s), "xl/workbook.xml" => excel(z, names, &mut s), "ppt/presentation.xml" => slides(z, names, &mut s), _ => {} }
    if let Some(t) = parse(z, "docProps/custom.xml") {
        if let Ok(d) = Document::parse(&t) { s.list("Custom property names", cap(d.descendants().filter(|n| n.is_element() && n.tag_name().name() == "property").filter_map(|n| n.attribute("name").map(|x| x.chars().take(60).collect())).collect(), 40)); }
    }
    if s.is_empty() { vec![] } else { vec![s] }
}


fn attr<'a>(n: &roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> { n.attributes().find(|a| a.name() == name).map(|a| a.value()) }
pub fn odf(z: &mut Zip) -> Vec<Section> {
    let mut s = Section::new("Review and hidden content");
    let Some(t) = parse(z, "content.xml") else { return vec![] };
    let Ok(doc) = Document::parse(&t) else { return vec![] };
    let nm = |n: &roxmltree::Node, x: &str| n.is_element() && n.tag_name().name() == x;
    let (mut who, mut dates, mut ins, mut del, mut fmt) = (BTreeSet::new(), BTreeSet::new(), 0, 0, 0);
    let regions: Vec<_> = doc.descendants().filter(|n| nm(n, "changed-region")).collect();
    for r in &regions {
        for c in r.descendants() {
            match c.tag_name().name() { "insertion" => ins += 1, "deletion" => del += 1, "format-change" => fmt += 1, "creator" => { if let Some(x) = c.text() { who.insert(x.chars().take(60).collect::<String>()); } } "date" => { if let Some(x) = c.text() { dates.insert(x.chars().take(10).collect::<String>()); } } _ => {} }
        }
    }
    if !regions.is_empty() {
        s.kv("Tracked changes", format!("{} ({ins} insertions, {del} deletions, {fmt} formatting)", regions.len()));
        s.list("Tracked change authors", who.clone().into_iter().collect());
        if let (Some(a), Some(b)) = (dates.iter().next(), dates.iter().next_back()) { s.kv("Tracked change dates", if a == b { a.clone() } else { format!("{a} to {b}") }); }
    }
    let notes: Vec<_> = doc.descendants().filter(|n| nm(n, "annotation")).collect();
    if !notes.is_empty() {
        s.kv("Comments", notes.len());
        s.list("Comment authors", notes.iter().filter_map(|n| n.descendants().find(|c| nm(c, "creator")).and_then(|c| c.text()).map(|x| x.chars().take(60).collect::<String>())).collect::<BTreeSet<_>>().into_iter().collect());
    }
    let hidden = doc.descendants().filter(|n| nm(n, "hidden-paragraph") || nm(n, "hidden-text")).count();
    if hidden > 0 { s.kv("Hidden text fields", hidden); }
    let tables: Vec<_> = doc.descendants().filter(|n| nm(n, "table") && attr(n, "name").is_some() && n.parent().is_some_and(|p| nm(&p, "spreadsheet"))).collect();
    if !tables.is_empty() {
        let hid_styles: BTreeSet<&str> = doc.descendants().filter(|n| nm(n, "style")).filter(|n| n.descendants().any(|c| nm(&c, "table-properties") && c.attributes().any(|a| a.name() == "display" && a.value() == "false"))).filter_map(|n| attr(&n, "name")).collect();
        let rows: Vec<String> = tables.iter().map(|t| {
            let mut d = vec![];
            let f = t.descendants().filter(|n| n.is_element() && n.attributes().any(|a| a.name() == "formula")).count();
            if f > 0 { d.push(format!("{f} formulas")); }
            if attr(t, "protected") == Some("true") { d.push("protected".into()); }
            let hid = t.attributes().find(|a| a.name() == "style-name").is_some_and(|a| hid_styles.contains(a.value()));
            format!("{}{}: {}", attr(t, "name").unwrap_or("?").chars().take(60).collect::<String>(), if hid { " [hidden]" } else { "" }, if d.is_empty() { "no formulas".to_string() } else { d.join(", ") })
        }).collect();
        s.list("Sheet details", rows);
        s.list("Named ranges", cap(doc.descendants().filter(|n| nm(n, "named-range") || nm(n, "named-expression")).filter_map(|n| attr(&n, "name").map(|x| x.chars().take(60).collect())).collect(), 50));
    }
    let pages: Vec<_> = doc.descendants().filter(|n| nm(n, "page") && n.parent().is_some_and(|p| nm(&p, "presentation"))).collect();
    if !pages.is_empty() {
        let hid_styles: BTreeSet<&str> = doc.descendants().filter(|n| nm(n, "style")).filter(|n| n.descendants().any(|c| c.attributes().any(|a| a.name() == "visibility" && a.value() == "hidden"))).filter_map(|n| attr(&n, "name")).collect();
        s.kv("Slides", pages.len()).kv("Hidden slides", pages.iter().filter(|p| attr(p, "visibility") == Some("hidden") || attr(p, "style-name").is_some_and(|x| hid_styles.contains(x))).count());
        let n = pages.iter().filter(|p| p.descendants().any(|c| nm(&c, "notes") && c.descendants().any(|t| t.is_text() && t.text().is_some_and(|x| !x.trim().is_empty())))).count();
        if n > 0 { s.kv("Slides with speaker notes", n); }
    }
    if s.is_empty() { vec![] } else { vec![s] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::bundles::open;

    fn run(d: &[u8], main: &str) -> Vec<Section> { let mut z = open(d).unwrap(); let n: Vec<String> = z.file_names().map(String::from).collect(); sections(&mut z, &n, main) }

    fn kv(s: &[Section], key: &str) -> String {
        match s.first().and_then(|s| s.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn word_review_marks() {
        let s = run(include_bytes!("testdata/off_review.docx"), "word/document.xml");
        assert_eq!((kv(&s, "Tracked changes").as_str(), kv(&s, "Tracked change authors").as_str(), kv(&s, "Tracked change dates").as_str(), kv(&s, "Hidden text runs").as_str()), ("3 (2 insertions, 1 deletions, 0 moves, 0 formatting)", "Editor One | Editor Two", "2026-03-01 to 2026-03-05", "1"));
        assert_eq!((kv(&s, "Comments").as_str(), kv(&s, "Comment authors").as_str()), ("2", "Reviewer A | Reviewer B"));
        let all = format!("{s:?}");
        assert!(!all.contains("added words") && !all.contains("first comment") && !all.contains("hidden text"));
    }

    #[test]
    fn excel_hidden_and_formulas() {
        let s = run(include_bytes!("testdata/off_review.xlsx"), "xl/workbook.xml");
        assert_eq!(kv(&s, "Sheet details"), "Data: A1:E5, 6 formulas, protected | Hidden [hidden]: A1:B7, 1 formulas | VeryHidden [veryHidden]: A1:A1");
        assert_eq!((kv(&s, "Defined names").as_str(), kv(&s, "Comments").as_str(), kv(&s, "Comment authors").as_str()), ("Total | Hid [hidden]", "2", "Reviewer A | Reviewer B"));
        assert!(!format!("{s:?}").contains("secret"));
    }

    #[test]
    fn powerpoint_notes_and_hidden() {
        let s = run(include_bytes!("testdata/off_review.pptx"), "ppt/presentation.xml");
        assert_eq!((kv(&s, "Slides").as_str(), kv(&s, "Hidden slides").as_str(), kv(&s, "Slides with speaker notes").as_str()), ("3", "1", "2"));
        assert!(!format!("{s:?}").contains("notes 0"));
    }

    fn odf_run(d: &[u8]) -> Vec<Section> { let mut z = open(d).unwrap(); odf(&mut z) }

    #[test]
    fn opendocument_review_marks() {
        let t = odf_run(include_bytes!("testdata/off_review.odt"));
        assert_eq!((kv(&t, "Tracked changes").as_str(), kv(&t, "Tracked change authors").as_str(), kv(&t, "Comments").as_str(), kv(&t, "Comment authors").as_str()), ("3 (2 insertions, 1 deletions, 0 formatting)", "Editor One | Editor Two", "2", "Reviewer A | Reviewer B"));
        let c = odf_run(include_bytes!("testdata/off_review.ods"));
        assert_eq!((kv(&c, "Sheet details").as_str(), kv(&c, "Named ranges").as_str(), kv(&c, "Comments").as_str()), ("Data: 6 formulas, protected | Hidden [hidden]: 1 formulas | VeryHidden [hidden]: no formulas", "Hid | Total", "2"));
        let p = odf_run(include_bytes!("testdata/off_review.odp"));
        assert_eq!((kv(&p, "Slides").as_str(), kv(&p, "Hidden slides").as_str(), kv(&p, "Slides with speaker notes").as_str()), ("3", "1", "2"));
        assert!(!format!("{t:?}{c:?}{p:?}").contains("secret") && !format!("{t:?}").contains("added words"));
    }

    #[test]
    fn damage_is_safe() {
        for (f, m) in [(&include_bytes!("testdata/off_review.docx")[..], "word/document.xml"), (include_bytes!("testdata/off_review.xlsx"), "xl/workbook.xml"), (include_bytes!("testdata/off_review.pptx"), "ppt/presentation.xml")] {
            for c in (0..f.len()).step_by(211) { if let Ok(mut z) = open(&f[..c]) { let _ = odf(&mut z); let n: Vec<String> = z.file_names().map(String::from).collect(); let _ = sections(&mut z, &n, m); } }
        }
    }
}
