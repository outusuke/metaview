//! Comic book archives (.cbz): page count and sizes, plus the ComicInfo.xml fields when present.
use crate::model::*;
use std::io::{Cursor, Read};

const IMG: [&str; 7] = ["jpg", "jpeg", "png", "webp", "gif", "avif", "bmp"];

fn ext(n: &str) -> String { n.rsplit('.').next().unwrap_or("").to_ascii_lowercase() }

pub fn is_comic<'a>(names: impl Iterator<Item = &'a str>) -> bool {
    let (mut files, mut imgs, mut info) = (0usize, 0usize, false);
    for n in names {
        if n.ends_with('/') { continue }
        files += 1;
        if n.rsplit('/').next().is_some_and(|b| b.eq_ignore_ascii_case("ComicInfo.xml")) { info = true } else if IMG.contains(&ext(n).as_str()) { imgs += 1 }
    }
    imgs >= 2 && (info || imgs * 10 >= files.saturating_sub(0) * 9 && files >= 3)
}

pub fn label() -> &'static str { "Comic book archive (CBZ)" }

fn field(doc: &roxmltree::Document, name: &str) -> Option<String> {
    doc.descendants().find(|n| n.has_tag_name(name)).and_then(|n| n.text()).map(|t| t.chars().filter(|c| !c.is_control()).take(200).collect::<String>()).filter(|t| !t.trim().is_empty())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = zip::ZipArchive::new(Cursor::new(d)).map_err(|e| e.to_string())?;
    let mut names: Vec<(String, u64)> = (0..z.len()).filter_map(|i| z.by_index_raw(i).ok().map(|f| (f.name().to_string(), f.size()))).filter(|(n, _)| IMG.contains(&ext(n).as_str())).collect();
    names.sort();
    let mut s = Section::new("Comic book archive");
    s.kv("Pages (images)", names.len());
    let total: u64 = names.iter().map(|x| x.1).sum();
    s.kv("Image data", human_size(total));
    let mut kinds: Vec<String> = IMG.iter().filter_map(|e| { let n = names.iter().filter(|x| ext(&x.0) == *e).count(); (n > 0).then(|| format!("{e}: {n}")) }).collect();
    kinds.truncate(7);
    s.list("Image formats", kinds);
    if let Some((first, sz)) = names.first() {
        if *sz < 32 << 20 {
            let mut b = Vec::new();
            if let Ok(f) = z.by_name(first) { f.take(8 << 20).read_to_end(&mut b).ok(); }
            if let Ok(sz) = imagesize::blob_size(&b) { s.kv("First page size", format!("{} x {} px", sz.width, sz.height)); }
        }
    }
    let mut out = vec![s];
    let info_name = (0..z.len()).filter_map(|i| z.by_index_raw(i).ok().map(|f| f.name().to_string())).find(|n| n.rsplit('/').next().is_some_and(|b| b.eq_ignore_ascii_case("ComicInfo.xml")));
    if let Some(n) = info_name {
        let mut t = String::new();
        if let Ok(f) = z.by_name(&n) { f.take(1 << 20).read_to_string(&mut t).ok(); }
        if let Ok(doc) = roxmltree::Document::parse_with_options(&t, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() }) {
            let mut c = Section::new("ComicInfo.xml");
            for (k, tag) in [("Title", "Title"), ("Series", "Series"), ("Number", "Number"), ("Volume", "Volume"), ("Writer", "Writer"), ("Penciller", "Penciller"), ("Inker", "Inker"), ("Colorist", "Colorist"), ("Publisher", "Publisher"), ("Imprint", "Imprint"), ("Genre", "Genre"), ("Language", "LanguageISO"), ("Declared page count", "PageCount"), ("Manga", "Manga"), ("Age rating", "AgeRating"), ("Web", "Web")] {
                if let Some(v) = field(&doc, tag) { c.kv(k, v); }
            }
            if let Some(y) = field(&doc, "Year") { c.kv("Published", match (field(&doc, "Month"), field(&doc, "Day")) { (Some(m), Some(dd)) => format!("{y}-{m}-{dd}"), (Some(m), None) => format!("{y}-{m}"), _ => y }); }
            if !c.is_empty() { out.push(c); }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const CBZ: &[u8] = include_bytes!("testdata/cmx_issue.cbz");
    const PLAIN: &[u8] = include_bytes!("testdata/cmx_plain.cbz");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn reads_pages_and_comicinfo() {
        let s = parse(CBZ).unwrap();
        assert_eq!((kv(&s, "Comic book archive", "Pages (images)").as_str(), kv(&s, "Comic book archive", "First page size").as_str(), kv(&s, "Comic book archive", "Image formats").as_str()), ("4", "60 x 90 px", "png: 4"));
        assert_eq!((kv(&s, "ComicInfo.xml", "Series").as_str(), kv(&s, "ComicInfo.xml", "Number").as_str(), kv(&s, "ComicInfo.xml", "Writer").as_str(), kv(&s, "ComicInfo.xml", "Published").as_str(), kv(&s, "ComicInfo.xml", "Declared page count").as_str()), ("Test Series", "3", "Writer One", "2020-5", "4"));
        let p = parse(PLAIN).unwrap();
        assert_eq!((p.len(), kv(&p, "Comic book archive", "Pages (images)").as_str()), (1, "3"));
    }

    #[test]
    fn detection_is_strict() {
        assert!(is_comic(["a.png", "b.png", "c.jpg"].into_iter()));
        assert!(is_comic(["ComicInfo.xml", "a.png", "b.png"].into_iter()));
        assert!(!is_comic(["a.png", "b.png", "readme.txt", "x.txt", "y.txt"].into_iter()));
        assert!(!is_comic(["a.png", "word/document.xml"].into_iter()));
    }
}
