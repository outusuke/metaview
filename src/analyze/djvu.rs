//! DjVu scanned documents: page size, resolution and which layers (mask, background, text, annotations) are present.
use crate::model::*;

fn kind(d: &[u8]) -> Option<&[u8]> {
    if d.len() >= 16 && &d[..4] == b"AT&T" && &d[4..8] == b"FORM" { Some(&d[12..16]) } else { None }
}

pub fn sniff(d: &[u8]) -> bool { matches!(kind(d), Some(b"DJVU" | b"DJVM" | b"DJVI")) }

pub fn label(d: &[u8]) -> &'static str { if kind(d) == Some(b"DJVM") { "DjVu document (multi-page)" } else { "DjVu page" } }

fn chunks(d: &[u8]) -> Vec<(&[u8], &[u8])> {
    let (mut p, mut v) = (0usize, Vec::new());
    while p + 8 <= d.len() && v.len() < 100_000 {
        let Some(n) = be32(d, p + 4).map(|n| n as usize) else { break };
        let end = (p + 8).saturating_add(n).min(d.len());
        v.push((&d[p..p + 4], &d[p + 8..end]));
        p = (p + 8).saturating_add(n).saturating_add(n & 1);
    }
    v
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let k = kind(d).ok_or("not a DjVu file")?;
    let body = &d[16..];
    let top = chunks(body);
    let multi = k == b"DJVM";
    let pages: Vec<Vec<(&[u8], &[u8])>> = if multi {
        top.iter().filter(|(i, _)| *i == b"FORM").filter_map(|(_, b)| (b.len() >= 4 && &b[..4] == b"DJVU").then(|| chunks(&b[4..]))).collect()
    } else { vec![top.clone()] };
    let mut s = Section::new("DjVu");
    s.kv("Structure", if multi { "Multi-page (bundled)" } else { "Single page" });
    if multi { s.kv("Pages", pages.len()); }
    let Some(first) = pages.first() else { return Ok(vec![s]) };
    if let Some((_, i)) = first.iter().find(|(id, _)| *id == b"INFO") {
        if i.len() >= 10 {
            s.kv("Page size", format!("{} x {} px", be16(i, 0).unwrap_or(0), be16(i, 2).unwrap_or(0)));
            s.kv("Resolution", format!("{} dpi", le16(i, 6).unwrap_or(0)));
            s.kv("Format version", format!("{}.{}", i[5], i[4]));
            s.kv("Gamma", format!("{:.1}", i[8] as f32 / 10.0));
            s.kv("Rotation", ["0°", "270°", "180°", "90°", "0°", "0°", "0°", "0°"][(i[9] & 7) as usize]);
        }
    }
    let has = |ids: &[&[u8]]| first.iter().any(|(id, _)| ids.contains(id));
    let mut layers = Vec::new();
    for (name, ids) in [("Mask (JB2)", &[&b"Sjbz"[..]][..]), ("Background", &[b"BG44", b"BGjp"]), ("Foreground", &[b"FG44", b"FGbz", b"FGjp"]), ("Thumbnail", &[b"TH44"]), ("Text layer", &[b"TXTz", b"TXTa"]), ("Annotations", &[b"ANTz", b"ANTa"])] {
        if has(ids) { layers.push(name.to_string()); }
    }
    s.list("Layers on first page", layers);
    s.kv("First page chunks", first.iter().map(|(id, b)| format!("{} ({})", String::from_utf8_lossy(id), human_size(b.len() as u64))).collect::<Vec<_>>().join(", "));
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const ONE: &[u8] = include_bytes!("testdata/doc_one.djvu");
    const TWO: &[u8] = include_bytes!("testdata/doc_two.djvu");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(", "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn single_and_multi_page() {
        assert!(sniff(ONE) && sniff(TWO) && !sniff(b"AT&TFORM") && label(TWO).contains("multi"));
        let s = parse(ONE).unwrap();
        assert_eq!(kv(&s, "Page size"), "1700 x 2200 px");
        assert_eq!(kv(&s, "Resolution"), "300 dpi");
        assert_eq!(kv(&s, "Gamma"), "2.2");
        assert_eq!(kv(&s, "Layers on first page"), "Mask (JB2), Background, Foreground, Text layer, Annotations");
        let m = parse(TWO).unwrap();
        assert_eq!((kv(&m, "Pages").as_str(), kv(&m, "Page size").as_str()), ("2", "1700 x 2200 px"));
    }

    #[test]
    fn damage_is_safe() {
        for f in [ONE, TWO] { for c in 0..f.len() { let _ = parse(&f[..c]); } }
    }
}
