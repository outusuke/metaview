//! PostScript and EPS documents: DSC header comments (title, creator, pages, bounding box, fonts) and DOS EPS previews.
use crate::model::*;

const HEAD: usize = 64 << 10;

fn ps_range(d: &[u8]) -> Option<&[u8]> {
    if d.starts_with(b"%!PS") { return Some(d) }
    if d.len() >= 30 && d.starts_with(&[0xc5, 0xd0, 0xd3, 0xc6]) {
        let (off, len) = (le32(d, 4)? as usize, le32(d, 8)? as usize);
        return d.get(off..off.checked_add(len)?.min(d.len())).filter(|p| p.starts_with(b"%!PS"));
    }
    None
}

pub fn sniff(d: &[u8]) -> bool { ps_range(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    let head = ps_range(d).map(|p| &p[..p.len().min(64)]).unwrap_or(&[]);
    if d.starts_with(&[0xc5, 0xd0, 0xd3, 0xc6]) || head.windows(4).any(|w| w == b"EPSF") { "Encapsulated PostScript (EPS)" } else { "PostScript document" }
}

fn clean(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_string() }

fn paper(w: f64, h: f64) -> &'static str {
    let near = |a: f64, b: f64| (a - b).abs() <= 2.0;
    [("A4", 595.0, 842.0), ("Letter", 612.0, 792.0), ("Legal", 612.0, 1008.0), ("A5", 420.0, 595.0), ("A3", 842.0, 1191.0)].iter().find(|(_, pw, ph)| near(w, *pw) && near(h, *ph)).map_or("", |p| p.0)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let ps = ps_range(d).ok_or("not a PostScript file")?;
    let head = String::from_utf8_lossy(&ps[..ps.len().min(HEAD)]).into_owned();
    let tail = String::from_utf8_lossy(&ps[ps.len().saturating_sub(HEAD)..]).into_owned();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut s = Section::new("PostScript");
    s.kv("Format", clean(first.trim_start_matches("%!"), 60));
    let header: Vec<&str> = lines.take(400).take_while(|l| l.starts_with('%') && !l.starts_with("%%EndComments")).collect();
    let get = |key: &str| -> Option<String> {
        let pre = format!("%%{key}:");
        let v = header.iter().find_map(|l| l.strip_prefix(&pre))?.trim();
        if v.starts_with("(atend)") { tail.lines().rev().find_map(|l| l.strip_prefix(&pre)).map(|x| x.trim().to_string()).filter(|x| !x.starts_with("(atend)")) } else { Some(v.to_string()) }
    };
    for (label, key) in [("Title", "Title"), ("Creator", "Creator"), ("Created", "CreationDate"), ("For", "For")] {
        if let Some(v) = get(key).map(|v| clean(v.trim_matches(['(', ')']), 200)).filter(|v| !v.is_empty()) { s.kv(label, v); }
    }
    if let Some(p) = header.iter().find_map(|l| l.strip_prefix("%Produced by")).map(|v| clean(v, 100)) { s.kv("Produced by", p); }
    if let Some(v) = get("Pages").map(|v| clean(&v, 20)) { s.kv("Pages", v); }
    if let Some(v) = get("Orientation").map(|v| clean(&v, 20)) { s.kv("Orientation", v); }
    if let Some(v) = get("LanguageLevel").map(|v| clean(&v, 5)) { s.kv("Language level", v); }
    let bb = get("HiResBoundingBox").or_else(|| get("BoundingBox")).map(|v| v.split_whitespace().filter_map(|x| x.parse::<f64>().ok()).collect::<Vec<_>>());
    if let Some(b) = bb.filter(|b| b.len() == 4) {
        let (w, h) = (b[2] - b[0], b[3] - b[1]);
        let p = paper(w, h);
        s.kv("Bounding box", format!("{:.0} x {:.0} pt ({:.1} x {:.1} cm){}", w, h, w / 72.0 * 2.54, h / 72.0 * 2.54, if p.is_empty() { String::new() } else { format!(", {p}") }));
    }
    if let Some(f) = get("DocumentFonts").or_else(|| get("DocumentSuppliedResources")) {
        let fonts: Vec<String> = f.split_whitespace().map(|x| clean(x, 60)).filter(|x| !x.is_empty()).take(30).collect();
        s.list("Fonts", fonts);
    }
    if d.starts_with(&[0xc5, 0xd0, 0xd3, 0xc6]) {
        let mut pv = Vec::new();
        for (name, at) in [("WMF", 12), ("TIFF", 20)] { if let Some(n) = le32(d, at + 4).filter(|&n| n > 0) { pv.push(format!("{name} ({})", human_size(n as u64))); } }
        s.kv("Embedded preview", if pv.is_empty() { "none".to_string() } else { pv.join(", ") });
    }
    s.kv("Size", human_size(d.len() as u64));
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const PS: &[u8] = include_bytes!("testdata/doc_mini.ps");
    const EPS: &[u8] = include_bytes!("testdata/figure_pil.eps");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn dvips_and_pil_output() {
        assert!(sniff(PS) && sniff(EPS) && label(PS) == "PostScript document" && label(EPS).starts_with("Encapsulated"));
        assert_eq!((kv(PS, "Format").as_str(), kv(PS, "Title").as_str(), kv(PS, "Pages").as_str()), ("PS-Adobe-2.0", "mini.dvi", "2"));
        assert_eq!((kv(PS, "Bounding box").as_str(), kv(PS, "Fonts").as_str()), ("596 x 842 pt (21.0 x 29.7 cm), A4", "CMR10"));
        assert!(kv(PS, "Creator").starts_with("dvips(k)") && kv(PS, "Created").contains("2026"));
        assert_eq!((kv(EPS, "Format").as_str(), kv(EPS, "Bounding box").as_str(), kv(EPS, "Pages").as_str()), ("PS-Adobe-3.0 EPSF-3.0", "40 x 20 pt (1.4 x 0.7 cm)", "1"));
    }

    #[test]
    fn dos_eps_header_and_atend() {
        let body = b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: (atend)\n%%EndComments\nshowpage\n%%Trailer\n%%BoundingBox: 0 0 612 792\n";
        let mut f = vec![0xc5, 0xd0, 0xd3, 0xc6];
        for v in [30u32, body.len() as u32, 0, 0, 0, 0, 0] { f.extend(v.to_le_bytes()); }
        f.truncate(30); f.extend_from_slice(body);
        f[4..8].copy_from_slice(&30u32.to_le_bytes());
        assert!(sniff(&f) && label(&f).starts_with("Encapsulated"));
        assert!(kv(&f, "Bounding box").ends_with("Letter"));
        assert!(kv(&f, "Embedded preview") == "none");
        assert!(!sniff(b"%!shell script") && !sniff(b"%PDF-1.4"));
    }

    #[test]
    fn damage_is_safe() {
        for f in [PS, EPS] { for c in (0..f.len().min(3000)).step_by(13) { let _ = parse(&f[..c]); } }
        let mut m = EPS.to_vec(); m[3] = 0xff; let _ = parse(&m);
    }
}
