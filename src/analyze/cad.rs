//! AutoCAD drawings: ASCII DXF (header, layers, blocks, entity tally, approximate extents) and the version stamp of DWG files.
use crate::model::*;
use std::collections::BTreeMap;

const BINARY_DXF: &[u8] = b"AutoCAD Binary DXF";
const VERSIONS: [(&str, &str); 11] = [
    ("AC1006", "AutoCAD R10"), ("AC1009", "AutoCAD R11/R12"), ("AC1012", "AutoCAD R13"), ("AC1014", "AutoCAD R14"), ("AC1015", "AutoCAD 2000"), ("AC1018", "AutoCAD 2004"),
    ("AC1021", "AutoCAD 2007"), ("AC1024", "AutoCAD 2010"), ("AC1027", "AutoCAD 2013"), ("AC1032", "AutoCAD 2018"), ("AC1031", "AutoCAD (pre-2018 internal)"),
];
const UNITS: [&str; 21] = ["unitless", "inches", "feet", "miles", "millimetres", "centimetres", "metres", "kilometres", "microinches", "mils", "yards", "angstroms", "nanometres", "micrometres", "decimetres", "decametres", "hectometres", "gigametres", "astronomical units", "light years", "parsecs"];

fn version_name(v: &str) -> String { VERSIONS.iter().find(|(c, _)| *c == v).map_or_else(|| format!("{v} (unknown release)"), |(c, n)| format!("{n} ({c})")) }

fn is_dwg(d: &[u8]) -> bool { d.len() >= 0x20 && d.starts_with(b"AC10") && d[4..6].iter().all(u8::is_ascii_digit) }

fn dxf_text(d: &[u8]) -> Option<&str> {
    let d = d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d);
    let head = std::str::from_utf8(&d[..d.len().min(256)]).or_else(|e| std::str::from_utf8(&d[..e.valid_up_to()])).ok()?;
    let mut l = head.lines();
    let (a, b) = (l.next()?.trim(), l.next()?.trim());
    ((a == "0" && b == "SECTION") || a == "999").then(|| std::str::from_utf8(d).ok()).flatten()
}

pub fn sniff(d: &[u8]) -> bool { is_dwg(d) || d.starts_with(BINARY_DXF) || dxf_text(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { if is_dwg(d) { "AutoCAD drawing (DWG)" } else { "AutoCAD drawing (DXF)" } }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if is_dwg(d) { return Ok(dwg(d)) }
    if d.starts_with(BINARY_DXF) {
        let mut s = Section::new("DXF drawing");
        s.kv("Encoding", "binary DXF").kv("Note", "binary DXF contents are not read");
        return Ok(vec![s]);
    }
    dxf(dxf_text(d).ok_or("not a DXF file")?)
}

fn dwg(d: &[u8]) -> Vec<Section> {
    let v = String::from_utf8_lossy(&d[..6]).into_owned();
    let mut s = Section::new("DWG drawing");
    s.kv("Version", version_name(&v));
    if let Some(cp) = le16(d, 0x13).filter(|&c| c != 0) { s.kv("Code page index", cp); }
    s.kv("Note", "the DWG body is proprietary and is not read; export to DXF for contents");
    vec![s]
}

#[derive(PartialEq, Clone, Copy)]
enum Sec { Other, Header, Tables, Blocks, Entities }

#[derive(Default)]
struct Extents { any: bool, min: [f64; 2], max: [f64; 2] }

impl Extents {
    fn add(&mut self, x: f64, y: f64) {
        if !x.is_finite() || !y.is_finite() { return }
        if !self.any { self.min = [x, y]; self.max = [x, y]; self.any = true }
        self.min = [self.min[0].min(x), self.min[1].min(y)];
        self.max = [self.max[0].max(x), self.max[1].max(y)];
    }
}

#[derive(Default)]
struct Ent { kind: String, layer: String, xs: Vec<f64>, ys: Vec<f64>, x2: Option<f64>, y2: Option<f64>, radius: Option<f64> }

fn finish(e: &Ent, ex: &mut Extents) {
    match e.kind.as_str() {
        "LINE" => for (x, y) in e.xs.iter().zip(&e.ys).chain(e.x2.iter().zip(e.y2.iter())) { ex.add(*x, *y) },
        "LWPOLYLINE" | "POINT" => for (x, y) in e.xs.iter().zip(&e.ys) { ex.add(*x, *y) },
        "CIRCLE" | "ARC" => if let (Some(x), Some(y), Some(r)) = (e.xs.first(), e.ys.first(), e.radius) { ex.add(x - r, y - r); ex.add(x + r, y + r); },
        _ => {}
    }
}

fn dxf(text: &str) -> Result<Vec<Section>, String> {
    let mut it = text.lines();
    let (mut sec, mut var) = (Sec::Other, String::new());
    let mut header: BTreeMap<String, Vec<(i32, String)>> = BTreeMap::new();
    let (mut layers, mut blocks): (Vec<(String, i64, i64)>, Vec<String>) = (Vec::new(), Vec::new());
    let (mut kinds, mut per_layer): (BTreeMap<String, usize>, BTreeMap<String, usize>) = (BTreeMap::new(), BTreeMap::new());
    let (mut total, mut cur, mut table, mut want_name, mut in_layer, mut in_block) = (0usize, Ent::default(), String::new(), false, false, false);
    let mut ex = Extents::default();
    let mut section_next = false;
    while let (Some(c), Some(v)) = (it.next(), it.next()) {
        let (Ok(code), v) = (c.trim().parse::<i32>(), v.trim()) else { return Err("not a valid DXF stream".into()) };
        if code == 0 {
            if sec == Sec::Entities && !cur.kind.is_empty() { finish(&cur, &mut ex); }
            cur = Ent::default();
            in_layer = false; in_block = false; section_next = false;
            match v {
                "SECTION" => { section_next = true; continue }
                "ENDSEC" => { sec = Sec::Other; continue }
                "TABLE" => { table.clear(); want_name = true; continue }
                "LAYER" if sec == Sec::Tables && table == "LAYER" => { in_layer = true; want_name = true; if layers.len() < 5000 { layers.push((String::new(), 0, 0)); } continue }
                "BLOCK" if sec == Sec::Blocks => { in_block = true; continue }
                _ => {}
            }
            if sec == Sec::Entities && v != "VERTEX" && v != "SEQEND" { total += 1; *kinds.entry(v.chars().take(40).collect()).or_default() += 1; cur.kind = v.to_string(); }
            continue
        }
        match sec {
            Sec::Header => if code == 9 { var = v.to_string(); } else if !var.is_empty() && matches!(var.as_str(), "$ACADVER" | "$INSUNITS" | "$MEASUREMENT" | "$DWGCODEPAGE" | "$LASTSAVEDBY" | "$EXTMIN" | "$EXTMAX") { header.entry(var.clone()).or_default().push((code, v.chars().filter(|c| !c.is_control()).take(100).collect())); },
            _ => {}
        }
        if section_next && code == 2 {
            sec = match v { "HEADER" => Sec::Header, "TABLES" => Sec::Tables, "BLOCKS" => Sec::Blocks, "ENTITIES" => Sec::Entities, _ => Sec::Other };
            section_next = false;
            continue
        }
        if want_name && code == 2 { if !in_layer { table = v.to_string(); } else if let Some(l) = layers.last_mut() { l.0 = v.chars().filter(|c| !c.is_control()).take(100).collect(); } want_name = false; continue }
        if in_layer { if let Some(l) = layers.last_mut() { match code { 70 => l.1 = v.parse().unwrap_or(0), 62 => l.2 = v.parse().unwrap_or(0), _ => {} } } continue }
        if in_block && code == 2 { if !v.starts_with('*') && blocks.len() < 200 { blocks.push(v.chars().filter(|c| !c.is_control()).take(100).collect()); } in_block = false; continue }
        if sec == Sec::Entities && !cur.kind.is_empty() {
            let f = v.parse::<f64>().ok();
            match code {
                8 => { cur.layer = v.chars().take(100).collect(); *per_layer.entry(cur.layer.clone()).or_default() += 1; }
                10 => cur.xs.extend(f), 20 => cur.ys.extend(f), 11 => cur.x2 = f, 21 => cur.y2 = f, 40 if cur.radius.is_none() => cur.radius = f,
                _ => {}
            }
        }
    }
    if sec == Sec::Entities && !cur.kind.is_empty() { finish(&cur, &mut ex); }
    let h = |k: &str| header.get(k).and_then(|v| v.first()).map(|(_, s)| s.clone());
    let mut s = Section::new("DXF drawing");
    s.kv("Encoding", "ASCII DXF");
    if let Some(v) = h("$ACADVER") { s.kv("Version", version_name(&v)); }
    if let Some(u) = h("$INSUNITS").and_then(|u| u.parse::<usize>().ok()) { s.kv("Drawing units", UNITS.get(u).copied().unwrap_or("unknown")); }
    if let Some(m) = h("$MEASUREMENT") { s.kv("Measurement system", if m == "0" { "imperial" } else { "metric" }); }
    if let Some(v) = h("$DWGCODEPAGE") { s.kv("Code page", v); }
    if let Some(v) = h("$LASTSAVEDBY").filter(|v| !v.is_empty()) { s.kv("Last saved by", v); }
    s.kv("Entities in model space", total);
    let mut by: Vec<_> = kinds.into_iter().collect();
    by.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    s.list("Entity types", by.into_iter().take(40).map(|(k, n)| format!("{k}: {n}")).collect());
    s.list("Layers", layers.iter().filter(|l| !l.0.is_empty()).map(|(n, flags, color)| {
        let mut state = Vec::new();
        if *color < 0 { state.push("off") }
        if flags & 1 != 0 { state.push("frozen") }
        if flags & 4 != 0 { state.push("locked") }
        format!("{n}: {} entities{}", per_layer.get(n).copied().unwrap_or(0), if state.is_empty() { String::new() } else { format!(" ({})", state.join(", ")) })
    }).collect());
    s.list("Blocks", blocks);
    if ex.any {
        s.kv("Approximate extents", format!("({}, {}) to ({}, {})", num(ex.min[0]), num(ex.min[1]), num(ex.max[0]), num(ex.max[1])));
        s.kv("Approximate size", format!("{} x {}", num(ex.max[0] - ex.min[0]), num(ex.max[1] - ex.min[1])));
        s.kv("Extents note", "from lines, polylines, circles, arcs and points; text and block references are not included");
    }
    Ok(vec![s])
}

fn num(v: f64) -> String { let s = format!("{v:.3}"); s.trim_end_matches('0').trim_end_matches('.').to_string() }

#[cfg(test)]
mod tests {
    use super::*;

    const DXF: &[u8] = include_bytes!("testdata/cad_test.dxf");
    const DWG: &[u8] = include_bytes!("testdata/cad_hdr.dwg");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn dxf_contents_match_ezdxf() {
        assert!(sniff(DXF));
        let s = parse(DXF).unwrap();
        assert_eq!(kv(&s, "Version"), "AutoCAD 2018 (AC1032)");
        assert_eq!(kv(&s, "Drawing units"), "millimetres");
        assert_eq!(kv(&s, "Last saved by"), "tester");
        assert_eq!(kv(&s, "Entities in model space"), "8");
        assert_eq!(kv(&s, "Entity types"), "LINE: 3 | CIRCLE: 2 | INSERT: 1 | LWPOLYLINE: 1 | TEXT: 1");
        assert_eq!(kv(&s, "Layers"), "0: 2 entities | Defpoints: 0 entities | WALLS: 4 entities | DIMS: 2 entities (off)");
        assert_eq!(kv(&s, "Blocks"), "BOLT");
        assert_eq!(kv(&s, "Approximate extents"), "(0, 0) to (23, 13)");
        assert_eq!(label(DXF), "AutoCAD drawing (DXF)");
    }

    #[test]
    fn dwg_version_stamp() {
        assert!(sniff(DWG));
        let s = parse(DWG).unwrap();
        assert_eq!(kv(&s, "Version"), "AutoCAD 2018 (AC1032)");
        assert_eq!(label(DWG), "AutoCAD drawing (DWG)");
        assert!(!sniff(b"AC1032") && !sniff(b"AC10xx0000000000000000000000000000000000"));
    }

    #[test]
    fn rejects_lookalikes_and_survives_damage() {
        assert!(!sniff(b"hello\nworld\n") && !sniff(b"0\nSECTIONS\n"));
        for cut in (0..DXF.len()).step_by(101) { let _ = sniff(&DXF[..cut]); let _ = parse(&DXF[..cut]); }
        assert!(parse(b"  0\nSECTION\n  2\nENTITIES\nnot-a-code\nx\n").is_err());
    }
}
