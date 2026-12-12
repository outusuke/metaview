//! GIS data: Esri Shapefile parts (.shp, .shx, .dbf, .prj) and GeoJSON / TopoJSON. Attribute values are never shown, only field names.
use crate::model::*;
use serde_json::Value as J;
use std::collections::BTreeMap;

#[derive(PartialEq, Clone, Copy)]
enum F { Shp, Shx, Dbf, Prj, GeoJson }

const MAX_VERTICES: u64 = 20_000_000;

fn shape_name(t: u32) -> &'static str {
    match t { 0 => "null", 1 => "point", 3 => "polyline", 5 => "polygon", 8 => "multipoint", 11 => "point Z", 13 => "polyline Z", 15 => "polygon Z", 18 => "multipoint Z", 21 => "point M", 23 => "polyline M", 25 => "polygon M", 28 => "multipoint M", 31 => "multipatch", _ => "unknown" }
}

fn is_shp_header(d: &[u8]) -> bool { d.len() >= 100 && d.starts_with(&[0, 0, 0x27, 0x0a]) && le32(d, 28) == Some(1000) && matches!(le32(d, 32), Some(0 | 1 | 3 | 5 | 8 | 11 | 13 | 15 | 18 | 21 | 23 | 25 | 28 | 31)) }

fn dbf_ok(d: &[u8]) -> bool {
    if d.len() < 33 || !matches!(d[0], 0x02 | 0x03 | 0x04 | 0x05 | 0x30 | 0x31 | 0x32 | 0x83 | 0x8b | 0xf5 | 0xfb) || !(1..=12).contains(&d[2]) || !(1..=31).contains(&d[3]) { return false }
    let (n, hl, rl) = (le32(d, 4).unwrap_or(0) as u64, le16(d, 8).unwrap_or(0) as u64, le16(d, 10).unwrap_or(0) as u64);
    hl >= 33 && rl > 0 && hl <= d.len() as u64 && d[hl as usize - 1] == 0x0d && (hl + n * rl == d.len() as u64 || hl + n * rl + 1 == d.len() as u64)
}

fn prj_ok(d: &[u8]) -> bool { d.len() < 16384 && [&b"GEOGCS["[..], b"PROJCS[", b"GEOGCRS[", b"PROJCRS[", b"GEODCRS[", b"COMPD_CS[", b"BOUNDCRS["].iter().any(|p| d.starts_with(p)) }

fn geojson_head(d: &[u8]) -> bool {
    let h = &d[..d.len().min(4096)];
    let t = String::from_utf8_lossy(h);
    t.trim_start().starts_with('{') && t.contains("\"type\"") && ["FeatureCollection", "\"Feature\"", "GeometryCollection", "Topology", "\"Point\"", "Polygon", "LineString"].iter().any(|k| t.contains(k))
}

fn load_json(d: &[u8]) -> Option<J> {
    if !geojson_head(d) || d.len() > 256 << 20 { return None }
    let v: J = serde_json::from_slice(d).ok()?;
    matches!(v.get("type").and_then(J::as_str), Some("FeatureCollection" | "Feature" | "GeometryCollection" | "Topology" | "Point" | "MultiPoint" | "LineString" | "MultiLineString" | "Polygon" | "MultiPolygon")).then_some(v)
}

fn which(d: &[u8]) -> Option<F> {
    if is_shp_header(d) { return Some(if be32(d, 100) == Some(50) && d.len() > 100 && (d.len() - 100) % 8 == 0 { F::Shx } else { F::Shp }) }
    if dbf_ok(d) { return Some(F::Dbf) }
    if prj_ok(d) { return Some(F::Prj) }
    if load_json(d).is_some() { return Some(F::GeoJson) }
    None
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) {
        Some(F::Shp) => "Esri Shapefile geometry (.shp)", Some(F::Shx) => "Esri Shapefile index (.shx)", Some(F::Dbf) => "dBASE table (.dbf)", Some(F::Prj) => "Coordinate reference system (WKT .prj)",
        Some(F::GeoJson) => if load_json(d).is_some_and(|v| v["type"] == "Topology") { "TopoJSON" } else { "GeoJSON" }, None => "GIS data",
    }
}

fn extent(d: &[u8], s: &mut Section) {
    let f = |o| f64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    if d.len() >= 68 && f(36).is_finite() && f(44).is_finite() { s.kv("Bounding box", format!("x {:.6} to {:.6}, y {:.6} to {:.6}", f(36), f(52), f(44), f(60))); }
}

fn shp(d: &[u8], s: &mut Section) {
    s.kv("Shape type", shape_name(le32(d, 32).unwrap_or(0)));
    s.kv("Declared length", human_size(be32(d, 24).unwrap_or(0) as u64 * 2));
    extent(d, s);
    let (mut p, mut n, mut types) = (100usize, 0u64, BTreeMap::<&str, u64>::new());
    while p + 12 <= d.len() && n < 50_000_000 {
        let words = be32(d, p + 4).unwrap_or(0) as usize;
        if words < 2 { break }
        *types.entry(shape_name(le32(d, p + 8).unwrap_or(99))).or_default() += 1;
        n += 1;
        p = p.saturating_add(8 + words * 2);
    }
    s.kv("Records", n);
    if types.len() > 1 { s.list("Record shape types", types.into_iter().map(|(k, v)| format!("{k}: {v}")).collect()); }
    if p < d.len() { s.kv("Note", "data after the last readable record was not counted"); }
}

fn shx(d: &[u8], s: &mut Section) {
    s.kv("Shape type", shape_name(le32(d, 32).unwrap_or(0))).kv("Index entries", (d.len() - 100) / 8);
    extent(d, s);
}

fn dbf(d: &[u8], s: &mut Section) {
    let (n, hl, rl) = (le32(d, 4).unwrap_or(0), le16(d, 8).unwrap_or(0) as usize, le16(d, 10).unwrap_or(0));
    s.kv("Format", match d[0] { 0x02 => "FoxBASE", 0x03 => "dBASE III / IV", 0x04 => "dBASE IV", 0x05 => "dBASE 5", 0x30..=0x32 => "Visual FoxPro", 0x83 | 0x8b => "dBASE with memo", _ => "FoxPro with memo" });
    s.kv("Last update", format!("{:04}-{:02}-{:02}", 1900 + d[1] as u32, d[2], d[3])).kv("Records", n).kv("Record length", format!("{rl} bytes"));
    let cp = match d[29] { 0x01 => "CP437", 0x02 => "CP850", 0x03 => "Windows-1252", 0x57 => "ANSI", 0x65 => "CP866", 0x78 => "Big5", 0x7a => "GBK", 0x7b => "Shift-JIS", 0x7c => "Windows-874", 0xc8 => "Windows-1250", 0xc9 => "Windows-1251", 0 => "", _ => "other" };
    if !cp.is_empty() { s.kv("Code page", cp); }
    let mut fields = Vec::new();
    let mut p = 32;
    while p + 32 <= hl.saturating_sub(1) && fields.len() < 255 {
        let name: String = d[p..p + 11].iter().take_while(|&&c| c != 0).map(|&c| if c.is_ascii_graphic() { c as char } else { '?' }).collect();
        let ty = match d[p + 11] { b'C' => "text", b'N' => "number", b'F' => "float", b'D' => "date", b'L' => "logical", b'M' => "memo", b'I' => "integer", b'T' => "datetime", b'B' => "double", b'G' => "general", c => { let _ = c; "other" } };
        fields.push(format!("{name} ({ty}, {}{})", d[p + 16], if d[p + 17] > 0 { format!(".{}", d[p + 17]) } else { String::new() }));
        p += 32;
    }
    s.list("Fields", fields);
}

fn prj(d: &[u8], s: &mut Section) {
    let t = String::from_utf8_lossy(d);
    let clean = |x: &str| x.chars().filter(|c| !c.is_control()).take(100).collect::<String>();
    let kind = t.split('[').next().unwrap_or("");
    s.kv("Kind", match kind { "GEOGCS" | "GEOGCRS" | "GEODCRS" => "geographic (latitude / longitude)", "PROJCS" | "PROJCRS" => "projected", "COMPD_CS" => "compound", _ => "other" });
    if let Some(name) = t.split('"').nth(1) { s.kv("Name", clean(name)); }
    if let Some(r) = t.find("DATUM[\"").map(|i| &t[i + 7..]).and_then(|r| r.split('"').next()) { s.kv("Datum", clean(r)); }
    if let Some(r) = t.rfind("AUTHORITY[").map(|i| &t[i + 10..]) { let parts: Vec<&str> = r.split('"').collect(); if parts.len() > 3 { s.kv("Authority code", clean(&format!("{}:{}", parts[1], parts[3]))); } }
}

fn walk(v: &J, depth: u8, b: &mut [f64; 4], n: &mut u64) {
    let Some(a) = v.as_array() else { return };
    if depth > 8 || *n > MAX_VERTICES { return }
    if a.len() >= 2 && a[0].is_number() && a[1].is_number() {
        let (x, y) = (a[0].as_f64().unwrap_or(f64::NAN), a[1].as_f64().unwrap_or(f64::NAN));
        if x.is_finite() && y.is_finite() { *n += 1; b[0] = b[0].min(x); b[1] = b[1].min(y); b[2] = b[2].max(x); b[3] = b[3].max(y); }
        return;
    }
    for c in a { walk(c, depth + 1, b, n) }
}

fn geom(g: &J, types: &mut BTreeMap<String, u64>, b: &mut [f64; 4], n: &mut u64, depth: u8) {
    let Some(t) = g.get("type").and_then(J::as_str) else { return };
    *types.entry(t.chars().filter(|c| c.is_ascii_alphanumeric()).take(30).collect()).or_default() += 1;
    if t == "GeometryCollection" && depth < 4 { for x in g.get("geometries").and_then(J::as_array).into_iter().flatten() { geom(x, types, b, n, depth + 1) } }
    else if let Some(c) = g.get("coordinates") { walk(c, 0, b, n) }
}

fn geojson(v: &J, s: &mut Section) {
    let t = v["type"].as_str().unwrap_or("");
    let clean = |x: &str| x.chars().filter(|c| !c.is_control()).take(100).collect::<String>();
    s.kv("Format", if t == "Topology" { "TopoJSON".to_string() } else { format!("GeoJSON {t}") });
    if let Some(n) = v.pointer("/crs/properties/name").and_then(J::as_str) { s.kv("Coordinate system", clean(n)); }
    let (mut types, mut b, mut n) = (BTreeMap::new(), [f64::INFINITY, f64::INFINITY, f64::NEG_INFINITY, f64::NEG_INFINITY], 0u64);
    let mut props: BTreeMap<String, u64> = BTreeMap::new();
    if t == "Topology" {
        let objs = v.get("objects").and_then(J::as_object);
        s.kv("Objects", objs.map_or(0, |o| o.len()));
        s.list("Object names", objs.map(|o| o.keys().take(30).map(|k| clean(k)).collect()).unwrap_or_default());
        s.kv("Arcs", v.get("arcs").and_then(J::as_array).map_or(0, |a| a.len()));
        s.kv("Quantized (transform)", yn(v.get("transform").is_some()));
        for o in objs.into_iter().flat_map(|o| o.values()) {
            for g in o.get("geometries").and_then(J::as_array).into_iter().flatten().chain(std::iter::once(o)) { if g.get("type").is_some() && g["type"] != "GeometryCollection" { geom(g, &mut types, &mut b, &mut n, 0); } }
        }
        b = [f64::INFINITY, f64::INFINITY, f64::NEG_INFINITY, f64::NEG_INFINITY];
    } else {
        let feats: Vec<&J> = match t { "FeatureCollection" => v.get("features").and_then(J::as_array).map(|a| a.iter().collect()).unwrap_or_default(), "Feature" => vec![v], _ => Vec::new() };
        if t != "Feature" && t == "FeatureCollection" { s.kv("Features", feats.len()); }
        for f in &feats {
            if let Some(p) = f.get("properties").and_then(J::as_object) { for k in p.keys() { *props.entry(clean(k)).or_default() += 1; } }
            if let Some(g) = f.get("geometry") { geom(g, &mut types, &mut b, &mut n, 0); }
        }
        if feats.is_empty() { geom(v, &mut types, &mut b, &mut n, 0); }
    }
    s.list("Geometry types", types.into_iter().map(|(k, c)| format!("{k}: {c}")).collect());
    let mut pv: Vec<_> = props.into_iter().collect();
    pv.sort_by(|a, c| c.1.cmp(&a.1).then(a.0.cmp(&c.0)));
    s.list("Property fields", pv.into_iter().take(40).map(|(k, c)| format!("{k} ({c})")).collect());
    if let Some(bb) = v.get("bbox").and_then(J::as_array).filter(|a| a.len() >= 4) { s.kv("Declared bbox", bb.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")); }
    if b[0].is_finite() && t != "Topology" {
        s.kv("Vertices", n).kv("Extent", format!("x {} to {}, y {} to {}", b[0], b[2], b[1], b[3]));
        s.kv("Coordinates look like", if b[0] >= -180.0 && b[2] <= 180.0 && b[1] >= -90.0 && b[3] <= 90.0 { "longitude / latitude degrees" } else { "projected units (not lon/lat)" });
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = which(d).ok_or("not a recognised GIS file")?;
    let mut s = Section::new(match f { F::Shp => "Shapefile geometry", F::Shx => "Shapefile index", F::Dbf => "dBASE table", F::Prj => "Coordinate system", F::GeoJson => "GeoJSON" });
    match f { F::Shp => shp(d, &mut s), F::Shx => shx(d, &mut s), F::Dbf => dbf(d, &mut s), F::Prj => prj(d, &mut s), F::GeoJson => geojson(&load_json(d).ok_or("invalid JSON")?, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const SHP: &[u8] = include_bytes!("testdata/gis_places.shp");
    const SHX: &[u8] = include_bytes!("testdata/gis_places.shx");
    const DBF: &[u8] = include_bytes!("testdata/gis_places.dbf");
    const PRJ: &[u8] = include_bytes!("testdata/gis_places.prj");
    const POLY: &[u8] = include_bytes!("testdata/gis_zones.shp");
    const GJ: &[u8] = include_bytes!("testdata/gis_sites.geojson");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn shapefile_parts_match_pyshp() {
        assert_eq!((kv(SHP, "Shape type").as_str(), kv(SHP, "Records").as_str()), ("point", "4"));
        assert_eq!(kv(SHP, "Bounding box"), "x -3.500000 to 11.000000, y 40.000000 to 48.750000");
        assert_eq!((kv(POLY, "Shape type").as_str(), kv(POLY, "Records").as_str(), kv(POLY, "Bounding box").as_str()), ("polygon", "2", "x 0.000000 to 30.000000, y 0.000000 to 30.000000"));
        assert_eq!((label(SHX), kv(SHX, "Index entries").as_str()), ("Esri Shapefile index (.shx)", "4"));
        assert_eq!((kv(DBF, "Records").as_str(), kv(DBF, "Last update").len()), ("4", 10));
        assert_eq!(kv(DBF, "Fields"), "NAME (text, 30) | POP (number, 10) | AREA (float, 12.3) | FOUNDED (date, 8) | ACTIVE (logical, 1)");
        assert_eq!((kv(PRJ, "Kind").as_str(), kv(PRJ, "Name").as_str(), kv(PRJ, "Datum").as_str()), ("geographic (latitude / longitude)", "GCS_WGS_1984", "D_WGS_1984"));
        assert!(!parse(DBF).unwrap()[0].rows.iter().any(|(_, v)| format!("{v:?}").contains("Alpha")));
    }

    #[test]
    fn geojson_summary() {
        assert_eq!(label(GJ), "GeoJSON");
        assert_eq!(kv(GJ, "Features"), "3");
        assert_eq!(kv(GJ, "Geometry types"), "MultiLineString: 1 | Point: 1 | Polygon: 1");
        assert_eq!(kv(GJ, "Property fields"), "name (3) | level (1) | pop (1) | tag (1)");
        assert_eq!((kv(GJ, "Vertices").as_str(), kv(GJ, "Extent").as_str()), ("11", "x 0 to 10.5, y 0 to 45.25"));
        assert_eq!(kv(GJ, "Coordinates look like"), "longitude / latitude degrees");
        let topo = br#"{"type":"Topology","transform":{"scale":[1,1],"translate":[0,0]},"objects":{"land":{"type":"GeometryCollection","geometries":[{"type":"Polygon","arcs":[[0]]}]}},"arcs":[[[0,0],[1,1]]]}"#;
        assert_eq!((label(topo), kv(topo, "Arcs").as_str(), kv(topo, "Object names").as_str()), ("TopoJSON", "1", "land"));
    }

    #[test]
    fn other_data_is_not_gis_and_damage_is_safe() {
        assert!(!sniff(b"{\"type\":\"other\",\"x\":1}") && !sniff(b"plain text") && !sniff(&[0x03; 64]));
        for f in [SHP, SHX, DBF, PRJ, POLY, GJ] { for c in 0..f.len() { let _ = sniff(&f[..c]); let _ = parse(&f[..c]); } }
        let mut m = SHP.to_vec(); for i in (100..m.len()).step_by(7) { m[i] = 0xff; } let _ = parse(&m);
        let mut m = DBF.to_vec(); for i in (30..m.len()).step_by(5) { m[i] = 0xff; } if sniff(&m) { let _ = parse(&m); }
    }
}
