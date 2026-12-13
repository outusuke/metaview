//! TIFF structure: pages, compression, layout, resolution, GeoTIFF georeferencing and OME-TIFF dimensions. Classic TIFF and BigTIFF.
use crate::model::*;
use std::collections::HashSet;

struct Rd<'a> { d: &'a [u8], le: bool, big: bool }

struct Tag { id: u16, ty: u16, count: u64, at: usize }

impl<'a> Rd<'a> {
    fn u16(&self, o: usize) -> Option<u16> { let b: [u8; 2] = self.d.get(o..o + 2)?.try_into().ok()?; Some(if self.le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }) }
    fn u32(&self, o: usize) -> Option<u32> { let b: [u8; 4] = self.d.get(o..o + 4)?.try_into().ok()?; Some(if self.le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }) }
    fn u64(&self, o: usize) -> Option<u64> { let b: [u8; 8] = self.d.get(o..o + 8)?.try_into().ok()?; Some(if self.le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }) }

    fn ifd(&self, off: u64) -> Option<(Vec<Tag>, u64)> {
        let off = usize::try_from(off).ok()?;
        let (n, esz, hdr) = if self.big { (self.u64(off)? as usize, 20, 8) } else { (self.u16(off)? as usize, 12, 2) };
        if n > 4096 { return None }
        let mut tags = Vec::with_capacity(n);
        for i in 0..n {
            let e = off + hdr + i * esz;
            let count = if self.big { self.u64(e + 4)? } else { self.u32(e + 4)? as u64 };
            tags.push(Tag { id: self.u16(e)?, ty: self.u16(e + 2)?, count, at: e + if self.big { 12 } else { 8 } });
        }
        let next_at = off + hdr + n * esz;
        Some((tags, if self.big { self.u64(next_at)? } else { self.u32(next_at)? as u64 }))
    }

    fn data(&self, t: &Tag) -> Option<usize> {
        let size = match t.ty { 1 | 2 | 6 | 7 => 1u64, 3 | 8 => 2, 4 | 9 | 11 => 4, 5 | 10 | 12 | 16 | 17 | 18 => 8, _ => return None };
        let total = size.checked_mul(t.count)?;
        if total <= if self.big { 8 } else { 4 } { Some(t.at) } else { Some(if self.big { self.u64(t.at)? } else { self.u32(t.at)? as u64 } as usize) }
    }

    fn nums(&self, t: &Tag) -> Vec<f64> {
        let (Some(p), n) = (self.data(t), t.count.min(4096) as usize) else { return Vec::new() };
        (0..n).map_while(|i| Some(match t.ty {
            1 | 7 => *self.d.get(p + i)? as f64,
            6 => *self.d.get(p + i)? as i8 as f64,
            3 => self.u16(p + i * 2)? as f64,
            8 => self.u16(p + i * 2)? as i16 as f64,
            4 => self.u32(p + i * 4)? as f64,
            9 => self.u32(p + i * 4)? as i32 as f64,
            16 | 18 => self.u64(p + i * 8)? as f64,
            17 => self.u64(p + i * 8)? as i64 as f64,
            5 => { let (a, b) = (self.u32(p + i * 8)? as f64, self.u32(p + i * 8 + 4)? as f64); if b == 0.0 { 0.0 } else { a / b } }
            10 => { let (a, b) = (self.u32(p + i * 8)? as i32 as f64, self.u32(p + i * 8 + 4)? as i32 as f64); if b == 0.0 { 0.0 } else { a / b } }
            11 => f32::from_bits(self.u32(p + i * 4)?) as f64,
            12 => f64::from_bits(self.u64(p + i * 8)?),
            _ => return None,
        })).collect()
    }

    fn text(&self, t: &Tag, cap: usize) -> Option<String> {
        if t.ty != 2 { return None }
        let p = self.data(t)?;
        let b = self.d.get(p..p.checked_add((t.count as usize).min(cap))?)?;
        Some(String::from_utf8_lossy(b).trim_end_matches('\0').to_string())
    }
}

fn reader(d: &[u8]) -> Option<Rd<'_>> {
    let le = match d.get(..2)? { b"II" => true, b"MM" => false, _ => return None };
    let r = Rd { d, le, big: false };
    match r.u16(2)? { 42 => Some(r), 43 if r.u16(4) == Some(8) => Some(Rd { d, le, big: true }), _ => None }
}

pub fn is_bigtiff(d: &[u8]) -> bool { reader(d).is_some_and(|r| r.big) }

fn first_ifd(r: &Rd) -> Option<u64> { if r.big { r.u64(8) } else { r.u32(4).map(|v| v as u64) } }

pub fn dims(d: &[u8]) -> Option<(u32, u32)> {
    let r = reader(d)?;
    let (tags, _) = r.ifd(first_ifd(&r)?)?;
    let get = |id| tags.iter().find(|t| t.id == id).and_then(|t| r.nums(t).first().copied()).map(|v| v as u32);
    Some((get(256)?, get(257)?))
}

fn compression(c: u32) -> String {
    match c { 1 => "none".into(), 2 => "CCITT RLE".into(), 3 => "CCITT Group 3".into(), 4 => "CCITT Group 4".into(), 5 => "LZW".into(), 6 | 7 => "JPEG".into(), 8 | 32946 => "Deflate".into(), 32773 => "PackBits".into(), 34712 => "JPEG 2000".into(), 34887 => "LERC".into(), 34925 => "LZMA".into(), 50000 => "Zstandard".into(), 50001 => "WebP".into(), c => format!("code {c}") }
}

fn photometric(p: u32) -> &'static str {
    match p { 0 => "white is zero", 1 => "black is zero", 2 => "RGB", 3 => "palette", 4 => "transparency mask", 5 => "CMYK", 6 => "YCbCr", 8 => "CIE Lab", 32803 => "CFA (raw sensor)", 34892 => "linear raw", _ => "other" }
}

fn epsg_name(c: u32) -> String {
    let n = match c {
        4326 => "WGS 84".to_string(), 4269 => "NAD83".into(), 4258 => "ETRS89".into(), 4674 => "SIRGAS 2000".into(), 4291 => "SAD69".into(), 4618 => "SAD69 (1996)".into(), 4979 => "WGS 84 (3D)".into(),
        3857 => "WGS 84 / Pseudo-Mercator".into(), 3035 => "ETRS89 / LAEA Europe".into(), 2154 => "RGF93 / Lambert-93".into(), 27700 => "OSGB36 / British National Grid".into(), 5070 => "NAD83 / Conus Albers".into(),
        32601..=32660 => format!("WGS 84 / UTM zone {}N", c - 32600), 32701..=32760 => format!("WGS 84 / UTM zone {}S", c - 32700),
        31978..=31985 => format!("SIRGAS 2000 / UTM zone {}S", c - 31960), 31970..=31977 => format!("SIRGAS 2000 / UTM zone {}N", c - 31960),
        25828..=25838 => format!("ETRS89 / UTM zone {}N", c - 25800), 26901..=26923 => format!("NAD83 / UTM zone {}N", c - 26900),
        _ => String::new(),
    };
    if n.is_empty() { format!("EPSG:{c}") } else { format!("EPSG:{c} ({n})") }
}

fn geokeys(r: &Rd, dir: &[f64], ascii: &str, s: &mut Section) {
    let keys: Vec<u32> = dir.iter().map(|&v| v as u32).collect();
    if keys.len() < 4 { return }
    let mut rows = Vec::new();
    for k in keys[4..].chunks_exact(4).take(keys[3].min(200) as usize) {
        let (id, loc, count, val) = (k[0], k[1], k[2], k[3]);
        let name = match id { 1024 => "model type", 1025 => "raster type", 1026 => "citation", 2048 => "geographic CRS", 2049 => "geographic citation", 2050 => "datum", 2054 => "angular units", 3072 => "projected CRS", 3073 => "projected citation", 3074 => "projection", 3076 => "linear units", 4096 => "vertical CRS", _ => continue };
        let v = if loc == 34737 { ascii.get(val as usize..((val + count) as usize).min(ascii.len())).map(|x| x.trim_end_matches('|').to_string()).unwrap_or_default() } else { match (id, val) {
            (1024, 1) => "projected".into(), (1024, 2) => "geographic".into(), (1024, 3) => "geocentric".into(), (1025, 1) => "pixel is area".into(), (1025, 2) => "pixel is point".into(),
            (2054, 9102) => "degree".into(), (3076, 9001) => "metre".into(), (3076, 9002) => "foot".into(), (3076, 9003) => "US survey foot".into(),
            (2048 | 3072 | 4096, 32767) => "user-defined".into(), (2048 | 3072 | 4096, v) => epsg_name(v), (_, v) => v.to_string() } };
        rows.push(format!("{name}: {v}"));
    }
    let _ = r;
    s.list("GeoKeys", rows);
}

pub fn sections(d: &[u8]) -> Vec<Section> {
    let Some(r) = reader(d) else { return Vec::new() };
    let mut s = Section::new("TIFF structure");
    s.kv("Variant", format!("{}, {}", if r.big { "BigTIFF" } else { "TIFF 6.0" }, if r.le { "little-endian" } else { "big-endian" }));
    let (mut off, mut seen, mut pages, mut reduced) = (first_ifd(&r).unwrap_or(0), HashSet::new(), Vec::new(), 0u32);
    while off != 0 && seen.insert(off) && pages.len() < 100_000 {
        let Some((tags, next)) = r.ifd(off) else { break };
        if tags.iter().any(|t| t.id == 254 && r.nums(t).first().is_some_and(|&v| v as u32 & 1 != 0)) { reduced += 1; }
        pages.push(tags);
        off = next;
    }
    s.kv("Image directories (pages)", pages.len());
    if reduced > 0 { s.kv("Reduced-resolution images", reduced); }
    let Some(tags) = pages.first() else { return vec![s] };
    let num = |id: u16| tags.iter().find(|t| t.id == id).map(|t| r.nums(t)).unwrap_or_default();
    let one = |id: u16| num(id).first().copied();
    let text = |id: u16, n: usize| tags.iter().find(|t| t.id == id).and_then(|t| r.text(t, n));
    if let (Some(w), Some(h)) = (one(256), one(257)) { s.kv("First page size", format!("{w} x {h}")); }
    let spp = one(277).unwrap_or(1.0);
    let bits = num(258);
    s.kv("Samples per pixel", spp).kv("Bits per sample", bits.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", "));
    if let Some(f) = one(339) { s.kv("Sample format", match f as u32 { 1 => "unsigned integer", 2 => "signed integer", 3 => "floating point", _ => "other" }); }
    if let Some(p) = one(262) { s.kv("Photometric", photometric(p as u32)); }
    if let Some(c) = one(259) { s.kv("Compression", compression(c as u32)); }
    if let Some(p) = one(317).filter(|&p| p > 1.0) { s.kv("Predictor", if p == 2.0 { "horizontal differencing" } else { "floating point" }); }
    match (one(322), one(323), one(278)) {
        (Some(tw), Some(th), _) => { s.kv("Layout", format!("tiles of {tw} x {th}")); }
        (_, _, Some(rows)) => { s.kv("Layout", format!("strips of {rows} rows")); }
        _ => {}
    }
    if one(284) == Some(2.0) { s.kv("Planar configuration", "separate planes"); }
    if let (Some(x), Some(y)) = (one(282), one(283)) { s.kv("Resolution", format!("{x} x {y} {}", match one(296).map(|u| u as u32) { Some(3) => "per cm", Some(1) => "(no unit)", _ => "per inch" })); }
    for (k, id) in [("Software", 305), ("Date and time", 306), ("Make", 271), ("Model", 272)] { if let Some(v) = text(id, 200).filter(|v| !v.is_empty()) { s.kv(k, v.chars().filter(|c| !c.is_control()).collect::<String>()); } }
    let mut out = vec![s];
    if let Some(desc) = text(270, 1 << 20).filter(|v| v.contains("<OME")) {
        let mut o = Section::new("OME-TIFF");
        if let Ok(doc) = roxmltree::Document::parse(&desc) {
            let px: Vec<_> = doc.descendants().filter(|n| n.has_tag_name("Pixels")).collect();
            o.kv("Images", px.len());
            if let Some(p) = px.first() {
                let g = |k| p.attribute(k).unwrap_or("?");
                o.kv("Dimensions (X Y Z C T)", format!("{} x {} x {} x {} x {}", g("SizeX"), g("SizeY"), g("SizeZ"), g("SizeC"), g("SizeT"))).kv("Pixel type", g("Type")).kv("Dimension order", g("DimensionOrder"));
                if let Some(v) = p.attribute("PhysicalSizeX") { o.kv("Physical pixel size", format!("{v} x {} {}", p.attribute("PhysicalSizeY").unwrap_or("?"), p.attribute("PhysicalSizeXUnit").unwrap_or("µm"))); }
            }
            if let Some(c) = doc.root_element().attribute("Creator") { o.kv("Creator", c.chars().take(100).collect::<String>()); }
        } else { o.kv("Note", "the embedded OME-XML could not be parsed"); }
        out.push(o);
    }
    let geo_tags = [33550u16, 33922, 34264, 34735].iter().any(|id| tags.iter().any(|t| t.id == *id));
    if geo_tags {
        let mut g = Section::new("GeoTIFF");
        let ascii = text(34737, 4096).unwrap_or_default();
        geokeys(&r, &num(34735), &ascii, &mut g);
        let (scale, tie, tr) = (num(33550), num(33922), num(34264));
        let (w, h) = (one(256).unwrap_or(0.0), one(257).unwrap_or(0.0));
        if scale.len() >= 2 { g.kv("Pixel size", format!("{} x {}", scale[0], scale[1])); }
        let origin = if tr.len() >= 16 { Some((tr[3], tr[7], tr[0], tr[5], tr[1], tr[4])) } else if tie.len() >= 6 && scale.len() >= 2 { Some((tie[3] - tie[0] * scale[0], tie[4] + tie[1] * scale[1], scale[0], -scale[1], 0.0, 0.0)) } else { None };
        if let Some((x0, y0, a, e, b, d4)) = origin {
            let pt = |i: f64, j: f64| (x0 + a * i + b * j, y0 + e * j + d4 * i);
            let (p0, p1) = (pt(0.0, 0.0), pt(w, h));
            g.kv("Extent", format!("x {} to {}, y {} to {}", p0.0.min(p1.0), p0.0.max(p1.0), p0.1.min(p1.1), p0.1.max(p1.1)));
        }
        if tr.len() >= 16 { g.kv("Georeferencing", "model transformation matrix"); }
        if let Some(n) = text(42113, 40).filter(|n| !n.is_empty()) { g.kv("No-data value", n); }
        if let Some(m) = text(42112, 1 << 16) { g.kv("GDAL metadata items", m.matches("<Item ").count()); }
        out.push(g);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const GEO: &[u8] = include_bytes!("testdata/tif_geo.tif");
    const UTM: &[u8] = include_bytes!("testdata/tif_utm.tif");
    const OME: &[u8] = include_bytes!("testdata/tif_ome.ome.tif");
    const BIG: &[u8] = include_bytes!("testdata/tif_big.tif");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        let s = s.iter().find(|s| s.title == title).unwrap_or_else(|| panic!("no section {title}"));
        match s.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn geotiff_matches_tifffile() {
        let s = sections(GEO);
        assert_eq!((kv(&s, "TIFF structure", "Compression").as_str(), kv(&s, "TIFF structure", "Layout").as_str(), kv(&s, "TIFF structure", "Resolution").as_str()), ("Deflate", "tiles of 16 x 16", "72 x 72 per inch"));
        assert_eq!(kv(&s, "GeoTIFF", "GeoKeys"), "model type: geographic | raster type: pixel is area | geographic CRS: EPSG:4326 (WGS 84) | angular units: degree");
        assert_eq!((kv(&s, "GeoTIFF", "Pixel size").as_str(), kv(&s, "GeoTIFF", "Extent").as_str()), ("0.01 x 0.01", "x 10 to 10.64, y 49.52 to 50"));
        let u = sections(UTM);
        assert_eq!((kv(&u, "TIFF structure", "Layout").as_str(), kv(&u, "TIFF structure", "Photometric").as_str(), kv(&u, "TIFF structure", "Software").as_str()), ("strips of 8 rows", "RGB", "unit-test"));
        assert!(kv(&u, "GeoTIFF", "GeoKeys").contains("projected CRS: EPSG:31983 (SIRGAS 2000 / UTM zone 23S)") && kv(&u, "GeoTIFF", "GeoKeys").contains("citation: SIRGAS") && kv(&u, "GeoTIFF", "GeoKeys").contains("linear units: metre"));
        assert_eq!((kv(&u, "GeoTIFF", "Extent").as_str(), kv(&u, "GeoTIFF", "No-data value").as_str()), ("x 300000 to 301920, y 7398560 to 7400000", "-9999"));
    }

    #[test]
    fn ome_and_bigtiff() {
        let s = sections(OME);
        assert_eq!((kv(&s, "TIFF structure", "Image directories (pages)").as_str(), kv(&s, "OME-TIFF", "Dimensions (X Y Z C T)").as_str(), kv(&s, "OME-TIFF", "Pixel type").as_str()), ("3", "32 x 24 x 3 x 1 x 1", "uint16"));
        let b = sections(BIG);
        assert!(is_bigtiff(BIG) && !is_bigtiff(GEO));
        assert_eq!((kv(&b, "TIFF structure", "Variant").as_str(), kv(&b, "TIFF structure", "Compression").as_str(), dims(BIG)), ("BigTIFF, little-endian", "LZMA", Some((64, 48))));
    }

    #[test]
    fn damage_is_safe() {
        for f in [GEO, UTM, OME, BIG] { for c in (0..f.len()).step_by(5) { let _ = sections(&f[..c]); let _ = dims(&f[..c]); } }
        let mut m = OME.to_vec(); for i in (8..400).step_by(3) { m[i] = 0xff; } let _ = sections(&m);
        let mut m = BIG.to_vec(); for i in (8..200).step_by(3) { m[i] = 0xff; } let _ = sections(&m);
    }
}
