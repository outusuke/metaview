//! Windows metafiles (EMF, WMF) and OpenEXR images: sizes, version and, for EXR, channels, compression and header attribute names.
use crate::model::*;

fn emf(d: &[u8]) -> bool { le32(d, 0) == Some(1) && le32(d, 40) == Some(0x464D_4520) && le32(d, 4).is_some_and(|s| s >= 88) }
fn wmf_placeable(d: &[u8]) -> bool { le32(d, 0) == Some(0x9AC6_CDD7) && d.len() >= 40 }
fn wmf_plain(d: &[u8]) -> bool { matches!(le16(d, 0), Some(1 | 2)) && le16(d, 2) == Some(9) && matches!(le16(d, 4), Some(0x100 | 0x300)) && d.len() >= 18 }
fn exr(d: &[u8]) -> bool { d.starts_with(&[0x76, 0x2f, 0x31, 0x01]) && le32(d, 4).is_some_and(|v| v & 0xff == 2) }

pub fn sniff(d: &[u8]) -> bool { emf(d) || wmf_placeable(d) || wmf_plain(d) || exr(d) }

pub fn label(d: &[u8]) -> &'static str {
    if emf(d) { "Windows enhanced metafile (EMF)" } else if exr(d) { "OpenEXR image" } else { "Windows metafile (WMF)" }
}

fn utf16(b: &[u8]) -> Vec<String> {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    u.split(|&c| c == 0).filter(|p| !p.is_empty()).take(3).map(|p| String::from_utf16_lossy(p).chars().filter(|c| !c.is_control()).take(120).collect()).collect()
}

fn emf_section(d: &[u8]) -> Section {
    let mut s = Section::new("Windows enhanced metafile");
    let i = |o: usize| le32(d, o).map(|v| v as i32);
    if let (Some(l), Some(t), Some(r), Some(b)) = (i(24), i(28), i(32), i(36)) {
        s.kv("Frame size", format!("{:.1} × {:.1} mm", (r as f64 - l as f64) / 100.0, (b as f64 - t as f64) / 100.0));
    }
    if let (Some(w), Some(h)) = (i(72), i(76)) { s.kv("Reference device", format!("{w} × {h} px")); }
    if let Some(v) = le32(d, 44) { s.kv("Version", format!("0x{v:X}")); }
    if let Some(n) = le32(d, 52) { s.kv("Records (per header)", n); }
    if let (Some(n), Some(o)) = (le32(d, 60), le32(d, 64)) {
        if n > 0 && n < 4096 {
            if let Some(b) = d.get(o as usize..(o as usize).saturating_add(n as usize * 2)) {
                let parts = utf16(b);
                if let Some(a) = parts.first() { s.kv("Created by", a.clone()); }
                if let Some(t) = parts.get(1) { s.kv("Title", t.clone()); }
            }
        }
    }
    s.kv("File size", human_size(d.len() as u64));
    s
}

fn wmf_section(d: &[u8]) -> Section {
    let mut s = Section::new("Windows metafile");
    let mut off = 0;
    if wmf_placeable(d) {
        off = 22;
        let g = |o: usize| le16(d, o).map(|v| v as i16 as i32);
        if let (Some(l), Some(t), Some(r), Some(b), Some(inch)) = (g(6), g(8), g(10), g(12), le16(d, 14).filter(|&v| v > 0)) {
            s.kv("Logical size", format!("{} × {} units", r - l, b - t));
            s.kv("Physical size", format!("{:.1} × {:.1} mm", (r - l) as f64 * 25.4 / inch as f64, (b - t) as f64 * 25.4 / inch as f64));
        }
        s.kv("Placeable header", "yes");
    }
    if let Some(v) = le16(d, off + 4) { s.kv("Version", if v == 0x300 { "3.0" } else { "1.0" }); }
    if let Some(n) = le16(d, off + 10) { s.kv("Objects", n); }
    s.kv("Storage", if le16(d, off) == Some(2) { "disk" } else { "memory" });
    s.kv("File size", human_size(d.len() as u64));
    s
}

fn cstr(d: &[u8], p: usize) -> Option<(String, usize)> {
    let e = d.get(p..)?.iter().position(|&b| b == 0)?;
    if e > 255 { return None }
    Some((String::from_utf8_lossy(&d[p..p + e]).into_owned(), p + e + 1))
}

fn exr_section(d: &[u8]) -> Section {
    let mut s = Section::new("OpenEXR image");
    let flags = le32(d, 4).unwrap_or(0);
    s.kv("Layout", if flags & 0x1000 != 0 { "multi-part" } else if flags & 0x200 != 0 { "tiled" } else { "scanlines" });
    if flags & 0x800 != 0 { s.kv("Deep data", "yes"); }
    let (mut p, mut names, mut n) = (8usize, vec![], 0);
    while n < 200 {
        n += 1;
        let Some((name, q)) = cstr(d, p) else { break };
        if name.is_empty() { break }
        let Some((ty, q)) = cstr(d, q) else { break };
        let Some(size) = le32(d, q).map(|v| v as usize) else { break };
        let Some(v) = d.get(q + 4..q.saturating_add(4).saturating_add(size)) else { break };
        p = q + 4 + size;
        let i32at = |o: usize| le32(v, o).map(|x| x as i32);
        match (name.as_str(), ty.as_str()) {
            ("dataWindow", "box2i") => if let (Some(a), Some(b), Some(c), Some(e)) = (i32at(0), i32at(4), i32at(8), i32at(12)) { s.kv("Data window", format!("{} × {} px", c as i64 - a as i64 + 1, e as i64 - b as i64 + 1)); },
            ("displayWindow", "box2i") => if let (Some(a), Some(b), Some(c), Some(e)) = (i32at(0), i32at(4), i32at(8), i32at(12)) { s.kv("Display window", format!("{} × {} px", c as i64 - a as i64 + 1, e as i64 - b as i64 + 1)); },
            ("compression", _) => if let Some(&c) = v.first() { s.kv("Compression", ["none", "RLE", "ZIPS", "ZIP", "PIZ", "PXR24", "B44", "B44A", "DWAA", "DWAB"].get(c as usize).copied().unwrap_or("unknown")); },
            ("lineOrder", _) => if let Some(&c) = v.first() { s.kv("Line order", ["increasing Y", "decreasing Y", "random Y"].get(c as usize).copied().unwrap_or("unknown")); },
            ("channels", "chlist") => {
                let (mut q, mut ch) = (0usize, vec![]);
                while let Some((cn, nq)) = cstr(v, q) {
                    if cn.is_empty() || ch.len() >= 64 { break }
                    let t = le32(v, nq).unwrap_or(9);
                    ch.push(format!("{} ({})", cn.chars().filter(|c| !c.is_control()).take(40).collect::<String>(), ["UINT", "HALF", "FLOAT"].get(t as usize).copied().unwrap_or("?")));
                    q = nq + 16;
                }
                s.kv("Channels", ch.len());
                s.list("Channel list", ch);
            }
            ("software", "string") | ("capDate", "string") => { s.kv(if name == "software" { "Software" } else { "Capture date" }, String::from_utf8_lossy(v).chars().filter(|c| !c.is_control()).take(100).collect::<String>()); }
            _ => {}
        }
        names.push(name);
    }
    if !names.is_empty() { s.kv("Header attributes", names.join(", ")); }
    s.kv("File size", human_size(d.len() as u64));
    s
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if emf(d) { Ok(vec![emf_section(d)]) } else if exr(d) { Ok(vec![exr_section(d)]) } else if wmf_placeable(d) || wmf_plain(d) { Ok(vec![wmf_section(d)]) } else { Err("not a metafile or EXR image".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], k: &str) -> String { format!("{:?}", s[0].rows.iter().find(|(n, _)| n == k || n.starts_with(&format!("{k} ("))).unwrap().1) }

    #[test]
    fn emf_frame_and_device_size() {
        let d = include_bytes!("testdata/img_vector.emf");
        assert!(sniff(d) && label(d) == "Windows enhanced metafile (EMF)");
        let s = parse(d).unwrap();
        assert!(val(&s, "Frame size").contains("75.3 × 35.4 mm") || val(&s, "Frame size").contains("75.4 × 35.4 mm"), "{}", val(&s, "Frame size"));
        assert!(val(&s, "Reference device").contains("285 × 134 px") && val(&s, "Records").contains("122"));
    }

    #[test]
    fn emf_description_strings() {
        let mut d = include_bytes!("testdata/img_vector.emf").to_vec();
        let desc: Vec<u8> = "Example App\0Quarterly chart\0\0".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let off = d.len() as u32;
        d[60..64].copy_from_slice(&((desc.len() / 2) as u32).to_le_bytes());
        d[64..68].copy_from_slice(&off.to_le_bytes());
        d.extend(desc);
        let s = parse(&d).unwrap();
        assert!(val(&s, "Created by").contains("Example App") && val(&s, "Title").contains("Quarterly chart"));
    }

    #[test]
    fn wmf_placeable_size() {
        let d = include_bytes!("testdata/img_vector.wmf");
        assert!(sniff(d) && label(d) == "Windows metafile (WMF)");
        let s = parse(d).unwrap();
        assert!(val(&s, "Logical size").contains("7536 × 3536 units") && val(&s, "Physical size").contains("75.4 × 35.4 mm") && val(&s, "Version").contains("3.0"));
        assert!(!sniff(&[1, 0, 9, 0, 0, 0, 0, 0, 0, 0]) && !sniff(b"plain text file"));
    }

    #[test]
    fn exr_channels_compression_and_windows() {
        let f = parse(include_bytes!("testdata/img_float_zip.exr")).unwrap();
        assert!(val(&f, "Data window").contains("64 × 48 px") && val(&f, "Compression").contains("ZIP") && val(&f, "Channels").contains('3'));
        assert!(val(&f, "Channel list").contains("R (FLOAT)") && val(&f, "Layout").contains("scanlines") && val(&f, "Header attributes").contains("displayWindow"));
        let h = parse(include_bytes!("testdata/img_half_rle.exr")).unwrap();
        assert!(val(&h, "Data window").contains("32 × 16 px") && val(&h, "Compression").contains("RLE") && val(&h, "Channel list").contains("A (HALF)"));
        assert!(label(include_bytes!("testdata/img_half_rle.exr")) == "OpenEXR image");
    }

    #[test]
    fn damaged_files_never_panic() {
        for f in [&include_bytes!("testdata/img_vector.emf")[..], &include_bytes!("testdata/img_vector.wmf")[..], &include_bytes!("testdata/img_float_zip.exr")[..], &include_bytes!("testdata/img_half_rle.exr")[..]] {
            for n in 0..f.len().min(400) { let _ = parse(&f[..n]); }
            let mut b = f.to_vec();
            for i in (8..b.len().min(600)).step_by(5) { b[i] = 0xff; }
            let _ = parse(&b);
        }
    }
}
