//! DICOM medical images: modality, scanner, image geometry and transfer syntax. Patient identity is reported only as "present", never by value.
use crate::model::*;
use std::collections::HashMap;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 140 && &d[128..132] == b"DICM" }

pub fn label(_: &[u8]) -> &'static str { "DICOM image" }

struct El { g: u16, e: u16, len: u32, vs: usize }

fn header(d: &[u8], p: usize, explicit: bool) -> Option<El> {
    let (g, e) = (le16(d, p)?, le16(d, p + 2)?);
    if explicit && g != 0xfffe {
        let vr = d.get(p + 4..p + 6)?;
        if matches!(vr, b"OB" | b"OD" | b"OF" | b"OL" | b"OV" | b"OW" | b"SQ" | b"UC" | b"UR" | b"UT" | b"UN") { Some(El { g, e, len: le32(d, p + 8)?, vs: p + 12 }) } else { Some(El { g, e, len: le16(d, p + 6)? as u32, vs: p + 8 }) }
    } else { Some(El { g, e, len: le32(d, p + 4)?, vs: p + 8 }) }
}

fn skip(d: &[u8], p: usize, explicit: bool, depth: u8) -> Option<usize> {
    let h = header(d, p, explicit)?;
    if h.len != u32::MAX { return h.vs.checked_add(h.len as usize) }
    if depth > 8 { return None }
    let mut q = h.vs;
    for _ in 0..1_000_000 {
        let it = header(d, q, explicit)?;
        match (it.g, it.e) {
            (0xfffe, 0xe0dd) => return Some(q + 8),
            (0xfffe, 0xe000) if it.len != u32::MAX => q = it.vs.checked_add(it.len as usize)?,
            (0xfffe, 0xe000) => {
                q = it.vs;
                loop { let inner = header(d, q, explicit)?; if (inner.g, inner.e) == (0xfffe, 0xe00d) { q += 8; break } q = skip(d, q, explicit, depth + 1)?; }
            }
            _ => return None,
        }
    }
    None
}

fn text(d: &[u8], h: &El) -> String {
    let b = d.get(h.vs..h.vs.saturating_add(h.len as usize).min(d.len())).unwrap_or(&[]);
    String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c == ' ').chars().filter(|c| !c.is_control()).take(100).collect()
}

fn syntax(u: &str) -> String {
    let n = match u {
        "1.2.840.10008.1.2" => "Implicit VR Little Endian", "1.2.840.10008.1.2.1" => "Explicit VR Little Endian", "1.2.840.10008.1.2.1.99" => "Deflated Explicit VR Little Endian", "1.2.840.10008.1.2.2" => "Explicit VR Big Endian (retired)",
        "1.2.840.10008.1.2.4.50" => "JPEG Baseline", "1.2.840.10008.1.2.4.51" => "JPEG Extended", "1.2.840.10008.1.2.4.57" => "JPEG Lossless", "1.2.840.10008.1.2.4.70" => "JPEG Lossless SV1",
        "1.2.840.10008.1.2.4.80" => "JPEG-LS Lossless", "1.2.840.10008.1.2.4.81" => "JPEG-LS Near-lossless", "1.2.840.10008.1.2.4.90" => "JPEG 2000 Lossless", "1.2.840.10008.1.2.4.91" => "JPEG 2000", "1.2.840.10008.1.2.5" => "RLE Lossless",
        _ => return u.to_string(),
    };
    n.to_string()
}

fn sop(u: &str) -> String {
    let n = match u.strip_prefix("1.2.840.10008.5.1.4.1.1.") {
        Some("1") => "Computed Radiography", Some("1.1") => "Digital X-Ray", Some("2") => "CT", Some("2.1") => "Enhanced CT", Some("4") => "MR", Some("4.1") => "Enhanced MR", Some("6.1") => "Ultrasound", Some("7") => "Secondary Capture",
        Some("12.1") => "X-Ray Angiographic", Some("20") => "Nuclear Medicine", Some("128") => "PET", Some("88.11") => "Basic Text SR", Some("481.1") => "RT Image", Some("481.2") => "RT Dose", Some("481.3") => "RT Structure Set", _ => return u.to_string(),
    };
    format!("{n} Storage")
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a DICOM file".into()) }
    let mut meta: HashMap<(u16, u16), String> = HashMap::new();
    let (mut p, mut explicit) = (132usize, true);
    while let Some(h) = header(d, p, true) {
        if h.g != 2 { break }
        meta.insert((h.g, h.e), text(d, &h));
        p = h.vs.saturating_add(h.len as usize);
    }
    let ts = meta.get(&(2, 0x10)).cloned().unwrap_or_default();
    let mut s = Section::new("DICOM");
    if !ts.is_empty() { s.kv("Transfer syntax", syntax(&ts)); }
    let mut note = None;
    if ts == "1.2.840.10008.1.2" { explicit = false }
    if ts == "1.2.840.10008.1.2.2" { note = Some("big-endian dataset: only the file meta header is described") }
    if ts == "1.2.840.10008.1.2.1.99" { note = Some("deflated dataset: only the file meta header is described") }
    let (mut ds, mut pixel, mut n, mut present): (HashMap<(u16, u16), String>, Option<String>, u32, Vec<&str>) = Default::default();
    while note.is_none() && n < 20_000 {
        let Some(h) = header(d, p, explicit) else { break };
        n += 1;
        if (h.g, h.e) == (0x7fe0, 0x10) { pixel = Some(if h.len == u32::MAX { "encapsulated (compressed)".to_string() } else { human_size(h.len as u64) }); break }
        let tag = (h.g, h.e);
        let ident = [((0x10, 0x10), "patient name"), ((0x10, 0x20), "patient ID"), ((0x10, 0x30), "birth date"), ((0x10, 0x40), "patient sex"), ((0x10, 0x1000), "other patient IDs"), ((0x8, 0x80), "institution name"), ((0x8, 0x90), "referring physician"), ((0x8, 0x50), "accession number"), ((0x8, 0x1050), "performing physician"), ((0x8, 0x1070), "operator name")];
        if let Some((_, name)) = ident.iter().find(|(t, _)| *t == tag) { if h.len > 0 && h.len != u32::MAX { present.push(*name); } }
        else if matches!(tag, (0x8, 0x16) | (0x8, 0x20) | (0x8, 0x60) | (0x8, 0x70) | (0x8, 0x8) | (0x8, 0x103e) | (0x8, 0x1030) | (0x8, 0x1090) | (0x18, 0x15) | (0x18, 0x50) | (0x18, 0x1020) | (0x20, 0x13) | (0x28, 0x4) | (0x28, 0x8) | (0x28, 0x30) | (0x12, 0x62) | (0x28, 0x301)) { ds.insert(tag, text(d, &h)); }
        else if matches!(tag, (0x28, 0x2) | (0x28, 0x10) | (0x28, 0x11) | (0x28, 0x100) | (0x28, 0x101)) { if let Some(v) = le16(d, h.vs) { ds.insert(tag, v.to_string()); } }
        let Some(q) = skip(d, p, explicit, 0) else { break };
        p = q;
    }
    if let Some(v) = note { s.kv("Note", v); }
    let g = |a, b| ds.get(&(a, b)).filter(|v| !v.is_empty()).cloned();
    if let Some(v) = meta.get(&(8, 0x16)).or(g(8, 0x16).as_ref()).or(meta.get(&(2, 2))) { s.kv("Object type", sop(v)); }
    for (k, a, b) in [("Modality", 8, 0x60), ("Image type", 8, 8), ("Study date", 8, 0x20), ("Manufacturer", 8, 0x70), ("Model", 8, 0x1090), ("Software", 0x18, 0x1020), ("Study description", 8, 0x1030), ("Series description", 8, 0x103e), ("Body part", 0x18, 0x15), ("Slice thickness (mm)", 0x18, 0x50), ("Instance number", 0x20, 0x13)] { if let Some(v) = g(a, b) { s.kv(k, v.replace('\\', " / ")); } }
    if let (Some(r), Some(c)) = (g(0x28, 0x10), g(0x28, 0x11)) { s.kv("Image size", format!("{c} x {r} px")); }
    if let Some(v) = g(0x28, 8) { s.kv("Frames", v); }
    if let Some(v) = g(0x28, 0x30) { s.kv("Pixel spacing (mm)", v.replace('\\', " x ")); }
    if let (Some(a), Some(b)) = (g(0x28, 0x100), g(0x28, 0x101)) { s.kv("Bits allocated / stored", format!("{a} / {b}")); }
    if let Some(v) = g(0x28, 4) { s.kv("Photometric interpretation", v); }
    if let Some(v) = g(0x28, 2) { s.kv("Samples per pixel", v); }
    if let Some(v) = pixel { s.kv("Pixel data", v); }
    if let Some(v) = g(0x12, 0x62) { s.kv("Patient identity removed", v); }
    if let Some(v) = g(0x28, 0x301) { s.kv("Burned-in annotation", v); }
    if let Some(v) = meta.get(&(2, 0x13)).filter(|v| !v.is_empty()) { s.kv("Writer", v); }
    s.list("Identifying fields present (values hidden)", present.into_iter().map(String::from).collect());
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const E: &[u8] = include_bytes!("testdata/med_ct_explicit.dcm");
    const I: &[u8] = include_bytes!("testdata/med_ct_implicit.dcm");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(", "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn explicit_and_implicit_match_pydicom() {
        for (f, ts) in [(E, "Explicit VR Little Endian"), (I, "Implicit VR Little Endian")] {
            assert!(sniff(f) && label(f) == "DICOM image");
            assert_eq!((kv(f, "Transfer syntax").as_str(), kv(f, "Object type").as_str(), kv(f, "Modality").as_str()), (ts, "CT Storage", "CT"));
            assert_eq!((kv(f, "Image size").as_str(), kv(f, "Bits allocated / stored").as_str(), kv(f, "Pixel data").as_str()), ("24 x 16 px", "16 / 12", "768 B"));
            assert_eq!((kv(f, "Manufacturer").as_str(), kv(f, "Image type").as_str(), kv(f, "Pixel spacing (mm)").as_str(), kv(f, "Instance number").as_str()), ("Test Scanner Co", "ORIGINAL / PRIMARY / AXIAL", "0.7 x 0.7", "3"));
            assert_eq!(kv(f, "Identifying fields present (values hidden)"), "institution name, referring physician, patient name, patient ID, birth date, patient sex");
            assert_eq!(kv(f, "Writer"), "UNITTEST_1");
        }
        assert_eq!(kv(I, "Patient identity removed"), "YES");
    }

    #[test]
    fn identity_values_never_appear_and_damage_is_safe() {
        for f in [E, I] {
            let s = parse(f).unwrap();
            let all = format!("{:?}", s[0].rows);
            assert!(!all.contains("Doe") && !all.contains("PID-0001") && !all.contains("1980") && !all.contains("Test Hospital") && !all.contains("Smith"));
            for c in (0..f.len()).step_by(7) { let _ = parse(&f[..c]); }
            let mut m = f.to_vec(); for i in (132..700).step_by(5) { m[i] = 0xff; } let _ = parse(&m);
        }
    }
}
