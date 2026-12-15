//! Blender scenes, GIMP XCF images and Windows WIM images, read from their headers. Layer names, scene contents and file paths are never shown.
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool { blend(d).is_some() || xcf(d).is_some() || wim(d) }

pub fn label(d: &[u8]) -> &'static str {
    if d.starts_with(b"BLENDER") { "Blender scene" } else if d.starts_with(b"gimp xcf ") { "GIMP image (XCF)" } else { "Windows imaging format (WIM)" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if let Some(s) = blend(d) { return Ok(vec![s]) }
    if let Some(s) = xcf(d) { return Ok(vec![s]) }
    if wim(d) { return wim_sections(d) }
    Err("not a recognised file".into())
}

fn digits(b: &[u8]) -> Option<u32> { std::str::from_utf8(b).ok().filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).and_then(|s| s.parse().ok()) }

fn blend(d: &[u8]) -> Option<Section> {
    if !d.starts_with(b"BLENDER") { return None }
    let (ptr, endian, version) = if let (Some(b'_' | b'-'), Some(b'v' | b'V'), Some(v)) = (d.get(7).copied(), d.get(8).copied(), d.get(9..12).and_then(digits)) {
        (d[7], d[8], format!("{}.{:02}", v / 100, v % 100))
    } else if let (Some(17), Some(b'-'), Some(b'v' | b'V'), Some(v)) = (d.get(7..9).and_then(digits), d.get(9).copied(), d.get(12).copied(), d.get(13..17).and_then(digits)) {
        (b'-', d[12], format!("{}.{}", v / 100, v % 100))
    } else { return None };
    let mut s = Section::new("Blender scene");
    s.kv("Saved with Blender", version);
    s.kv("Pointer size", if ptr == b'-' { "64-bit" } else { "32-bit" });
    s.kv("Byte order", if endian == b'v' { "little-endian" } else { "big-endian" });
    Some(s)
}

fn xcf(d: &[u8]) -> Option<Section> {
    if !d.starts_with(b"gimp xcf ") { return None }
    let v = d.get(9..14)?;
    let version = if v == b"file\0" { 0 } else if v[0] == b'v' && v[4] == 0 { digits(&v[1..4])? } else { return None };
    let (w, h, mode) = (be32(d, 14)?, be32(d, 18)?, be32(d, 22)?);
    if w == 0 || h == 0 || w > 262_144 || h > 262_144 || mode > 2 { return None }
    let mut s = Section::new("GIMP image");
    s.kv("XCF version", version);
    s.kv("Dimensions", format!("{w} × {h}"));
    s.kv("Colour mode", ["RGB", "grayscale", "indexed"][mode as usize]);
    Some(s)
}

fn wim(d: &[u8]) -> bool { d.len() >= 208 && d.starts_with(b"MSWIM\0\0\0") && le32(d, 8) == Some(208) }

fn wim_sections(d: &[u8]) -> Result<Vec<Section>, String> {
    let flags = le32(d, 16).ok_or("truncated")?;
    let mut s = Section::new("Windows imaging format");
    let ver = le32(d, 12).unwrap_or(0);
    s.kv("Version", format!("{}.{}.{}", ver >> 16, (ver >> 8) & 0xff, ver & 0xff));
    let comp = if flags & 0x2 == 0 { "none" } else if flags & 0x40000 != 0 { "LZX" } else if flags & 0x20000 != 0 { "XPRESS" } else if flags & 0x80000 != 0 { "LZMS" } else { "compressed" };
    s.kv("Compression", comp);
    s.kv("Images", le32(d, 44).unwrap_or(0));
    if let (Some(p), Some(t)) = (le16(d, 40), le16(d, 42)) { if t > 1 { s.kv("Part", format!("{p} of {t}")); } }
    if flags & 0x8 != 0 { s.kv("Spanned", "yes"); }
    let mut out = vec![s];
    let (sz, off) = (le64(d, 72).unwrap_or(0), le64(d, 80).unwrap_or(0));
    let (size, rflags) = ((sz & 0x00ff_ffff_ffff_ffff) as usize, (sz >> 56) as u8);
    if size > 0 && size <= 4 << 20 && rflags & 0x4 == 0 {
        if let Some(b) = usize::try_from(off).ok().and_then(|o| d.get(o..o.checked_add(size)?)) { out.extend(wim_images(b)); }
    }
    Ok(out)
}

fn wim_images(b: &[u8]) -> Option<Section> {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let text = String::from_utf16_lossy(u.strip_prefix(&[0xFEFF]).unwrap_or(&u));
    let doc = roxmltree::Document::parse(&text).ok()?;
    let mut rows = vec![];
    for img in doc.root_element().children().filter(|n| n.has_tag_name("IMAGE")).take(100) {
        let get = |p: &[&str]| -> Option<String> {
            let mut n = img;
            for t in p { n = n.children().find(|c| c.has_tag_name(*t))? }
            n.text().map(|t| t.trim().chars().filter(|c| !c.is_control()).take(100).collect())
        };
        let mut parts = vec![];
        if let Some(a) = get(&["WINDOWS", "ARCH"]) { parts.push(match a.as_str() { "0" => "x86".to_string(), "5" => "ARM".into(), "9" => "x64".into(), "12" => "ARM64".into(), _ => a }); }
        if let (Some(a), Some(b), Some(c)) = (get(&["WINDOWS", "VERSION", "MAJOR"]), get(&["WINDOWS", "VERSION", "MINOR"]), get(&["WINDOWS", "VERSION", "BUILD"])) { parts.push(format!("{a}.{b}.{c}")); }
        if let Some(n) = get(&["TOTALBYTES"]).and_then(|t| t.parse::<u64>().ok()) { parts.push(human_size(n)); }
        let name = get(&["NAME"]).or_else(|| get(&["DISPLAYNAME"])).unwrap_or_else(|| "(unnamed)".into());
        let idx = img.attribute("INDEX").unwrap_or("?");
        rows.push(if parts.is_empty() { format!("{idx}: {name}") } else { format!("{idx}: {name} ({})", parts.join(", ")) });
    }
    if rows.is_empty() { return None }
    let mut s = Section::new("Images");
    s.list("Images", rows);
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v<'a>(s: &'a [Section], t: &str, k: &str) -> String {
        let r = s.iter().find(|x| x.title == t).unwrap().rows.iter().find(|(n, _)| n == k || n.starts_with(&format!("{k} ("))).unwrap();
        format!("{:?}", r.1)
    }

    #[test]
    fn blender_headers() {
        let old = b"BLENDER-v293REND\x00\x00\x00\x00".to_vec();
        let s = parse(&old).unwrap();
        assert!(v(&s, "Blender scene", "Saved with Blender").contains("2.93") && v(&s, "Blender scene", "Pointer size").contains("64-bit"));
        let new = b"BLENDER17-01v0501\x00\x00".to_vec();
        assert!(v(&parse(&new).unwrap(), "Blender scene", "Saved with Blender").contains("5.1"));
        assert!(!sniff(b"BLENDER-x293") && !sniff(b"BLENDER"));
    }

    #[test]
    fn gimp_header() {
        let mut d = b"gimp xcf v011\0".to_vec();
        for n in [640u32, 480, 0] { d.extend(n.to_be_bytes()); }
        let s = parse(&d).unwrap();
        assert!(v(&s, "GIMP image", "Dimensions").contains("640 × 480") && v(&s, "GIMP image", "Colour mode").contains("RGB"));
        assert!(v(&s, "GIMP image", "XCF version").contains("11"));
        d[22..26].copy_from_slice(&9u32.to_be_bytes());
        assert!(!sniff(&d));
    }

    fn wim_file(xml: &str, flags: u32) -> Vec<u8> {
        let mut x: Vec<u8> = vec![0xff, 0xfe];
        x.extend(xml.encode_utf16().flat_map(|c| c.to_le_bytes()));
        let mut d = vec![0u8; 208];
        d[..8].copy_from_slice(b"MSWIM\0\0\0");
        d[8..12].copy_from_slice(&208u32.to_le_bytes());
        d[12..16].copy_from_slice(&0x10d00u32.to_le_bytes());
        d[16..20].copy_from_slice(&flags.to_le_bytes());
        d[40..42].copy_from_slice(&1u16.to_le_bytes());
        d[42..44].copy_from_slice(&1u16.to_le_bytes());
        d[44..48].copy_from_slice(&2u32.to_le_bytes());
        d[72..80].copy_from_slice(&(x.len() as u64).to_le_bytes());
        d[80..88].copy_from_slice(&208u64.to_le_bytes());
        d.extend(x);
        d
    }

    #[test]
    fn wim_images_and_compression() {
        let xml = "<WIM><TOTALBYTES>1</TOTALBYTES><IMAGE INDEX=\"1\"><WINDOWS><ARCH>9</ARCH><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>22631</BUILD></VERSION></WINDOWS><NAME>Sample Edition</NAME><TOTALBYTES>2147483648</TOTALBYTES><DESCRIPTION>private note</DESCRIPTION></IMAGE><IMAGE INDEX=\"2\"><NAME>Second</NAME></IMAGE></WIM>";
        let s = parse(&wim_file(xml, 0x2 | 0x40000)).unwrap();
        assert!(v(&s, "Windows imaging format", "Compression").contains("LZX") && v(&s, "Windows imaging format", "Images").contains('2'));
        let i = v(&s, "Images", "Images");
        assert!(i.contains("1: Sample Edition (x64, 10.0.22631, 2.00 GiB)") && i.contains("2: Second"));
        assert!(!format!("{s:?}").contains("private note"));
        assert!(!sniff(&wim_file(xml, 0)[..100]));
    }

    #[test]
    fn damaged_input_never_panics() {
        let mut d = wim_file("<WIM><IMAGE INDEX=\"1\"><NAME>x</NAME></IMAGE></WIM>", 0);
        for n in 0..d.len() { let _ = parse(&d[..n]); }
        d[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = parse(&d);
        for n in 0..30 { let _ = parse(&b"gimp xcf v011\0\0\0\x02\x80\0\0\x01\xe0\0\0\0\0"[..n.min(26)]); }
    }
}
