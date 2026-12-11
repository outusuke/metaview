//! Less common image formats: DDS textures, Apple ICNS icons, Netpbm (PBM/PGM/PPM/PAM) and PCX.
use crate::model::*;

#[derive(PartialEq, Clone, Copy)]
enum F { Dds, Icns, Pnm, Pcx }

fn pnm_header(d: &[u8]) -> Option<(u8, Vec<u64>, Option<String>, usize)> {
    if d.len() < 8 || d[0] != b'P' || !(b'1'..=b'7').contains(&d[1]) || !d[2].is_ascii_whitespace() { return None }
    let kind = d[1] - b'0';
    let mut p = 2;
    let (mut nums, mut comment) = (Vec::new(), None);
    let want = match kind { 1 | 4 => 2, 7 => 0, _ => 3 };
    if kind == 7 {
        let text = std::str::from_utf8(&d[..d.len().min(512)]).ok()?;
        let end = text.find("ENDHDR")?;
        for l in text[..end].lines().skip(1) {
            let mut w = l.split_whitespace();
            match (w.next(), w.next().and_then(|v| v.parse::<u64>().ok())) { (Some("WIDTH" | "HEIGHT" | "DEPTH" | "MAXVAL"), Some(v)) => nums.push(v), _ => {} }
        }
        return (nums.len() == 4).then_some((7, nums, None, end + 7));
    }
    while nums.len() < want && p < d.len().min(512) {
        match d[p] {
            b'#' => { let e = d[p..].iter().position(|&c| c == b'\n').map_or(d.len(), |i| p + i); if comment.is_none() { comment = Some(String::from_utf8_lossy(&d[p + 1..e]).trim().chars().filter(|c| !c.is_control()).take(100).collect()); } p = e; }
            c if c.is_ascii_whitespace() => p += 1,
            c if c.is_ascii_digit() => { let s = p; while p < d.len() && d[p].is_ascii_digit() { p += 1 } nums.push(std::str::from_utf8(&d[s..p]).ok()?.parse().ok()?); let _ = c; }
            _ => return None,
        }
    }
    (nums.len() == want && nums[0] > 0 && nums[1] > 0).then_some((kind, nums, comment, p))
}

fn pcx_ok(d: &[u8]) -> bool {
    d.len() >= 128 && d[0] == 0x0a && matches!(d[1], 0 | 2 | 3 | 4 | 5) && d[2] == 1 && matches!(d[3], 1 | 2 | 4 | 8)
        && le16(d, 8) >= le16(d, 4) && le16(d, 10) >= le16(d, 6) && matches!(d[65], 1..=4)
}

fn which(d: &[u8]) -> Option<F> {
    if d.len() >= 128 && d.starts_with(b"DDS ") && le32(d, 4) == Some(124) { Some(F::Dds) }
    else if d.len() >= 16 && d.starts_with(b"icns") && be32(d, 4).is_some_and(|n| n as usize <= d.len() + 16) { Some(F::Icns) }
    else if pnm_header(d).is_some() { Some(F::Pnm) }
    else if pcx_ok(d) { Some(F::Pcx) }
    else { None }
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) { Some(F::Dds) => "DDS texture", Some(F::Icns) => "Apple icon (ICNS)", Some(F::Pnm) => "Netpbm image", Some(F::Pcx) => "PCX image", None => "Image" }
}

fn dxgi(f: u32) -> String {
    let n = match f { 2 => "R32G32B32A32_FLOAT", 10 => "R16G16B16A16_FLOAT", 28 => "R8G8B8A8_UNORM", 29 => "R8G8B8A8_UNORM_SRGB", 71 => "BC1_UNORM", 72 => "BC1_UNORM_SRGB", 74 => "BC2_UNORM", 77 => "BC3_UNORM", 78 => "BC3_UNORM_SRGB", 80 => "BC4_UNORM", 83 => "BC5_UNORM", 87 => "B8G8R8A8_UNORM", 95 => "BC6H_UF16", 98 => "BC7_UNORM", 99 => "BC7_UNORM_SRGB", _ => return format!("DXGI {f}") };
    n.into()
}

fn dds(d: &[u8], s: &mut Section) {
    let g = |o| le32(d, o).unwrap_or(0);
    s.kv("Size", format!("{} x {}", g(16), g(12)));
    if g(8) & 0x800000 != 0 && g(24) > 1 { s.kv("Depth (volume)", g(24)); }
    s.kv("Mip levels", if g(8) & 0x20000 != 0 { g(28).max(1) } else { 1 });
    let (pf, cc) = (g(80), d.get(84..88).unwrap_or(&[]));
    let fmt = if pf & 4 != 0 {
        let t = String::from_utf8_lossy(cc).into_owned();
        if cc == b"DX10" { dxgi(g(128)) } else { t }
    } else if pf & 0x40 != 0 { format!("uncompressed RGB{}, {} bit", if pf & 1 != 0 { "A" } else { "" }, g(88)) }
    else if pf & 0x20000 != 0 { format!("luminance, {} bit", g(88)) } else { format!("pixel format flags 0x{pf:X}") };
    s.kv("Format", fmt);
    let caps2 = g(112);
    if caps2 & 0x200 != 0 { s.kv("Cube map", "yes"); }
    if caps2 & 0x200000 != 0 { s.kv("Volume texture", "yes"); }
    if cc == b"DX10" { s.kv("Array size", g(140)); }
}

fn icns(d: &[u8], s: &mut Section) {
    let (mut p, mut v) = (8usize, Vec::new());
    s.kv("Declared length", human_size(be32(d, 4).unwrap_or(0) as u64));
    while p + 8 <= d.len() && v.len() < 100 {
        let (t, n) = (&d[p..p + 4], be32(d, p + 4).unwrap_or(0) as usize);
        if n < 8 { break }
        let body = d.get(p + 8..p.saturating_add(n).min(d.len())).unwrap_or(&[]);
        let name = String::from_utf8_lossy(t).into_owned();
        let px = match t { b"is32" | b"s8mk" | b"icp4" | b"ic04" => "16", b"il32" | b"l8mk" | b"icp5" | b"ic05" | b"ICON" => "32", b"ih32" | b"h8mk" | b"icp6" => "48", b"it32" | b"t8mk" | b"ic07" => "128", b"ic08" => "256", b"ic09" => "512", b"ic10" => "1024 (512@2x)", b"ic11" => "32 (16@2x)", b"ic12" => "64 (32@2x)", b"ic13" => "256 (128@2x)", b"ic14" => "512 (256@2x)", b"TOC " | b"icnV" => "", _ => "?" };
        let enc = if body.starts_with(b"\x89PNG") { "PNG" } else if body.starts_with(&[0, 0, 0, 0x0c, b'j', b'P']) { "JPEG 2000" } else if px.is_empty() { "" } else { "raw" };
        if !px.is_empty() { v.push(format!("{name}: {px} px, {enc}, {}", human_size(n as u64))); }
        p += n;
    }
    s.list("Icons", v);
}

fn pnm(d: &[u8], s: &mut Section) {
    let Some((k, n, comment, _)) = pnm_header(d) else { return };
    let (name, ascii) = match k { 1 => ("PBM bitmap", true), 2 => ("PGM grayscale", true), 3 => ("PPM colour", true), 4 => ("PBM bitmap", false), 5 => ("PGM grayscale", false), 6 => ("PPM colour", false), _ => ("PAM", false) };
    s.kv("Format", format!("P{k}, {name}, {}", if ascii { "ASCII samples" } else { "binary samples" }));
    if k == 7 { s.kv("Size", format!("{} x {}", n[0], n[1])).kv("Channels", n[2]).kv("Maximum value", n[3]); } else {
        s.kv("Size", format!("{} x {}", n[0], n[1]));
        if let Some(m) = n.get(2) { s.kv("Maximum value", m).kv("Bits per sample", if *m > 255 { 16 } else { 8 }); }
    }
    if let Some(c) = comment.filter(|c| !c.is_empty()) { s.kv("Comment", c); }
}

fn pcx(d: &[u8], s: &mut Section) {
    s.kv("Version", match d[1] { 0 => "2.5", 2 => "2.8 with palette", 3 => "2.8 without palette", 4 => "Paintbrush for Windows", _ => "3.0" });
    let g = |o| le16(d, o).unwrap_or(0) as u32;
    let (w, h) = (g(8).saturating_sub(g(4)) + 1, g(10).saturating_sub(g(6)) + 1);
    s.kv("Size", format!("{w} x {h}")).kv("Bits per pixel", d[3] as u32 * d[65] as u32);
    s.kv("Planes", d[65]).kv("Resolution", format!("{} x {} dpi", g(12), g(14)));
    if d[3] == 8 && d[65] == 1 { s.kv("256-colour palette", yn(d.len() >= 769 && d[d.len() - 769] == 0x0c)); }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = which(d).ok_or("not a recognised image")?;
    let mut s = Section::new(match f { F::Dds => "DDS texture", F::Icns => "ICNS icon", F::Pnm => "Netpbm image", F::Pcx => "PCX image" });
    match f { F::Dds => dds(d, &mut s), F::Icns => icns(d, &mut s), F::Pnm => pnm(d, &mut s), F::Pcx => pcx(d, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const DDS: &[u8] = include_bytes!("testdata/img_misc.dds");
    const ICNS: &[u8] = include_bytes!("testdata/img_misc.icns");
    const PPM: &[u8] = include_bytes!("testdata/img_misc.ppm");
    const PCX: &[u8] = include_bytes!("testdata/img_misc.pcx");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn dds_matches_pillow() {
        assert!(sniff(DDS));
        assert_eq!((kv(DDS, "Size").as_str(), kv(DDS, "Format").as_str(), kv(DDS, "Mip levels").as_str()), ("32 x 16", "DXT5", "1"));
    }

    #[test]
    fn icns_lists_png_icons() {
        assert!(sniff(ICNS));
        let l = kv(ICNS, "Icons");
        assert!(l.starts_with("ic07: 128 px, PNG, 403 B"), "{l}");
        assert!(l.contains("ic14: 512 (256@2x) px, PNG"), "{l}");
    }

    #[test]
    fn netpbm_and_pcx_match_pillow() {
        assert_eq!((kv(PPM, "Size").as_str(), kv(PPM, "Comment").as_str()), ("16 x 8", "made for tests"));
        assert!(kv(PPM, "Format").starts_with("P6, PPM colour, binary"));
        assert_eq!((kv(PCX, "Size").as_str(), kv(PCX, "Bits per pixel").as_str(), kv(PCX, "Resolution").as_str()), ("32 x 16", "24", "100 x 100 dpi"));
        assert!(!sniff(b"P6 is a text") && !sniff(b"plain text file") && !sniff(&[0x0a; 200]));
        let pam = b"P7\nWIDTH 4\nHEIGHT 2\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n";
        assert_eq!(kv(pam, "Channels"), "4");
    }

    #[test]
    fn damage_is_safe() {
        for f in [DDS, ICNS, PPM, PCX] { for c in 0..f.len().min(400) { let _ = sniff(&f[..c]); let _ = parse(&f[..c]); } }
        let mut m = ICNS.to_vec(); m[4..8].copy_from_slice(&[0xff; 4]); m[12..16].copy_from_slice(&[0xff; 4]); let _ = parse(&m);
    }
}
