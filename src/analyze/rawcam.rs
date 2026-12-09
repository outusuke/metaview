//! Camera RAW files: DNG, Canon CR2, Olympus ORF, Panasonic RW2 and Fujifilm RAF, plus Sony/Nikon TIFF-based RAW identified by their Make tag.
use crate::model::*;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Raw { Dng, Cr2, Orf, Rw2, Raf, TiffRaw }

struct Tiff<'a> { d: &'a [u8], le: bool }

#[derive(Default, Debug)]
struct Ifd { subfile: Option<u32>, width: Option<u32>, height: Option<u32>, bits: Option<u32>, compression: Option<u32>, photometric: Option<u32>, make: Option<String>, model: Option<String>, dng: Option<[u8; 4]>, unique: Option<String>, subs: Vec<u32> }

impl<'a> Tiff<'a> {
    fn new(d: &'a [u8]) -> Option<Self> {
        let le = match d.get(..2)? { b"II" => true, b"MM" => false, _ => return None };
        let t = Tiff { d, le };
        (t.u16(2)? == 42).then_some(t)
    }
    fn u16(&self, o: usize) -> Option<u16> { let b: [u8; 2] = self.d.get(o..o.checked_add(2)?)?.try_into().ok()?; Some(if self.le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }) }
    fn u32(&self, o: usize) -> Option<u32> { let b: [u8; 4] = self.d.get(o..o.checked_add(4)?)?.try_into().ok()?; Some(if self.le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }) }
    fn ifd(&self, off: usize) -> Option<(Ifd, usize)> {
        let n = self.u16(off)? as usize;
        let mut ifd = Ifd::default();
        for i in 0..n.min(500) {
            let e = off + 2 + 12 * i;
            let (tag, ty, count) = (self.u16(e)?, self.u16(e + 2)?, self.u32(e + 4)? as usize);
            let size = match ty { 1 | 2 | 7 => 1, 3 => 2, 4 => 4, _ => 0 } * count;
            let at = if size <= 4 { e + 8 } else { self.u32(e + 8)? as usize };
            let num = |_: ()| match ty { 3 => self.u16(e + 8).map(u32::from), 4 => self.u32(e + 8), _ => None };
            let text = || self.d.get(at..at.checked_add(size)?).map(|b| String::from_utf8_lossy(b).trim_end_matches('\0').chars().filter(|c| !c.is_control()).take(100).collect::<String>());
            match tag {
                254 => ifd.subfile = num(()), 256 => ifd.width = num(()), 257 => ifd.height = num(()), 258 => ifd.bits = num(()), 259 => ifd.compression = num(()), 262 => ifd.photometric = num(()),
                271 => ifd.make = text(), 272 => ifd.model = text(), 50708 => ifd.unique = text(),
                50706 => ifd.dng = self.d.get(at..at + 4).and_then(|b| b.try_into().ok()),
                330 => for k in 0..count.min(16) { if let Some(v) = if count == 1 { self.u32(e + 8) } else { self.u32(at + 4 * k) } { ifd.subs.push(v) } },
                _ => {}
            }
        }
        Some((ifd, self.u32(off + 2 + 12 * n)? as usize))
    }
}

fn which(d: &[u8]) -> Option<Raw> {
    if d.starts_with(b"FUJIFILMCCD-RAW") { return Some(Raw::Raf) }
    if d.starts_with(b"IIRO") || d.starts_with(b"IIRS") || d.starts_with(b"MMOR") { return Some(Raw::Orf) }
    if d.starts_with(b"IIU\0") { return Some(Raw::Rw2) }
    if d.len() > 16 && Tiff::new(d).is_some() && d.get(8..10) == Some(b"CR") { return Some(Raw::Cr2) }
    let t = Tiff::new(d)?;
    let (ifd, _) = t.ifd(t.u32(4)? as usize)?;
    if ifd.dng.is_some() { return Some(Raw::Dng) }
    let make = ifd.make.unwrap_or_default().to_ascii_uppercase();
    ((make.starts_with("NIKON") || make.starts_with("SONY")) && !ifd.subs.is_empty()).then_some(Raw::TiffRaw)
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) { Some(Raw::Dng) => "Adobe DNG raw image", Some(Raw::Cr2) => "Canon CR2 raw image", Some(Raw::Orf) => "Olympus ORF raw image", Some(Raw::Rw2) => "Panasonic RW2 raw image", Some(Raw::Raf) => "Fujifilm RAF raw image", _ => "Camera raw image (TIFF-based)" }
}

fn photometric(p: u32) -> String { match p { 2 => "RGB (preview)".into(), 32803 => "colour filter array (raw sensor data)".into(), 34892 => "linear raw".into(), n => format!("code {n}") } }

fn compression(c: u32) -> String { match c { 1 => "none".into(), 6 | 7 => "JPEG (lossless JPEG for raw data)".into(), 34713 => "Nikon NEF".into(), 34892 => "lossy JPEG (DNG)".into(), 8 => "Deflate".into(), n => format!("code {n}") } }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let kind = which(d).ok_or("not a camera raw file")?;
    let mut s = Section::new("Camera RAW");
    s.kv("Format", label(d));
    if kind == Raw::Raf {
        let model: String = d.get(28..60).unwrap_or(&[]).iter().take_while(|&&b| b != 0).map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '?' }).collect();
        s.kv("Camera", format!("Fujifilm {}", model.trim())).kv("Header version", String::from_utf8_lossy(d.get(16..20).unwrap_or(&[])).into_owned());
        s.kv("Note", "RAF stores its metadata in an embedded JPEG and a proprietary directory, which are not read here");
        return Ok(vec![s]);
    }
    let Some(t) = Tiff::new(d) else { s.kv("Note", "uses a TIFF-like header that is not fully standard; only the format is identified"); return Ok(vec![s]) };
    let first = t.u32(4).unwrap_or(0) as usize;
    let Some((ifd0, _)) = t.ifd(first) else { s.kv("Note", "the first directory is unreadable"); return Ok(vec![s]) };
    if let (Some(mk), Some(md)) = (&ifd0.make, &ifd0.model) { s.kv("Camera", if md.to_ascii_lowercase().starts_with(&mk.to_ascii_lowercase()) { md.clone() } else { format!("{mk} {md}") }); }
    if let Some(u) = &ifd0.unique { s.kv("Unique camera model", u.clone()); }
    if let Some(v) = ifd0.dng { s.kv("DNG version", format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3])); }
    let mut images = vec![(first, ifd0)];
    let subs: Vec<u32> = images[0].1.subs.clone();
    for off in subs.into_iter().take(16) { if let Some((i, _)) = t.ifd(off as usize) { images.push((off as usize, i)); } }
    let mut next = t.ifd(first).map(|(_, n)| n).unwrap_or(0);
    let mut guard = 0;
    while next != 0 && guard < 8 { guard += 1; match t.ifd(next) { Some((i, n)) => { images.push((next, i)); next = n } None => break } }
    let full = images.iter().filter(|(_, i)| i.subfile == Some(0) || i.photometric == Some(32803) || i.photometric == Some(34892)).max_by_key(|(_, i)| i.width.unwrap_or(0) as u64 * i.height.unwrap_or(0) as u64);
    if let Some((_, i)) = full.filter(|(_, i)| i.width.is_some()) {
        s.kv("Sensor image", format!("{} × {} px ({:.1} MP)", i.width.unwrap_or(0), i.height.unwrap_or(0), i.width.unwrap_or(0) as f64 * i.height.unwrap_or(0) as f64 / 1e6));
        if let Some(b) = i.bits { s.kv("Bit depth", b); }
        if let Some(p) = i.photometric { s.kv("Data layout", photometric(p)); }
        if let Some(c) = i.compression { s.kv("Compression", compression(c)); }
    }
    s.list("Images in file", images.iter().take(20).map(|(_, i)| format!("{} × {}{}", i.width.unwrap_or(0), i.height.unwrap_or(0), match (i.subfile, i.photometric) { (Some(1), _) => " (reduced-size preview)", (_, Some(32803 | 34892)) => " (raw)", _ => "" })).collect());
    let mut out = vec![s];
    out.extend(super::images::exif_sections(d));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DNG: &[u8] = include_bytes!("testdata/raw_test.dng");
    const CR2: &[u8] = include_bytes!("testdata/raw_test.cr2");
    const RAF: &[u8] = include_bytes!("testdata/raw_test.raf");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn dng_subifd_holds_the_sensor_image() {
        assert!(sniff(DNG) && label(DNG) == "Adobe DNG raw image");
        let s = parse(DNG).unwrap();
        assert_eq!(kv(&s, "Camera"), "TestCam TC-1 Mark II");
        assert_eq!(kv(&s, "Unique camera model"), "TestCam TC-1 Mark II");
        assert_eq!(kv(&s, "DNG version"), "1.4.0.0");
        assert_eq!(kv(&s, "Sensor image"), "6000 × 4000 px (24.0 MP)");
        assert_eq!((kv(&s, "Bit depth").as_str(), kv(&s, "Data layout").as_str()), ("14", "colour filter array (raw sensor data)"));
        assert_eq!(kv(&s, "Images in file"), "160 × 120 (reduced-size preview) | 6000 × 4000 (raw)");
    }

    #[test]
    fn cr2_and_raf_are_identified() {
        assert!(sniff(CR2) && label(CR2) == "Canon CR2 raw image");
        assert_eq!(kv(&parse(CR2).unwrap(), "Camera"), "Canon EOS TEST");
        assert!(sniff(RAF) && label(RAF) == "Fujifilm RAF raw image");
        assert_eq!(kv(&parse(RAF).unwrap(), "Camera"), "Fujifilm X-T5");
    }

    #[test]
    fn plain_tiff_is_not_raw_and_damage_is_safe() {
        let mut plain = DNG.to_vec();
        plain[8 + 2 + 12 * 8..8 + 2 + 12 * 8 + 2].copy_from_slice(&[0xff, 0xff]);
        assert!(!sniff(b"II*\0\x08\0\0\0\0\0\0\0\0\0\0\0") && !sniff(b"hello") && !sniff(&plain[..6]));
        for f in [DNG, CR2, RAF] { for cut in 0..f.len() { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } let mut b = f.to_vec(); for i in (8..b.len()).step_by(3) { b[i] ^= 0x7f; } let _ = sniff(&b); let _ = parse(&b); }
    }
}
