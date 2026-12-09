//! MATLAB MAT-files (level 5): header, and the name, class and size of each top-level variable.
use crate::model::*;
use std::io::Read;

const MI_MATRIX: u32 = 14;
const MI_COMPRESSED: u32 = 15;
const MAX_VARS: usize = 2000;
const MAX_INFLATE: u64 = 4 << 20;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 128 && d.starts_with(b"MATLAB ") && d[..116].windows(8).any(|w| w == b"MAT-file") }

pub fn label(d: &[u8]) -> &'static str { if d.get(..20).is_some_and(|h| h.starts_with(b"MATLAB 7.3")) { "MATLAB MAT-file (v7.3, HDF5)" } else { "MATLAB MAT-file" } }

struct Rd { big: bool }

impl Rd {
    fn u32(&self, d: &[u8], o: usize) -> Option<u32> { let v = le32(d, o)?; Some(if self.big { v.swap_bytes() } else { v }) }
    fn element<'a>(&self, d: &'a [u8], o: usize) -> Option<(u32, &'a [u8], usize)> {
        let tag = self.u32(d, o)?;
        let (ty, small) = if self.big { (tag >> 16, tag & 0xffff) } else { (tag & 0xffff, tag >> 16) };
        if small != 0 && small <= 4 {
            let p = d.get(o + 4..o + 4 + small as usize)?;
            return Some((ty, p, 8));
        }
        let n = self.u32(d, o + 4)? as usize;
        let p = d.get(o + 8..o.checked_add(8)?.checked_add(n)?)?;
        Some((ty, p, 8 + n.div_ceil(8) * 8))
    }
}

fn class_name(c: u32) -> &'static str {
    match c { 1 => "cell", 2 => "struct", 3 => "object", 4 => "char", 5 => "sparse", 6 => "double", 7 => "single", 8 => "int8", 9 => "uint8", 10 => "int16", 11 => "uint16", 12 => "int32", 13 => "uint32", 14 => "int64", 15 => "uint64", _ => "unknown" }
}

fn variable(r: &Rd, m: &[u8]) -> Option<String> {
    let (_, flags, a) = r.element(m, 0)?;
    let class = r.u32(flags, 0)? & 0xff;
    let (_, dims, b) = r.element(m, a)?;
    let (_, name, _) = r.element(m, a + b)?;
    let dims: Vec<String> = dims.chunks_exact(4).take(8).map(|c| { let v = u32::from_le_bytes(c.try_into().unwrap()); (if r.big { v.swap_bytes() } else { v } as i32).to_string() }).collect();
    let name: String = String::from_utf8_lossy(name).chars().filter(|c| !c.is_control()).take(100).collect();
    Some(format!("{name}: {} {}", class_name(class), dims.join(" x ")))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a MAT-file".into()) }
    let text: String = String::from_utf8_lossy(&d[..116]).trim_end_matches(['\0', ' ']).chars().filter(|c| !c.is_control()).collect();
    let mut s = Section::new("MAT-file");
    s.kv("Header", text);
    if d.starts_with(b"MATLAB 7.3") { s.kv("Note", "version 7.3 files are HDF5 containers; variables are not listed"); return Ok(vec![s]) }
    let version = le16(d, 124).unwrap_or(0);
    let big = d.get(126..128) == Some(b"MI");
    if d.get(126..128) != Some(b"IM") && !big { return Err("unknown MAT-file byte order".into()) }
    let r = Rd { big };
    s.kv("Version", format!("{:#06x}", if big { version.swap_bytes() } else { version })).kv("Byte order", if big { "big-endian" } else { "little-endian" });
    let (mut vars, mut off, mut skipped) = (Vec::new(), 128usize, false);
    while off + 8 <= d.len() && vars.len() < MAX_VARS {
        let Some((ty, body, used)) = r.element(d, off) else { skipped = true; break };
        off += if ty == MI_COMPRESSED { 8 + body.len() } else { used };
        let inflated;
        let (ty, body) = if ty == MI_COMPRESSED {
            let mut out = Vec::new();
            if flate2::read::ZlibDecoder::new(body).take(MAX_INFLATE).read_to_end(&mut out).is_err() && out.is_empty() { skipped = true; continue }
            inflated = out;
            match r.element(&inflated, 0) { Some((t, b, _)) => (t, b.to_vec()), None => { skipped = true; continue } }
        } else { (ty, body.to_vec()) };
        if ty == MI_MATRIX { match variable(&r, &body) { Some(v) => vars.push(v), None => skipped = true } }
    }
    s.kv("Variables", vars.len());
    s.list("Variable list", vars);
    if skipped { s.kv("Note", "some elements could not be read"); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &[u8] = include_bytes!("testdata/sci_test.mat");
    const ZIP: &[u8] = include_bytes!("testdata/sci_zip.mat");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => { let mut l = l.clone(); l.sort(); l.join(" | ") }
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn variables_match_scipy_for_raw_and_compressed() {
        for f in [RAW, ZIP] {
            assert!(sniff(f));
            let s = parse(f).unwrap();
            assert!(kv(&s, "Header").starts_with("MATLAB 5.0 MAT-file"));
            assert_eq!(kv(&s, "Variables"), "4");
            assert_eq!(kv(&s, "Variable list"), "cfg: struct 1 x 1 | counts: int32 1 x 3 | label: char 1 x 5 | signal: double 2 x 3");
            assert_eq!(kv(&s, "Byte order"), "little-endian");
        }
    }

    #[test]
    fn hdf5_based_files_are_labelled_not_parsed() {
        let mut v73 = vec![0u8; 600];
        v73[..64].copy_from_slice(&[b"MATLAB 7.3 MAT-file, Platform: posix".as_slice(), &[b' '; 64]].concat()[..64]);
        assert!(sniff(&v73) && label(&v73).contains("7.3"));
        assert!(kv(&parse(&v73).unwrap(), "Note").contains("HDF5"));
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [RAW, ZIP] { for cut in (0..f.len()).step_by(7) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
        let mut b = RAW.to_vec();
        for i in 132..140 { b[i] = 0xff; }
        let _ = parse(&b);
    }
}
