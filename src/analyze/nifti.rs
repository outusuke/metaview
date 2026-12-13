//! NIfTI-1 and NIfTI-2 neuroimaging volumes (.nii, .nii.gz): dimensions, voxel size, data type and orientation codes.
use crate::model::*;
use flate2::read::GzDecoder;
use std::io::Read;

fn head(d: &[u8]) -> Option<Vec<u8>> {
    if d.starts_with(&[0x1f, 0x8b]) {
        let mut b = vec![0u8; 544];
        let n = GzDecoder::new(d).read(&mut b).ok()?;
        b.truncate(n);
        return check(&b).then_some(b);
    }
    check(d).then(|| d[..d.len().min(544)].to_vec())
}

fn check(b: &[u8]) -> bool {
    let sz = |le: bool| -> Option<u32> { let a: [u8; 4] = b.get(..4)?.try_into().ok()?; Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }) };
    (b.len() >= 348 && (sz(true) == Some(348) || sz(false) == Some(348)) && matches!(&b[344..348], b"n+1\0" | b"ni1\0")) || (b.len() >= 540 && (sz(true) == Some(540) || sz(false) == Some(540)) && b[4..8] == *b"n+2\0")
}

pub fn sniff(d: &[u8]) -> bool { head(d).is_some() }

pub fn label(_: &[u8]) -> &'static str { "NIfTI volume" }

fn dtype(c: u16) -> &'static str {
    match c { 2 => "uint8", 4 => "int16", 8 => "int32", 16 => "float32", 32 => "complex64", 64 => "float64", 128 => "RGB24", 256 => "int8", 512 => "uint16", 768 => "uint32", 1024 => "int64", 1280 => "uint64", 1536 => "float128", 2304 => "RGBA32", _ => "other" }
}

fn unit(c: u8) -> &'static str { match c & 7 { 1 => "m", 2 => "mm", 3 => "µm", _ => "unknown" } }

fn xform(c: u16) -> &'static str { match c { 0 => "none", 1 => "scanner anatomical", 2 => "aligned to another scan", 3 => "Talairach", 4 => "MNI 152", _ => "other" } }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let b = head(d).ok_or("not a NIfTI file")?;
    let v2 = b[4..8] == *b"n+2\0" && b.len() >= 540;
    let le = if v2 { u32::from_le_bytes(b[..4].try_into().unwrap()) == 540 } else { u32::from_le_bytes(b[..4].try_into().unwrap()) == 348 };
    let u16_ = |o: usize| { let a: [u8; 2] = b[o..o + 2].try_into().unwrap(); if le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) } };
    let i64_ = |o: usize| { let a: [u8; 8] = b[o..o + 8].try_into().unwrap(); (if le { i64::from_le_bytes(a) } else { i64::from_be_bytes(a) }) };
    let f32_ = |o: usize| { let a: [u8; 4] = b[o..o + 4].try_into().unwrap(); if le { f32::from_le_bytes(a) } else { f32::from_be_bytes(a) } };
    let f64_ = |o: usize| { let a: [u8; 8] = b[o..o + 8].try_into().unwrap(); if le { f64::from_le_bytes(a) } else { f64::from_be_bytes(a) } };
    let mut s = Section::new("NIfTI");
    s.kv("Version", if v2 { "NIfTI-2" } else { "NIfTI-1" }).kv("Byte order", if le { "little-endian" } else { "big-endian" });
    s.kv("Compressed (gzip)", yn(d.starts_with(&[0x1f, 0x8b])));
    let (nd, dims, pix, dt, bitpix, vox, unitcode, descr, qf, sf) = if v2 {
        let nd = i64_(16).clamp(0, 7) as usize;
        (nd, (0..nd).map(|i| i64_(24 + i * 8)).collect::<Vec<_>>(), (0..=nd).map(|i| f64_(104 + i * 8)).collect::<Vec<_>>(), u16_(12), u16_(14), f64_(168), b[500], &b[240..320], u16_(348), u16_(350))
    } else {
        let nd = u16_(40).min(7) as usize;
        (nd, (0..nd).map(|i| u16_(42 + i * 2) as i64).collect(), (0..=nd).map(|i| f32_(76 + i * 4) as f64).collect(), u16_(70), u16_(72), f32_(108) as f64, b[123], &b[148..228], u16_(252), u16_(254))
    };
    s.kv("Dimensions", dims.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" x "));
    let sp: Vec<String> = pix.iter().skip(1).take(nd).map(|p| format!("{}", (p.abs() * 1000.0).round() / 1000.0)).collect();
    s.kv("Voxel size", format!("{} ({} space, {} time)", sp.join(" x "), unit(unitcode), match unitcode & 0x38 { 8 => "s", 16 => "ms", 24 => "µs", _ => "unknown" }));
    s.kv("Data type", format!("{} ({} bits)", dtype(dt), bitpix)).kv("Data offset", format!("{} bytes", vox as i64));
    s.kv("Orientation (qform / sform)", format!("{} / {}", xform(qf), xform(sf)));
    let t: String = descr.iter().take_while(|&&c| c != 0).map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '?' }).collect();
    if !t.trim().is_empty() { s.kv("Description", t.trim().to_string()); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const N: &[u8] = include_bytes!("testdata/med_vol.nii");
    const GZ: &[u8] = include_bytes!("testdata/med_vol.nii.gz");
    const N2: &[u8] = include_bytes!("testdata/med_vol2.nii");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key).map(|(_, v)| v) { Some(Value::Text(t)) => t.clone(), o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn matches_nibabel() {
        assert!(sniff(N) && sniff(GZ) && sniff(N2) && !sniff(&N[..300]));
        for f in [N, GZ] {
            assert_eq!((kv(f, "Version").as_str(), kv(f, "Dimensions").as_str(), kv(f, "Data type").as_str()), ("NIfTI-1", "8 x 6 x 4", "int16 (16 bits)"));
            assert_eq!((kv(f, "Voxel size").as_str(), kv(f, "Orientation (qform / sform)").as_str(), kv(f, "Description").as_str()), ("2 x 2 x 3 (mm space, s time)", "none / aligned to another scan", "unit test volume"));
        }
        assert_eq!(kv(GZ, "Compressed (gzip)"), "yes");
        assert_eq!((kv(N2, "Version").as_str(), kv(N2, "Dimensions").as_str(), kv(N2, "Data type").as_str()), ("NIfTI-2", "8 x 6 x 4", "float32 (32 bits)"));
    }

    #[test]
    fn damage_is_safe() {
        for f in [N, GZ, N2] { for c in 0..f.len().min(700) { let _ = sniff(&f[..c]); if sniff(&f[..c]) { let _ = parse(&f[..c]); } } }
        let mut m = N.to_vec(); for i in (4..340).step_by(3) { m[i] = 0xff; } if sniff(&m) { let _ = parse(&m); }
    }
}
