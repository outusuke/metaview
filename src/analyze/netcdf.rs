//! NetCDF classic (CDF-1/2/5) headers and the HDF5 superblock that carries NetCDF-4 and MAT 7.3 files.
use crate::model::*;

const HDF5_SIG: &[u8] = b"\x89HDF\r\n\x1a\n";
const NC_DIMENSION: u32 = 0x0A;
const NC_VARIABLE: u32 = 0x0B;
const NC_ATTRIBUTE: u32 = 0x0C;

pub fn sniff(d: &[u8]) -> bool { classic_version(d).is_some() || hdf5_at(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { if classic_version(d).is_some() { "NetCDF classic file" } else { "HDF5 file" } }

fn classic_version(d: &[u8]) -> Option<u8> { (d.starts_with(b"CDF") && matches!(d.get(3), Some(1 | 2 | 5)) && d.len() >= 8).then(|| d[3]) }

fn hdf5_at(d: &[u8]) -> Option<usize> { [0usize, 512, 1024, 2048, 4096].into_iter().find(|&o| d.get(o..o + 8) == Some(HDF5_SIG) && d.len() >= o + 24) }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if let Some(v) = classic_version(d) { return classic(d, v) }
    if let Some(o) = hdf5_at(d) { return Ok(hdf5(d, o)) }
    Err("not a NetCDF or HDF5 file".into())
}

fn hdf5(d: &[u8], o: usize) -> Vec<Section> {
    let ver = d[o + 8];
    let (size_off, size_len) = if ver < 2 { (d[o + 13], d[o + 14]) } else { (d[o + 9], d[o + 10]) };
    let mut s = Section::new("HDF5 file");
    s.kv("Superblock version", ver).kv("Offset size", format!("{size_off} bytes")).kv("Length size", format!("{size_len} bytes"));
    if o > 0 { s.kv("User block", human_size(o as u64)); }
    let eof_off = if ver < 2 { o + 24 + 2 * size_off as usize + if ver == 1 { 4 } else { 0 } } else { o + 12 + size_off as usize * 2 };
    let eof = if size_off == 8 { le64(d, eof_off) } else if size_off == 4 { le32(d, eof_off).map(u64::from) } else { None };
    if let Some(e) = eof.filter(|&e| e != u64::MAX) {
        s.kv("Declared size", human_size(e));
        if o as u64 + e > d.len() as u64 { s.kv("Note", "file is shorter than its declared size"); }
    }
    s.kv("Contents", "object tree is not read; open it with h5py or h5dump");
    vec![s]
}

struct Cur<'a> { d: &'a [u8], p: usize, wide: bool }

impl Cur<'_> {
    fn u32(&mut self) -> Option<u32> { let v = be32(self.d, self.p)?; self.p += 4; Some(v) }
    fn count(&mut self) -> Option<u64> {
        if self.wide { let v = u64::from_be_bytes(self.d.get(self.p..self.p + 8)?.try_into().ok()?); self.p += 8; Some(v) } else { self.u32().map(u64::from) }
    }
    fn name(&mut self) -> Option<String> {
        let n = usize::try_from(self.count()?).ok()?;
        let b = self.d.get(self.p..self.p.checked_add(n)?)?;
        self.p += n.div_ceil(4) * 4;
        Some(String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(120).collect())
    }
}

fn type_name(t: u32) -> &'static str {
    match t { 1 => "byte", 2 => "char", 3 => "short", 4 => "int", 5 => "float", 6 => "double", 7 => "ubyte", 8 => "ushort", 9 => "uint", 10 => "int64", 11 => "uint64", 12 => "string", _ => "unknown" }
}

fn type_size(t: u32) -> Option<usize> { match t { 1 | 2 | 7 => Some(1), 3 | 8 => Some(2), 4 | 5 | 9 => Some(4), 6 | 10 | 11 => Some(8), _ => None } }

fn show(t: u32, b: &[u8]) -> String {
    if t == 2 { return String::from_utf8_lossy(b).trim_end_matches('\0').chars().filter(|c| !c.is_control()).take(200).collect() }
    let Some(sz) = type_size(t) else { return "(unsupported type)".into() };
    let vals: Vec<String> = b.chunks_exact(sz).take(8).map(|c| match t {
        1 => (c[0] as i8).to_string(), 7 => c[0].to_string(),
        3 => i16::from_be_bytes([c[0], c[1]]).to_string(), 8 => u16::from_be_bytes([c[0], c[1]]).to_string(),
        4 => i32::from_be_bytes(c.try_into().unwrap()).to_string(), 9 => u32::from_be_bytes(c.try_into().unwrap()).to_string(),
        5 => f32::from_be_bytes(c.try_into().unwrap()).to_string(), 6 => f64::from_be_bytes(c.try_into().unwrap()).to_string(),
        10 => i64::from_be_bytes(c.try_into().unwrap()).to_string(), _ => u64::from_be_bytes(c.try_into().unwrap()).to_string(),
    }).collect();
    let more = if b.len() / sz > 8 { ", ..." } else { "" };
    format!("{}{more}", vals.join(", "))
}

fn attrs(c: &mut Cur, owner: &str, out: &mut Vec<String>) -> Option<()> {
    let tag = c.u32()?;
    let n = c.count()?;
    if tag == 0 { return Some(()) }
    if tag != NC_ATTRIBUTE || n > 10_000 { return None }
    for _ in 0..n {
        let name = c.name()?;
        let t = c.u32()?;
        let cnt = usize::try_from(c.count()?).ok()?;
        let bytes = cnt.checked_mul(type_size(t).unwrap_or(0))?;
        let v = c.d.get(c.p..c.p.checked_add(bytes)?)?;
        c.p += bytes.div_ceil(4) * 4;
        if out.len() < 200 { out.push(format!("{owner}{name} ({}) = {}", type_name(t), show(t, v))); }
    }
    Some(())
}

fn classic(d: &[u8], ver: u8) -> Result<Vec<Section>, String> {
    let bad = || "truncated NetCDF header".to_string();
    let mut c = Cur { d, p: 4, wide: ver == 5 };
    let recs = c.count().ok_or_else(bad)?;
    let mut s = Section::new("NetCDF file");
    s.kv("Format", match ver { 1 => "classic (CDF-1)", 2 => "64-bit offset (CDF-2)", _ => "64-bit data (CDF-5)" });
    let mut dims: Vec<(String, u64)> = Vec::new();
    let tag = c.u32().ok_or_else(bad)?;
    let n = c.count().ok_or_else(bad)?;
    if tag == NC_DIMENSION && n <= 10_000 { for _ in 0..n { let name = c.name().ok_or_else(bad)?; let len = c.count().ok_or_else(bad)?; dims.push((name, len)); } } else if tag != 0 { return Err(bad()) }
    s.list("Dimensions", dims.iter().map(|(n, l)| if *l == 0 { format!("{n} = UNLIMITED ({recs} records)") } else { format!("{n} = {l}") }).collect());

    let mut globals = Vec::new();
    attrs(&mut c, "", &mut globals).ok_or_else(bad)?;
    s.list("Global attributes", globals);

    let (mut vars, mut vattrs) = (Vec::new(), Vec::new());
    let tag = c.u32().ok_or_else(bad)?;
    let n = c.count().ok_or_else(bad)?;
    if tag == NC_VARIABLE && n <= 20_000 {
        for _ in 0..n {
            let name = c.name().ok_or_else(bad)?;
            let nd = c.count().ok_or_else(bad)?;
            if nd > 1024 { return Err(bad()) }
            let ids: Vec<u64> = (0..nd).map(|_| c.count()).collect::<Option<_>>().ok_or_else(bad)?;
            attrs(&mut c, &format!("{name}."), &mut vattrs).ok_or_else(bad)?;
            let t = c.u32().ok_or_else(bad)?;
            c.count().ok_or_else(bad)?;
            if ver == 1 { c.u32().ok_or_else(bad)?; } else { c.p += 8; }
            let shape: Vec<&str> = ids.iter().map(|&i| dims.get(i as usize).map_or("?", |(n, _)| n.as_str())).collect();
            if vars.len() < 5000 { vars.push(format!("{name}: {} [{}]", type_name(t), shape.join(", "))); }
        }
    } else if tag != 0 { return Err(bad()) }
    s.kv("Variables", vars.len());
    s.list("Variable list", vars);
    s.list("Variable attributes", vattrs);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: &[u8] = include_bytes!("testdata/sci_test.nc");
    const V2: &[u8] = include_bytes!("testdata/sci_v2.nc");
    const H0: &[u8] = include_bytes!("testdata/sci_h5v0.h5");
    const H3: &[u8] = include_bytes!("testdata/sci_h5v3.h5");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn classic_headers_match_netcdf4_library() {
        for (f, fmt) in [(V1, "classic (CDF-1)"), (V2, "64-bit offset (CDF-2)")] {
            assert!(sniff(f));
            let s = parse(f).unwrap();
            assert_eq!(kv(&s, "Format"), fmt);
            assert_eq!(kv(&s, "Dimensions"), "time = UNLIMITED (2 records) | lat = 3 | lon = 4");
            assert_eq!(kv(&s, "Variable list"), "flag: int [lat] | time: double [time] | temp: float [time, lat, lon]");
            assert_eq!(kv(&s, "Global attributes"), "title (char) = Test dataset | history (char) = created for tests | version_no (int) = 3 | scale (double) = 0.5");
            assert_eq!(kv(&s, "Variable attributes"), "time.units (char) = days since 2026-01-01 | temp.units (char) = K | temp.long_name (char) = air temperature");
        }
        assert_eq!(label(V1), "NetCDF classic file");
    }

    #[test]
    fn hdf5_superblock_versions_and_declared_size() {
        for (f, v) in [(H0, "0"), (H3, "3")] {
            assert!(sniff(f));
            let s = parse(f).unwrap();
            assert_eq!(kv(&s, "Superblock version"), v);
            assert_eq!(kv(&s, "Offset size"), "8 bytes");
            assert_eq!(kv(&s, "Declared size"), human_size(2096));
            assert!(parse(&f[..1000]).unwrap()[0].rows.iter().any(|(k, _)| k == "Note"));
        }
        assert_eq!(label(H0), "HDF5 file");
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [V1, V2, H0, H3] { for cut in 0..f.len().min(700) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
        let mut b = V1.to_vec();
        for i in 8..40 { b[i] = 0xff; }
        let _ = parse(&b);
    }
}
