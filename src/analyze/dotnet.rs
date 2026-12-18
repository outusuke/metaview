//! .NET assembly metadata read from the CLR header of a PE file.
use crate::model::*;
use goblin::pe::PE;

fn rva_to_off(pe: &PE, rva: u32) -> Option<usize> {
    pe.sections.iter().find(|s| rva >= s.virtual_address && rva < s.virtual_address.saturating_add(s.virtual_size.max(s.size_of_raw_data))).map(|s| (rva - s.virtual_address + s.pointer_to_raw_data) as usize)
}

fn cstr(d: &[u8], p: usize) -> String {
    let t = d.get(p..).unwrap_or(&[]);
    let n = t.iter().position(|&c| c == 0).unwrap_or(t.len()).min(256);
    String::from_utf8_lossy(&t[..n]).chars().filter(|c| !c.is_control()).collect()
}

struct Heaps<'a> { strings: &'a [u8], blob: &'a [u8] }

struct Tables { rows: [u32; 64], str4: bool, guid4: bool, blob4: bool, start: usize }

impl Tables {
    fn idx(&self, t: usize) -> usize { if self.rows[t] >= 1 << 16 { 4 } else { 2 } }
    fn coded(&self, bits: u32, tabs: &[usize]) -> usize {
        if tabs.iter().any(|&t| self.rows[t] >= 1 << (16 - bits)) { 4 } else { 2 }
    }
    fn row_size(&self, t: usize) -> usize {
        let (s, g, b) = (if self.str4 { 4 } else { 2 }, if self.guid4 { 4 } else { 2 }, if self.blob4 { 4 } else { 2 });
        let tdr = self.coded(2, &[2, 1, 27]);
        let hca = self.coded(5, &[6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]);
        match t {
            0 => 2 + s + 3 * g,
            1 => self.coded(2, &[0, 26, 35, 1]) + 2 * s,
            2 => 4 + 2 * s + tdr + self.idx(4) + self.idx(6),
            3 => self.idx(4),
            4 => 2 + s + b,
            5 => self.idx(6),
            6 => 8 + s + b + self.idx(8),
            7 => self.idx(8),
            8 => 4 + s,
            9 => self.idx(2) + tdr,
            10 => self.coded(3, &[2, 1, 26, 6, 27]) + s + b,
            11 => 2 + self.coded(2, &[4, 8, 23]) + b,
            12 => hca + self.coded(3, &[6, 10]) + b,
            13 => self.coded(1, &[4, 8]) + b,
            14 => 2 + self.coded(2, &[2, 6, 32]) + b,
            15 => 6 + self.idx(2),
            16 => 4 + self.idx(4),
            17 => b,
            18 => self.idx(2) + self.idx(20),
            19 => self.idx(20),
            20 => 2 + s + tdr,
            21 => self.idx(2) + self.idx(23),
            22 => self.idx(23),
            23 => 2 + s + b,
            24 => 2 + self.idx(6) + self.coded(1, &[20, 23]),
            25 => self.idx(2) + 2 * self.coded(1, &[6, 10]),
            26 => s,
            27 => b,
            28 => 2 + self.coded(1, &[4, 6]) + s + self.idx(26),
            29 => 4 + self.idx(4),
            30 => 8,
            31 => 4,
            32 => 16 + b + 2 * s,
            33 => 4,
            34 => 12,
            35 => 12 + 2 * b + 2 * s,
            _ => 0,
        }
    }
    fn offset(&self, t: usize) -> usize { self.start + (0..t).map(|i| self.rows[i] as usize * self.row_size(i)).sum::<usize>() }
}

fn rd(d: &[u8], p: usize, n: usize) -> u32 { if n == 4 { le32(d, p).unwrap_or(0) } else { le16(d, p).unwrap_or(0) as u32 } }

fn version(parts: [u16; 4]) -> String { format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]) }

pub fn parse(pe: &PE, data: &[u8], clr_rva: u32) -> Option<Vec<Section>> {
    let ch = rva_to_off(pe, clr_rva)?;
    let (md_rva, flags, entry) = (le32(data, ch + 8)?, le32(data, ch + 16)?, le32(data, ch + 20)?);
    let md = rva_to_off(pe, md_rva)?;
    if data.get(md..md + 4)? != b"BSJB" { return None }
    let vlen = le32(data, md + 12)? as usize;
    if vlen > 255 { return None }
    let runtime = cstr(data, md + 16);
    let nstreams = le16(data, md + 16 + vlen + 2)? as usize;
    let (mut p, mut tilde, mut strings, mut blob) = (md + 16 + vlen + 4, None, &[][..], &[][..]);
    for _ in 0..nstreams.min(16) {
        let (off, size) = (le32(data, p)? as usize, le32(data, p + 4)? as usize);
        let name = cstr(data, p + 8);
        p += 8 + (name.len() + 1).div_ceil(4) * 4;
        let body = data.get(md + off..(md + off).checked_add(size)?)?;
        match name.as_str() { "#~" | "#-" => tilde = Some(body), "#Strings" => strings = body, "#Blob" => blob = body, _ => {} }
    }
    let t = tilde?;
    let (hs, valid) = (*t.get(6)?, le64(t, 8)?);
    let mut rows = [0u32; 64];
    let mut q = 24;
    for (i, r) in rows.iter_mut().enumerate() { if valid >> i & 1 == 1 { *r = le32(t, q)?; q += 4 } }
    let tb = Tables { rows, str4: hs & 1 != 0, guid4: hs & 2 != 0, blob4: hs & 4 != 0, start: q };
    let heaps = Heaps { strings, blob };
    let name_at = |i: u32| cstr(heaps.strings, i as usize);
    let (si, bi) = (if tb.str4 { 4 } else { 2 }, if tb.blob4 { 4 } else { 2 });

    let mut s = Section::new(".NET assembly");
    s.kv("Runtime version", runtime.trim_end_matches('\0')).kv("CLR header", format!("{}.{}", le16(data, ch + 4)?, le16(data, ch + 6)?));
    if tb.rows[32] > 0 {
        let a = tb.offset(32);
        let v = [le16(t, a + 4)?, le16(t, a + 6)?, le16(t, a + 8)?, le16(t, a + 10)?];
        let pk = rd(t, a + 16, bi);
        s.kv("Assembly name", name_at(rd(t, a + 16 + bi, si))).kv("Assembly version", version(v));
        let culture = name_at(rd(t, a + 16 + bi + si, si));
        if !culture.is_empty() { s.kv("Culture", culture); }
        s.kv("Public key", yn(pk != 0));
    } else {
        s.kv("Assembly", "none (netmodule)");
    }
    s.kv("IL only", yn(flags & 1 != 0)).kv("32-bit required", yn(flags & 2 != 0)).kv("32-bit preferred", yn(flags & 0x20000 != 0)).kv("Strong-name signed", yn(flags & 8 != 0)).kv("Entry point", yn(entry != 0));
    s.kv("Types", tb.rows[2].saturating_sub(1)).kv("Methods", tb.rows[6]).kv("Fields", tb.rows[4]).kv("Properties", tb.rows[23]).kv("Events", tb.rows[20]).kv("P/Invoke imports", tb.rows[28]);
    for k in [".NETCoreApp,Version=", ".NETFramework,Version=", ".NETStandard,Version=", ".NETPortable,Version="] {
        if let Some(i) = heaps.blob.windows(k.len()).position(|w| w == k.as_bytes()).filter(|&i| i > 0) {
            let len = heaps.blob[i - 1] as usize;
            let tf: String = heaps.blob.get(i..i + len).map(|b| String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).collect()).unwrap_or_default();
            s.kv("Target framework", tf.split(',').take(2).collect::<Vec<_>>().join(","));
            break;
        }
    }
    let mut out = vec![s];
    if tb.rows[35] > 0 {
        let a0 = tb.offset(35);
        let rs = tb.row_size(35);
        let mut refs = Vec::new();
        for i in 0..tb.rows[35].min(5000) as usize {
            let a = a0 + i * rs;
            let (Some(a1), Some(a2), Some(a3), Some(a4)) = (le16(t, a), le16(t, a + 2), le16(t, a + 4), le16(t, a + 6)) else { break };
            refs.push(format!("{} {}", name_at(rd(t, a + 12 + bi, si)), version([a1, a2, a3, a4])));
        }
        let mut r = Section::new("Referenced assemblies");
        r.list("Assemblies", cap(refs, 100));
        out.push(r);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    const APP: &[u8] = include_bytes!("testdata/net_app.exe");
    const LIB: &[u8] = include_bytes!("testdata/net_lib.dll");

    fn find(d: &[u8], sec: &str, key: &str) -> Option<String> {
        let s = crate::analyze::pe::parse(d).unwrap();
        let sec = s.iter().find(|s| s.title == sec)?;
        sec.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| match v { Value::Text(t) => t.clone(), Value::List(l) => l.join(" | ") })
    }
    use super::*;

    #[test]
    fn matches_dnfile() {
        let g = |d, k| find(d, ".NET assembly", k).unwrap();
        assert_eq!((g(APP, "Assembly name").as_str(), g(APP, "Types").as_str(), g(APP, "Methods").as_str(), g(APP, "Entry point").as_str()), ("app", "1", "2", "yes"));
        assert_eq!((g(LIB, "Assembly name").as_str(), g(LIB, "Assembly version").as_str(), g(LIB, "Types").as_str(), g(LIB, "Methods").as_str(), g(LIB, "Fields").as_str()), ("Sample.Lib", "2.3.4.5", "2", "4", "1"));
        assert_eq!((g(LIB, "Runtime version").as_str(), g(LIB, "Target framework").as_str(), g(LIB, "IL only").as_str()), ("v4.0.30319", ".NETFramework,Version=v4.8", "yes"));
    }

    #[test]
    fn lists_references() {
        assert_eq!(find(APP, "Referenced assemblies", "Assemblies").unwrap(), "mscorlib 4.0.0.0 | Sample.Lib 2.3.4.5 | System.Xml 4.0.0.0");
    }

    #[test]
    fn native_pe_has_no_net_section() {
        let d = include_bytes!("testdata/pe32-msvc-launcher.exe");
        assert!(find(d, ".NET assembly", "Types").is_none());
    }

    #[test]
    fn damaged_metadata_does_not_panic() {
        for f in [APP, LIB] {
            let mut b = f.to_vec();
            for i in (0x200..b.len().min(0xa00)).step_by(3) { b[i] ^= 0xff; let _ = crate::analyze::pe::parse(&b); }
            for n in (0x100..f.len()).step_by(97) { let _ = crate::analyze::pe::parse(&f[..n]); }
        }
    }
}
