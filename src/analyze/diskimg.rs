//! Virtual disk images: QCOW2, VMDK (sparse and descriptor) and VHD, read from their headers.
use crate::model::*;

fn be64(d: &[u8], o: usize) -> Option<u64> { d.get(o..o + 8).map(|b| u64::from_be_bytes(b.try_into().unwrap())) }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

const VMDK_TEXT: &[u8] = b"# Disk DescriptorFile";

fn vhd_footer(d: &[u8]) -> Option<&[u8]> {
    let tail = d.len().checked_sub(512).map(|s| &d[s..]).filter(|t| t.starts_with(b"conectix"));
    tail.or_else(|| d.get(..512).filter(|h| h.starts_with(b"conectix")))
}

pub fn sniff(d: &[u8]) -> bool {
    d.starts_with(b"QFI\xfb") || d.starts_with(b"KDMV") || d.starts_with(VMDK_TEXT) || vhd_footer(d).is_some() || d.starts_with(b"vhdxfile") || vdi(d)
}

pub fn label(d: &[u8]) -> &'static str {
    if d.starts_with(b"QFI\xfb") { "QCOW2 disk image" } else if d.starts_with(b"KDMV") || d.starts_with(VMDK_TEXT) { "VMDK disk image" } else if d.starts_with(b"vhdxfile") { "VHDX disk image" } else if vdi(d) { "VirtualBox VDI disk image" } else { "VHD disk image" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.starts_with(b"QFI\xfb") { qcow2(d) } else if d.starts_with(b"KDMV") || d.starts_with(VMDK_TEXT) { vmdk(d) } else if d.starts_with(b"vhdxfile") { vhdx(d) } else if vdi(d) { vdi_sections(d) } else { vhd(d) }
}

fn vdi(d: &[u8]) -> bool { d.starts_with(b"<<< ") && le32(d, 64) == Some(0xBEDA_107F) }

fn vdi_sections(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("VDI image");
    let head = String::from_utf8_lossy(&d[4..d.iter().take(60).position(|&b| b == b'\n').unwrap_or(60).max(4)]).into_owned();
    if let Some(c) = head.split(" >>>").next().filter(|c| !c.is_empty()) { s.kv("Created by", clip(c, 60)); }
    if let Some(v) = le32(d, 68) { s.kv("Version", format!("{}.{}", v >> 16, v & 0xffff)); }
    if let Some(t) = le32(d, 76) { s.kv("Type", match t { 1 => "dynamic".to_string(), 2 => "fixed".into(), 3 => "undo".into(), 4 => "differencing".into(), n => format!("unknown ({n})") }); }
    if let Some(v) = le64(d, 368) { s.kv("Virtual size", human_size(v)); }
    if let Some(b) = le32(d, 376) { s.kv("Block size", human_size(b as u64)); }
    if let (Some(n), Some(a)) = (le32(d, 384), le32(d, 388)) { s.kv("Blocks allocated", format!("{a} of {n}")); }
    s.kv("File size", human_size(d.len() as u64));
    Ok(vec![s])
}

fn guid(s: &str) -> [u8; 16] {
    let h: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&s.replace('-', "")[i..=i], 16).unwrap_or(0)).collect();
    let b: Vec<u8> = h.chunks(2).map(|c| c[0] << 4 | c[1]).collect();
    [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]
}

fn vhdx(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("VHDX image");
    let creator = d.get(8..520).map(|b| String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect::<Vec<_>>()));
    if let Some(c) = creator.filter(|c| !c.is_empty()) { s.kv("Created by", clip(&c, 100)); }
    if let Some(v) = [0x10000usize, 0x20000].iter().filter(|&&o| d.get(o..o + 4) == Some(b"head")).filter_map(|&o| Some((le64(d, o + 8)?, le16(d, o + 66)?))).max() { s.kv("Format version", v.1); }
    s.kv("File size", human_size(d.len() as u64));
    let table = 0x30000usize;
    if d.get(table..table + 4) != Some(b"regi") { return Ok(vec![s]) }
    let meta = (0..le32(d, table + 8).unwrap_or(0).min(64) as usize).find_map(|i| {
        let e = table + 16 + i * 32;
        (d.get(e..e + 16)? == guid("8B7CA206-4790-4B9A-B8FE-575F050F886E")).then(|| le64(d, e + 16)).flatten()
    });
    let Some(m) = meta.and_then(|m| usize::try_from(m).ok()) else { return Ok(vec![s]) };
    if d.get(m..m.saturating_add(8)) != Some(b"metadata") { return Ok(vec![s]) }
    let item = |g: &str| (0..le16(d, m + 10).unwrap_or(0).min(64) as usize).find_map(|i| {
        let e = m + 32 + i * 32;
        (d.get(e..e + 16)? == guid(g)).then(|| m.checked_add(le32(d, e + 16)? as usize)).flatten()
    });
    if let Some(o) = item("2FA54224-CD1B-4876-B211-5DBED83BF4B8") { if let Some(v) = le64(d, o) { s.kv("Virtual size", human_size(v)); } }
    if let Some(o) = item("CAA16737-FA36-4D43-B3B6-33F0AA44E76B") {
        if let (Some(b), Some(f)) = (le32(d, o), le32(d, o + 4)) {
            s.kv("Block size", human_size(b as u64));
            s.kv("Type", if f & 2 != 0 { "differencing" } else if f & 1 != 0 { "fixed" } else { "dynamic" });
        }
    }
    if let Some(o) = item("8141BF1D-A96F-4709-BA47-F233A8FAAB5F") { if let Some(v) = le32(d, o) { s.kv("Logical sector size", v); } }
    Ok(vec![s])
}

fn qcow2(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "truncated QCOW2 header".to_string();
    let version = be32(d, 4).ok_or_else(bad)?;
    let mut s = Section::new("QCOW2 image");
    s.kv("Version", version);
    s.kv("Virtual size", human_size(be64(d, 24).ok_or_else(bad)?));
    s.kv("File size", human_size(d.len() as u64));
    if let Some(b) = be32(d, 20).filter(|b| (9..=21).contains(b)) { s.kv("Cluster size", human_size(1 << b)); }
    s.kv("Encryption", match be32(d, 32).ok_or_else(bad)? { 0 => "none".to_string(), 1 => "AES (legacy)".into(), 2 => "LUKS".into(), n => format!("unknown ({n})") });
    if let Some(n) = be32(d, 60) { s.kv("Internal snapshots", n); }
    if let (Some(off), Some(len)) = (be64(d, 8).filter(|&o| o > 0), be32(d, 16)) {
        let name = usize::try_from(off).ok().and_then(|o| d.get(o..o.checked_add(len.min(1023) as usize)?));
        s.kv("Backing file", name.map_or_else(|| "(unreadable)".to_string(), |n| clip(&String::from_utf8_lossy(n), 300)));
    }
    if version >= 3 {
        let (inc, com) = (be64(d, 72).unwrap_or(0), be64(d, 80).unwrap_or(0));
        if let Some(o) = be32(d, 96) { s.kv("Refcount bits", 1u64 << o.min(6)); }
        s.kv("Dirty (unclean shutdown)", yn(inc & 1 != 0));
        s.kv("Marked corrupt", yn(inc & 2 != 0));
        s.kv("External data file", yn(inc & 4 != 0));
        s.kv("Extended L2 entries", yn(inc & 16 != 0));
        s.kv("Lazy refcounts", yn(com & 1 != 0));
        if inc & 8 != 0 && be32(d, 100).is_some_and(|h| h > 104) {
            s.kv("Compression", match d.get(104) { Some(0) => "zlib", Some(1) => "zstd", _ => "unknown" });
        }
    }
    Ok(vec![s])
}

fn descriptor(text: &str) -> Vec<(String, String)> {
    text.lines().take(500).filter_map(|l| {
        let (k, v) = l.split_once('=')?;
        (!l.trim_start().starts_with('#')).then(|| (k.trim().to_string(), clip(v.trim().trim_matches('"'), 300)))
    }).collect()
}

fn vmdk(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("VMDK image");
    s.kv("File size", human_size(d.len() as u64));
    let mut text = String::new();
    if d.starts_with(b"KDMV") {
        let bad = || "truncated VMDK header".to_string();
        s.kv("Header version", le32(d, 4).ok_or_else(bad)?);
        s.kv("Capacity", human_size(le64(d, 12).ok_or_else(bad)?.saturating_mul(512)));
        if let Some(g) = le64(d, 20) { s.kv("Grain size", human_size(g.saturating_mul(512))); }
        let flags = le32(d, 8).ok_or_else(bad)?;
        s.kv("Compressed grains", yn(flags & 0x10000 != 0));
        if let (Some(off), Some(sz)) = (le64(d, 28), le64(d, 36)) {
            let range = off.checked_mul(512).zip(sz.min(2048).checked_mul(512)).and_then(|(o, n)| Some((usize::try_from(o).ok()?, usize::try_from(n).ok()?)));
            if let Some(b) = range.and_then(|(o, n)| d.get(o..o.checked_add(n)?)) {
                text = String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
            }
        }
    } else {
        text = String::from_utf8_lossy(&d[..d.len().min(1 << 20)]).into_owned();
    }
    let kv = descriptor(&text);
    let get = |k: &str| kv.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
    if let Some(v) = get("createType") { s.kv("Create type", v); }
    if let Some(v) = get("version") { s.kv("Descriptor version", v); }
    if let Some(v) = get("CID") { s.kv("CID", v); }
    s.kv("Has parent", yn(get("parentCID").is_some_and(|p| p != "ffffffff")));
    if let Some(v) = get("parentFileNameHint") { s.kv("Parent file", v); }
    for (k, label) in [("ddb.adapterType", "Adapter"), ("ddb.virtualHWVersion", "Hardware version"), ("ddb.uuid", "UUID"), ("ddb.toolsVersion", "Tools version")] {
        if let Some(v) = get(k) { s.kv(label, v); }
    }
    let extents: Vec<String> = text.lines().filter(|l| ["RW ", "RDONLY ", "NOACCESS "].iter().any(|p| l.starts_with(p))).take(64).map(|l| clip(l, 200)).collect();
    s.list("Extents", extents);
    Ok(vec![s])
}

fn vhd(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = vhd_footer(d).ok_or("missing VHD footer")?;
    let mut s = Section::new("VHD image");
    s.kv("Disk type", match be32(f, 60) { Some(2) => "Fixed".to_string(), Some(3) => "Dynamic".into(), Some(4) => "Differencing".into(), n => format!("unknown ({n:?})") });
    s.kv("Virtual size", human_size(be64(f, 48).unwrap_or(0)));
    s.kv("File size", human_size(d.len() as u64));
    if let Some(t) = be32(f, 24) { s.kv("Created", fmt_unix(t as i64 + 946_684_800)); }
    let app = String::from_utf8_lossy(&f[28..32]).trim().to_string();
    let ver = be32(f, 32).unwrap_or(0);
    s.kv("Created by", format!("{} {}.{}", clip(&app, 8), ver >> 16, ver & 0xffff));
    s.kv("Host OS", match &f[36..40] { b"Wi2k" => "Windows", b"Mac " => "Macintosh", _ => "other" });
    if let Some(g) = be16(f, 56) { s.kv("Geometry (C/H/S)", format!("{g}/{}/{}", f[58], f[59])); }
    let u = &f[68..84];
    s.kv("UUID", format!("{}-{}-{}-{}-{}", hex(&u[..4]), hex(&u[4..6]), hex(&u[6..8]), hex(&u[8..10]), hex(&u[10..])));
    let sum = f.iter().enumerate().filter(|(i, _)| !(64..68).contains(i)).fold(0u32, |a, (_, &b)| a.wrapping_add(b as u32));
    s.kv("Footer checksum valid", yn(!sum == be32(f, 64).unwrap_or(0)));
    if be32(f, 60) == Some(4) {
        let hdr = be64(f, 16).and_then(|o| usize::try_from(o).ok()).and_then(|o| d.get(o..o.checked_add(1024)?)).filter(|h| h.starts_with(b"cxsparse"));
        if let Some(h) = hdr {
            let name: Vec<u16> = h[64..576].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
            s.kv("Parent file", clip(&String::from_utf16_lossy(&name), 300));
        }
    }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(s: &'a [Section], key: &str) -> &'a str {
        match s[0].rows.iter().find(|(k, _)| k.starts_with(key)) { Some((_, Value::Text(t))) => t, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn vdi_dynamic_and_fixed() {
        let s = parse(include_bytes!("testdata/disk_dynamic.vdi")).unwrap();
        assert_eq!((text(&s, "Virtual size"), text(&s, "Block size"), text(&s, "Type"), text(&s, "Blocks allocated"), text(&s, "Version")), ("32.00 MiB", "1.00 MiB", "dynamic", "0 of 32", "1.1"));
        assert!(text(&s, "Created by").contains("VM"));
        let f = parse(include_bytes!("testdata/disk_fixed.vdi")).unwrap();
        assert_eq!((text(&f, "Virtual size"), text(&f, "Type")), ("1.00 MiB", "fixed"));
        assert_eq!(label(include_bytes!("testdata/disk_fixed.vdi")), "VirtualBox VDI disk image");
        let b = include_bytes!("testdata/disk_dynamic.vdi");
        for n in [0, 4, 40, 64, 68, 200, 370, 390] { let _ = parse(&b[..n.min(b.len())]); }
        assert!(!sniff(b"<<< no signature >>>\n"));
    }

    #[test]
    fn vhdx_dynamic_and_fixed() {
        let s = parse(include_bytes!("testdata/disk_dynamic.vhdx")).unwrap();
        assert_eq!((text(&s, "Virtual size"), text(&s, "Block size"), text(&s, "Type"), text(&s, "Logical sector size")), ("64.00 MiB", "1.00 MiB", "dynamic", "512"));
        assert!(text(&s, "Created by").contains("QEMU"));
        let f = parse(include_bytes!("testdata/disk_fixed.vhdx")).unwrap();
        assert_eq!((text(&f, "Virtual size"), text(&f, "Type")), ("8.00 MiB", "fixed"));
        assert_eq!(label(include_bytes!("testdata/disk_fixed.vhdx")), "VHDX disk image");
        let b = include_bytes!("testdata/disk_dynamic.vhdx");
        for n in [0, 8, 100, 0x10000, 0x30000, 0x30010, 0x300ff, 3145728 + 20] { let _ = parse(&b[..n.min(b.len())]); }
    }

    #[test]
    fn qcow2_plain_and_backed() {
        let b = include_bytes!("testdata/disk_base.qcow2");
        assert!(sniff(b));
        let s = parse(b).unwrap();
        assert_eq!((text(&s, "Version"), text(&s, "Virtual size"), text(&s, "Encryption"), text(&s, "Cluster size")), ("3", "10.00 MiB", "none", "4.00 KiB"));
        assert!(s[0].rows.iter().all(|(k, _)| k != "Backing file"));
        let c = parse(include_bytes!("testdata/disk_child.qcow2")).unwrap();
        assert_eq!(text(&c, "Backing file"), "base.qcow2");
    }

    #[test]
    fn qcow2_zstd_and_lazy_refcounts() {
        let s = parse(include_bytes!("testdata/disk_zstd.qcow2")).unwrap();
        assert_eq!((text(&s, "Compression"), text(&s, "Lazy refcounts"), text(&s, "Cluster size")), ("zstd", "yes", "8.00 KiB"));
    }

    #[test]
    fn vmdk_sparse_stream_and_descriptor() {
        let s = parse(include_bytes!("testdata/disk_mono.vmdk")).unwrap();
        assert_eq!((text(&s, "Create type"), text(&s, "Capacity"), text(&s, "Adapter"), text(&s, "Has parent")), ("monolithicSparse", "1.00 MiB", "ide", "no"));
        let so = parse(include_bytes!("testdata/disk_stream.vmdk")).unwrap();
        assert_eq!((text(&so, "Create type"), text(&so, "Compressed grains")), ("streamOptimized", "yes"));
        let t = parse(b"# Disk DescriptorFile\nversion=1\nCID=1234abcd\nparentCID=ffffffff\ncreateType=\"vmfs\"\n\nRW 2048 VMFS \"x-flat.vmdk\"\n").unwrap();
        assert_eq!((text(&t, "Create type"), text(&t, "CID")), ("vmfs", "1234abcd"));
    }

    #[test]
    fn vhd_fixed_and_dynamic() {
        for (f, ty) in [(&include_bytes!("testdata/disk_fixed.vhd")[..], "Fixed"), (include_bytes!("testdata/disk_dyn.vhd"), "Dynamic")] {
            assert!(sniff(f));
            let s = parse(f).unwrap();
            assert_eq!((text(&s, "Disk type"), text(&s, "Footer checksum valid"), text(&s, "Created by")), (ty, "yes", "qemu 5.3"));
        }
        let mut bad = include_bytes!("testdata/disk_dyn.vhd").to_vec();
        let n = bad.len();
        bad[n - 100] ^= 1;
        assert_eq!(text(&parse(&bad).unwrap(), "Footer checksum valid"), "no");
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [&include_bytes!("testdata/disk_child.qcow2")[..], include_bytes!("testdata/disk_mono.vmdk"), include_bytes!("testdata/disk_dyn.vhd")] {
            for cut in [0, 4, 30, 100, 300, 600, f.len() / 2] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (4..bad.len().min(2000)).step_by(3) { bad[i] ^= 0xa5; }
            let _ = parse(&bad);
        }
    }
}
