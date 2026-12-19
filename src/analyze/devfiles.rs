//! Developer and firmware files: device tree blobs and FIT images, U-Boot uImage, Android boot images and Windows PDB files.
use crate::model::*;

#[derive(PartialEq, Clone, Copy)]
enum F { Fdt, UImage, AndroidBoot, Pdb }

const PDB_MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

fn which(d: &[u8]) -> Option<F> {
    if d.len() >= 40 && be32(d, 0) == Some(0xd00dfeed) && be32(d, 4).is_some_and(|n| n as usize <= d.len() && n >= 40) && be32(d, 20).is_some_and(|v| (1..=17).contains(&v)) { return Some(F::Fdt) }
    if d.len() >= 64 && be32(d, 0) == Some(0x27051956) { return Some(F::UImage) }
    if d.len() >= 1632 && d.starts_with(b"ANDROID!") && d.get(40..44).is_some_and(|b| u32::from_le_bytes(b.try_into().unwrap()) <= 4) { return Some(F::AndroidBoot) }
    if d.len() >= 56 && d.starts_with(PDB_MAGIC) && le32(d, 32).is_some_and(|b| b.is_power_of_two() && (512..=65536).contains(&b)) { return Some(F::Pdb) }
    None
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) {
        Some(F::Fdt) => if fdt_info(d).is_some_and(|i| i.fit) { "FIT image (U-Boot)" } else if fdt_info(d).is_some_and(|i| i.overlay) { "Device tree overlay (DTBO)" } else { "Device tree blob (DTB)" },
        Some(F::UImage) => "U-Boot legacy image (uImage)", Some(F::AndroidBoot) => "Android boot image", Some(F::Pdb) => "Windows program database (PDB)", None => "File",
    }
}

fn clean(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

#[derive(Default)]
struct Image { name: String, desc: String, ty: String, arch: String, os: String, comp: String, size: usize, hashes: Vec<String>, signed: bool }

#[derive(Default)]
struct Fdt {
    version: u32, total: usize, rsv: usize, nodes: usize, props: usize,
    model: String, compatible: Vec<String>, top: Vec<String>, cpus: usize, cpu_compat: String, memory: usize, devices: usize, disabled: usize,
    bootargs: bool, overlay: bool, fit: bool, fit_desc: String, fit_time: u32, default_conf: String, confs: usize, images: Vec<Image>,
}

fn fdt_info(d: &[u8]) -> Option<Fdt> {
    let (total, off_s, off_str, off_rsv, ver) = (be32(d, 4)? as usize, be32(d, 8)? as usize, be32(d, 12)? as usize, be32(d, 16)? as usize, be32(d, 20)?);
    let d = d.get(..total)?;
    let mut f = Fdt { version: ver, total, ..Default::default() };
    let mut q = off_rsv;
    while let (Some(a), Some(b)) = (be32(d, q + 8), be32(d, q + 12)) { if a == 0 && b == 0 || f.rsv >= 4096 { break } f.rsv += 1; q += 16; }
    let strs = d.get(off_str..)?;
    let mut p = off_s;
    let mut path: Vec<String> = Vec::new();
    let mut guard = 0u32;
    let mut cur_dev = (false, false);
    let mut devstack: Vec<(bool, bool)> = Vec::new();
    while guard < 3_000_000 {
        guard += 1;
        let tok = be32(d, p)?;
        p += 4;
        match tok {
            1 => {
                let n = d.get(p..)?.iter().position(|&c| c == 0)?;
                let name = String::from_utf8_lossy(&d[p..p + n]).chars().filter(|c| !c.is_control()).collect::<String>();
                p = (p + n + 1 + 3) & !3;
                f.nodes += 1;
                devstack.push(cur_dev);
                cur_dev = (false, false);
                if path.len() >= 64 { return None }
                path.push(name.clone());
                let depth = path.len();
                if depth == 2 {
                    if f.top.len() < 50 { f.top.push(name.clone()); }
                    if name.starts_with("memory") { f.memory += 1 }
                    if name == "images" { f.fit = true }
                    if name.starts_with("fragment@") || name.starts_with("__") { f.overlay = true }
                }
                if depth == 3 && path[1] == "cpus" && name.starts_with("cpu@") { f.cpus += 1 }
                if depth == 3 && path[1] == "images" { f.images.push(Image { name: name.clone(), ..Default::default() }); }
                if depth == 4 && path[1] == "images" {
                    if name.starts_with("signature") { if let Some(i) = f.images.last_mut() { i.signed = true } }
                }
                if depth == 3 && path[1] == "configurations" { f.confs += 1 }
            }
            2 => {
                if path.pop().is_none() { return None }
                let (dev, off) = cur_dev;
                if dev && path.len() >= 1 { f.devices += 1; if off { f.disabled += 1 } }
                cur_dev = devstack.pop().unwrap_or((false, false));
                if path.is_empty() { break }
            }
            3 => {
                let (len, noff) = (be32(d, p)? as usize, be32(d, p + 4)? as usize);
                let val = d.get(p + 8..p + 8 + len)?;
                p = (p + 8 + len + 3) & !3;
                f.props += 1;
                let name = clean(strs.get(noff..)?);
                let depth = path.len();
                match (depth, name.as_str()) {
                    (1, "model") => f.model = clean(val),
                    (1, "compatible") => f.compatible = val.split(|&c| c == 0).filter(|s| !s.is_empty()).take(8).map(|s| String::from_utf8_lossy(s).to_string()).collect(),
                    (1, "description") => f.fit_desc = clean(val),
                    (1, "timestamp") if val.len() == 4 => f.fit_time = be32(val, 0).unwrap_or(0),
                    (2, "bootargs") if path[1] == "chosen" => f.bootargs = true,
                    (2, "default") if path[1] == "configurations" => f.default_conf = clean(val),
                    (3, "compatible") if path[1] == "cpus" && f.cpu_compat.is_empty() => f.cpu_compat = clean(val),
                    _ => {}
                }
                if depth >= 2 && name == "compatible" { cur_dev.0 = true }
                if depth >= 2 && name == "status" && matches!(clean(val).as_str(), "disabled" | "reserved") { cur_dev.1 = true }
                if depth == 3 && path[1] == "images" {
                    if let Some(i) = f.images.last_mut() {
                        match name.as_str() { "description" => i.desc = clean(val), "type" => i.ty = clean(val), "arch" => i.arch = clean(val), "os" => i.os = clean(val), "compression" => i.comp = clean(val), "data" => i.size = len, _ => {} }
                    }
                }
                if depth == 4 && path[1] == "images" && name == "algo" && path[3].starts_with("hash") { if let Some(i) = f.images.last_mut() { i.hashes.push(clean(val)) } }
                if depth == 1 && name == "__fixups__" { f.overlay = true }
            }
            4 => {}
            9 => break,
            _ => return None,
        }
    }
    Some(f)
}

fn fdt(d: &[u8], s: &mut Section) -> Vec<Section> {
    let Some(f) = fdt_info(d) else { s.kv("Status", "structure block is damaged"); return Vec::new() };
    let mut out = Vec::new();
    s.kv("Format version", f.version).kv("Total size", human_size(f.total as u64));
    if f.fit {
        s.kv("Images", f.images.len()).kv("Configurations", f.confs);
        if !f.fit_desc.is_empty() { s.kv("Description", &f.fit_desc); }
        if !f.default_conf.is_empty() { s.kv("Default configuration", &f.default_conf); }
        if f.fit_time > 0 { s.kv("Created", fmt_unix(f.fit_time as i64)); }
        let rows: Vec<String> = f.images.iter().map(|i| {
            let mut parts = vec![i.ty.clone(), i.arch.clone(), i.os.clone()];
            parts.retain(|p| !p.is_empty());
            let comp = if i.comp.is_empty() || i.comp == "none" { String::new() } else { format!(", {}", i.comp) };
            let h = if i.hashes.is_empty() { String::new() } else { format!(", hash {}", i.hashes.join("+")) };
            format!("{}: {} ({}){comp}{h}{}", i.name, parts.join(" "), human_size(i.size as u64), if i.signed { ", signed" } else { "" })
        }).collect();
        if !rows.is_empty() { let mut l = Section::new("Images"); l.list("Images", cap(rows, 100)); out.push(l); }
    } else {
        s.kv("Overlay", yn(f.overlay));
        if !f.model.is_empty() { s.kv("Model", &f.model); }
        if !f.compatible.is_empty() { s.list("Compatible", f.compatible.clone()); }
        s.kv("Nodes", f.nodes).kv("Properties", f.props).kv("CPUs", if f.cpu_compat.is_empty() { f.cpus.to_string() } else { format!("{} ({})", f.cpus, f.cpu_compat) }).kv("Memory nodes", f.memory).kv("Devices with a driver match", f.devices).kv("Disabled devices", f.disabled).kv("Reserved memory entries", f.rsv).kv("Kernel arguments (bootargs)", if f.bootargs { "present" } else { "none" });
        if !f.top.is_empty() { s.list("Top-level nodes", f.top.clone()); }
    }
    out
}

fn uimage(d: &[u8], s: &mut Section) {
    let (time, size, load, ep, dcrc) = (be32(d, 8).unwrap_or(0), be32(d, 12).unwrap_or(0), be32(d, 16).unwrap_or(0), be32(d, 20).unwrap_or(0), be32(d, 24).unwrap_or(0));
    let (os, arch, ty, comp) = (d[28], d[29], d[30], d[31]);
    let name = clean(&d[32..64]);
    let os = ["", "OpenBSD", "NetBSD", "FreeBSD", "4.4BSD", "Linux", "SVR4", "Esix", "Solaris", "Irix", "SCO", "Dell", "NCR", "LynxOS", "VxWorks", "pSOS", "QNX", "U-Boot", "RTEMS", "ARTOS", "Unity", "INTEGRITY", "OSE", "Plan 9", "OpenRTOS", "ARM Trusted Firmware", "TEE", "OpenSBI", "EFI"].get(os as usize).map_or(format!("OS {os}"), |s| s.to_string());
    let arch = ["", "Alpha", "ARM", "x86", "IA64", "MIPS", "MIPS64", "PowerPC", "S390", "SuperH", "SPARC", "SPARC64", "M68K", "", "MicroBlaze", "Nios II", "Blackfin", "AVR32", "ST200", "Sandbox", "NDS32", "OpenRISC", "AArch64", "ARC", "x86-64", "Xtensa", "RISC-V"].get(arch as usize).map_or(format!("arch {arch}"), |s| s.to_string());
    let ty = match ty { 1 => "standalone program", 2 => "kernel", 3 => "RAM disk", 4 => "multi-file image", 5 => "firmware", 6 => "script", 7 => "filesystem", 8 => "flat device tree", 14 => "kernel (no load)", n => return { s.kv("Type", format!("type {n}")); } };
    let comp = ["none", "gzip", "bzip2", "LZMA", "LZO", "LZ4", "Zstandard"].get(comp as usize).map_or(format!("compression {comp}"), |s| s.to_string());
    if !name.is_empty() { s.kv("Image name", name); }
    s.kv("Type", ty).kv("OS", os).kv("Architecture", arch).kv("Compression", comp).kv("Data size", human_size(size as u64)).kv("Load address", format!("0x{load:08x}")).kv("Entry point", format!("0x{ep:08x}"));
    if time > 0 { s.kv("Created", fmt_unix(time as i64)); }
    let mut h = d[..64].to_vec();
    h[4..8].fill(0);
    let mut c = flate2::Crc::new();
    c.update(&h);
    s.kv("Header CRC", if c.sum() == be32(d, 4).unwrap_or(1) { "ok" } else { "mismatch" });
    s.kv("Data CRC", match d.get(64..64 + size as usize) { Some(b) => { let mut c = flate2::Crc::new(); c.update(b); if c.sum() == dcrc { "ok" } else { "mismatch" } } None => "truncated" });
}

fn android(d: &[u8], s: &mut Section) {
    let ver = le32(d, 40).unwrap_or(0);
    let (kernel, ramdisk, os, cmd_len) = if ver >= 3 { (le32(d, 8), le32(d, 12), le32(d, 16), clean(d.get(44..44 + 1536).unwrap_or(&[])).len()) } else { (le32(d, 8), le32(d, 16), le32(d, 44), clean(&d[64..576]).len() + clean(&d[608..1632]).len()) };
    s.kv("Header version", ver).kv("Kernel size", human_size(kernel.unwrap_or(0) as u64)).kv("Ramdisk size", human_size(ramdisk.unwrap_or(0) as u64));
    if ver < 3 {
        s.kv("Second stage size", human_size(le32(d, 24).unwrap_or(0) as u64)).kv("Page size", le32(d, 36).unwrap_or(0)).kv("Kernel load address", format!("0x{:08x}", le32(d, 12).unwrap_or(0))).kv("Ramdisk load address", format!("0x{:08x}", le32(d, 20).unwrap_or(0)));
        let board = clean(&d[48..64]);
        if !board.is_empty() { s.kv("Product name", board); }
        if ver >= 1 { s.kv("Recovery DTBO size", human_size(le32(d, 1632).unwrap_or(0) as u64)); }
        if ver >= 2 { s.kv("DTB size", human_size(le32(d, 1648).unwrap_or(0) as u64)); }
    }
    let os = os.unwrap_or(0);
    if os != 0 {
        let v = os >> 11;
        s.kv("Android version", format!("{}.{}.{}", (v >> 14) & 0x7f, (v >> 7) & 0x7f, v & 0x7f));
        let pl = os & 0x7ff;
        s.kv("Security patch level", format!("{}-{:02}", (pl >> 4) + 2000, pl & 0xf));
    }
    s.kv("Kernel command line", if cmd_len > 0 { format!("present ({cmd_len} bytes)") } else { "none".to_string() });
    let ps = if ver >= 3 { 4096 } else { le32(d, 36).unwrap_or(0) as usize };
    if ps >= 512 && ps.is_power_of_two() {
        let ksz = kernel.unwrap_or(0) as usize;
        if let Some(k) = d.get(ps..ps + ksz.min(64)) {
            let fmt = if k.get(56..60) == Some(b"ARMd") { "arm64 Image" } else if k.starts_with(&[0x1f, 0x8b]) { "gzip" } else if k.starts_with(&[0x02, 0x21, 0x4c, 0x18]) || k.starts_with(&[0x04, 0x22, 0x4d, 0x18]) { "LZ4" } else if k.starts_with(b"\x7fELF") { "ELF" } else { "" };
            if !fmt.is_empty() { s.kv("Kernel format", fmt); }
        }
        let rd_off = ps + ksz.div_ceil(ps) * ps;
        if let Some(r) = d.get(rd_off..rd_off + 4).filter(|_| ramdisk.unwrap_or(0) > 0) {
            let fmt = if r.starts_with(&[0x1f, 0x8b]) { "gzip" } else if r.starts_with(&[0x02, 0x21, 0x4c, 0x18]) || r.starts_with(&[0x04, 0x22, 0x4d, 0x18]) { "LZ4" } else if r.starts_with(b"0707") { "cpio" } else { "" };
            if !fmt.is_empty() { s.kv("Ramdisk format", fmt); }
        }
    }
    s.kv("AVB footer", yn(d.len() >= 64 && d[d.len() - 64..].starts_with(b"AVBf")));
    if ver == 4 { s.kv("Boot signature size", human_size(le32(d, 1580).unwrap_or(0) as u64)); }
}

struct Msf<'a> { d: &'a [u8], bs: usize, sizes: Vec<u32>, blocks: Vec<usize> }

fn msf(d: &[u8]) -> Option<Msf<'_>> {
    let bs = le32(d, 32)? as usize;
    let (nblocks, dsize, map) = (le32(d, 40)? as usize, le32(d, 44)? as usize, le32(d, 52)? as usize);
    if dsize > 64 << 20 || nblocks.checked_mul(bs)? > d.len() + bs { return None }
    let nd = dsize.div_ceil(bs);
    let mut dir = Vec::with_capacity(dsize);
    for i in 0..nd {
        let b = le32(d, map * bs + i * 4)? as usize;
        dir.extend_from_slice(d.get(b * bs..(b + 1) * bs)?);
    }
    dir.truncate(dsize);
    let n = le32(&dir, 0)? as usize;
    if n > 65536 { return None }
    let sizes: Vec<u32> = (0..n).map(|i| le32(&dir, 4 + i * 4)).collect::<Option<_>>()?;
    let mut p = 4 + n * 4;
    let mut blocks = Vec::new();
    for &sz in &sizes {
        let c = if sz == u32::MAX { 0 } else { (sz as usize).div_ceil(bs) };
        if c > 1 << 20 { return None }
        for _ in 0..c { blocks.push(le32(&dir, p)? as usize); p += 4 }
    }
    Some(Msf { d, bs, sizes, blocks })
}

impl Msf<'_> {
    fn stream(&self, i: usize, cap: usize) -> Option<Vec<u8>> {
        let sz = *self.sizes.get(i)?;
        if sz == u32::MAX { return None }
        let skip: usize = self.sizes[..i].iter().map(|&s| if s == u32::MAX { 0 } else { (s as usize).div_ceil(self.bs) }).sum();
        let want = (sz as usize).min(cap);
        let mut out = Vec::with_capacity(want);
        for b in self.blocks.get(skip..skip + (sz as usize).div_ceil(self.bs))? {
            if out.len() >= want { break }
            out.extend_from_slice(self.d.get(b * self.bs..(b + 1) * self.bs)?);
        }
        out.truncate(want);
        Some(out)
    }
}

fn pdb(d: &[u8], s: &mut Section) {
    let Some(m) = msf(d) else { s.kv("Status", "stream directory is damaged"); return };
    s.kv("Format", "MSF 7.00").kv("Block size", m.bs).kv("Streams", m.sizes.iter().filter(|&&x| x != u32::MAX).count());
    if let Some(p) = m.stream(1, 4096).filter(|p| p.len() >= 28) {
        s.kv("GUID / age", format!("{} / {}", hex(&p[12..28]), le32(&p, 8).unwrap_or(0)));
    }
    let types = |i: usize| m.stream(i, 64).and_then(|t| Some(le32(&t, 12)?.saturating_sub(le32(&t, 8)?)));
    if let Some(n) = types(2) { s.kv("Type records", n); }
    if let Some(n) = types(4) { s.kv("ID records", n); }
    if let Some(dbi) = m.stream(3, 64 << 20).filter(|b| b.len() >= 64 && le32(b, 0) == Some(u32::MAX)) {
        let build = le16(&dbi, 14).unwrap_or(0);
        s.kv("Linker toolchain", format!("{}.{}", (build >> 8) & 0x7f, build & 0xff));
        let flags = le16(&dbi, 56).unwrap_or(0);
        s.kv("Machine", match le16(&dbi, 58) { Some(0x8664) => "x64".to_string(), Some(0x14c) => "x86".to_string(), Some(0xaa64) => "ARM64".to_string(), Some(0x1c4) => "ARM (Thumb-2)".to_string(), Some(n) => format!("0x{n:04x}"), None => "?".into() });
        s.kv("Incrementally linked", yn(flags & 1 != 0)).kv("Stripped", yn(flags & 2 != 0));
        let modsize = le32(&dbi, 24).unwrap_or(0) as usize;
        let (mut p, mut n) = (64usize, 0usize);
        while p + 64 < 64 + modsize && n < 1_000_000 {
            let name_end = p + 64 + cstr_len(&dbi, p + 64) + 1;
            let obj_end = name_end + cstr_len(&dbi, name_end) + 1;
            p = (obj_end + 3) & !3;
            n += 1;
        }
        s.kv("Modules", n);
        s.kv("Has public symbols", yn(le16(&dbi, 16).is_some_and(|i| i != 0xffff))).kv("Has global symbols", yn(le16(&dbi, 12).is_some_and(|i| i != 0xffff)));
    }
}

fn cstr_len(d: &[u8], p: usize) -> usize { d.get(p..).map_or(0, |t| t.iter().position(|&c| c == 0).unwrap_or(t.len())) }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = which(d).ok_or("not a recognised file")?;
    let mut s = Section::new(label(d));
    let mut extra = Vec::new();
    match f { F::Fdt => extra = fdt(d, &mut s), F::UImage => uimage(d, &mut s), F::AndroidBoot => android(d, &mut s), F::Pdb => pdb(d, &mut s) }
    let mut out = vec![s];
    out.extend(extra);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DTB: &[u8] = include_bytes!("testdata/fw_board.dtb");
    const DTBO: &[u8] = include_bytes!("testdata/fw_overlay.dtbo");
    const FIT: &[u8] = include_bytes!("testdata/fw_images.fit");
    const UIMG: &[u8] = include_bytes!("testdata/fw_kernel.uimg");
    const B0: &[u8] = include_bytes!("testdata/fw_boot_v0.img");
    const B2: &[u8] = include_bytes!("testdata/fw_boot_v2.img");
    const B4: &[u8] = include_bytes!("testdata/fw_boot_v4.img");
    const PDB: &[u8] = include_bytes!("testdata/dev_sample.pdb");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s.iter().flat_map(|s| s.rows.iter()).find(|(k, _)| k == key || k.starts_with(&format!("{key} (")) ).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            None => panic!("{key}"),
        }
    }

    #[test]
    fn device_tree_matches_dtc() {
        assert_eq!(label(DTB), "Device tree blob (DTB)");
        assert_eq!((kv(DTB, "Model").as_str(), kv(DTB, "Compatible").as_str(), kv(DTB, "CPUs").as_str(), kv(DTB, "Memory nodes").as_str()), ("Test Board", "acme,board | acme,soc", "2 (arm,cortex-a53)", "1"));
        assert_eq!((kv(DTB, "Nodes").as_str(), kv(DTB, "Devices with a driver match").as_str(), kv(DTB, "Disabled devices").as_str()), ("8", "4", "1"));
        assert_eq!(label(DTBO), "Device tree overlay (DTBO)");
        assert_eq!(kv(DTBO, "Overlay"), "yes");
    }

    #[test]
    fn bootargs_value_is_never_shown() {
        assert_eq!(kv(DTB, "Kernel arguments (bootargs)"), "present");
        for f in [DTB, B0, B2, B4] {
            let dump = format!("{:?}", parse(f).unwrap().iter().map(|s| s.rows.clone()).collect::<Vec<_>>());
            assert!(!dump.contains("ttyS0") && !dump.contains("androidboot"));
        }
    }

    #[test]
    fn fit_lists_images() {
        assert_eq!(label(FIT), "FIT image (U-Boot)");
        assert_eq!((kv(FIT, "Images").as_str(), kv(FIT, "Default configuration").as_str(), kv(FIT, "Description").as_str()), ("2", "conf-1", "Test FIT"));
        assert_eq!(kv(FIT, "Images (2)"), "kernel-1: kernel arm64 linux (4.00 KiB), hash sha256 | fdt-1: flat_dt arm64 (732 B), hash crc32");
    }

    #[test]
    fn uimage_matches_dumpimage() {
        assert_eq!((kv(UIMG, "Image name").as_str(), kv(UIMG, "Type").as_str(), kv(UIMG, "Architecture").as_str(), kv(UIMG, "OS").as_str(), kv(UIMG, "Load address").as_str()), ("Test Kernel", "kernel", "AArch64", "Linux", "0x80080000"));
        assert_eq!((kv(UIMG, "Header CRC").as_str(), kv(UIMG, "Data CRC").as_str()), ("ok", "ok"));
        let mut bad = UIMG.to_vec();
        bad[100] ^= 1;
        assert_eq!(kv(&bad, "Data CRC"), "mismatch");
        assert_eq!(kv(&UIMG[..100], "Data CRC"), "truncated");
    }

    #[test]
    fn android_boot_matches_unpack_bootimg() {
        assert_eq!((kv(B0, "Header version").as_str(), kv(B0, "Page size").as_str(), kv(B0, "Product name").as_str(), kv(B0, "Android version").as_str(), kv(B0, "Security patch level").as_str()), ("0", "2048", "testboard", "13.0.0", "2026-01"));
        assert_eq!((kv(B2, "Header version").as_str(), kv(B2, "DTB size").as_str(), kv(B2, "Kernel size").as_str(), kv(B2, "Ramdisk size").as_str()), ("2", "732 B", "4.00 KiB", "4 B"));
        assert_eq!((kv(B4, "Header version").as_str(), kv(B4, "Android version").as_str(), kv(B4, "Security patch level").as_str()), ("4", "14.0.0", "2026-03"));
    }

    #[test]
    fn pdb_matches_llvm_pdbutil() {
        assert_eq!(label(PDB), "Windows program database (PDB)");
        assert_eq!((kv(PDB, "Streams").as_str(), kv(PDB, "Block size").as_str(), kv(PDB, "Machine").as_str(), kv(PDB, "Modules").as_str()), ("15", "4096", "x64", "2"));
        assert_eq!(kv(PDB, "GUID / age"), "e44ebfe479b164774c4c44205044422e / 1");
        assert!(!format!("{:?}", parse(PDB).unwrap()).contains("p.obj"));
    }

    #[test]
    fn damaged_input_does_not_panic() {
        for f in [DTB, DTBO, FIT, UIMG, B0, B2, B4, PDB] {
            for n in (0..f.len().min(2000)).step_by(13) { let _ = parse(&f[..n]); }
            let mut b = f.to_vec();
            for i in (0..b.len().min(1800)).step_by(7) { b[i] ^= 0xff; let _ = parse(&b); }
        }
    }
}
