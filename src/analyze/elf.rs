use crate::model::*;
use goblin::elf::{dynamic, header, program_header, Elf};

/// The UPX header sits near the start; the packer trailer near the end.
fn has_upx_magic(d: &[u8]) -> bool {
    const EDGE: usize = 64 << 10;
    let has = |w: &[u8]| w.windows(4).any(|x| x == b"UPX!");
    has(&d[..d.len().min(EDGE)]) || has(&d[d.len().saturating_sub(EDGE)..])
}

fn osabi(v: u8) -> String {
    match v {
        0 => "UNIX System V".into(), 1 => "HP-UX".into(), 2 => "NetBSD".into(), 3 => "Linux (GNU)".into(),
        6 => "Solaris".into(), 9 => "FreeBSD".into(), 12 => "OpenBSD".into(), 64 => "ARM EABI".into(),
        97 => "ARM".into(), 255 => "Standalone".into(), n => format!("{n}"),
    }
}

fn build_id(elf: &Elf, data: &[u8]) -> Option<String> {
    for sh in &elf.section_headers {
        if elf.shdr_strtab.get_at(sh.sh_name) == Some(".note.gnu.build-id") {
            let b = data.get(sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize)?;
            let rd = |o: usize| if elf.little_endian { le32(b, o) } else { be32(b, o) };
            let namesz = rd(0)? as usize;
            let descsz = rd(4)? as usize;
            let start = 12 + ((namesz + 3) & !3);
            return Some(hex(b.get(start..start + descsz)?));
        }
    }
    None
}

pub fn parse(data: &[u8]) -> Result<Vec<Section>, String> {
    let elf = Elf::parse(data).map_err(|e| e.to_string())?;
    let h = &elf.header;
    let mut s = Section::new("ELF header");
    s.kv("Class", if elf.is_64 { "64-bit" } else { "32-bit" });
    s.kv("Endianness", if elf.little_endian { "little" } else { "big" });
    s.kv("Type", header::et_to_str(h.e_type));
    s.kv("Machine", header::machine_to_str(h.e_machine));
    s.kv("OS/ABI", osabi(h.e_ident[header::EI_OSABI]));
    if h.e_type == header::ET_CORE {
        let mut v = vec![s];
        v.extend(super::elfcore::sections(data));
        return Ok(v);
    }
    s.kv("Entry point", format!("{:#x}", h.e_entry));
    s.kv("Program headers", h.e_phnum);
    s.kv("Section headers", h.e_shnum);
    if let Some(i) = elf.interpreter { s.kv("Interpreter", i); }
    if let Some(i) = elf.soname { s.kv("SONAME", i); }
    if !elf.rpaths.is_empty() { s.kv("RPATH", elf.rpaths.join(":")); }
    if !elf.runpaths.is_empty() { s.kv("RUNPATH", elf.runpaths.join(":")); }
    if let Some(b) = build_id(&elf, data) { s.kv("Build ID", b); }

    // Section names
    let secs: Vec<(String, &goblin::elf::SectionHeader)> = elf.section_headers.iter()
        .map(|sh| (elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string(), sh)).collect();
    let has = |n: &str| secs.iter().any(|(x, _)| x == n);

    for (name, sh) in &secs {
        if name == ".comment" {
            if let Some(b) = data.get(sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize) {
                let v: Vec<String> = b.split(|&c| c == 0).filter(|x| !x.is_empty())
                    .map(|x| String::from_utf8_lossy(x).into_owned()).collect();
                s.list("Compiler / toolchain", v);
            }
        }
    }

    // Hardening
    let mut hd = Section::new("Hardening");
    let (mut nx, mut relro) = (None, false);
    for p in &elf.program_headers {
        if p.p_type == program_header::PT_GNU_STACK { nx = Some(p.p_flags & program_header::PF_X == 0); }
        if p.p_type == program_header::PT_GNU_RELRO { relro = true; }
    }
    let (mut bind_now, mut df1_pie) = (false, false);
    if let Some(d) = &elf.dynamic {
        bind_now = d.info.flags & dynamic::DF_BIND_NOW != 0 || d.info.flags_1 & dynamic::DF_1_NOW != 0;
        df1_pie = d.info.flags_1 & 0x0800_0000 != 0;
    }
    let dynnames: Vec<&str> = elf.dynsyms.iter().filter_map(|s| elf.dynstrtab.get_at(s.st_name)).collect();
    let pie = h.e_type == header::ET_DYN && (df1_pie || elf.interpreter.is_some());
    hd.kv("PIE", if pie { "yes (position independent executable)" } else if h.e_type == header::ET_DYN { "shared object" } else { "no" });
    hd.kv("NX (non-exec stack)", nx.map(yn).unwrap_or("unknown"));
    hd.kv("RELRO", if relro { if bind_now { "full" } else { "partial" } } else { "none" });
    hd.kv("Stack canary", yn(dynnames.contains(&"__stack_chk_fail")));
    hd.kv("FORTIFY_SOURCE", yn(dynnames.iter().any(|n| n.ends_with("_chk") && n.starts_with("__"))));
    hd.kv("Stripped", yn(!elf.section_headers.iter().any(|s| s.sh_type == goblin::elf::section_header::SHT_SYMTAB)));
    hd.kv("Debug info", yn(secs.iter().any(|(n, _)| n.starts_with(".debug_"))));

    // Hints about origin / packing
    let mut hints = Vec::new();
    if has(".gopclntab") || has(".go.buildinfo") || has(".note.go.buildid") { hints.push("Go".to_string()); }
    if dynnames.iter().any(|n| n.contains("rust_eh_personality")) || has(".rustc") { hints.push("Rust".into()); }
    if dynnames.iter().any(|n| n.starts_with("_ZN") || n.starts_with("_ZS")) { hints.push("C++ symbols".into()); }
    if has(".note.ABI-tag") { hints.push("glibc-linked".into()); }
    if has_upx_magic(data) { hints.push("UPX packed".into()); }
    if data.get(8..10) == Some(b"AI") { hints.push(format!("AppImage type {}", data.get(10).copied().unwrap_or(0))); }
    let mut out = vec![s, hd];
    if !hints.is_empty() { let mut x = Section::new("Hints"); x.kv("Detected", hints.join(", ")); out.push(x); }

    // Libraries, symbols, segments, sections
    let mut l = Section::new("Dependencies & symbols");
    l.list("Needed libraries", elf.libraries.iter().map(|x| x.to_string()).collect());
    let imports: Vec<String> = elf.dynsyms.iter().filter(|s| s.st_shndx == 0)
        .filter_map(|s| elf.dynstrtab.get_at(s.st_name)).filter(|n| !n.is_empty()).map(String::from).collect();
    let exports: Vec<String> = elf.dynsyms.iter().filter(|s| s.st_shndx != 0 && s.st_value != 0)
        .filter_map(|s| elf.dynstrtab.get_at(s.st_name)).filter(|n| !n.is_empty()).map(String::from).collect();
    l.list("Imported symbols", imports);
    l.list("Exported symbols", exports);
    l.kv("Static symbols (.symtab)", elf.syms.len());
    out.push(l);

    let mut seg = Section::new("Layout");
    seg.list("Segments", elf.program_headers.iter().map(|p| format!(
        "{}  vaddr={:#x}  filesz={}  flags={}{}{}", program_header::pt_to_str(p.p_type), p.p_vaddr, p.p_filesz,
        if p.p_flags & 4 != 0 { "r" } else { "-" }, if p.p_flags & 2 != 0 { "w" } else { "-" },
        if p.p_flags & 1 != 0 { "x" } else { "-" })).collect());
    seg.list("Sections", secs.iter().map(|(n, sh)| format!(
        "{}  size={}  entropy={:.2}", if n.is_empty() { "(null)" } else { n }, sh.sh_size,
        if sh.sh_type == 8 { 0.0 } else { data.get(sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize).map(entropy).unwrap_or(0.0) })).collect());
    out.push(seg);
    Ok(out)
}

/// AppImage type 2: the SquashFS image starts right after the ELF section header table.
pub fn appimage_squashfs_offset(data: &[u8]) -> Option<usize> {
    if data.get(8..10) != Some(b"AI") { return None; }
    let (shoff, shentsize, shnum) = if data.get(4) == Some(&2) {
        (le64(data, 0x28)? as usize, le16(data, 0x3A)? as usize, le16(data, 0x3C)? as usize)
    } else {
        (le32(data, 0x20)? as usize, le16(data, 0x2E)? as usize, le16(data, 0x30)? as usize)
    };
    Some(shoff + shentsize * shnum)
}

#[cfg(test)]
mod tests {
    use super::has_upx_magic;

    #[test]
    fn upx_magic_only_at_edges() {
        let mut d = vec![0u8; 1 << 20];
        assert!(!has_upx_magic(&d));
        d[100..104].copy_from_slice(b"UPX!");
        assert!(has_upx_magic(&d));
        d[100..104].fill(0);
        let n = d.len();
        d[n - 50..n - 46].copy_from_slice(b"UPX!");
        assert!(has_upx_magic(&d));
        d[n - 50..n - 46].fill(0);
        d[500_000..500_004].copy_from_slice(b"UPX!");
        assert!(!has_upx_magic(&d));
    }
}
