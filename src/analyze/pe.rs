use super::certs;
use crate::model::*;
use goblin::pe::PE;

fn machine(m: u16) -> String {
    match m {
        0x14c => "x86 (i386)".into(), 0x8664 => "x86-64 (AMD64)".into(), 0x1c0 => "ARM".into(),
        0x1c4 => "ARMv7 Thumb-2".into(), 0xaa64 => "ARM64".into(), 0x200 => "Itanium".into(),
        0x5064 => "RISC-V 64".into(), 0x166 => "MIPS".into(), 0xebc => "EFI byte code".into(),
        n => format!("{n:#x}"),
    }
}

fn subsystem(s: u16) -> String {
    match s {
        1 => "Native".into(), 2 => "Windows GUI".into(), 3 => "Windows console".into(), 5 => "OS/2 console".into(),
        7 => "POSIX console".into(), 9 => "Windows CE".into(), 10 => "EFI application".into(),
        11 => "EFI boot service driver".into(), 12 => "EFI runtime driver".into(), 13 => "EFI ROM".into(),
        14 => "Xbox".into(), 16 => "Windows boot application".into(), n => format!("{n}"),
    }
}

/// goblin does not parse resources; scrape VS_VERSION_INFO string entries (UTF-16LE key → value).
fn version_info(data: &[u8]) -> Vec<(String, String)> {
    const KEYS: [&str; 10] = ["CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright",
        "OriginalFilename", "ProductName", "ProductVersion", "Comments", "LegalTrademarks"];
    let mut out = Vec::new();
    for key in KEYS {
        let pat: Vec<u8> = key.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        if let Some(p) = data.windows(pat.len()).position(|w| w == pat.as_slice()) {
            let mut v = p + pat.len() + 2; // skip key terminator
            v = (v + 3) & !3; // DWORD alignment
            let mut units = Vec::new();
            while let Some(u) = le16(data, v + units.len() * 2) {
                if u == 0 || units.len() > 512 { break; }
                units.push(u);
            }
            let val = String::from_utf16_lossy(&units);
            if !val.is_empty() { out.push((key.to_string(), val)); }
        }
    }
    out
}

pub fn parse(data: &[u8]) -> Result<Vec<Section>, String> {
    let pe = PE::parse(data).map_err(|e| e.to_string())?;
    let coff = &pe.header.coff_header;
    let mut s = Section::new("PE header");
    s.kv("Format", if pe.is_64 { "PE32+ (64-bit)" } else { "PE32 (32-bit)" });
    s.kv("Machine", machine(coff.machine));
    s.kv("Kind", if pe.is_lib { "DLL / library" } else { "Executable" });
    s.kv("Compile timestamp", fmt_unix(coff.time_date_stamp as i64));
    s.kv("Entry point (RVA)", format!("{:#x}", pe.entry));
    s.kv("Image base", format!("{:#x}", pe.image_base));
    s.kv("Sections", coff.number_of_sections);
    s.kv("COFF symbols", coff.number_of_symbol_table);
    let mut hd = Section::new("Hardening");
    let mut hints = Vec::new();
    let mut cert_section: Option<Section> = None;
    if let Some(oh) = &pe.header.optional_header {
        let w = &oh.windows_fields;
        let st = &oh.standard_fields;
        s.kv("Subsystem", subsystem(w.subsystem));
        s.kv("Linker version", format!("{}.{}", st.major_linker_version, st.minor_linker_version));
        s.kv("Min. OS version", format!("{}.{}", w.major_operating_system_version, w.minor_operating_system_version));
        s.kv("Subsystem version", format!("{}.{}", w.major_subsystem_version, w.minor_subsystem_version));
        s.kv("Size of image", human_size(w.size_of_image as u64));
        s.kv("Checksum", format!("{:#x}", w.check_sum));
        let dc = w.dll_characteristics;
        hd.kv("ASLR (dynamic base)", yn(dc & 0x0040 != 0));
        hd.kv("High-entropy ASLR", yn(dc & 0x0020 != 0));
        hd.kv("DEP / NX compatible", yn(dc & 0x0100 != 0));
        hd.kv("Control Flow Guard", yn(dc & 0x4000 != 0));
        hd.kv("Force integrity", yn(dc & 0x0080 != 0));
        hd.kv("No SEH", yn(dc & 0x0400 != 0));
        hd.kv("AppContainer", yn(dc & 0x1000 != 0));
        hd.kv("Terminal Server aware", yn(dc & 0x8000 != 0));
        let dd = &oh.data_directories;
        if dd.get_clr_runtime_header().is_some() { hints.push(".NET assembly (CLR)".to_string()); }
        if let Some(c) = dd.get_certificate_table() {
            hd.kv("Authenticode signature", format!("present ({} bytes)", c.size));
            if let Some(rows) = super::authenticode::verify(data) {
                for (k, v) in rows { hd.kv(k, v); }
                hd.kv("Authenticode trust", "chain, revocation and timestamps are not checked");
            }
            if let Some(blob) = (c.virtual_address as usize).checked_add(c.size as usize).and_then(|e| data.get(c.virtual_address as usize..e)) {
                let cs = certs::to_section("Signing certificates", &certs::scan(blob.get(8..).unwrap_or(blob)));
                if !cs.is_empty() { cert_section = Some(cs); }
            }
        } else {
            hd.kv("Authenticode signature", "none");
        }
    }
    finish(pe, data, s, hd, hints, cert_section)
}

fn finish(pe: PE, data: &[u8], mut s: Section, hd: Section, mut hints: Vec<String>, certs: Option<Section>) -> Result<Vec<Section>, String> {
    if let Some(dbg) = pe.debug_data.as_ref().and_then(|d| d.codeview_pdb70_debug_info) {
        s.kv("PDB path", String::from_utf8_lossy(dbg.filename).trim_end_matches('\0'));
        s.kv("PDB GUID / age", format!("{} / {}", hex(&dbg.signature), dbg.age));
    }
    let mut sec_rows = Vec::new();
    for sec in &pe.sections {
        let name = sec.name().unwrap_or("?");
        let off = sec.pointer_to_raw_data as usize;
        let raw = data.get(off..off + sec.size_of_raw_data as usize).unwrap_or(&[]);
        let e = entropy(raw);
        let c = sec.characteristics;
        sec_rows.push(format!("{name}  vsize={}  raw={}  entropy={e:.2}  {}{}{}{}", sec.virtual_size, sec.size_of_raw_data,
            if c & 0x4000_0000 != 0 { "R" } else { "-" }, if c & 0x8000_0000 != 0 { "W" } else { "-" },
            if c & 0x2000_0000 != 0 { "X" } else { "-" }, if e > 7.2 { "  (high entropy: packed/encrypted?)" } else { "" }));
        if name.starts_with("UPX") || name == ".aspack" || name == ".themida" || name == ".vmp0" {
            hints.push(format!("packer section {name}"));
        }
    }
    let mut out = vec![s, hd];
    if !hints.is_empty() { let mut h = Section::new("Hints"); h.kv("Detected", hints.join(", ")); out.push(h); }
    if let Some(c) = certs { out.push(c); }
    if let Some(clr) = pe.header.optional_header.and_then(|oh| oh.data_directories.get_clr_runtime_header().map(|c| c.virtual_address)) {
        if let Some(v) = super::dotnet::parse(&pe, data, clr) { out.extend(v); }
    }
    let vi = version_info(data);
    if !vi.is_empty() { let mut v = Section::new("Version info"); for (k, x) in vi { v.kv(&k, x); } out.push(v); }
    let mut imp: Vec<(String, usize)> = Vec::new();
    for i in &pe.imports {
        let d = i.dll.to_string();
        match imp.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&d)) { Some(e) => e.1 += 1, None => imp.push((d, 1)) }
    }
    let mut dep = Section::new("Imports & exports");
    dep.list("Imported DLLs", imp.iter().map(|(d, n)| format!("{d}  ({n} functions)")).collect());
    dep.list("Imported functions", pe.imports.iter().map(|i| format!("{}!{}", i.dll, i.name)).collect());
    dep.list("Exported functions", pe.exports.iter().filter_map(|e| e.name.map(String::from)).collect());
    out.push(dep);
    let imports: Vec<(String, String, Option<u16>)> = pe.imports.iter().map(|i| (i.dll.to_string(), i.name.to_string(), if i.name.starts_with("ORDINAL ") { Some(i.ordinal) } else { None })).collect();
    out.extend(super::pehash::sections(data, &imports));
    let mut ls = Section::new("Sections");
    ls.list("Section table", sec_rows);
    out.push(ls);
    Ok(out)
}
