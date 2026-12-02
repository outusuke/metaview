use crate::model::*;
use goblin::mach::{cputype, header, load_command::CommandVariant, Mach, MachO, SingleArch};

fn one(m: &MachO, prefix: &str, s: &mut Section) {
    let h = &m.header;
    let p = |k: &str| if prefix.is_empty() { k.to_string() } else { format!("[{prefix}] {k}") };
    s.kv(&p("CPU"), cputype::get_arch_name_from_types(h.cputype(), h.cpusubtype()).unwrap_or("unknown"));
    s.kv(&p("File type"), header::filetype_to_str(h.filetype));
    s.kv(&p("Bits"), if m.is_64 { "64" } else { "32" });
    s.kv(&p("Load commands"), h.ncmds);
    s.kv(&p("Entry point"), format!("{:#x}", m.entry));
    if let Some(n) = m.name { s.kv(&p("Install name"), n); }
    for lc in &m.load_commands {
        match &lc.command {
            CommandVariant::Uuid(u) => { s.kv(&p("UUID"), hex(&u.uuid)); }
            CommandVariant::CodeSignature(_) => { s.kv(&p("Code signature"), "present"); }
            CommandVariant::EncryptionInfo32(e) => { s.kv(&p("Encrypted (FairPlay)"), yn(e.cryptid != 0)); }
            CommandVariant::EncryptionInfo64(e) => { s.kv(&p("Encrypted (FairPlay)"), yn(e.cryptid != 0)); }
            CommandVariant::VersionMinMacosx(v) => { s.kv(&p("Min macOS"), format!("{}.{}.{}", v.version >> 16, (v.version >> 8) & 0xff, v.version & 0xff)); }
            CommandVariant::VersionMinIphoneos(v) => { s.kv(&p("Min iOS"), format!("{}.{}.{}", v.version >> 16, (v.version >> 8) & 0xff, v.version & 0xff)); }
            _ => {}
        }
    }
    let pie = h.flags & header::MH_PIE != 0;
    s.kv(&p("PIE"), yn(pie));
    s.kv(&p("Two-level namespace"), yn(h.flags & header::MH_TWOLEVEL != 0));
    s.kv(&p("Allows stack execution"), yn(h.flags & header::MH_ALLOW_STACK_EXECUTION != 0));
    s.kv(&p("No heap execution"), yn(h.flags & header::MH_NO_HEAP_EXECUTION != 0));
}

pub fn parse(data: &[u8]) -> Result<Vec<Section>, String> {
    let mach = Mach::parse(data).map_err(|e| e.to_string())?;
    let mut s = Section::new("Mach-O header");
    let mut libs = Vec::new();
    let mut rpaths = Vec::new();
    let mut segs = Vec::new();
    let mut exports = Vec::new();
    let mut collect = |m: &MachO| {
        libs.extend(m.libs.iter().filter(|l| **l != "self").map(|l| l.to_string()));
        rpaths.extend(m.rpaths.iter().map(|l| l.to_string()));
        for seg in &m.segments {
            segs.push(format!("{}  vmsize={}  filesize={}", seg.name().unwrap_or("?"), seg.vmsize, seg.filesize));
        }
        if let Ok(ex) = m.exports() { exports.extend(ex.into_iter().map(|e| e.name)); }
    };
    match &mach {
        Mach::Binary(m) => { one(m, "", &mut s); collect(m); }
        Mach::Fat(f) => {
            s.kv("Container", format!("Universal (fat) binary, {} architectures", f.narches));
            for i in 0..f.narches {
                match f.get(i) {
                    Ok(SingleArch::MachO(m)) => { one(&m, &format!("arch {i}"), &mut s); collect(&m); }
                    Ok(SingleArch::Archive(_)) => { s.kv(&format!("[arch {i}]"), "static archive"); }
                    Err(e) => { s.kv(&format!("[arch {i}]"), format!("error: {e}")); }
                }
            }
        }
    }
    let mut d = Section::new("Dependencies");
    libs.sort(); libs.dedup();
    d.list("Linked libraries", libs);
    d.list("Rpaths", rpaths);
    d.list("Exported symbols", exports);
    d.list("Segments", segs);
    Ok(vec![s, d])
}
