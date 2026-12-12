//! Linux ELF core dumps: which program crashed, the signal and fault address, thread count and mapped files. Memory and command-line arguments are never shown.
use crate::model::*;
use std::collections::BTreeSet;

const NT_PRSTATUS: u32 = 1;
const NT_PRPSINFO: u32 = 3;
const NT_SIGINFO: u32 = 0x5349_4749;
const NT_FILE: u32 = 0x4649_4c45;

fn notes(d: &[u8]) -> Vec<(u32, &[u8])> {
    let mut v = Vec::new();
    let (Some(phoff), Some(phsz), Some(phnum)) = (le64(d, 32), le16(d, 54), le16(d, 56)) else { return v };
    for i in 0..phnum.min(4096) as u64 {
        let h = (phoff + i * phsz as u64) as usize;
        if le32(d, h) != Some(4) { continue }
        let (Some(off), Some(sz)) = (le64(d, h + 8), le64(d, h + 32)) else { continue };
        let Some(mut n) = d.get(off as usize..(off as usize).saturating_add(sz as usize).min(d.len())) else { continue };
        while n.len() >= 12 && v.len() < 4096 {
            let (nsz, dsz, ty) = (le32(n, 0).unwrap_or(0) as usize, le32(n, 4).unwrap_or(0) as usize, le32(n, 8).unwrap_or(0));
            let name_end = 12usize.saturating_add(nsz.saturating_add(3) & !3);
            let end = name_end.saturating_add(dsz.saturating_add(3) & !3);
            let Some(name) = n.get(12..12 + nsz) else { break };
            if name.starts_with(b"CORE") { if let Some(desc) = n.get(name_end..name_end.saturating_add(dsz)) { v.push((ty, desc)); } }
            if end > n.len() { break }
            n = &n[end..];
        }
    }
    v
}

fn signal(n: i32) -> String {
    let name = match n { 1 => "SIGHUP", 2 => "SIGINT", 3 => "SIGQUIT", 4 => "SIGILL", 5 => "SIGTRAP", 6 => "SIGABRT", 7 => "SIGBUS", 8 => "SIGFPE", 9 => "SIGKILL", 10 => "SIGUSR1", 11 => "SIGSEGV", 12 => "SIGUSR2", 13 => "SIGPIPE", 14 => "SIGALRM", 15 => "SIGTERM", 24 => "SIGXCPU", 25 => "SIGXFSZ", 31 => "SIGSYS", _ => "" };
    if name.is_empty() { n.to_string() } else { format!("{n} ({name})") }
}

pub fn sections(d: &[u8]) -> Vec<Section> {
    let mut s = Section::new("Core dump");
    if d.get(4) != Some(&2) || d.get(5) != Some(&1) { s.kv("Note", "only 64-bit little-endian core files are described"); return vec![s] }
    let machine = le16(d, 18).unwrap_or(0);
    let ns = notes(d);
    let find = |t: u32| ns.iter().find(|(ty, _)| *ty == t).map(|(_, b)| *b);
    if let Some(p) = find(NT_PRPSINFO) {
        let name: String = p.get(40..56).unwrap_or(&[]).iter().take_while(|&&c| c != 0).map(|&c| c as char).filter(|c| !c.is_control()).collect();
        if !name.is_empty() { s.kv("Program", name); }
        if let (Some(u), Some(g)) = (le32(p, 16), le32(p, 20)) { s.kv("Run as (uid / gid)", format!("{u} / {g}")); }
    }
    let threads: Vec<&[u8]> = ns.iter().filter(|(t, _)| *t == NT_PRSTATUS).map(|(_, b)| *b).collect();
    s.kv("Threads", threads.len());
    if let Some(p) = threads.first() {
        if let (Some(pid), Some(ppid)) = (le32(p, 32), le32(p, 36)) { s.kv("Process / parent ID", format!("{pid} / {ppid}")); }
        let (pc, sp) = match machine { 62 => (240, 264), 183 => (368, 360), _ => (0, 0) };
        if pc > 0 { if let (Some(a), Some(b)) = (le64(p, pc), le64(p, sp)) { s.kv("Instruction pointer", format!("{a:#x}")).kv("Stack pointer", format!("{b:#x}")); } }
        if let (Some(sig), None) = (le32(p, 0), find(NT_SIGINFO)) { s.kv("Signal", signal(sig as i32)); }
    }
    if let Some(p) = find(NT_SIGINFO) {
        let (sig, code) = (le32(p, 0).unwrap_or(0) as i32, le32(p, 8).unwrap_or(0) as i32);
        let why = match (sig, code) { (11, 1) => ", address not mapped", (11, 2) => ", invalid permissions", (7, 1) => ", invalid address alignment", (8, 1) => ", integer divide by zero", (_, 0) => ", sent by kill or similar", (_, -6) => ", sent by abort or raise", _ => "" };
        s.kv("Signal", format!("{}{why}", signal(sig)));
        if matches!(sig, 4 | 7 | 8 | 11) {
            if let Some(a) = le64(p, 16) { s.kv("Fault address", if a == 0 { "0x0 (null pointer)".to_string() } else { format!("{a:#x}") }); }
        }
    }
    if let (Some(phoff), Some(phsz), Some(phnum)) = (le64(d, 32), le16(d, 54), le16(d, 56)) {
        let (mut n, mut mem, mut file, mut cut) = (0u64, 0u64, 0u64, false);
        for i in 0..phnum.min(65535) as u64 {
            let h = (phoff + i * phsz as u64) as usize;
            if le32(d, h) != Some(1) { continue }
            let (off, filesz, memsz) = (le64(d, h + 8).unwrap_or(0), le64(d, h + 32).unwrap_or(0), le64(d, h + 40).unwrap_or(0));
            n += 1; mem = mem.saturating_add(memsz); file = file.saturating_add(filesz);
            if off.saturating_add(filesz) > d.len() as u64 { cut = true; }
        }
        s.kv("Memory segments", n).kv("Memory address space", human_size(mem)).kv("Memory stored in file", human_size(file));
        if cut { s.kv("Note", "the file is truncated: some memory segments are missing (common when a core size limit applies)"); }
    }
    if let Some(p) = find(NT_FILE) {
        if let (Some(c), Some(_)) = (le64(p, 0), le64(p, 8)) {
            let names = p.get(16usize.saturating_add((c as usize).saturating_mul(24))..).unwrap_or(&[]);
            let set: BTreeSet<String> = names.split(|&b| b == 0).filter(|x| !x.is_empty()).take(c.min(100_000) as usize).map(|x| String::from_utf8_lossy(x).chars().filter(|c| !c.is_control()).take(200).collect()).collect();
            s.kv("File mappings", c);
            s.list("Mapped files", cap(set.into_iter().collect(), 40));
        }
    }
    vec![s]
}

#[cfg(test)]
mod tests {
    use super::*;
    const C: &[u8] = include_bytes!("testdata/core_segv.core");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_gdb() {
        let s = sections(C);
        assert_eq!((kv(&s, "Program").as_str(), kv(&s, "Threads").as_str(), kv(&s, "Process / parent ID").as_str()), ("crashme", "1", "5722 / 5721"));
        assert_eq!(kv(&s, "Signal"), "11 (SIGSEGV), address not mapped");
        assert_eq!(kv(&s, "Fault address"), "0x0 (null pointer)");
        assert_eq!((kv(&s, "Instruction pointer").as_str(), kv(&s, "Stack pointer").as_str()), ("0x55803410614a", "0x7ffc33815bc0"));
        assert_eq!(kv(&s, "File mappings"), "15");
        assert!(kv(&s, "Mapped files").contains("/tmp/core/crashme"));
        assert!(kv(&s, "Note").contains("truncated"));
    }

    #[test]
    fn never_shows_command_line_and_survives_damage() {
        let s = sections(C);
        assert!(!s[0].rows.iter().any(|(_, v)| format!("{v:?}").contains("boom")));
        for c in (0..C.len()).step_by(97) { let _ = sections(&C[..c]); }
        let mut m = C.to_vec();
        for i in (32..400).step_by(5) { m[i] = 0xff; }
        let _ = sections(&m);
    }
}
