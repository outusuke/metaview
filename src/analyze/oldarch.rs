//! LZOP, lzip, ARJ and LHA/LZH archives.
use crate::model::*;

#[derive(PartialEq, Clone, Copy)]
enum F { Lzop, Lzip, Arj, Lha }

const LZOP_MAGIC: &[u8] = b"\x89LZO\0\r\n\x1a\n";
const MAX_ENTRIES: usize = 100_000;

fn which(d: &[u8]) -> Option<F> {
    if d.starts_with(LZOP_MAGIC) && d.len() >= 30 { return Some(F::Lzop) }
    if d.starts_with(b"LZIP") && d.len() >= 26 && d[4] <= 1 && (12..=29).contains(&(d[5] & 31)) { return Some(F::Lzip) }
    if d.starts_with(&[0x60, 0xea]) && d.len() >= 40 && le16(d, 2).is_some_and(|n| (30..=2600).contains(&n)) && d[4] as u16 <= le16(d, 2).unwrap() && d[10] == 2 { return Some(F::Arj) }
    if d.len() >= 24 && d[2] == b'-' && d[3] == b'l' && matches!(d[4], b'h' | b'z') && d[6] == b'-' && d[20] <= 2 { return Some(F::Lha) }
    None
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) { Some(F::Lzop) => "lzop compressed data", Some(F::Lzip) => "lzip compressed data", Some(F::Arj) => "ARJ archive", Some(F::Lha) => "LHA / LZH archive", None => "Archive" }
}

fn cstr(d: &[u8], p: usize) -> (String, usize) {
    let tail = d.get(p..).unwrap_or(&[]);
    let n = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
    (String::from_utf8_lossy(&tail[..n]).chars().filter(|c| !c.is_control()).collect(), p + n + 1)
}

fn ratio(packed: u64, orig: u64) -> String { if orig == 0 { "n/a".into() } else { format!("{:.1}%", packed as f64 * 100.0 / orig as f64) } }

fn lzop(d: &[u8], s: &mut Section) {
    let ver = be16(d, 9).unwrap_or(0);
    let mut p = 9 + 2 + 2;
    s.kv("lzop version", format!("{:x}.{:02x}", ver >> 12, (ver >> 4) & 0xff));
    if ver >= 0x0940 { p += 2 }
    let method = d[p];
    p += 1;
    let level = if ver >= 0x0940 { p += 1; Some(d[p - 1]) } else { None };
    let Some(flags) = be32(d, p) else { return };
    p += 4;
    if flags & 0x800 != 0 { p += 4 }
    let mode = be32(d, p).unwrap_or(0);
    p += 4;
    let mtime = be32(d, p).unwrap_or(0);
    p += if ver >= 0x0940 { 8 } else { 4 };
    let nl = *d.get(p).unwrap_or(&0) as usize;
    let name = d.get(p + 1..p + 1 + nl).map(|b| String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).collect::<String>()).unwrap_or_default();
    p += 1 + nl + 4;
    let m = match method { 1 => "LZO1X-1".to_string(), 2 => "LZO1X-1 (15)".to_string(), 3 => "LZO1X-999".to_string(), n => format!("method {n}") };
    s.kv("Method", m);
    if let Some(l) = level { s.kv("Level", l); }
    if !name.is_empty() { s.kv("Original name", name); }
    if mtime > 0 { s.kv("Modified", fmt_unix(mtime as i64)); }
    s.kv("Mode", format!("{:o}", mode & 0o7777));
    let (dsum, csum) = (flags & 0x101 != 0, flags & 0x202 != 0);
    s.kv("Checksums", if dsum || csum { "yes" } else { "none" });
    let (mut usize_total, mut blocks) = (0u64, 0u64);
    while blocks < 10_000_000 {
        let Some(u) = be32(d, p) else { break };
        if u == 0 { break }
        let Some(c) = be32(d, p + 4) else { break };
        p += 8;
        if dsum { p += 4 }
        if csum && c < u { p += 4 }
        let Some(np) = p.checked_add(c as usize) else { break };
        if np > d.len() { break }
        p = np;
        usize_total += u as u64;
        blocks += 1;
    }
    s.kv("Blocks", blocks).kv("Uncompressed size", human_size(usize_total)).kv("Compressed size", human_size(d.len() as u64)).kv("Ratio", ratio(d.len() as u64, usize_total));
}

fn lzip(d: &[u8], s: &mut Section) {
    let b = d[5];
    let dict = (1u64 << (b & 31)) - (((b >> 5) as u64) << (b & 31)) / 16;
    s.kv("Version", d[4]).kv("Dictionary size", human_size(dict));
    let (mut end, mut members, mut orig) = (d.len(), 0u32, 0u64);
    while end >= 26 && members < 100_000 {
        let (Some(size), Some(msize)) = (le64(d, end - 16), le64(d, end - 8)) else { break };
        if msize < 26 || msize > end as u64 || d.get(end - msize as usize..end - msize as usize + 4) != Some(b"LZIP") { break }
        orig += size;
        end -= msize as usize;
        members += 1;
        if end == 0 { break }
    }
    if members == 0 { return }
    s.kv("Members", members).kv("Uncompressed size", human_size(orig)).kv("Compressed size", human_size(d.len() as u64)).kv("Ratio", ratio(d.len() as u64, orig));
}

fn arj_block(d: &[u8], p: usize) -> Option<(&[u8], usize)> {
    if d.get(p..p + 2)? != [0x60, 0xea] { return None }
    let bs = le16(d, p + 2)? as usize;
    if bs == 0 { return None }
    let hdr = d.get(p + 4..p + 4 + bs)?;
    let mut q = p + 4 + bs + 4;
    for _ in 0..1000 {
        let es = le16(d, q)? as usize;
        q += 2;
        if es == 0 { return Some((hdr, q)) }
        q = q.checked_add(es + 4)?;
    }
    None
}

fn arj_os(n: u8) -> String {
    ["MS-DOS", "PRIMOS", "UNIX", "AMIGA", "Mac OS", "OS/2", "Apple GS", "Atari ST", "NeXT", "VAX VMS", "Windows 95", "Windows"].get(n as usize).map_or(format!("OS {n}"), |s| s.to_string())
}

fn arj(d: &[u8], s: &mut Section) {
    let Some((main, mut p)) = arj_block(d, 0) else { return };
    s.kv("ARJ version", main[1]).kv("Minimum version", main[2]).kv("Created on", arj_os(main[3])).kv("Multi-volume", yn(main[4] & 4 != 0));
    let first = main[0] as usize;
    let (arc, next) = cstr(main, first);
    if !arc.is_empty() { s.kv("Archive name", arc); }
    if cstr(main, next).0.len() > 0 { s.kv("Archive comment", "present"); }
    let (mut n, mut dirs, mut orig, mut packed, mut enc) = (0usize, 0u64, 0u64, 0u64, false);
    let (mut names, mut methods) = (Vec::new(), std::collections::BTreeSet::new());
    while n < MAX_ENTRIES {
        let Some((h, q)) = arj_block(d, p) else { break };
        if h.len() < 30 { break }
        let (csize, osize) = (le32(h, 12).unwrap_or(0) as u64, le32(h, 16).unwrap_or(0) as u64);
        let ty = h[6];
        if ty == 3 { dirs += 1 } else if ty < 2 { orig += osize; packed += csize; methods.insert(h[5]); }
        if h[4] & 1 != 0 { enc = true }
        if names.len() < 200 { names.push(cstr(h, h[0] as usize).0) }
        n += 1;
        let Some(np) = q.checked_add(csize as usize) else { break };
        p = np;
    }
    s.kv("Entries", n).kv("Directories", dirs).kv("Uncompressed size", human_size(orig)).kv("Packed size", human_size(packed)).kv("Encrypted entries", yn(enc));
    if !methods.is_empty() { s.kv("Methods", methods.iter().map(|m| if *m == 0 { "stored".to_string() } else { format!("method {m}") }).collect::<Vec<_>>().join(", ")); }
    if !names.is_empty() { s.list("Names", cap(names, 100)); }
}

fn lha(d: &[u8], s: &mut Section) {
    let (mut p, mut n, mut orig, mut packed) = (0usize, 0usize, 0u64, 0u64);
    let (mut methods, mut names) = (std::collections::BTreeSet::new(), Vec::new());
    let level = d[20];
    let mut os = None;
    while p + 24 <= d.len() && n < MAX_ENTRIES {
        let lv = d[p + 20];
        let hlen = match lv { 0 | 1 => d[p] as usize + 2, 2 => le16(d, p).unwrap_or(0) as usize, _ => break };
        if hlen < 24 || d[p + 2] != b'-' || d[p + 6] != b'-' { break }
        let (c, o) = (le32(d, p + 7).unwrap_or(0) as u64, le32(d, p + 11).unwrap_or(0) as u64);
        methods.insert(String::from_utf8_lossy(&d[p + 3..p + 6]).to_string());
        let mut name = String::new();
        if lv < 2 {
            let nl = d[p + 21] as usize;
            if let Some(b) = d.get(p + 22..p + 22 + nl) { name = String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).collect() }
            if lv == 1 { os = d.get(p + 22 + nl + 2).copied(); }
        } else {
            os = d.get(p + 23).copied();
            let mut q = p + 24;
            while let Some(es) = le16(d, q).map(|e| e as usize).filter(|&e| e >= 3) {
                if d.get(q + 2) == Some(&1) { if let Some(b) = d.get(q + 3..q + es) { name = String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).collect() } }
                q += es;
            }
        }
        if !methods.contains("lhd") { orig += o; packed += c }
        if names.len() < 200 && !name.is_empty() { names.push(name) }
        n += 1;
        let Some(np) = (p + hlen).checked_add(c as usize) else { break };
        p = np;
    }
    s.kv("Header level", level).kv("Entries", n).kv("Uncompressed size", human_size(orig)).kv("Packed size", human_size(packed)).kv("Methods", methods.into_iter().map(|m| format!("-{m}-")).collect::<Vec<_>>().join(", "));
    if let Some(o) = os { s.kv("Created on", match o { b'U' => "UNIX".to_string(), b'M' => "MS-DOS".to_string(), b'w' | b'W' => "Windows".to_string(), 0 => "generic".to_string(), c => format!("OS '{}'", (c as char).escape_default()) }); }
    if !names.is_empty() { s.list("Names", cap(names, 100)); }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = which(d).ok_or("not a recognised archive")?;
    let mut s = Section::new(label(d));
    match f { F::Lzop => lzop(d, &mut s), F::Lzip => lzip(d, &mut s), F::Arj => arj(d, &mut s), F::Lha => lha(d, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(d: &[u8], key: &str) -> Value {
        parse(d).unwrap()[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v.clone()).unwrap_or_else(|| panic!("{key}"))
    }
    fn kv(d: &[u8], key: &str) -> String {
        match row(d, key) { Value::Text(t) => t, Value::List(l) => l.join(" | "), o => panic!("{o:?}") }
    }
    const LZO: &[u8] = include_bytes!("testdata/arc_blocks.lzo");
    const ARJ: &[u8] = include_bytes!("testdata/arc_three.arj");
    const LZH2: &[u8] = include_bytes!("testdata/arc_level2.lzh");

    #[test]
    fn lzop_matches_lzop_l() {
        assert_eq!(label(LZO), "lzop compressed data");
        assert_eq!((kv(LZO, "Uncompressed size").as_str(), kv(LZO, "Method").as_str(), kv(LZO, "Original name").as_str(), kv(LZO, "Blocks").as_str()), ("4.88 KiB", "LZO1X-1 (15)", "b.bin", "1"));
        let small = include_bytes!("testdata/arc_small.lzo");
        assert_eq!((kv(small, "Method").as_str(), kv(small, "Level").as_str(), kv(small, "Uncompressed size").as_str()), ("LZO1X-999", "9", "36 B"));
    }

    #[test]
    fn lzip_matches_lzip_l() {
        let one = include_bytes!("testdata/arc_one.lz");
        assert_eq!((kv(one, "Dictionary size").as_str(), kv(one, "Members").as_str(), kv(one, "Uncompressed size").as_str()), ("5.00 KiB", "1", "4.88 KiB"));
        let two = include_bytes!("testdata/arc_two.lz");
        assert_eq!((kv(two, "Members").as_str(), kv(two, "Uncompressed size").as_str()), ("2", "9.77 KiB"));
    }

    #[test]
    fn arj_matches_arj_l() {
        assert_eq!((kv(ARJ, "Entries").as_str(), kv(ARJ, "Uncompressed size").as_str(), kv(ARJ, "Created on").as_str(), kv(ARJ, "Encrypted entries").as_str()), ("3", "4.92 KiB", "UNIX", "no"));
        assert!(kv(ARJ, "Names").contains("a.txt") && kv(ARJ, "Names").contains("b.bin"));
    }

    #[test]
    fn lha_levels() {
        assert_eq!((kv(LZH2, "Header level").as_str(), kv(LZH2, "Entries").as_str(), kv(LZH2, "Uncompressed size").as_str(), kv(LZH2, "Methods").as_str()), ("2", "2", "4.92 KiB", "-lh5-"));
        assert_eq!(kv(LZH2, "Names"), "a.txt | b.bin");
        let l0 = include_bytes!("testdata/arc_level0.lzh");
        assert_eq!((kv(l0, "Header level").as_str(), kv(l0, "Entries").as_str(), kv(l0, "Names").as_str(), kv(l0, "Methods").as_str()), ("0", "1", "plain.txt", "-lh0-"));
    }

    #[test]
    fn damaged_input_does_not_panic() {
        for f in [LZO, ARJ, LZH2, include_bytes!("testdata/arc_two.lz"), include_bytes!("testdata/arc_level0.lzh")] {
            for n in 0..f.len().min(300) { let _ = parse(&f[..n]); }
            let mut b = f.to_vec();
            for i in (0..b.len().min(400)).step_by(3) { b[i] ^= 0xff; let _ = parse(&b); }
        }
    }
}
