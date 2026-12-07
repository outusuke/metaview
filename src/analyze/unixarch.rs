//! bzip2 and LZ4 stream headers, cpio archives (newc and odc) and ar archives (static libraries).
use crate::model::*;

const MAX_ENTRIES: usize = 1_000_000;

#[derive(PartialEq, Clone, Copy)]
enum Fmt { Bzip2, Lz4, Cpio, Ar }

fn kind(d: &[u8]) -> Option<Fmt> {
    if d.len() >= 10 && d.starts_with(b"BZh") && (b'1'..=b'9').contains(&d[3]) && d[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59] { return Some(Fmt::Bzip2) }
    if d.starts_with(&[0x04, 0x22, 0x4d, 0x18]) && d.len() >= 7 { return Some(Fmt::Lz4) }
    if cpio_header(d, 0).is_some() { return Some(Fmt::Cpio) }
    if d.starts_with(b"!<arch>\n") { return Some(Fmt::Ar) }
    None
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match kind(d) { Some(Fmt::Bzip2) => "bzip2 compressed data", Some(Fmt::Lz4) => "LZ4 compressed data", Some(Fmt::Cpio) => "cpio archive", _ => "ar archive (static library)" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    match kind(d).ok_or("unrecognised archive")? {
        Fmt::Bzip2 => bzip2(d),
        Fmt::Lz4 => lz4(d),
        Fmt::Cpio => cpio(d),
        Fmt::Ar => ar(d),
    }
}

fn bzip2(d: &[u8]) -> Result<Vec<Section>, String> {
    let level = d[3] - b'0';
    let mut s = Section::new("bzip2");
    s.kv("Block size", format!("{} kB (level {level})", level as u32 * 100)).kv("Compressed size", human_size(d.len() as u64));
    s.kv("Uncompressed size", "not stored in the format; the file would have to be decompressed");
    Ok(vec![s])
}

fn xxh32_short(d: &[u8]) -> u32 {
    const P1: u32 = 2654435761;
    const P2: u32 = 2246822519;
    const P3: u32 = 3266489917;
    const P4: u32 = 668265263;
    const P5: u32 = 374761393;
    let mut h = P5.wrapping_add(d.len() as u32);
    let mut chunks = d.chunks_exact(4);
    for c in &mut chunks { h = h.wrapping_add(u32::from_le_bytes([c[0], c[1], c[2], c[3]]).wrapping_mul(P3)).rotate_left(17).wrapping_mul(P4); }
    for b in chunks.remainder() { h = h.wrapping_add((*b as u32).wrapping_mul(P5)).rotate_left(11).wrapping_mul(P1); }
    h ^= h >> 15; h = h.wrapping_mul(P2); h ^= h >> 13; h = h.wrapping_mul(P3); h ^ (h >> 16)
}

fn lz4(d: &[u8]) -> Result<Vec<Section>, String> {
    let (flg, bd) = (d[4], d[5]);
    if flg >> 6 != 1 { return Err(format!("unsupported LZ4 frame version {}", flg >> 6)) }
    let mut s = Section::new("LZ4 frame");
    s.kv("Block size", match (bd >> 4) & 7 { 4 => "64 KiB", 5 => "256 KiB", 6 => "1 MiB", 7 => "4 MiB", _ => "invalid" });
    s.kv("Blocks independent", yn(flg & 0x20 != 0)).kv("Block checksums", yn(flg & 0x10 != 0)).kv("Content checksum", yn(flg & 0x04 != 0));
    let mut end = 6;
    if flg & 0x08 != 0 {
        let n = le64(d, 6).ok_or("truncated header")?;
        end = 14;
        s.kv("Uncompressed size", human_size(n));
        if n > 0 { s.kv("Compression ratio", format!("{:.1}%", d.len() as f64 * 100.0 / n as f64)); }
    }
    if flg & 0x01 != 0 { s.kv("Dictionary ID", le32(d, end).ok_or("truncated header")?); end += 4; }
    let hc = *d.get(end).ok_or("truncated header")?;
    s.kv("Header checksum", if (xxh32_short(&d[4..end]) >> 8) as u8 == hc { "valid" } else { "does not match" });
    s.kv("Compressed size", human_size(d.len() as u64));
    Ok(vec![s])
}

struct Ent { name: String, mode: u32, size: u64, mtime: i64, next: usize }

/// Parses one entry header at `o`; "newc" (070701/070702) and "odc" (070707) layouts.
fn cpio_header(d: &[u8], o: usize) -> Option<Ent> {
    let m = d.get(o..o + 6)?;
    let num = |a: usize, n: usize, radix: u32| -> Option<u64> { u64::from_str_radix(std::str::from_utf8(d.get(o + a..o + a + n)?).ok()?, radix).ok() };
    let (mode, mtime, size, ns, hdr, align) = match m {
        b"070701" | b"070702" => (num(14, 8, 16)?, num(46, 8, 16)?, num(54, 8, 16)?, num(94, 8, 16)?, 110usize, 4usize),
        b"070707" => (num(18, 6, 8)?, num(48, 11, 8)?, num(65, 11, 8)?, num(59, 6, 8)?, 76, 1),
        _ => return None,
    };
    let ns = usize::try_from(ns).ok().filter(|n| *n >= 1 && *n <= 4096)?;
    let name_end = o.checked_add(hdr)?.checked_add(ns)?;
    let raw = d.get(o + hdr..name_end)?;
    let name = String::from_utf8_lossy(&raw[..ns - 1]).chars().filter(|c| !c.is_control()).collect();
    let pad = |x: usize| x.div_ceil(align) * align;
    let data_start = if align == 4 { o + pad(hdr + ns) } else { name_end };
    let next = if align == 4 { pad(data_start + usize::try_from(size).ok()? - o) + o } else { data_start.checked_add(usize::try_from(size).ok()?)? };
    Some(Ent { name, mode: mode as u32, size, mtime: mtime as i64, next })
}

fn cpio(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("cpio archive");
    s.kv("Layout", match &d[..6] { b"070701" => "newc (SVR4)", b"070702" => "newc with checksums (SVR4 CRC)", _ => "odc (POSIX portable)" });
    let (mut o, mut n, mut total) = (0usize, 0usize, 0u64);
    let (mut list, mut notes, mut times, mut counts) = (Vec::new(), Vec::new(), Vec::new(), [0usize; 4]);
    let (mut suid, mut odd) = (0, 0);
    let mut finished = false;
    while let Some(e) = cpio_header(d, o) {
        if e.name == "TRAILER!!!" { finished = true; o = e.next; break }
        n += 1;
        if n > MAX_ENTRIES { notes.push("more than 1,000,000 entries; stopped".to_string()); break }
        let t = e.mode & 0o170000;
        counts[match t { 0o100000 => 0, 0o040000 => 1, 0o120000 => 2, _ => 3 }] += 1;
        if t == 0o100000 { total = total.saturating_add(e.size); }
        if e.mode & 0o6000 != 0 && t == 0o100000 { suid += 1 }
        if e.name.starts_with('/') || e.name.split('/').any(|p| p == "..") { odd += 1 }
        if e.mtime > 0 { times.push(e.mtime) }
        if list.len() < 1000 { list.push(format!("{}{:03o}  {}{}", match t { 0o040000 => 'd', 0o120000 => 'l', 0o100000 => '-', _ => '?' }, e.mode & 0o777, if t == 0o100000 { format!("{}  ", human_size(e.size)) } else { String::new() }, e.name)); }
        if e.next <= o { break }
        o = e.next;
    }
    s.kv("Entries", n).kv("Files", counts[0]).kv("Directories", counts[1]).kv("Symlinks", counts[2]);
    if counts[3] > 0 { s.kv("Device nodes and other", counts[3]); }
    s.kv("Total file size", human_size(total));
    if let (Some(a), Some(b)) = (times.iter().min(), times.iter().max()) { s.kv("Modified", if a == b { fmt_unix(*a) } else { format!("{}  to  {}", fmt_unix(*a), fmt_unix(*b)) }); }
    if suid > 0 { notes.push(format!("{suid} file(s) with the setuid or setgid bit")); }
    if odd > 0 { notes.push(format!("{odd} entry name(s) are absolute or contain \"..\"")); }
    if !finished { notes.push("no TRAILER entry; the archive is truncated or damaged".into()); }
    else if o.div_ceil(512) * 512 < d.len() && d.len() - o > 512 { notes.push("data follows the archive end (for example another concatenated archive, as in an initramfs)".into()); }
    s.list("Entries", list).list("Notes", notes);
    Ok(vec![s])
}

fn ar(d: &[u8]) -> Result<Vec<Section>, String> {
    let (mut o, mut n, mut objects) = (8usize, 0usize, 0usize);
    let (mut names, mut long): (Vec<String>, Vec<u8>) = (Vec::new(), Vec::new());
    let (mut symtab, mut times, mut notes) = (false, Vec::new(), Vec::new());
    while let Some(h) = d.get(o..o + 60) {
        if &h[58..60] != b"`\n" { notes.push("damaged member header; listing stopped".into()); break }
        let field = |a: usize, b: usize| String::from_utf8_lossy(&h[a..b]).trim_end().to_string();
        let Ok(size) = field(48, 58).parse::<usize>() else { notes.push("damaged member size; listing stopped".into()); break };
        let mut raw = field(0, 16);
        let mut body = o + 60;
        let mut size_data = size;
        if let Some(l) = raw.strip_prefix("#1/").and_then(|x| x.parse::<usize>().ok()) {
            if l > size || l > 4096 { break }
            raw = String::from_utf8_lossy(d.get(body..body + l).unwrap_or_default()).trim_end_matches('\0').to_string();
            body += l; size_data -= l;
        }
        let end = body.saturating_add(size_data);
        match raw.as_str() {
            "/" | "/SYM64/" | "__.SYMDEF" | "__.SYMDEF SORTED" => symtab = true,
            "//" => long = d.get(body..end.min(d.len())).unwrap_or_default().to_vec(),
            _ => {
                let name = match raw.strip_prefix('/').and_then(|x| x.parse::<usize>().ok()) {
                    Some(off) => long.get(off..).map(|t| String::from_utf8_lossy(&t[..t.iter().position(|b| *b == b'/' || *b == b'\n').unwrap_or(t.len())]).into_owned()).unwrap_or(raw.clone()),
                    None => raw.trim_end_matches('/').to_string(),
                };
                n += 1;
                if d.get(body..body + 4) == Some(b"\x7fELF") { objects += 1 }
                if let Ok(t) = field(16, 28).parse::<i64>() { if t > 0 { times.push(t) } }
                if names.len() < 1000 { names.push(format!("{}  {}", human_size(size_data as u64), name.chars().filter(|c| !c.is_control()).collect::<String>())); }
            }
        }
        if n > MAX_ENTRIES { break }
        o = end + (end & 1);
        if o > d.len() { notes.push("last member is truncated".into()); break }
    }
    let mut s = Section::new("ar archive");
    s.kv("Members", n).kv("Symbol index", yn(symtab));
    if objects > 0 { s.kv("ELF object files", objects); }
    if let (Some(a), Some(b)) = (times.iter().min(), times.iter().max()) { s.kv("Modified", if a == b { fmt_unix(*a) } else { format!("{}  to  {}", fmt_unix(*a), fmt_unix(*b)) }); }
    else if n > 0 { s.kv("Modified", "no timestamps (deterministic build)"); }
    s.list("Members", names).list("Notes", notes);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }
    fn items<'a>(s: &'a [Section], prefix: &str) -> &'a [String] {
        match s[0].rows.iter().find(|(key, _)| key.starts_with(prefix)) { Some((_, Value::List(l))) => l, o => panic!("{prefix}: {o:?}") }
    }

    #[test]
    fn bzip2_level() {
        let d = include_bytes!("testdata/arc_test.bz2");
        assert!(sniff(d) && label(d) == "bzip2 compressed data");
        assert_eq!(row(&parse(d).unwrap(), "Block size"), "500 kB (level 5)");
    }

    #[test]
    fn lz4_header_fields_and_checksum() {
        let s = parse(include_bytes!("testdata/arc_test.lz4")).unwrap();
        assert_eq!((row(&s, "Block size"), row(&s, "Content checksum"), row(&s, "Header checksum")), ("64 KiB", "yes", "valid"));
        assert_eq!(row(&s, "Uncompressed size"), "3.96 KiB");
        let m = parse(include_bytes!("testdata/arc_min.lz4")).unwrap();
        assert_eq!((row(&m, "Content checksum"), row(&m, "Header checksum")), ("no", "valid"));
        assert!(m[0].rows.iter().all(|(k, _)| k != "Uncompressed size"));
        let mut bad = include_bytes!("testdata/arc_test.lz4").to_vec();
        bad[5] ^= 0x10;
        assert_eq!(row(&parse(&bad).unwrap(), "Header checksum"), "does not match");
    }

    #[test]
    fn cpio_newc_listing() {
        let d = include_bytes!("testdata/arc_test.newc");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert_eq!((row(&s, "Layout"), row(&s, "Entries"), row(&s, "Files"), row(&s, "Directories"), row(&s, "Symlinks")), ("newc (SVR4)", "6", "2", "3", "1"));
        assert_eq!(row(&s, "Total file size"), "24 B");
        let n = items(&s, "Notes (");
        assert!(n.iter().any(|x| x.starts_with("1 file(s) with the setuid")), "{n:?}");
        assert!(items(&s, "Entries (").iter().any(|l| l.starts_with("-755") && l.ends_with("bin/run")));
        assert!(row(&s, "Modified").starts_with("2023-11-14 22:13:20 UTC"));
    }

    #[test]
    fn cpio_odc_matches_newc() {
        let (a, b) = (parse(include_bytes!("testdata/arc_test.newc")).unwrap(), parse(include_bytes!("testdata/arc_test.odc")).unwrap());
        assert_eq!(row(&b, "Layout"), "odc (POSIX portable)");
        for k in ["Entries", "Files", "Directories", "Symlinks", "Total file size"] { assert_eq!(row(&a, k), row(&b, k), "{k}"); }
    }

    #[test]
    fn ar_with_gnu_long_names() {
        let d = include_bytes!("testdata/arc_test.a");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert_eq!((row(&s, "Members"), row(&s, "Symbol index"), row(&s, "ELF object files")), ("2", "yes", "2"));
        let m = items(&s, "Members (");
        assert!(m.iter().any(|l| l.ends_with("long_function_name_example.o") && l.starts_with("1.21 KiB")) && m.iter().any(|l| l.ends_with("  b.o")), "{m:?}");
    }

    #[test]
    fn truncated_and_damaged_never_panic() {
        for f in [&include_bytes!("testdata/arc_test.newc")[..], include_bytes!("testdata/arc_test.odc"), include_bytes!("testdata/arc_test.a"), include_bytes!("testdata/arc_test.lz4")] {
            for cut in (0..f.len()).step_by(7) { let _ = parse(&f[..cut]); }
            let mut bad = f.to_vec();
            for i in (6..bad.len()).step_by(11) { bad[i] ^= 0x55; }
            let _ = parse(&bad);
        }
        assert!(!sniff(b"07070"));
        assert!(!sniff(b"070701zzzzzzzz"));
    }
}
