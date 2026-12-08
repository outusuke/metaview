//! Git internals: packfiles (.pack), pack indexes (.idx), bundles and the staging-area index file.
use crate::model::*;
use flate2::{Decompress, FlushDecompress, Status};
use sha1::{Digest, Sha1};

const MAX_WALK: usize = 64 << 20;
const MAX_HASH: usize = 512 << 20;
const MAX_ENTRIES: usize = 5_000_000;

#[derive(PartialEq, Clone, Copy)]
enum Fmt { Pack, Idx, Bundle, Index }

fn kind(d: &[u8]) -> Option<Fmt> {
    if d.len() >= 32 && d.starts_with(b"PACK") && matches!(be32(d, 4), Some(2 | 3)) { return Some(Fmt::Pack) }
    if d.len() >= 8 + 1024 + 40 && d.starts_with(&[0xff, b't', b'O', b'c']) && be32(d, 4) == Some(2) { return Some(Fmt::Idx) }
    if d.starts_with(b"# v2 git bundle\n") || d.starts_with(b"# v3 git bundle\n") { return Some(Fmt::Bundle) }
    if d.len() >= 32 && d.starts_with(b"DIRC") && matches!(be32(d, 4), Some(2..=4)) { return Some(Fmt::Index) }
    None
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match kind(d) { Some(Fmt::Pack) => "Git packfile", Some(Fmt::Idx) => "Git pack index", Some(Fmt::Bundle) => "Git bundle", _ => "Git index (staging area)" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    match kind(d).ok_or("not a Git file")? {
        Fmt::Pack => pack(d),
        Fmt::Idx => idx(d),
        Fmt::Bundle => bundle(d),
        Fmt::Index => index(d),
    }
}

fn checksum_ok(d: &[u8]) -> Option<bool> {
    if d.len() < 20 || d.len() > MAX_HASH { return None }
    Some(Sha1::digest(&d[..d.len() - 20])[..] == d[d.len() - 20..])
}

fn verdict(ok: Option<bool>) -> &'static str {
    match ok { Some(true) => "valid", Some(false) => "does not match", None => "not checked (file is too large)" }
}

fn walk_pack(d: &[u8], count: u32) -> Option<[u64; 8]> {
    let end = d.len() - 20;
    let (mut p, mut kinds) = (12usize, [0u64; 8]);
    for _ in 0..count {
        let mut b = *d.get(p)?;
        p += 1;
        let ty = usize::from((b >> 4) & 7);
        while b & 0x80 != 0 { b = *d.get(p)?; p += 1; }
        match ty {
            1..=4 => {}
            6 => { while *d.get(p)? & 0x80 != 0 { p += 1; } p += 1; }
            7 => p += 20,
            _ => return None,
        }
        if p > end { return None }
        let mut z = Decompress::new(true);
        let mut sink = [0u8; 8192];
        loop {
            let (i, o) = (z.total_in(), z.total_out());
            let st = z.decompress(&d[p + z.total_in() as usize..end], &mut sink, FlushDecompress::None).ok()?;
            if st == Status::StreamEnd { break }
            if z.total_in() == i && z.total_out() == o { return None }
        }
        p += z.total_in() as usize;
        kinds[ty] += 1;
    }
    (p == end).then_some(kinds)
}

fn pack(d: &[u8]) -> Result<Vec<Section>, String> {
    let count = be32(d, 8).ok_or("truncated header")?;
    let mut s = Section::new("Git packfile");
    s.kv("Version", be32(d, 4).unwrap_or(0)).kv("Objects", count).kv("Size", human_size(d.len() as u64));
    s.kv("Trailer checksum (SHA-1)", verdict(checksum_ok(d))).kv("Pack ID", hex(&d[d.len() - 20..]));
    if d.len() > MAX_WALK { s.kv("Object types", "not counted (file is larger than 64 MiB)"); return Ok(vec![s]) }
    match walk_pack(d, count) {
        Some(k) => {
            s.kv("Commits", k[1]).kv("Trees", k[2]).kv("Blobs", k[3]).kv("Tags", k[4]);
            let deltas = k[6] + k[7];
            s.kv("Deltas", deltas).kv("Stored as deltas", format!("{:.0}%", if count > 0 { deltas as f64 * 100.0 / f64::from(count) } else { 0.0 }));
        }
        None => { s.kv("Object types", "could not be counted (damaged pack or not SHA-1)"); }
    }
    Ok(vec![s])
}

fn idx(d: &[u8]) -> Result<Vec<Section>, String> {
    let fan = |i: usize| be32(d, 8 + i * 4).ok_or("truncated fanout table");
    let n = u64::from(fan(255)?);
    let mut s = Section::new("Git pack index");
    s.kv("Version", 2).kv("Objects", n);
    let mut prev = 0;
    for i in 0..256 { let v = fan(i)?; if v < prev { return Err("fanout table is not monotonic".into()) } prev = v; }
    let offs = 8 + 1024 + n * 24;
    let (big, ok_layout) = match usize::try_from(offs).ok().filter(|o| o.saturating_add(n as usize * 4) + 40 <= d.len()) {
        Some(o) => {
            let big = (0..n as usize).filter(|i| be32(d, o + i * 4).is_some_and(|v| v & 0x8000_0000 != 0)).count();
            (big, o as u64 + n * 4 + big as u64 * 8 + 40 == d.len() as u64)
        }
        None => return Err("index is shorter than its object count requires".into()),
    };
    s.kv("Large offsets (packs over 2 GiB)", big).kv("Layout matches file size", yn(ok_layout));
    s.kv("Index checksum (SHA-1)", verdict(checksum_ok(d))).kv("Pack ID", hex(&d[d.len() - 40..d.len() - 20]));
    Ok(vec![s])
}

fn bundle(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Git bundle");
    let mut p = 0usize;
    let (mut refs, mut prereq, mut caps) = (Vec::new(), Vec::new(), Vec::new());
    let mut first = true;
    while let Some(nl) = d[p..].iter().take(4096).position(|b| *b == b'\n') {
        let line = String::from_utf8_lossy(&d[p..p + nl]).chars().filter(|c| !c.is_control()).collect::<String>();
        p += nl + 1;
        if first { s.kv("Version", line.trim_start_matches("# v").split(' ').next().unwrap_or("?")); first = false; continue }
        if line.is_empty() { break }
        if let Some(c) = line.strip_prefix('@') { caps.push(c.to_string()) }
        else if let Some(r) = line.strip_prefix('-') { prereq.push(format!("{}{}", r.chars().take(12).collect::<String>(), r.get(40..).map(|c| format!(" {}", c.trim())).unwrap_or_default())) }
        else if refs.len() < 1000 { let (sha, name) = line.split_once(' ').unwrap_or((&line, "")); refs.push(format!("{name}: {}", sha.chars().take(12).collect::<String>())) }
        if refs.len() + prereq.len() + caps.len() > 5000 { break }
    }
    s.kv("References", refs.len()).kv("Incremental", if prereq.is_empty() { "no, self-contained".to_string() } else { format!("yes, needs {} commit(s) already present in the target repository", prereq.len()) });
    let pk = d.get(p..).unwrap_or_default();
    if pk.starts_with(b"PACK") && pk.len() >= 32 {
        s.kv("Pack objects", be32(pk, 8).unwrap_or(0)).kv("Pack size", human_size(pk.len() as u64));
    } else { s.kv("Pack data", "missing or damaged"); }
    s.list("References", refs).list("Prerequisites", prereq).list("Capabilities", caps);
    Ok(vec![s])
}

fn index(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "damaged index".to_string();
    let version = be32(d, 4).ok_or_else(bad)?;
    let count = be32(d, 8).ok_or_else(bad)? as usize;
    let end = d.len() - 20;
    let mut s = Section::new("Git index");
    s.kv("Version", version).kv("Entries", count);
    let (mut p, mut prev) = (12usize, String::new());
    let (mut names, mut exec, mut links, mut gitlinks, mut conflicts, mut skip, mut total) = (Vec::new(), 0, 0, 0, 0, 0, 0u64);
    let mut parsed = 0usize;
    for _ in 0..count.min(MAX_ENTRIES) {
        let Some(fixed) = d.get(p..p + 62).filter(|_| p + 62 <= end) else { break };
        let (mode, size, flags) = (be32(fixed, 24).unwrap(), be32(fixed, 36).unwrap(), be16(fixed, 60).unwrap());
        let mut q = p + 62;
        let mut ext = 0u16;
        if version >= 3 && flags & 0x4000 != 0 { ext = be16(d, q).unwrap_or(0); q += 2 }
        let name = if version == 4 {
            let mut c = *d.get(q).ok_or_else(bad)?; q += 1;
            let mut strip = usize::from(c & 0x7f);
            while c & 0x80 != 0 { c = *d.get(q).ok_or_else(bad)?; q += 1; strip = ((strip + 1) << 7) + usize::from(c & 0x7f); }
            let nul = d.get(q..end).ok_or_else(bad)?.iter().position(|b| *b == 0).ok_or_else(bad)?;
            let keep = prev.len().checked_sub(strip).ok_or_else(bad)?;
            let n = format!("{}{}", String::from_utf8_lossy(prev.as_bytes().get(..keep).ok_or_else(bad)?), String::from_utf8_lossy(&d[q..q + nul]));
            q += nul + 1;
            n
        } else {
            let n = usize::from(flags & 0xfff);
            let len = if n == 0xfff { d.get(q..end).ok_or_else(bad)?.iter().position(|b| *b == 0).ok_or_else(bad)? } else { n };
            let nm = String::from_utf8_lossy(d.get(q..q + len).ok_or_else(bad)?).into_owned();
            let used = q - p + len;
            q = p + (used + 8) / 8 * 8;
            nm
        };
        if q > end { break }
        match mode & 0o170000 { 0o120000 => links += 1, 0o160000 => gitlinks += 1, _ => if mode & 0o111 != 0 { exec += 1 } }
        if (flags >> 12) & 3 != 0 { conflicts += 1 }
        if ext & 0x4000 != 0 { skip += 1 }
        total = total.saturating_add(u64::from(size));
        if names.len() < 1000 { names.push(name.chars().filter(|c| !c.is_control()).collect::<String>()) }
        prev = name;
        p = q;
        parsed += 1;
    }
    s.kv("Tracked file size", human_size(total)).kv("Executable files", exec).kv("Symlinks", links).kv("Submodules", gitlinks);
    if conflicts > 0 { s.kv("Entries in merge conflict", conflicts); }
    if skip > 0 { s.kv("Skip-worktree entries (sparse checkout)", skip); }
    let mut exts = Vec::new();
    while parsed == count && p + 8 <= end {
        let (sig, n) = (&d[p..p + 4], be32(d, p + 4).unwrap_or(0) as usize);
        let name = match sig { b"TREE" => "cache tree", b"REUC" => "resolve-undo", b"link" => "split index", b"UNTR" => "untracked cache", b"FSMN" => "file system monitor", b"IEOT" => "entry offset table", b"EOIE" => "extension offsets", b"sdir" => "sparse directories", _ => "unknown" };
        exts.push(format!("{} ({name}, {})", String::from_utf8_lossy(sig).chars().filter(|c| c.is_ascii_graphic()).collect::<String>(), human_size(n as u64)));
        p = match (p + 8).checked_add(n) { Some(x) => x, None => break };
        if exts.len() > 50 { break }
    }
    s.kv("Checksum (SHA-1)", verdict(checksum_ok(d)));
    s.list("Extensions", exts).list("Files", names);
    if parsed != count { s.list("Notes", vec![format!("only {parsed} of {count} entries could be read")]); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &[u8] = include_bytes!("testdata/git_test.pack");
    const IDX: &[u8] = include_bytes!("testdata/git_test.idx");
    const BUNDLE: &[u8] = include_bytes!("testdata/git_test.bundle");
    const INC: &[u8] = include_bytes!("testdata/git_inc.bundle");
    const INDEX: &[u8] = include_bytes!("testdata/git_test.index");
    const INDEX4: &[u8] = include_bytes!("testdata/git_v4.index");

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], prefix: &str) -> &'a [String] {
        match s[0].rows.iter().find(|(key, _)| key.starts_with(prefix)) { Some((_, Value::List(l))) => l, o => panic!("{prefix}: {o:?}") }
    }

    #[test]
    fn packfile_counts_match_verify_pack() {
        assert!(sniff(PACK) && label(PACK) == "Git packfile");
        let s = parse(PACK).unwrap();
        assert_eq!((row(&s, "Objects"), row(&s, "Trailer checksum (SHA-1)")), ("22", "valid"));
        assert_eq!((row(&s, "Commits"), row(&s, "Trees"), row(&s, "Blobs"), row(&s, "Deltas")), ("1", "3", "15", "3"));
        assert_eq!(row(&s, "Pack ID"), "0ab9c706d36916f6fa8da45848796d146bd63185");
    }

    #[test]
    fn index_file_agrees_with_its_pack() {
        let (p, i) = (parse(PACK).unwrap(), parse(IDX).unwrap());
        assert_eq!((row(&i, "Objects"), row(&i, "Index checksum (SHA-1)"), row(&i, "Layout matches file size")), ("22", "valid", "yes"));
        assert_eq!(row(&i, "Pack ID"), row(&p, "Pack ID"));
        let mut bad = PACK.to_vec();
        bad[20] ^= 1;
        assert_eq!(row(&parse(&bad).unwrap(), "Trailer checksum (SHA-1)"), "does not match");
    }

    #[test]
    fn bundles_complete_and_incremental() {
        let s = parse(BUNDLE).unwrap();
        assert_eq!((row(&s, "Version"), row(&s, "References"), row(&s, "Pack objects")), ("2", "3", "22"));
        assert!(row(&s, "Incremental").starts_with("no"));
        assert!(list(&s, "References (").contains(&"refs/tags/v1: 0e88dd6fbd49".to_string()));
        let i = parse(INC).unwrap();
        assert_eq!(row(&i, "Incremental"), "yes, needs 1 commit(s) already present in the target repository");
        assert_eq!(list(&i, "Prerequisites (")[0], "67895ad99612 one");
    }

    #[test]
    fn staging_index_v2_and_v4_list_the_same_files() {
        let (a, b) = (parse(INDEX).unwrap(), parse(INDEX4).unwrap());
        assert_eq!((row(&a, "Version"), row(&b, "Version")), ("2", "4"));
        for s in [&a, &b] {
            assert_eq!((row(s, "Entries"), row(s, "Executable files"), row(s, "Symlinks"), row(s, "Checksum (SHA-1)")), ("14", "1", "1", "valid"));
        }
        assert_eq!(list(&a, "Files ("), list(&b, "Files ("));
        assert_eq!(list(&a, "Files (")[0], "docs/d1.md");
        assert!(list(&a, "Extensions (").iter().any(|e| e.starts_with("TREE (cache tree")));
    }

    #[test]
    fn damaged_files_never_panic() {
        for f in [PACK, IDX, BUNDLE, INDEX, INDEX4] {
            for cut in (0..f.len()).step_by(13) { let _ = parse(&f[..cut]); }
            let mut bad = f.to_vec();
            for i in (8..bad.len()).step_by(7) { bad[i] ^= 0x6b; }
            let _ = parse(&bad);
        }
        assert!(!sniff(b"PACK\0\0\0\x09"));
    }
}
