//! Flatpak single-file bundles (.flatpak): an OSTree static-delta superblock, read here as raw GVariant with bounds-checked offsets.
use crate::model::*;

type Layout = (Option<usize>, usize);
const fn var(align: usize) -> Layout { (None, align) }

// (a{sv} t ay ay commit ay a(uayttay) a(yaytt))
const TOP: [Layout; 8] = [var(8), (Some(8), 8), var(1), var(1), var(8), var(1), var(8), var(8)];
// (a{sv} ay a(say) s s t ay ay)
const COMMIT: [Layout; 8] = [var(8), var(1), var(1), var(1), var(1), (Some(8), 8), var(1), var(1)];
const MAX_ENTRIES: usize = 4096;

pub fn sniff(d: &[u8]) -> bool { d.starts_with(b"flatpak\0\x01\x00\x89\xe5") }

fn offset_size(len: usize) -> usize {
    match len { 0..=0xff => 1, 0x100..=0xffff => 2, 0x1_0000..=0xffff_ffff => 4, _ => 8 }
}

fn read_offset(d: &[u8], at: usize, size: usize) -> Option<usize> {
    let b = d.get(at..at.checked_add(size)?)?;
    usize::try_from(b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64)).ok()
}

fn align(p: usize, a: usize) -> usize { p.div_ceil(a) * a }

fn tuple<'a>(d: &'a [u8], kinds: &[Layout]) -> Option<Vec<&'a [u8]>> {
    let sz = offset_size(d.len());
    let n = kinds.len();
    let stored = kinds.iter().enumerate().filter(|(i, k)| k.0.is_none() && i + 1 < n).count();
    let table = d.len().checked_sub(stored * sz)?;
    let (mut pos, mut seen, mut out) = (0usize, 0usize, Vec::with_capacity(n));
    for (i, &(fixed, a)) in kinds.iter().enumerate() {
        pos = align(pos, a);
        let end = match fixed {
            Some(f) => pos.checked_add(f)?,
            None if i + 1 == n => table,
            None => {
                seen += 1;
                read_offset(d, d.len() - seen * sz, sz)?
            }
        };
        if end < pos || end > table { return None }
        out.push(&d[pos..end]);
        pos = end;
    }
    Some(out)
}

fn array_of_variable<'a>(d: &'a [u8], elem_align: usize) -> Option<Vec<&'a [u8]>> {
    if d.is_empty() { return Some(vec![]) }
    let sz = offset_size(d.len());
    let table = read_offset(d, d.len() - sz, sz)?;
    if table > d.len() - sz || (d.len() - table) % sz != 0 { return None }
    let count = (d.len() - table) / sz;
    if count > MAX_ENTRIES { return None }
    let (mut prev, mut out) = (0usize, Vec::with_capacity(count));
    for i in 0..count {
        let end = read_offset(d, table + i * sz, sz)?;
        let start = align(prev, elem_align);
        if end < start || end > table { return None }
        out.push(&d[start..end]);
        prev = end;
    }
    Some(out)
}

struct Entry<'a> { key: String, ty: &'a [u8], val: &'a [u8] }

fn string(b: &[u8]) -> Option<String> {
    let (&0, rest) = b.split_last()? else { return None };
    Some(String::from_utf8_lossy(rest).chars().filter(|c| !c.is_control() || matches!(c, ' ' | '\n')).take(4000).collect())
}

fn dict<'a>(d: &'a [u8]) -> Option<Vec<Entry<'a>>> {
    array_of_variable(d, 8)?.into_iter().map(|e| {
        let p = tuple(e, &[var(1), var(8)])?;
        let nul = p[1].iter().rposition(|&b| b == 0)?;
        Some(Entry { key: string(p[0])?, ty: &p[1][nul + 1..], val: &p[1][..nul] })
    }).collect()
}

fn find<'a, 'b>(m: &'b [Entry<'a>], key: &str) -> Option<&'b Entry<'a>> { m.iter().find(|e| e.key == key) }

fn text(m: &[Entry], key: &str) -> Option<String> {
    find(m, key).filter(|e| e.ty == b"s").and_then(|e| string(e.val)).filter(|s| !s.is_empty())
}

fn size_be(m: &[Entry], key: &str) -> Option<u64> {
    find(m, key).filter(|e| e.ty == b"t").and_then(|e| e.val.try_into().ok()).map(u64::from_be_bytes)
}

pub(crate) type Group = (String, Vec<(String, String)>);

pub(crate) fn keyfile(s: &str) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    for line in s.lines().take(2000).map(str::trim) {
        if let Some(g) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push((g.to_string(), Vec::new()));
        } else if let (Some((k, v)), Some(g)) = (line.split_once('='), out.last_mut()) {
            g.1.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn items(groups: &[Group], group: &str, key: &str) -> Vec<String> {
    groups.iter().filter(|g| g.0 == group).flat_map(|g| g.1.iter()).filter(|(k, _)| k == key)
        .flat_map(|(_, v)| v.split(';')).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

fn notable(ctx: &[Group]) -> Vec<String> {
    let mut n = Vec::new();
    for f in items(ctx, "Context", "filesystems") {
        let (path, mode) = f.split_once(':').unwrap_or((&f, "rw"));
        if matches!(path, "host" | "host-os" | "host-etc" | "home" | "/") {
            n.push(format!("files: {path} ({})", if mode == "ro" { "read-only" } else { "read-write" }));
        }
    }
    for s in items(ctx, "Context", "sockets") {
        match s.as_str() {
            "x11" => n.push("socket: x11 (shares the X11 display, weak isolation)".into()),
            "session-bus" | "system-bus" => n.push(format!("socket: {s} (unrestricted D-Bus)")),
            "ssh-auth" | "gpg-agent" => n.push(format!("socket: {s}")),
            _ => {}
        }
    }
    if items(ctx, "Context", "devices").iter().any(|d| d == "all") { n.push("devices: all (every /dev node)".into()) }
    n
}

fn when(ts: u64) -> Option<String> {
    (ts > 0 && ts < 253_402_300_799).then(|| fmt_unix(ts as i64))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "not a readable Flatpak bundle".to_string();
    let top = tuple(d, &TOP).ok_or_else(bad)?;
    let outer = dict(top[0]).ok_or_else(bad)?;
    if find(&outer, "ostree.endianness").is_some_and(|e| e.val != b"l") { return Err("big-endian Flatpak bundles are not supported".into()) }
    let commit = tuple(top[4], &COMMIT).ok_or_else(bad)?;
    let cmeta = dict(commit[0]).ok_or_else(bad)?;

    let mut s = Section::new("Flatpak bundle");
    let r = text(&outer, "ref").or_else(|| text(&cmeta, "xa.ref"));
    if let Some(r) = &r {
        let p: Vec<&str> = r.split('/').collect();
        if let [kind, id, arch, branch] = p[..] {
            s.kv("Type", match kind { "app" => "Application", "runtime" => "Runtime", k => k });
            s.kv("ID", id).kv("Architecture", arch).kv("Branch", branch);
        } else {
            s.kv("Ref", r);
        }
    }
    for (k, label) in [("origin", "Origin"), ("runtime-repo", "Runtime repository"), ("collection-id", "Collection ID")] {
        if let Some(v) = text(&outer, k) { s.kv(label, v); }
    }
    if let Some(v) = string(commit[3]).filter(|v| !v.is_empty()) { s.kv("Commit subject", v); }
    if let Some(v) = string(commit[4]).filter(|v| !v.is_empty()) { s.kv("Commit body", v.replace('\n', "; ")); }
    if let Some(t) = commit[5].try_into().ok().map(u64::from_be_bytes).and_then(when) { s.kv("Commit date", t); }
    if let Some(n) = size_be(&cmeta, "xa.installed-size") { s.kv("Installed size", human_size(n)); }
    if let Some(n) = size_be(&cmeta, "xa.download-size") { s.kv("Download size", human_size(n)); }

    let mut out = vec![s];
    let Some(meta) = text(&outer, "metadata").or_else(|| text(&cmeta, "xa.metadata")) else { return Ok(out) };
    let kf = keyfile(&meta);
    let head = ["Application", "Runtime"].into_iter().find_map(|g| kf.iter().find(|x| x.0 == g));
    if let Some((_, rows)) = head {
        let mut a = Section::new("Application manifest");
        for (k, label) in [("name", "Name"), ("runtime", "Runtime"), ("sdk", "SDK"), ("command", "Command")] {
            if let Some((_, v)) = rows.iter().find(|(x, _)| x == k) { a.kv(label, v); }
        }
        out.push(a);
    }
    let mut p = Section::new("Permissions");
    for (k, label) in [("shared", "Shared"), ("sockets", "Sockets"), ("devices", "Devices"), ("filesystems", "Filesystems"), ("features", "Features"), ("persistent", "Persistent paths")] {
        p.list(label, items(&kf, "Context", k));
    }
    for (g, label) in [("Session Bus Policy", "Session bus"), ("System Bus Policy", "System bus")] {
        let rows = kf.iter().filter(|x| x.0 == g).flat_map(|x| x.1.iter()).map(|(k, v)| format!("{k} ({v})")).collect();
        p.list(label, rows);
    }
    p.list("Notable access", notable(&kf));
    if !p.is_empty() { out.push(p) }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASIC: &[u8] = include_bytes!("testdata/flatpak_basic.flatpak");
    const FULL: &[u8] = include_bytes!("testdata/flatpak_full.flatpak");

    fn val<'a>(secs: &'a [Section], title: &str, key: &str) -> Option<&'a Value> {
        secs.iter().find(|s| s.title == title)?.rows.iter().find(|(k, _)| k.starts_with(key)).map(|(_, v)| v)
    }
    fn text_of<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match val(secs, title, key) { Some(Value::Text(t)) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    fn list_of<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a [String] {
        match val(secs, title, key) { Some(Value::List(l)) => l, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn application_bundle() {
        assert!(sniff(BASIC));
        let s = parse(BASIC).unwrap();
        let t = |k| text_of(&s, "Flatpak bundle", k);
        assert_eq!((t("Type"), t("ID"), t("Architecture"), t("Branch")), ("Application", "org.example.Hello", "x86_64", "master"));
        assert_eq!(t("Commit subject"), "Export org.example.Hello");
        assert_eq!(text_of(&s, "Application manifest", "Runtime"), "org.freedesktop.Platform/x86_64/23.08");
        assert_eq!(text_of(&s, "Application manifest", "Command"), "hello");
    }

    #[test]
    fn permissions_and_commit_details() {
        let s = parse(FULL).unwrap();
        assert_eq!(text_of(&s, "Flatpak bundle", "Commit subject"), "Release 1.2.3");
        assert_eq!(text_of(&s, "Flatpak bundle", "Commit body"), "Built for tests");
        assert_eq!(text_of(&s, "Flatpak bundle", "Installed size"), human_size(5120));
        assert!(text_of(&s, "Flatpak bundle", "Commit date").starts_with("2026-12-06"));
        assert!(list_of(&s, "Permissions", "Filesystems").contains(&"xdg-download:ro".to_string()));
        assert!(list_of(&s, "Permissions", "Session bus").contains(&"org.freedesktop.Notifications (talk)".to_string()));
        let n = list_of(&s, "Permissions", "Notable access");
        assert!(n.iter().any(|x| x.starts_with("files: home (read-write)")) && n.iter().any(|x| x.starts_with("devices: all")), "{n:?}");
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(!sniff(b"flatpak"));
        for f in [BASIC, FULL] {
            for cut in [0, 12, 40, 100, 600, f.len() - 1] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (12..bad.len()).step_by(5) { bad[i] ^= 0xff; }
            let _ = parse(&bad);
            let mut tail = f.to_vec();
            let n = tail.len();
            tail[n - 6..].fill(0xff);
            assert!(parse(&tail).is_err());
        }
    }
}
