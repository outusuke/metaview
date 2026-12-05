//! Windows shortcuts (.lnk, MS-SHLLINK): target, arguments, timestamps and the tracker block that records the origin machine.
use crate::model::*;

const CLSID: [u8; 16] = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];

pub fn sniff(d: &[u8]) -> bool { d.len() >= 76 && le32(d, 0) == Some(0x4c) && d[4..20] == CLSID }

fn u16le(d: &[u8], o: usize) -> Option<usize> { d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize) }

fn clip(s: String) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(500).collect() }

fn cstr(d: &[u8], o: usize) -> Option<String> {
    let b = d.get(o..)?;
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len().min(1024));
    Some(clip(b[..end].iter().map(|&c| c as char).collect()))
}

fn filetime(t: u64) -> Option<String> {
    (t > 0).then(|| fmt_unix((t / 10_000_000) as i64 - 11_644_473_600))
}

fn id_list_path(list: &[u8]) -> Option<String> {
    let (mut o, mut parts) = (0, Vec::new());
    while let Some(n) = u16le(list, o).filter(|&n| n >= 2) {
        let item = list.get(o + 2..o + n)?;
        match item.first().map(|t| t & 0x70) {
            Some(0x20) => parts.push(cstr(item, 1)?.trim_end_matches('\\').to_string()),
            Some(0x30) => parts.push(cstr(item, 12)?),
            _ => {}
        }
        o += n;
    }
    (!parts.is_empty()).then(|| parts.join("\\"))
}

fn droid_time(g: &[u8]) -> Option<String> {
    let low = le32(g, 0)? as u64;
    let mid = u16le(g, 4)? as u64;
    let hi = (u16le(g, 6)? & 0x0fff) as u64;
    let t = (hi << 48) | (mid << 32) | low;
    (t / 10_000_000).checked_sub(12_219_292_800).map(|s| fmt_unix(s as i64))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a shell link".into()) }
    let flags = le32(d, 20).unwrap_or(0);
    let unicode = flags & 0x80 != 0;
    let mut s = Section::new("Shortcut");
    let mut o = 76;
    let mut ids_path = None;
    if flags & 1 != 0 {
        let n = u16le(d, o).ok_or("truncated")?;
        ids_path = d.get(o + 2..o + 2 + n).and_then(id_list_path);
        o += 2 + n;
    }
    let mut target = None;
    let mut vol = Section::new("Target volume");
    if flags & 2 != 0 {
        let size = le32(d, o).ok_or("truncated")? as usize;
        let li = d.get(o..o.checked_add(size).ok_or("bad size")?).ok_or("truncated LinkInfo")?;
        let lf = le32(li, 8).unwrap_or(0);
        if lf & 1 != 0 {
            let base = le32(li, 16).and_then(|x| cstr(li, x as usize));
            let suffix = le32(li, 24).and_then(|x| cstr(li, x as usize)).unwrap_or_default();
            target = base.map(|b| format!("{b}{suffix}"));
            if let Some(v) = le32(li, 12).map(|x| x as usize) {
                let kinds = ["unknown", "no root", "removable", "fixed", "network", "CD-ROM", "RAM disk"];
                if let Some(t) = le32(li, v + 4) { vol.kv("Drive type", kinds.get(t as usize).copied().unwrap_or("unknown")); }
                if let Some(n) = le32(li, v + 8) { vol.kv("Serial number", format!("{:04X}-{:04X}", n >> 16, n & 0xffff)); }
                if let Some(l) = le32(li, v + 12).and_then(|x| cstr(li, v + x as usize)).filter(|l| !l.is_empty()) { vol.kv("Label", l); }
            }
        } else if lf & 2 != 0 {
            let share = le32(li, 20).and_then(|x| le32(li, x as usize + 8).and_then(|n| cstr(li, x as usize + n as usize)));
            let suffix = le32(li, 24).and_then(|x| cstr(li, x as usize)).unwrap_or_default();
            target = share.map(|b| format!("{b}\\{suffix}"));
        }
        o += size;
    }
    let mut strings = Vec::new();
    for bit in [4u32, 8, 0x10, 0x20, 0x40] {
        if flags & bit == 0 { strings.push(None); continue }
        let n = u16le(d, o).ok_or("truncated string data")?;
        let len = if unicode { n * 2 } else { n };
        let b = d.get(o + 2..o + 2 + len).ok_or("truncated string data")?;
        strings.push(Some(clip(if unicode { String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { b.iter().map(|&c| c as char).collect() })));
        o += 2 + len;
    }
    s.kv("Target", target.or(ids_path).unwrap_or_else(|| "(not stored)".into()));
    for (v, label) in strings.into_iter().zip(["Description", "Relative path", "Working directory", "Arguments", "Icon location"]) {
        if let Some(v) = v.filter(|v| !v.is_empty()) { s.kv(label, v); }
    }
    s.kv("Target size", human_size(le32(d, 52).unwrap_or(0) as u64));
    s.kv("Target created", filetime(le64(d, 28).unwrap_or(0)).unwrap_or_else(|| "-".into()));
    s.kv("Target accessed", filetime(le64(d, 36).unwrap_or(0)).unwrap_or_else(|| "-".into()));
    s.kv("Target modified", filetime(le64(d, 44).unwrap_or(0)).unwrap_or_else(|| "-".into()));
    s.kv("Window", match le32(d, 60) { Some(3) => "maximized", Some(7) => "minimized", _ => "normal" });
    let attrs = le32(d, 24).unwrap_or(0);
    let attr: Vec<&str> = [(1, "read-only"), (2, "hidden"), (4, "system"), (0x10, "directory")].iter().filter(|(b, _)| attrs & b != 0).map(|(_, n)| *n).collect();
    if !attr.is_empty() { s.kv("Target attributes", attr.join(", ")); }
    let mut out = vec![s];
    if !vol.is_empty() { out.push(vol); }

    while let (Some(size), Some(sig)) = (le32(d, o).map(|x| x as usize), le32(d, o + 4)) {
        if size < 8 || o + size > d.len() { break }
        if sig == 0xa000_0003 && size >= 0x60 {
            let mut t = Section::new("Tracker (origin machine)");
            if let Some(m) = cstr(&d[..o + 32], o + 16) { t.kv("Machine name", m); }
            let g = &d[o + 48..o + 64];
            if g[7] >> 4 == 1 {
                t.kv("MAC address (from file ID)", g[10..16].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"));
                if let Some(c) = droid_time(g) { t.kv("File ID created", c); }
            }
            out.push(t);
        }
        o += size;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key)) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn id_list_only_shortcut_with_tracker() {
        let d = include_bytes!("testdata/link_test.lnk");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert_eq!(text(&s, "Shortcut", "Target"), "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(text(&s, "Shortcut", "Arguments"), "/c echo hi & calc.exe");
        assert_eq!((text(&s, "Shortcut", "Working directory"), text(&s, "Shortcut", "Window")), ("C:\\Users\\ada", "maximized"));
        assert_eq!(text(&s, "Tracker (origin machine)", "Machine name"), "ADA-LAPTOP");
        assert_eq!(text(&s, "Tracker (origin machine)", "MAC address (from file ID)"), "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn link_info_target_and_volume() {
        let s = parse(include_bytes!("testdata/link_info_test.lnk")).unwrap();
        assert_eq!(text(&s, "Shortcut", "Target"), "C:\\Windows\\System32\\cmd.exe");
        assert_eq!((text(&s, "Target volume", "Drive type"), text(&s, "Target volume", "Serial number"), text(&s, "Target volume", "Label")), ("fixed", "1234-ABCD", "OS"));
    }

    #[test]
    fn damaged_shortcuts_never_panic() {
        for f in [&include_bytes!("testdata/link_test.lnk")[..], include_bytes!("testdata/link_info_test.lnk")] {
            for cut in [0, 20, 76, 80, 120, f.len() / 2, f.len() - 1] { let _ = parse(&f[..cut]); }
            let mut bad = f.to_vec();
            for i in (76..bad.len()).step_by(5) { bad[i] ^= 0xff; }
            let _ = parse(&bad);
        }
    }
}
