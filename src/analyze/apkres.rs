//! Resolves @0x7fXXXXXX resource references (app label, icon) through resources.arsc.
use super::axml::read_pool;
use crate::model::*;

fn chunks(d: &[u8], mut pos: usize, end: usize) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    while pos + 8 <= end.min(d.len()) {
        let (Some(ty), Some(size)) = (le16(d, pos), le32(d, pos + 4).map(|s| s as usize)) else { break };
        if size < 8 || pos + size > d.len() { break }
        v.push((ty, &d[pos..pos + size]));
        pos += size;
    }
    v
}

fn lookup(table: &[u8], id: u32) -> Option<(u8, u32, Vec<String>)> {
    let hs = le16(table, 2)? as usize;
    let top = chunks(table, hs, table.len());
    let global = top.iter().find(|(t, _)| *t == 0x0001).map(|(_, c)| read_pool(c))?;
    let (pkg_id, ty, entry) = ((id >> 24) as u8, ((id >> 16) & 0xff) as u8, id & 0xffff);
    let pkg = top.iter().find(|(t, c)| *t == 0x0200 && le32(c, 8) == Some(pkg_id as u32)).map(|(_, c)| *c)?;
    let phs = le16(pkg, 2)? as usize;
    let mut best: Option<(bool, u32, u8)> = None;
    for (t, c) in chunks(pkg, phs, pkg.len()) {
        if t != 0x0201 || c.get(8) != Some(&ty) { continue }
        let (Some(count), Some(estart), Some(chs), Some(csize)) = (le32(c, 12), le32(c, 16), le16(c, 2), le32(c, 20)) else { continue };
        if entry >= count { continue }
        let Some(off) = le32(c, chs as usize + entry as usize * 4).filter(|&o| o != u32::MAX) else { continue };
        let e = estart as usize + off as usize;
        if le16(c, e + 2).map_or(true, |f| f & 1 != 0) { continue }
        let (Some(vt), Some(data)) = (c.get(e + 11).copied(), le32(c, e + 12)) else { continue };
        let default = c.get(24..(20 + csize as usize).min(c.len())).map_or(true, |b| b.iter().all(|&x| x == 0));
        if best.map_or(true, |(d, _, _)| default && !d) { best = Some((default, data, vt)); }
    }
    let (_, data, vt) = best?;
    Some((vt, data, global))
}

/// Follows reference chains (up to 4 hops) and returns the final string value.
pub fn resolve(table: &[u8], reference: &str) -> Option<String> {
    let mut id = u32::from_str_radix(reference.strip_prefix("@0x")?, 16).ok()?;
    for _ in 0..4 {
        let (vt, data, global) = lookup(table, id)?;
        match vt {
            0x03 => return global.get(data as usize).map(|s| s.chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect()),
            0x01 => id = data,
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn arsc() -> Vec<u8> {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(&include_bytes!("testdata/apk_label.apk")[..])).unwrap();
        let mut b = Vec::new();
        z.by_name("resources.arsc").unwrap().read_to_end(&mut b).unwrap();
        b
    }

    #[test]
    fn resolves_default_config_strings_and_reference_chains() {
        let t = arsc();
        let mut found = Vec::new();
        for id in 0x7f030000u32..0x7f030002 { if let Some(s) = resolve(&t, &format!("@0x{id:08x}")) { found.push(s) } }
        assert!(found.contains(&"Label Test".to_string()), "{found:?}");
        assert!(!found.iter().any(|s| s.contains("Rótulo")), "picked a localized value: {found:?}");
        let icon = (0x7f020000u32..0x7f020002).find_map(|id| resolve(&t, &format!("@0x{id:08x}")));
        assert_eq!(icon.as_deref(), Some("res/mipmap-mdpi-v4/ic_launcher.png"));
    }

    #[test]
    fn hostile_input_never_panics() {
        let t = arsc();
        for cut in [4, 12, 60, 300, t.len() / 2] { let _ = resolve(&t[..cut], "@0x7f030000"); }
        let mut bad = t.clone();
        for i in (8..bad.len()).step_by(7) { bad[i] ^= 0xff; }
        for id in 0x7f030000u32..0x7f030002 { let _ = resolve(&bad, &format!("@0x{id:08x}")); }
        assert!(resolve(&t, "not a reference").is_none());
    }
}
