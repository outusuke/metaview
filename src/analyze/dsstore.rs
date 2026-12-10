//! macOS .DS_Store files: Finder view settings, plus the names of items that were in the folder (which persist after the files are deleted).
use crate::model::*;
use std::collections::{BTreeMap, BTreeSet};

const MAX_NODES: usize = 100_000;
const MAX_RECORDS: usize = 1_000_000;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 36 && d.starts_with(&[0, 0, 0, 1, b'B', b'u', b'd', b'1']) }

pub fn label() -> &'static str { "macOS Finder metadata (.DS_Store)" }

struct Store<'a> { d: &'a [u8], blocks: Vec<u32> }

impl<'a> Store<'a> {
    fn block(&self, id: u32) -> Option<&'a [u8]> {
        let v = *self.blocks.get(id as usize)?;
        let (addr, size) = ((v & !0x1f) as usize, 1usize << (v & 0x1f).min(30));
        self.d.get(addr.checked_add(4)?..addr.checked_add(4)?.checked_add(size)?)
    }
}

fn u32at(b: &[u8], o: usize) -> Option<u32> { be32(b, o) }

type Rec = (String, [u8; 4], [u8; 4], String);

fn record(b: &[u8], p: &mut usize) -> Option<Rec> {
    let n = u32at(b, *p)? as usize;
    if n > 512 { return None }
    let name = char::decode_utf16(b.get(*p + 4..*p + 4 + 2 * n)?.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]))).map(|c| c.unwrap_or('?')).collect::<String>();
    *p += 4 + 2 * n;
    let (code, ty): ([u8; 4], [u8; 4]) = (b.get(*p..*p + 4)?.try_into().ok()?, b.get(*p + 4..*p + 8)?.try_into().ok()?);
    *p += 8;
    let val = match &ty {
        b"bool" => { let v = *b.get(*p)?; *p += 1; (v != 0).to_string() }
        b"long" | b"shor" => { let v = u32at(b, *p)?; *p += 4; v.to_string() }
        b"type" => { let v = String::from_utf8_lossy(b.get(*p..*p + 4)?).into_owned(); *p += 4; v }
        b"comp" | b"dutc" => { let v = u64::from_be_bytes(b.get(*p..*p + 8)?.try_into().ok()?); *p += 8; v.to_string() }
        b"ustr" => { let l = u32at(b, *p)? as usize; if l > 4096 { return None } let s = char::decode_utf16(b.get(*p + 4..*p + 4 + 2 * l)?.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]))).map(|c| c.unwrap_or('?')).collect::<String>(); *p += 4 + 2 * l; s }
        b"blob" => { let l = u32at(b, *p)? as usize; b.get(*p + 4..*p + 4 + l)?; *p += 4 + l; format!("{l} bytes") }
        _ => return None,
    };
    Some((name, code, ty, val))
}

fn walk(st: &Store, id: u32, depth: u8, seen: &mut BTreeSet<u32>, out: &mut Vec<Rec>) -> Option<()> {
    if depth > 12 || !seen.insert(id) || seen.len() > MAX_NODES || out.len() > MAX_RECORDS { return None }
    let b = st.block(id)?;
    let (rightmost, count) = (u32at(b, 0)?, u32at(b, 4)? as usize);
    let mut p = 8;
    for _ in 0..count.min(100_000) {
        if rightmost != 0 { let child = u32at(b, p)?; p += 4; walk(st, child, depth + 1, seen, out)?; }
        out.push(record(b, &mut p)?);
    }
    if rightmost != 0 { walk(st, rightmost, depth + 1, seen, out)?; }
    Some(())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a .DS_Store file".into()) }
    let (off, size) = (u32at(d, 8).ok_or("truncated")? as usize, u32at(d, 12).ok_or("truncated")? as usize);
    let root = d.get(off + 4..(off + 4).checked_add(size).ok_or("bad header")?).ok_or("root block is outside the file")?;
    let n = u32at(root, 0).ok_or("truncated root")? as usize;
    if n > 65536 { return Err("implausible block count".into()) }
    let blocks: Vec<u32> = (0..n).map(|i| u32at(root, 8 + 4 * i)).collect::<Option<_>>().ok_or("truncated block table")?;
    let toc_at = 8 + 4 * (n.div_ceil(256) * 256);
    let tc = u32at(root, toc_at).ok_or("truncated table of contents")? as usize;
    let (mut q, mut dsdb) = (toc_at + 4, None);
    for _ in 0..tc.min(64) {
        let l = *root.get(q).ok_or("truncated table of contents")? as usize;
        let name = root.get(q + 1..q + 1 + l).ok_or("truncated table of contents")?;
        let id = u32at(root, q + 1 + l).ok_or("truncated table of contents")?;
        if name == b"DSDB" { dsdb = Some(id) }
        q += 5 + l;
    }
    let st = Store { d, blocks };
    let hdr = st.block(dsdb.ok_or("no DSDB tree")?).ok_or("DSDB block is outside the file")?;
    let (rootnode, declared) = (u32at(hdr, 0).ok_or("truncated DSDB")?, u32at(hdr, 8).unwrap_or(0));
    let mut recs = Vec::new();
    let complete = walk(&st, rootnode, 0, &mut BTreeSet::new(), &mut recs).is_some();
    let mut by_name: BTreeMap<String, Vec<&Rec>> = BTreeMap::new();
    for r in &recs { by_name.entry(r.0.clone()).or_default().push(r) }
    let items: Vec<String> = by_name.keys().filter(|k| k.as_str() != ".").map(|k| k.chars().filter(|c| !c.is_control()).take(120).collect()).collect();
    let mut s = Section::new("Finder metadata");
    s.kv("Records", format!("{}{}", recs.len(), if declared as usize != recs.len() && complete { format!(" (header declares {declared})") } else { String::new() }));
    s.kv("Items remembered", items.len());
    let positioned = recs.iter().filter(|r| &r.1 == b"Iloc").count();
    if positioned > 0 { s.kv("Icon positions stored", positioned); }
    let comments: Vec<String> = recs.iter().filter(|r| &r.1 == b"cmmt").map(|r| format!("{}: {}", r.0.chars().take(60).collect::<String>(), r.3.chars().filter(|c| !c.is_control()).take(120).collect::<String>())).take(20).collect();
    s.list("Finder comments", comments);
    let view: Vec<String> = recs.iter().filter(|r| r.0 == "." && matches!(&r.1, b"icvl" | b"vSrn" | b"bwsp" | b"vstl" | b"lsvp")).map(|r| format!("{} = {}", String::from_utf8_lossy(&r.1), r.3)).collect();
    s.list("Folder view settings", view);
    if !complete { s.kv("Note", "the record tree is damaged or truncated; the list may be incomplete"); }
    let mut names = Section::new("Names in the folder");
    names.list("Items", items.into_iter().take(500).collect());
    let mut f = Section::new("Privacy");
    f.kv("Note", "A .DS_Store records the names of items Finder has shown, and can keep names of files that have since been deleted. Check it before publishing a folder or archive.");
    Ok(vec![s, names, f])
}

#[cfg(test)]
mod tests {
    use super::*;

    const DS: &[u8] = include_bytes!("testdata/mac_test.DS_Store");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn records_match_the_ds_store_library() {
        assert!(sniff(DS) && !sniff(b"\0\0\0\x01Bud2"));
        let s = parse(DS).unwrap();
        assert_eq!(kv(&s, "Finder metadata", "Records"), "10");
        assert_eq!(kv(&s, "Finder metadata", "Items remembered"), "4");
        assert_eq!(kv(&s, "Finder metadata", "Icon positions stored"), "5");
        assert_eq!(kv(&s, "Finder metadata", "Finder comments"), "holiday.jpg: a comment");
        assert_eq!(kv(&s, "Finder metadata", "Folder view settings"), "icvl = icnv | vSrn = 1");
        assert_eq!(kv(&s, "Names in the folder", "Items"), "Résumé.pdf | Secret Plans.docx | holiday.jpg | notes.txt");
    }

    #[test]
    fn damage_never_panics() {
        for cut in (0..DS.len()).step_by(61) { let _ = sniff(&DS[..cut]); let _ = parse(&DS[..cut]); }
        let mut b = DS.to_vec(); for i in (2048..2400).step_by(3) { b[i] ^= 0xff; } let _ = parse(&b);
        let mut c = DS.to_vec(); c[8..12].copy_from_slice(&u32::MAX.to_be_bytes()); assert!(parse(&c).is_err());
    }
}
