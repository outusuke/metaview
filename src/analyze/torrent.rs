//! BitTorrent metainfo (.torrent) via serde_bencode.
use crate::model::*;
use serde_bencode::value::Value as B;
use sha1::{Digest, Sha1};

pub fn sniff(d: &[u8]) -> bool {
    d.first() == Some(&b'd') && d[..d.len().min(8192)].windows(6).any(|w| w == b"4:info") && serde_bencode::from_bytes::<B>(d).map_or(false, |v| matches!(&v, B::Dict(m) if m.contains_key(&b"info"[..])))
}

fn text(v: Option<&B>) -> Option<String> {
    match v? { B::Bytes(b) => Some(String::from_utf8_lossy(b).chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect()), _ => None }
}

fn int(v: Option<&B>) -> Option<i64> { if let Some(B::Int(i)) = v { Some(*i) } else { None } }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let B::Dict(root) = serde_bencode::from_bytes::<B>(d).map_err(|e| e.to_string())? else { return Err("not a dictionary".into()) };
    let g = |k: &str| root.get(k.as_bytes());
    let Some(info @ B::Dict(im)) = g("info") else { return Err("missing info dictionary".into()) };
    let ig = |k: &str| im.get(k.as_bytes());
    let mut s = Section::new("Torrent");
    if let Some(n) = text(ig("name")) { s.kv("Name", n); }
    if let Ok(enc) = serde_bencode::to_bytes(info) { s.kv("Info hash (SHA-1)", hex(&Sha1::digest(enc))); }
    if let Some(t) = text(g("created by")) { s.kv("Created by", t); }
    if let Some(t) = int(g("creation date")) { s.kv("Created", fmt_unix(t)); }
    if let Some(t) = text(g("comment")) { s.kv("Comment", t); }
    if let Some(p) = int(ig("piece length")) { s.kv("Piece length", human_size(p.max(0) as u64)); }
    if let Some(B::Bytes(p)) = ig("pieces") { s.kv("Pieces", p.len() / 20); }
    s.kv("Private", yn(int(ig("private")) == Some(1)));
    let mut files = Vec::new();
    let mut total = int(ig("length")).unwrap_or(0).max(0) as u64;
    if let Some(B::List(fl)) = ig("files") {
        for f in fl {
            let B::Dict(fm) = f else { continue };
            let len = int(fm.get(&b"length"[..])).unwrap_or(0).max(0) as u64;
            total = total.saturating_add(len);
            let path = match fm.get(&b"path"[..]) { Some(B::List(p)) => p.iter().filter_map(|x| text(Some(x))).collect::<Vec<_>>().join("/"), _ => String::new() };
            files.push(format!("{len:>12}  {path}"));
        }
    }
    s.kv("Files", if files.is_empty() { 1 } else { files.len() });
    s.kv("Total size", human_size(total));
    let mut trackers: Vec<String> = text(g("announce")).into_iter().collect();
    if let Some(B::List(tiers)) = g("announce-list") {
        for t in tiers { if let B::List(l) = t { trackers.extend(l.iter().filter_map(|x| text(Some(x)))) } }
    }
    trackers.dedup();
    s.list("Trackers", trackers);
    if let Some(B::List(w)) = g("url-list") { s.list("Web seeds", w.iter().filter_map(|x| text(Some(x))).collect()); }
    s.list("File list", files.into_iter().take(200).collect());
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &[u8] = include_bytes!("testdata/multi_test.torrent");

    #[test]
    fn multi_file_torrent_and_info_hash() {
        assert!(sniff(T));
        let s = parse(T).unwrap();
        let t = |k: &str| match s[0].rows.iter().find(|(x, _)| x.starts_with(k)) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t("Name").as_str(), t("Files").as_str(), t("Private").as_str()), ("demo", "2", "yes"));
        assert_eq!(t("Info hash"), include_str!("testdata/multi_test.torrent.sha1").trim());
    }

    #[test]
    fn garbage_is_rejected_without_panic() {
        assert!(!sniff(b"d3:foo3:bare"));
        assert!(parse(&T[..40]).is_err());
    }
}
