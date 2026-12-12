//! ZIM offline archives (Kiwix: Wikipedia and other offline sites): version, entry counts, main page and the archive metadata.
use crate::model::*;
use std::collections::HashMap;
use std::io::Read;

const MAX_CLUSTER: usize = 16 << 20;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 80 && d.starts_with(&[0x5a, 0x49, 0x4d, 0x04]) }

pub fn label(_: &[u8]) -> &'static str { "ZIM archive (Kiwix)" }

fn cstr(d: &[u8], p: usize) -> Option<(String, usize)> {
    let rest = d.get(p..)?;
    let n = rest.iter().take(2048).position(|&b| b == 0)?;
    Some((String::from_utf8_lossy(&rest[..n]).chars().filter(|c| !c.is_control()).collect(), p + n + 1))
}

struct Zim<'a> { d: &'a [u8], url_ptr: usize, count: u32, cluster_ptr: usize, clusters: u32, checksum: usize, cache: HashMap<u32, Option<Vec<u8>>> }

enum Entry { Content { ns: u8, url: String, title: String, cluster: u32, blob: u32 }, Redirect { ns: u8, url: String, title: String, target: u32 } }

impl<'a> Zim<'a> {
    fn entry(&self, i: u32) -> Option<Entry> {
        let off = le64(self.d, self.url_ptr.checked_add(i as usize * 8)?)? as usize;
        let (mime, ns) = (le16(self.d, off)?, *self.d.get(off + 3)?);
        let (a, b, p) = (le32(self.d, off + 8)?, le32(self.d, off + 12), if mime == 0xffff { off + 12 } else { off + 16 });
        let (url, q) = cstr(self.d, p)?;
        let (title, _) = cstr(self.d, q).unwrap_or_default();
        let title = if title.is_empty() { url.clone() } else { title };
        Some(if mime == 0xffff { Entry::Redirect { ns, url, title, target: a } } else { Entry::Content { ns, url, title, cluster: a, blob: b? } })
    }

    fn ns_of(&self, i: u32) -> Option<u8> {
        let off = le64(self.d, self.url_ptr.checked_add(i as usize * 8)?)? as usize;
        self.d.get(off + 3).copied()
    }

    fn cluster(&mut self, c: u32) -> Option<&Vec<u8>> {
        if !self.cache.contains_key(&c) {
            let v = self.read_cluster(c);
            self.cache.insert(c, v);
        }
        self.cache.get(&c)?.as_ref()
    }

    fn read_cluster(&self, c: u32) -> Option<Vec<u8>> {
        if c >= self.clusters { return None }
        let start = le64(self.d, self.cluster_ptr.checked_add(c as usize * 8)?)? as usize;
        let end = if c + 1 < self.clusters { le64(self.d, self.cluster_ptr + (c as usize + 1) * 8)? as usize } else { self.checksum };
        let info = *self.d.get(start)?;
        let body = self.d.get(start + 1..end.min(self.d.len()))?;
        if body.len() > MAX_CLUSTER { return None }
        match info & 0x0f {
            0 | 1 => Some(body.to_vec()),
            4 => { let mut out = Vec::new(); lzma_rs::xz_decompress(&mut &body[..], &mut out).ok()?; (out.len() <= MAX_CLUSTER * 4).then_some(out) }
            5 => { let mut out = Vec::new(); ruzstd::StreamingDecoder::new(body).ok()?.take(MAX_CLUSTER as u64 * 4).read_to_end(&mut out).ok()?; Some(out) }
            _ => None,
        }
        .map(|mut v| { if info & 0x10 != 0 { v.insert(0, 1); } else { v.insert(0, 0); } v })
    }

    fn blob(&mut self, c: u32, b: u32) -> Option<Vec<u8>> {
        let raw = self.cluster(c)?.clone();
        let (ext, data) = (raw[0] == 1, &raw[1..]);
        let sz = if ext { 8 } else { 4 };
        let off = |i: usize| -> Option<usize> { Some(if ext { le64(data, i * 8)? as usize } else { le32(data, i * 4)? as usize }) };
        let n = off(0)? / sz;
        if b as usize + 1 >= n { return None }
        let (s, e) = (off(b as usize)?, off(b as usize + 1)?);
        (s <= e).then(|| data.get(s..e).map(|x| x.to_vec())).flatten()
    }

    fn metadata(&mut self) -> Vec<(String, String)> {
        let (mut lo, mut hi) = (0u32, self.count);
        while lo < hi { let mid = lo + (hi - lo) / 2; if self.ns_of(mid).is_some_and(|n| n < b'M') { lo = mid + 1 } else { hi = mid } }
        let mut v = Vec::new();
        let mut i = lo;
        while i < self.count && v.len() < 300 && self.ns_of(i) == Some(b'M') {
            if let Some(Entry::Content { url, cluster, blob, .. }) = self.entry(i) {
                if url.starts_with("Illustration_") { v.push((url, String::new())); }
                else if let Some(b) = self.blob(cluster, blob).filter(|b| b.len() <= 4000) { v.push((url, String::from_utf8_lossy(&b).chars().filter(|c| !c.is_control() || *c == '\n').take(400).collect())); }
            }
            i += 1;
        }
        v
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a ZIM file".into()) }
    let (major, minor) = (le16(d, 4).unwrap_or(0), le16(d, 6).unwrap_or(0));
    let u = &d[8..24];
    let uuid = format!("{}-{}-{}-{}-{}", hex(&u[..4]), hex(&u[4..6]), hex(&u[6..8]), hex(&u[8..10]), hex(&u[10..]));
    let mut z = Zim { d, url_ptr: le64(d, 32).unwrap_or(0) as usize, count: le32(d, 24).unwrap_or(0), cluster_ptr: le64(d, 48).unwrap_or(0) as usize, clusters: le32(d, 28).unwrap_or(0), checksum: le64(d, 72).unwrap_or(0) as usize, cache: HashMap::new() };
    let mut s = Section::new("ZIM archive");
    s.kv("Format version", format!("{major}.{minor}")).kv("UUID", uuid).kv("Entries (including metadata)", z.count).kv("Clusters", z.clusters);
    s.kv("Integrity checksum", if z.checksum.checked_add(16) == Some(d.len()) { "present (file complete)" } else { "missing: the file may be truncated" });
    let main = le32(d, 64).filter(|&m| m != u32::MAX && m < z.count);
    if let Some(m) = main {
        let mut e = z.entry(m);
        if let Some(Entry::Redirect { target, .. }) = e { e = z.entry(target); }
        if let Some(Entry::Content { url, title, ns, .. } | Entry::Redirect { url, title, ns, .. }) = e { s.kv("Main page", format!("{title} ({}/{url})", ns as char)); }
    }
    let meta = z.metadata();
    let get = |k: &str| meta.iter().find(|(n, _)| n == k).map(|(_, v)| v.trim().to_string()).filter(|v| !v.is_empty());
    for k in ["Title", "Description", "LongDescription", "Language", "Creator", "Publisher", "Date", "Name", "Flavour", "Source", "License", "Scraper"] {
        if let Some(v) = get(k) { s.kv(k, v); }
    }
    if let Some(t) = get("Tags") { s.list("Tags", t.split(';').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).take(30).collect()); }
    if let Some(c) = get("Counter") {
        let mut pairs: Vec<(String, u64)> = c.split(';').filter_map(|p| p.split_once('=')).filter_map(|(k, v)| Some((k.trim().to_string(), v.trim().parse().ok()?))).collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        s.kv("Articles (text/html)", pairs.iter().filter(|(k, _)| k.starts_with("text/html")).map(|p| p.1).sum::<u64>());
        s.list("Content by type", pairs.into_iter().take(20).map(|(k, v)| format!("{k}: {v}")).collect());
    }
    let ill: Vec<String> = meta.iter().filter(|(k, _)| k.starts_with("Illustration_")).map(|(k, _)| k.trim_start_matches("Illustration_").to_string()).collect();
    if !ill.is_empty() { s.list("Illustrations", ill); }
    if meta.is_empty() { s.kv("Metadata", "not readable (unsupported cluster compression or damaged index)"); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const Z: &[u8] = include_bytes!("testdata/wiki_sample.zim");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_libzim_reader() {
        assert!(sniff(Z) && !sniff(&Z[1..]) && label(Z).contains("Kiwix"));
        assert_eq!((kv(Z, "Format version").as_str(), kv(Z, "Entries (including metadata)").as_str()), ("6.3", "19"));
        assert_eq!(kv(Z, "UUID"), "153e216f-a66b-a1d5-fafc-6d66af96fa5d");
        assert_eq!((kv(Z, "Title").as_str(), kv(Z, "Language").as_str(), kv(Z, "Creator").as_str(), kv(Z, "Name").as_str()), ("Sample Wiki", "eng", "Test Author", "sample_en_all"));
        assert_eq!((kv(Z, "Date").as_str(), kv(Z, "Scraper").as_str(), kv(Z, "Flavour").as_str()), ("2026-12-01", "unit-test 1.0", "mini"));
        assert_eq!(kv(Z, "Tags"), "_category:other | _pictures:no");
        assert_eq!((kv(Z, "Articles (text/html)").as_str(), kv(Z, "Content by type").as_str()), ("3", "text/html: 3 | text/css: 1"));
        assert!(kv(Z, "Main page").contains("Main Page"), "{}", kv(Z, "Main page"));
        assert_eq!(kv(Z, "Integrity checksum"), "present (file complete)");
    }

    #[test]
    fn truncation_and_damage_are_safe() {
        assert!(kv(&Z[..Z.len() - 20], "Integrity checksum").contains("truncated"));
        for c in (80..Z.len()).step_by(257) { let _ = parse(&Z[..c]); }
        let mut m = Z.to_vec();
        for i in (24..80).step_by(3) { m[i] = 0xff; }
        let _ = parse(&m);
        let mut m = Z.to_vec();
        for i in (Z.len() - 600..Z.len()).step_by(11) { m[i] = 0xff; }
        let _ = parse(&m);
    }
}
