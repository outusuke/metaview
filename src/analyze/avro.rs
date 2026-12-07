//! Apache Avro object container files (.avro): schema, codec, record and block counts.
use crate::model::*;
use serde_json::Value as J;

const MAX_SCHEMA: u64 = 16 << 20;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 4 + 1 + 16 && d.starts_with(b"Obj\x01") }

pub fn label() -> &'static str { "Apache Avro file" }

struct R<'a> { d: &'a [u8], p: usize }

impl<'a> R<'a> {
    fn long(&mut self) -> Option<i64> {
        let (mut v, mut shift) = (0u64, 0u32);
        loop {
            let b = *self.d.get(self.p)?;
            self.p += 1;
            v |= u64::from(b & 0x7f).checked_shl(shift)?;
            if b & 0x80 == 0 { return Some((v >> 1) as i64 ^ -((v & 1) as i64)) }
            shift += 7;
            if shift > 63 { return None }
        }
    }
    fn bytes(&mut self, max: u64) -> Option<&'a [u8]> {
        let n = u64::try_from(self.long()?).ok().filter(|n| *n <= max)? as usize;
        let s = self.d.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
}

fn type_name(t: &J) -> String {
    match t {
        J::String(s) => s.clone(),
        J::Array(a) => a.iter().map(type_name).collect::<Vec<_>>().join(" | "),
        J::Object(o) => {
            let ty = o.get("type").and_then(J::as_str).unwrap_or("?");
            let logical = o.get("logicalType").and_then(J::as_str).map(|l| format!(" ({l})")).unwrap_or_default();
            match ty {
                "array" => format!("array<{}>", o.get("items").map(type_name).unwrap_or_default()),
                "map" => format!("map<{}>", o.get("values").map(type_name).unwrap_or_default()),
                "record" | "enum" | "fixed" => format!("{ty} {}{logical}", o.get("name").and_then(J::as_str).unwrap_or("?")),
                other => format!("{other}{logical}"),
            }
        }
        _ => "?".into(),
    }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "damaged Avro header".to_string();
    let mut r = R { d, p: 4 };
    let mut meta: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        let mut n = r.long().ok_or_else(bad)?;
        if n == 0 { break }
        if n < 0 { n = -n; r.long().ok_or_else(bad)?; }
        for _ in 0..n.min(1000) {
            let k = String::from_utf8_lossy(r.bytes(1024).ok_or_else(bad)?).into_owned();
            let v = r.bytes(MAX_SCHEMA).ok_or_else(bad)?.to_vec();
            meta.push((k, v));
        }
        if meta.len() > 1000 { return Err(bad()) }
    }
    let sync: [u8; 16] = d.get(r.p..r.p + 16).ok_or_else(bad)?.try_into().unwrap();
    r.p += 16;

    let get = |k: &str| meta.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_slice());
    let mut s = Section::new("Avro");
    let codec = get("avro.codec").map_or("null".to_string(), |c| String::from_utf8_lossy(c).into_owned());
    s.kv("Codec", if codec == "null" { "none".to_string() } else { clip(&codec, 30) });
    if let Some(Ok(sch)) = get("avro.schema").map(serde_json::from_slice::<J>) {
        let name = sch["name"].as_str().map(|n| match sch["namespace"].as_str() { Some(ns) => format!("{ns}.{n}"), None => n.to_string() });
        if let Some(n) = name { s.kv("Root schema", clip(&n, 150)); }
        if let Some(doc) = sch["doc"].as_str() { s.kv("Description", clip(doc, 200)); }
        let fields: Vec<String> = sch["fields"].as_array().map(|f| f.iter().take(500).map(|f| format!("{}: {}", clip(f["name"].as_str().unwrap_or("?"), 80), clip(&type_name(&f["type"]), 120))).collect()).unwrap_or_default();
        s.kv("Fields", fields.len());
        s.list("Schema", fields);
    } else { s.kv("Schema", "missing or not valid JSON"); }

    let (mut blocks, mut records, mut payload) = (0u64, 0u64, 0u64);
    let mut note = None;
    while r.p < d.len() {
        let (Some(n), Some(size)) = (r.long(), r.long()) else { note = Some("last block header is truncated"); break };
        let (Ok(size), true) = (usize::try_from(size), n >= 0) else { note = Some("damaged block header; counting stopped"); break };
        let Some(end) = r.p.checked_add(size).and_then(|e| e.checked_add(16)).filter(|e| *e <= d.len()) else { note = Some("last block is truncated"); break };
        if d[end - 16..end] != sync { note = Some("sync marker mismatch; counting stopped"); break }
        blocks += 1;
        records = records.saturating_add(n as u64);
        payload += size as u64;
        r.p = end;
    }
    s.kv("Blocks", blocks).kv("Records", records).kv("Stored data", human_size(payload));
    let user: Vec<String> = meta.iter().filter(|(k, _)| !k.starts_with("avro.")).take(50).map(|(k, v)| format!("{}: {}", clip(k, 60), clip(&String::from_utf8_lossy(v), 120))).collect();
    s.list("User metadata", user);
    s.list("Notes", note.map(|n| vec![n.to_string()]).unwrap_or_default());
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const NULL: &[u8] = include_bytes!("testdata/avro_null.avro");
    const DEFLATE: &[u8] = include_bytes!("testdata/avro_deflate.avro");

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], prefix: &str) -> &'a [String] {
        match s[0].rows.iter().find(|(key, _)| key.starts_with(prefix)) { Some((_, Value::List(l))) => l, o => panic!("{prefix}: {o:?}") }
    }

    #[test]
    fn schema_codec_and_counts_match_fastavro() {
        assert!(sniff(NULL));
        let s = parse(NULL).unwrap();
        assert_eq!((row(&s, "Codec"), row(&s, "Root schema"), row(&s, "Records"), row(&s, "Blocks"), row(&s, "Fields")), ("none", "com.example.User", "250", "5", "4"));
        assert_eq!(row(&s, "Description"), "people");
        let f = list(&s, "Schema (");
        assert_eq!(f[2], "email: null | string");
        assert_eq!(f[3], "tags: array<string>");
        assert_eq!(list(&s, "User metadata (")[0], "owner: metaview-tests");
    }

    #[test]
    fn deflate_codec_is_reported() {
        let s = parse(DEFLATE).unwrap();
        assert_eq!((row(&s, "Codec"), row(&s, "Records")), ("deflate", "250"));
    }

    #[test]
    fn truncated_file_is_noted_not_fatal() {
        let s = parse(&NULL[..NULL.len() - 100]).unwrap();
        assert_eq!(row(&s, "Blocks"), "4");
        assert!(list(&s, "Notes (")[0].contains("truncated"));
    }

    #[test]
    fn damaged_input_never_panics() {
        for cut in (0..NULL.len()).step_by(23) { let _ = parse(&NULL[..cut]); }
        let mut bad = NULL.to_vec();
        for i in (4..bad.len()).step_by(9) { bad[i] ^= 0x7f; }
        let _ = parse(&bad);
        assert!(!sniff(b"Obj\x01"));
    }
}
