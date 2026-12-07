//! Apache Parquet: the Thrift-encoded footer (schema, row groups, codecs, key/value metadata).
use crate::model::*;
use std::collections::BTreeSet;

const MAX_FOOTER: usize = 64 << 20;
const MAX_NODES: usize = 4_000_000;

pub fn sniff(d: &[u8]) -> bool {
    d.len() >= 12 && d.starts_with(b"PAR1") && (d.ends_with(b"PAR1") || d.ends_with(b"PARE"))
}

pub fn label() -> &'static str { "Apache Parquet file" }

enum T { Int(i64), Bin(Vec<u8>), List(Vec<T>), Struct(Vec<(i16, T)>), Other }

struct R<'a> { d: &'a [u8], p: usize, nodes: usize }

impl R<'_> {
    fn byte(&mut self) -> Option<u8> { let b = *self.d.get(self.p)?; self.p += 1; Some(b) }
    fn varint(&mut self) -> Option<u64> {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f).checked_shl(shift)?;
            if b & 0x80 == 0 { return Some(v) }
            shift += 7;
            if shift > 63 { return None }
        }
    }
    fn zigzag(&mut self) -> Option<i64> { let v = self.varint()?; Some((v >> 1) as i64 ^ -((v & 1) as i64)) }

    fn value(&mut self, ty: u8, depth: u32) -> Option<T> {
        self.nodes += 1;
        if depth > 24 || self.nodes > MAX_NODES { return None }
        Some(match ty {
            1 | 2 => T::Int(i64::from(ty == 1)),
            3 => T::Int(i64::from(self.byte()? as i8)),
            4..=6 => T::Int(self.zigzag()?),
            7 => { self.p = self.p.checked_add(8).filter(|p| *p <= self.d.len())?; T::Other }
            8 => {
                let n = usize::try_from(self.varint()?).ok()?;
                let end = self.p.checked_add(n).filter(|e| *e <= self.d.len())?;
                let b = self.d[self.p..end].iter().take(4096).copied().collect();
                self.p = end;
                T::Bin(b)
            }
            9 | 10 => {
                let h = self.byte()?;
                let n = if h >> 4 == 15 { usize::try_from(self.varint()?).ok()? } else { usize::from(h >> 4) };
                let et = h & 15;
                if n > self.d.len() { return None }
                let mut v = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let item = if et == 1 || et == 2 { T::Int(i64::from(self.byte()? == 1)) } else { self.value(et, depth + 1)? };
                    v.push(item);
                }
                T::List(v)
            }
            11 => {
                let n = usize::try_from(self.varint()?).ok()?;
                if n > 0 {
                    let kv = self.byte()?;
                    for _ in 0..n { self.value(kv >> 4, depth + 1)?; self.value(kv & 15, depth + 1)?; }
                }
                T::Other
            }
            12 => T::Struct(self.strukt(depth + 1)?),
            _ => return None,
        })
    }

    fn strukt(&mut self, depth: u32) -> Option<Vec<(i16, T)>> {
        let (mut out, mut last) = (Vec::new(), 0i16);
        loop {
            let h = self.byte()?;
            if h == 0 { return Some(out) }
            let ty = h & 15;
            let id = if h >> 4 == 0 { i16::try_from(self.zigzag()?).ok()? } else { last.checked_add(i16::from(h >> 4))? };
            last = id;
            let v = self.value(ty, depth)?;
            out.push((id, v));
        }
    }
}

fn field(s: &[(i16, T)], id: i16) -> Option<&T> { s.iter().find(|(i, _)| *i == id).map(|(_, v)| v) }
fn int(s: &[(i16, T)], id: i16) -> Option<i64> { match field(s, id)? { T::Int(i) => Some(*i), _ => None } }
fn text(s: &[(i16, T)], id: i16) -> Option<String> {
    match field(s, id)? { T::Bin(b) => Some(String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(200).collect()), _ => None }
}
fn items(s: &[(i16, T)], id: i16) -> &[T] { match field(s, id) { Some(T::List(l)) => l, _ => &[] } }
fn st(t: &T) -> &[(i16, T)] { match t { T::Struct(s) => s, _ => &[] } }

fn physical(n: i64) -> &'static str {
    match n { 0 => "BOOLEAN", 1 => "INT32", 2 => "INT64", 3 => "INT96", 4 => "FLOAT", 5 => "DOUBLE", 6 => "BYTE_ARRAY", 7 => "FIXED_LEN_BYTE_ARRAY", _ => "?" }
}

fn logical(e: &[(i16, T)]) -> Option<String> {
    let (id, v) = match field(e, 10)? { T::Struct(u) => u.first()?, _ => return None };
    let unit = |s: &[(i16, T)]| match field(s, 2).map(st).and_then(|u| u.first().map(|(i, _)| *i)) { Some(1) => "ms", Some(2) => "µs", Some(3) => "ns", _ => "?" };
    Some(match id {
        1 => "String".into(), 2 => "Map".into(), 3 => "List".into(), 4 => "Enum".into(),
        5 => format!("Decimal({},{})", int(st(v), 2).unwrap_or(0), int(st(v), 1).unwrap_or(0)),
        6 => "Date".into(),
        7 => format!("Time {}", unit(st(v))),
        8 => format!("Timestamp {}{}", unit(st(v)), if matches!(field(st(v), 1), Some(T::Int(1))) { ", UTC" } else { "" }),
        9 => format!("Int{}{}", int(st(v), 1).unwrap_or(0), if matches!(field(st(v), 2), Some(T::Int(0))) { " unsigned" } else { "" }).replace("Int", if matches!(field(st(v), 2), Some(T::Int(0))) { "UInt" } else { "Int" }).replace(" unsigned", ""),
        11 => "JSON".into(), 12 => "BSON".into(), 13 => "UUID".into(),
        _ => return None,
    })
}

fn codec(n: i64) -> &'static str {
    match n { 0 => "uncompressed", 1 => "snappy", 2 => "gzip", 3 => "lzo", 4 => "brotli", 5 => "lz4", 6 => "zstd", 7 => "lz4_raw", _ => "unknown" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a Parquet file".into()) }
    let n = d.len();
    let mut s = Section::new("Parquet");
    if d.ends_with(b"PARE") {
        s.kv("Footer", "encrypted; the schema and statistics cannot be read without the key");
        return Ok(vec![s]);
    }
    let flen = le32(d, n - 8).ok_or("truncated footer")? as usize;
    if flen > MAX_FOOTER || flen + 12 > n { return Err("footer length is out of range".into()) }
    let mut r = R { d: &d[n - 8 - flen..n - 8], p: 0, nodes: 0 };
    let meta = r.strukt(0).ok_or("damaged footer metadata")?;

    if let Some(c) = text(&meta, 6) { s.kv("Created by", c); }
    s.kv("Format version", int(&meta, 1).unwrap_or(0)).kv("Rows", int(&meta, 3).unwrap_or(0));
    let groups = items(&meta, 4);
    s.kv("Row groups", groups.len());

    let schema = items(&meta, 2);
    let mut leaves = Vec::new();
    let mut stack: Vec<(String, i64)> = Vec::new();
    for e in schema.iter().skip(1).take(10_000) {
        let e = st(e);
        let name = text(e, 4).unwrap_or_default();
        while let Some((_, left)) = stack.last() { if *left == 0 { stack.pop(); } else { break } }
        if let Some(top) = stack.last_mut() { top.1 -= 1 }
        let path: Vec<&str> = stack.iter().map(|(p, _)| p.as_str()).chain([name.as_str()]).collect();
        let children = int(e, 5).unwrap_or(0);
        if children > 0 { stack.push((name.clone(), children)); continue }
        let mut ty = physical(int(e, 1).unwrap_or(-1)).to_string();
        if let Some(l) = logical(e) { ty = format!("{ty} ({l})"); }
        leaves.push(format!("{}: {ty}", path.join(".")));
    }
    s.kv("Columns", leaves.len());

    let (mut comp, mut raw, mut codecs) = (0i64, 0i64, BTreeSet::new());
    for g in groups.iter().take(100_000) {
        for c in items(st(g), 1) {
            let Some(m) = field(st(c), 3).map(st) else { continue };
            comp = comp.saturating_add(int(m, 7).unwrap_or(0));
            raw = raw.saturating_add(int(m, 6).unwrap_or(0));
            codecs.insert(codec(int(m, 4).unwrap_or(-1)));
        }
    }
    s.kv("Compression", codecs.into_iter().collect::<Vec<_>>().join(", "));
    if raw > 0 { s.kv("Column data", format!("{} compressed, {} uncompressed", human_size(comp as u64), human_size(raw as u64))); }
    s.kv("Footer size", human_size(flen as u64));
    s.list("Schema", leaves);

    let mut kv = Vec::new();
    let mut extra = Vec::new();
    for e in items(&meta, 5).iter().take(200) {
        let e = st(e);
        let (Some(k), Some(v)) = (text(e, 1), text(e, 2)) else { continue };
        if k == "pandas" {
            if let Ok(j) = serde_json::from_str::<serde_json::Value>(&match field(e, 2) { Some(T::Bin(b)) => String::from_utf8_lossy(b).into_owned(), _ => String::new() }) {
                extra.push(format!("Written from a pandas DataFrame (pandas {})", j["pandas_version"].as_str().unwrap_or("?")));
            }
        }
        kv.push(if k == "ARROW:schema" { format!("{k}: embedded Arrow schema") } else { format!("{k}: {}", v.chars().take(120).collect::<String>()) });
    }
    s.list("Key/value metadata", kv).list("Notes", extra);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &[u8] = include_bytes!("testdata/pq_test.parquet");

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], prefix: &str) -> &'a [String] {
        match s[0].rows.iter().find(|(key, _)| key.starts_with(prefix)) { Some((_, Value::List(l))) => l, o => panic!("{prefix}: {o:?}") }
    }

    #[test]
    fn footer_summary_matches_pyarrow() {
        assert!(sniff(T));
        let s = parse(T).unwrap();
        assert_eq!((row(&s, "Rows"), row(&s, "Row groups"), row(&s, "Columns"), row(&s, "Format version")), ("1000", "2", "7", "2"));
        assert_eq!(row(&s, "Created by"), "parquet-cpp-arrow version 26.0.1");
        assert_eq!(row(&s, "Compression"), "zstd");
        assert_eq!(row(&s, "Column data"), "18.76 KiB compressed, 47.76 KiB uncompressed");
    }

    #[test]
    fn schema_paths_and_logical_types() {
        let s = parse(T).unwrap();
        let c = list(&s, "Schema (");
        assert_eq!(c[0], "id: INT64");
        assert_eq!(c[1], "name: BYTE_ARRAY (String)");
        assert_eq!(c[2], "ts: INT64 (Timestamp µs)");
        assert_eq!(c[4], "tags.list.element: BYTE_ARRAY (String)");
        assert_eq!((c[5].as_str(), c[6].as_str()), ("pt.x: INT32", "pt.y: FLOAT"));
    }

    #[test]
    fn key_value_metadata_and_pandas_note() {
        let s = parse(T).unwrap();
        let kv = list(&s, "Key/value metadata");
        assert!(kv.contains(&"owner: metaview-tests".to_string()) && kv.iter().any(|k| k == "ARROW:schema: embedded Arrow schema"), "{kv:?}");
        assert!(list(&s, "Notes").iter().any(|n| n == "Written from a pandas DataFrame (pandas 2.2.0)"));
    }

    #[test]
    fn snappy_codec() {
        let s = parse(include_bytes!("testdata/pq_snappy.parquet")).unwrap();
        assert_eq!((row(&s, "Compression"), row(&s, "Columns")), ("snappy", "2"));
    }

    #[test]
    fn damaged_footer_never_panics() {
        assert!(!sniff(b"PAR1PAR1"));
        for cut in (0..T.len()).step_by(37) { let _ = parse(&T[..cut]); }
        let mut bad = T.to_vec();
        let n = bad.len();
        for i in (n - 700..n - 8).step_by(3) { bad[i] ^= 0x5a; }
        let _ = parse(&bad);
        let mut huge = T.to_vec();
        huge[n - 8..n - 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&huge).is_err());
    }
}
