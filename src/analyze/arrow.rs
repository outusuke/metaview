//! Apache Arrow IPC: Feather v2 / Arrow files and streams. Reads the Flatbuffers schema and record batch metadata only.
use crate::model::*;

const MAX_FIELDS: usize = 20_000;
const MAX_BATCHES: usize = 2_000_000;

pub fn sniff(d: &[u8]) -> bool {
    (d.len() >= 24 && d.starts_with(b"ARROW1\0\0") && d.ends_with(b"ARROW1")) || stream_start(d).is_some()
}

pub fn label(d: &[u8]) -> &'static str { if d.starts_with(b"ARROW1") { "Arrow IPC file (Feather v2)" } else { "Arrow IPC stream" } }

fn stream_start(d: &[u8]) -> Option<usize> {
    if d.len() < 16 || d[..4] != [0xff; 4] { return None }
    let n = i32::from_le_bytes(d[4..8].try_into().ok()?);
    let n = usize::try_from(n).ok().filter(|n| *n >= 16 && n % 8 == 0 && *n + 8 <= d.len())?;
    let t = Fb(&d[8..8 + n]);
    let root = t.table(0)?;
    (t.u8(root, 1)? == 1 && t.u16(root, 0).is_some_and(|v| v >= 4)).then_some(n)
}

struct Fb<'a>(&'a [u8]);

impl Fb<'_> {
    fn u16at(&self, p: usize) -> Option<u16> { Some(u16::from_le_bytes(self.0.get(p..p + 2)?.try_into().ok()?)) }
    fn u32at(&self, p: usize) -> Option<u32> { Some(u32::from_le_bytes(self.0.get(p..p + 4)?.try_into().ok()?)) }
    fn i32at(&self, p: usize) -> Option<i32> { Some(i32::from_le_bytes(self.0.get(p..p + 4)?.try_into().ok()?)) }
    fn i64at(&self, p: usize) -> Option<i64> { Some(i64::from_le_bytes(self.0.get(p..p + 8)?.try_into().ok()?)) }
    fn table(&self, at: usize) -> Option<usize> { Some(at.checked_add(self.u32at(at)? as usize)?).filter(|p| *p < self.0.len()) }
    fn slot(&self, t: usize, i: usize) -> Option<usize> {
        let vt = usize::try_from(i64::try_from(t).ok()? - i64::from(self.i32at(t)?)).ok()?;
        let size = usize::from(self.u16at(vt)?);
        if 4 + i * 2 + 2 > size { return None }
        let off = usize::from(self.u16at(vt + 4 + i * 2)?);
        (off != 0).then_some(t + off)
    }
    fn u8(&self, t: usize, i: usize) -> Option<u8> { self.0.get(self.slot(t, i)?).copied() }
    fn u16(&self, t: usize, i: usize) -> Option<u16> { self.u16at(self.slot(t, i)?) }
    fn i32(&self, t: usize, i: usize) -> Option<i32> { self.i32at(self.slot(t, i)?) }
    fn i64(&self, t: usize, i: usize) -> Option<i64> { self.i64at(self.slot(t, i)?) }
    fn child(&self, t: usize, i: usize) -> Option<usize> { self.table(self.slot(t, i)?) }
    fn text(&self, t: usize, i: usize) -> Option<String> {
        let p = self.slot(t, i)?;
        let s = p.checked_add(self.u32at(p)? as usize)?;
        let n = self.u32at(s)? as usize;
        let b = self.0.get(s + 4..s.checked_add(4)?.checked_add(n)?)?;
        Some(String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(200).collect())
    }
    fn vec(&self, t: usize, i: usize) -> Option<(usize, usize)> {
        let p = self.slot(t, i)?;
        let s = p.checked_add(self.u32at(p)? as usize)?;
        let n = self.u32at(s)? as usize;
        (n <= self.0.len()).then_some((s + 4, n))
    }
    fn tables(&self, t: usize, i: usize) -> Vec<usize> {
        let Some((s, n)) = self.vec(t, i) else { return Vec::new() };
        (0..n.min(MAX_FIELDS)).filter_map(|k| self.table(s + k * 4)).collect()
    }
}

fn type_name(f: &Fb, field: usize, depth: u32) -> String {
    let ty = f.u8(field, 2).unwrap_or(0);
    let t = f.child(field, 3);
    let get = |i: usize| t.and_then(|t| f.i32(t, i));
    let unit = |ts: Option<usize>| match ts.and_then(|t| f.u16(t, 0)).unwrap_or(0) { 0 => "s", 1 => "ms", 2 => "us", _ => "ns" };
    let kids = || -> Vec<String> { f.tables(field, 5).into_iter().take(50).map(|c| format!("{}: {}", f.text(c, 0).unwrap_or_default(), if depth < 8 { type_name(f, c, depth + 1) } else { "…".into() })).collect() };
    match ty {
        1 => "null".into(),
        2 => format!("{}int{}", if t.and_then(|t| f.u8(t, 1)).unwrap_or(0) == 0 { "u" } else { "" }, get(0).unwrap_or(0)),
        3 => match t.and_then(|t| f.u16(t, 0)).unwrap_or(1) { 0 => "float16", 1 => "float32", _ => "float64" }.into(),
        4 => "binary".into(), 5 => "string".into(), 6 => "bool".into(),
        7 => format!("decimal({},{})", get(0).unwrap_or(0), get(1).unwrap_or(0)),
        8 => if t.and_then(|t| f.u16(t, 0)).unwrap_or(1) == 0 { "date32".into() } else { "date64".into() },
        9 => "time".into(),
        10 => { let tz = t.and_then(|t| f.text(t, 1)); format!("timestamp[{}{}]", unit(t), tz.map(|z| format!(", {z}")).unwrap_or_default()) }
        11 => "interval".into(),
        12 => format!("list<{}>", kids().first().map(|k| k.split_once(": ").map_or(k.clone(), |x| x.1.to_string())).unwrap_or_default()),
        13 => format!("struct<{}>", kids().join(", ")),
        14 => "union".into(), 15 => format!("fixed_size_binary({})", get(0).unwrap_or(0)), 16 => "fixed_size_list".into(),
        17 => "map".into(), 18 => "duration".into(), 19 => "large_binary".into(), 20 => "large_string".into(), 21 => "large_list".into(),
        22 => "run_end_encoded".into(), 23 => "binary_view".into(), 24 => "string_view".into(), 25 => "list_view".into(), 26 => "large_list_view".into(),
        _ => "unknown".into(),
    }
}

struct Msg { header_type: u8, rows: i64, codec: Option<i8>, schema: Vec<String>, meta: Vec<String> }

/// Reads the encapsulated message at `pos`; returns it with the position after its body.
fn message(d: &[u8], pos: usize) -> Option<(Msg, usize)> {
    let mut p = pos;
    if d.get(p..p + 4)? == [0xff; 4] { p += 4 }
    let n = usize::try_from(i32::from_le_bytes(d.get(p..p + 4)?.try_into().ok()?)).ok()?;
    if n == 0 { return None }
    let start = p + 4;
    let f = Fb(d.get(start..start.checked_add(n)?)?);
    let root = f.table(0)?;
    let header_type = f.u8(root, 1)?;
    let body = f.i64(root, 3).unwrap_or(0).max(0);
    let h = f.child(root, 2);
    let mut m = Msg { header_type, rows: 0, codec: None, schema: Vec::new(), meta: Vec::new() };
    if let (Some(h), 3) = (h, header_type) {
        m.rows = f.i64(h, 0).unwrap_or(0);
        m.codec = f.child(h, 3).map(|c| f.u8(c, 0).map_or(0, |v| v as i8));
    }
    if let (Some(h), 1) = (h, header_type) {
        m.schema = f.tables(h, 1).into_iter().map(|fl| format!("{}: {}{}", f.text(fl, 0).unwrap_or_default(), type_name(&f, fl, 0), if f.u8(fl, 1) == Some(0) || f.slot(fl, 1).is_none() { " not null" } else { "" })).collect();
        m.meta = f.tables(h, 2).into_iter().take(100).map(|kv| format!("{}: {}", f.text(kv, 0).unwrap_or_default(), f.text(kv, 1).unwrap_or_default())).collect();
    }
    let end = start.checked_add(n)?.checked_add(usize::try_from(body).ok()?)?;
    Some((m, end))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let is_file = d.starts_with(b"ARROW1\0\0");
    let first = if is_file { 8 } else { 0 };
    let (schema_msg, mut p) = message(d, first).ok_or("damaged Arrow schema message")?;
    if schema_msg.header_type != 1 { return Err("first message is not a schema".into()) }
    let (mut batches, mut rows, mut dicts) = (0usize, 0i64, 0usize);
    let mut codec = None;
    while batches + dicts < MAX_BATCHES {
        let Some((m, next)) = message(d, p) else { break };
        match m.header_type { 3 => { batches += 1; rows = rows.saturating_add(m.rows); codec = codec.or(m.codec) } 2 => dicts += 1, _ => {} }
        if next <= p { break }
        p = next.div_ceil(8) * 8;
        if is_file && d.get(p..p + 4) == Some(&[0, 0, 0, 0]) { break }
    }

    let mut s = Section::new("Arrow");
    s.kv("Container", if is_file { "file (random access, footer)" } else { "stream" }).kv("Columns", schema_msg.schema.len()).kv("Record batches", batches).kv("Rows", rows);
    if dicts > 0 { s.kv("Dictionary batches", dicts); }
    s.kv("Compression", match codec { None | Some(-1) => "none", Some(0) => "LZ4 frame", Some(1) => "Zstandard", _ => "unknown" });
    s.kv("File size", human_size(d.len() as u64));
    s.list("Schema", schema_msg.schema).list("Schema metadata", schema_msg.meta);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &[u8] = include_bytes!("testdata/arrow_plain.arrow");
    const LZ4: &[u8] = include_bytes!("testdata/arrow_lz4.arrow");
    const ZSTD: &[u8] = include_bytes!("testdata/arrow_zstd.arrow");
    const STREAM: &[u8] = include_bytes!("testdata/arrow_test.arrows");

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], prefix: &str) -> &'a [String] {
        match s[0].rows.iter().find(|(key, _)| key.starts_with(prefix)) { Some((_, Value::List(l))) => l, o => panic!("{prefix}: {o:?}") }
    }

    #[test]
    fn files_and_stream_are_detected() {
        for f in [PLAIN, LZ4, ZSTD, STREAM] { assert!(sniff(f)); }
        assert_eq!((label(PLAIN), label(STREAM)), ("Arrow IPC file (Feather v2)", "Arrow IPC stream"));
        assert!(!sniff(b"ARROW1\0\0 not really arrow data......") && !sniff(&[0xff; 32]));
    }

    #[test]
    fn schema_matches_pyarrow() {
        let s = parse(PLAIN).unwrap();
        assert_eq!(list(&s, "Schema ("), [
            "id: int64", "name: string", "score: float32", "ts: timestamp[ms, UTC]", "tags: list<string>", "pt: struct<x: int16, ok: bool>",
            "amt: decimal(10,2)", "d: date32", "u: uint32",
        ]);
        assert_eq!(list(&s, "Schema metadata"), ["owner: metaview-tests"]);
    }

    #[test]
    fn batches_rows_and_compression() {
        let cases = [(PLAIN, "3", "none"), (LZ4, "2", "LZ4 frame"), (ZSTD, "1", "Zstandard"), (STREAM, "3", "none")];
        for (f, batches, codec) in cases {
            let s = parse(f).unwrap();
            assert_eq!((row(&s, "Record batches"), row(&s, "Rows"), row(&s, "Compression"), row(&s, "Columns")), (batches, "300", codec, "9"));
        }
        assert_eq!(row(&parse(STREAM).unwrap(), "Container"), "stream");
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [PLAIN, ZSTD, STREAM] {
            for cut in (0..f.len()).step_by(61) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); }
            let mut bad = f.to_vec();
            for i in (8..bad.len().min(2000)).step_by(3) { bad[i] ^= 0x5d; }
            let _ = parse(&bad);
        }
    }
}
