//! Apache ORC: postscript and footer (schema, stripes, row count, compression, writer, user metadata).
use super::onnx::{Pb, Val};
use crate::model::*;
use std::io::Read;

const MAX_FOOTER: usize = 64 << 20;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 16 && d.starts_with(b"ORC") && postscript(d).is_some() }

pub fn label() -> &'static str { "Apache ORC file" }

fn postscript(d: &[u8]) -> Option<&[u8]> {
    let n = usize::from(*d.last()?);
    let ps = d.get(d.len().checked_sub(1 + n)?..d.len() - 1)?;
    ps.ends_with(b"ORC").then_some(ps)
}

fn varints(v: &Val) -> Vec<u64> {
    match v {
        Val::Varint(x) => vec![*x],
        Val::Bytes(b) => {
            let (mut out, mut cur, mut shift) = (Vec::new(), 0u64, 0u32);
            for &x in b.iter() {
                if shift < 64 { cur |= u64::from(x & 0x7f) << shift }
                if x & 0x80 == 0 { out.push(cur); cur = 0; shift = 0; if out.len() >= 100_000 { break } } else { shift += 7 }
            }
            out
        }
        Val::Fixed => Vec::new(),
    }
}

fn snappy(src: &[u8], limit: usize) -> Option<Vec<u8>> {
    let (mut p, mut len, mut shift) = (0usize, 0usize, 0u32);
    loop {
        let b = *src.get(p)?;
        p += 1;
        len |= usize::from(b & 0x7f).checked_shl(shift)?;
        if b & 0x80 == 0 { break }
        shift += 7;
        if shift > 28 { return None }
    }
    if len > limit { return None }
    let mut out = Vec::with_capacity(len);
    while p < src.len() {
        let tag = src[p];
        p += 1;
        let (n, off) = match tag & 3 {
            0 => {
                let mut n = usize::from(tag >> 2) + 1;
                if n > 60 { let extra = n - 60; n = src.get(p..p + extra)?.iter().rev().fold(0usize, |a, &b| a << 8 | usize::from(b)) + 1; p += extra; }
                out.extend_from_slice(src.get(p..p.checked_add(n)?)?);
                p += n;
                if out.len() > len { return None }
                continue;
            }
            1 => { let o = (usize::from(tag >> 5) << 8) | usize::from(*src.get(p)?); p += 1; (usize::from((tag >> 2) & 7) + 4, o) }
            2 => { let o = usize::from(u16::from_le_bytes([*src.get(p)?, *src.get(p + 1)?])); p += 2; (usize::from(tag >> 2) + 1, o) }
            _ => { let o = u32::from_le_bytes(src.get(p..p + 4)?.try_into().ok()?) as usize; p += 4; (usize::from(tag >> 2) + 1, o) }
        };
        if off == 0 || off > out.len() || out.len() + n > len { return None }
        for _ in 0..n { out.push(out[out.len() - off]); }
    }
    (out.len() == len).then_some(out)
}

fn unchunk(d: &[u8], codec: u64) -> Result<Vec<u8>, String> {
    if codec == 0 { return Ok(d.to_vec()) }
    let (mut p, mut out) = (0usize, Vec::new());
    while p + 3 <= d.len() {
        let h = usize::from(d[p]) | usize::from(d[p + 1]) << 8 | usize::from(d[p + 2]) << 16;
        let (n, original) = (h >> 1, h & 1 == 1);
        let chunk = d.get(p + 3..p + 3 + n).ok_or("truncated compressed footer")?;
        p += 3 + n;
        if original { out.extend_from_slice(chunk) } else {
            let room = MAX_FOOTER.saturating_sub(out.len());
            match codec {
                1 => { flate2::read::DeflateDecoder::new(chunk).take(room as u64).read_to_end(&mut out).map_err(|e| e.to_string())?; }
                2 => out.extend(snappy(chunk, room).ok_or("damaged snappy block")?),
                5 => { ruzstd::StreamingDecoder::new(chunk).map_err(|e| e.to_string())?.take(room as u64).read_to_end(&mut out).map_err(|e| e.to_string())?; }
                c => return Err(format!("footer compression {} is not supported", codec_name(c))),
            }
        }
        if out.len() >= MAX_FOOTER { return Err("footer is too large".into()) }
    }
    Ok(out)
}

fn codec_name(n: u64) -> &'static str {
    match n { 0 => "none", 1 => "zlib", 2 => "snappy", 3 => "lzo", 4 => "lz4", 5 => "zstd", _ => "unknown" }
}

struct Ty { kind: u64, subs: Vec<u64>, names: Vec<String>, precision: u64, scale: u64 }

fn render(types: &[Ty], i: usize, depth: u32) -> String {
    let Some(t) = types.get(i) else { return "?".into() };
    if depth > 12 { return "…".into() }
    let sub = |k: usize| t.subs.get(k).map_or("?".to_string(), |s| render(types, *s as usize, depth + 1));
    match t.kind {
        0 => "boolean".into(), 1 => "tinyint".into(), 2 => "smallint".into(), 3 => "int".into(), 4 => "bigint".into(),
        5 => "float".into(), 6 => "double".into(), 7 => "string".into(), 8 => "binary".into(), 9 => "timestamp".into(),
        10 => format!("array<{}>", sub(0)), 11 => format!("map<{},{}>", sub(0), sub(1)),
        12 => format!("struct<{}>", t.subs.iter().enumerate().take(50).map(|(k, s)| format!("{}:{}", t.names.get(k).map_or("?", String::as_str), render(types, *s as usize, depth + 1))).collect::<Vec<_>>().join(",")),
        13 => format!("uniontype<{}>", t.subs.iter().take(20).map(|s| render(types, *s as usize, depth + 1)).collect::<Vec<_>>().join(",")),
        14 => format!("decimal({},{})", t.precision, t.scale), 15 => "date".into(), 16 => "varchar".into(), 17 => "char".into(),
        18 => "timestamp with local time zone".into(),
        _ => "unknown".into(),
    }
}

fn clip(b: &[u8], n: usize) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(n).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let ps = postscript(d).ok_or("not an ORC file")?;
    let (mut flen, mut codec, mut version, mut writer_version, mut block) = (0u64, 0u64, Vec::new(), None, None);
    for (f, v) in Pb::new(ps) {
        match (f, &v) {
            (1, Val::Varint(x)) => flen = *x,
            (2, Val::Varint(x)) => codec = *x,
            (3, Val::Varint(x)) => block = Some(*x),
            (4, _) => version = varints(&v),
            (6, Val::Varint(x)) => writer_version = Some(*x),
            _ => {}
        }
    }
    let mut s = Section::new("ORC");
    if version.len() == 2 { s.kv("File version", format!("{}.{}", version[0], version[1])); }
    s.kv("Compression", codec_name(codec));
    if let (Some(b), true) = (block, codec != 0) { s.kv("Compression block size", human_size(b)); }
    if let Some(w) = writer_version { s.kv("Writer version", w); }

    let end = d.len() - 1 - ps.len();
    let flen = usize::try_from(flen).ok().filter(|n| *n <= MAX_FOOTER && *n <= end).ok_or("footer length is out of range")?;
    let footer = match unchunk(&d[end - flen..end], codec) {
        Ok(f) => f,
        Err(e) => { s.kv("Footer", format!("not read: {e}")); return Ok(vec![s]) }
    };

    let (mut rows, mut stride, mut writer, mut sw, mut content) = (0u64, 0u64, None, None, 0u64);
    let (mut stripes, mut stripe_rows, mut types, mut meta) = (0usize, 0u64, Vec::new(), Vec::new());
    for (f, v) in Pb::new(&footer) {
        match (f, v) {
            (2, Val::Varint(x)) => content = x,
            (3, Val::Bytes(b)) => { stripes += 1; stripe_rows = stripe_rows.max(Pb::new(b).find_map(|(f, v)| match (f, v) { (5, Val::Varint(x)) => Some(x), _ => None }).unwrap_or(0)); }
            (4, Val::Bytes(b)) if types.len() < 20_000 => {
                let mut t = Ty { kind: 0, subs: Vec::new(), names: Vec::new(), precision: 0, scale: 0 };
                for (f, v) in Pb::new(b) {
                    match (f, &v) {
                        (1, Val::Varint(x)) => t.kind = *x,
                        (2, _) => t.subs.extend(varints(&v)),
                        (3, Val::Bytes(n)) => t.names.push(clip(n, 100)),
                        (5, Val::Varint(x)) => t.precision = *x,
                        (6, Val::Varint(x)) => t.scale = *x,
                        _ => {}
                    }
                }
                types.push(t);
            }
            (6, Val::Varint(x)) => rows = x,
            (7, Val::Bytes(b)) if meta.len() < 100 => {
                let (mut k, mut val) = (String::new(), Vec::new());
                for (f, v) in Pb::new(b) { match (f, v) { (1, Val::Bytes(x)) => k = clip(x, 60), (2, Val::Bytes(x)) => val = x.to_vec(), _ => {} } }
                meta.push(format!("{k}: {}", clip(&val, 120)));
            }
            (8, Val::Varint(x)) => stride = x,
            (9, Val::Varint(x)) => writer = Some(x),
            (12, Val::Bytes(b)) => sw = Some(clip(b, 60)),
            _ => {}
        }
    }
    let writer_name = writer.map(|w| match w { 0 => "ORC Java", 1 => "ORC C++", 2 => "Presto", 3 => "Scritchley Go", 4 => "Trino", _ => "other" });
    if let Some(w) = writer_name { s.kv("Writer", match &sw { Some(v) => format!("{w} {v}"), None => w.to_string() }); }
    s.kv("Rows", rows).kv("Stripes", stripes);
    if stripes > 0 { s.kv("Largest stripe", format!("{stripe_rows} rows")); }
    if stride > 0 { s.kv("Row index stride", stride); }
    s.kv("Data size", human_size(content));

    let cols: Vec<String> = types.first().filter(|t| t.kind == 12).map(|root| {
        root.subs.iter().enumerate().take(1000).map(|(k, i)| format!("{}: {}", root.names.get(k).map_or("?", String::as_str), render(&types, *i as usize, 0))).collect()
    }).unwrap_or_default();
    s.kv("Columns", cols.len());
    s.list("Schema", cols).list("User metadata", meta);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }
    fn schema(s: &[Section]) -> &[String] {
        match s[0].rows.iter().find(|(key, _)| key.starts_with("Schema (")) { Some((_, Value::List(l))) => l, o => panic!("{o:?}") }
    }

    #[test]
    fn every_codec_reads_the_same_footer() {
        for (d, codec) in [
            (&include_bytes!("testdata/orc_uncompressed.orc")[..], "none"),
            (include_bytes!("testdata/orc_zlib.orc"), "zlib"),
            (include_bytes!("testdata/orc_zstd.orc"), "zstd"),
            (include_bytes!("testdata/orc_snappy.orc"), "snappy"),
        ] {
            assert!(sniff(d), "{codec}");
            let s = parse(d).unwrap();
            assert_eq!((row(&s, "Compression"), row(&s, "Rows"), row(&s, "Stripes"), row(&s, "Columns"), row(&s, "Writer")), (codec, "500", "1", "6", "ORC C++ 2.2.2"), "{codec}");
            assert_eq!(row(&s, "File version"), "0.12");
            assert_eq!(row(&s, "Row index stride"), "10000");
        }
    }

    #[test]
    fn schema_matches_pyarrow() {
        let s = parse(include_bytes!("testdata/orc_zstd.orc")).unwrap();
        assert_eq!(schema(&s), ["id: bigint", "name: string", "score: double", "ts: timestamp", "tags: array<string>", "pt: struct<x:int>"]);
    }

    #[test]
    fn damaged_files_never_panic() {
        assert!(!sniff(b"ORCxxxxxxxxxxxxxxxx"));
        for f in [&include_bytes!("testdata/orc_snappy.orc")[..], include_bytes!("testdata/orc_zlib.orc")] {
            for cut in (0..f.len()).step_by(29) { let _ = parse(&f[..cut]); }
            let mut bad = f.to_vec();
            let n = bad.len();
            for i in (n - 330..n - 1).step_by(5) { bad[i] ^= 0x41; }
            let _ = parse(&bad);
        }
    }
}
