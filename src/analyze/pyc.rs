//! Python bytecode (.pyc): interpreter version from the magic number, and how the file is tied to its source.
use crate::model::*;

const PY3: &[(u16, &str)] = &[
    (3000, "3.0"), (3141, "3.1"), (3180, "3.2"), (3230, "3.3"), (3250, "3.4"), (3320, "3.5"), (3360, "3.6"),
    (3390, "3.7"), (3400, "3.8"), (3420, "3.9"), (3430, "3.10"), (3450, "3.11"), (3500, "3.12"), (3550, "3.13"), (3600, "3.14"),
];

fn magic(d: &[u8]) -> Option<u16> {
    if d.get(2..4)? != b"\r\n" { return None }
    le16(d, 0)
}

fn version(n: u16) -> Option<String> {
    match n {
        62011..=62211 => Some("2.x".into()),
        3000..=3999 => PY3.iter().rev().find(|(m, _)| n >= *m).map(|(_, v)| format!("{v}{}", if n > PY3[PY3.len() - 1].0 + 200 { "+" } else { "" })),
        _ => None,
    }
}

pub fn sniff(d: &[u8]) -> bool {
    let Some(n) = magic(d) else { return false };
    match n {
        62011..=62211 => d.len() >= 8,
        3390..=3999 => d.len() >= 16 && le32(d, 4).is_some_and(|f| f <= 3),
        3000..=3389 => d.len() >= 12,
        _ => false,
    }
}

pub fn label() -> &'static str { "Python bytecode (.pyc)" }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let n = magic(d).ok_or("not a .pyc header")?;
    let v = version(n).ok_or("unknown Python magic number")?;
    let mut s = Section::new("Python bytecode");
    s.kv("Python version", v).kv("Magic number", n);
    let py2 = (62011..=62211).contains(&n);
    let (flags, base) = if py2 || n < 3390 { (0, 4) } else { (le32(d, 4).ok_or("truncated header")?, 8) };
    if flags & 1 != 0 {
        let h = d.get(base..base + 8).ok_or("truncated header")?;
        s.kv("Validation", if flags & 2 != 0 { "checked hash of the source" } else { "unchecked hash (never re-validated against the source)" });
        s.kv("Source hash", hex(h));
    } else {
        let mtime = le32(d, base).ok_or("truncated header")?;
        s.kv("Source modified", fmt_unix(mtime as i64));
        if !py2 {
            if let Some(sz) = le32(d, base + 4) { s.kv("Source size", format!("{sz} bytes")); }
        }
        s.kv("Validation", "source timestamp and size");
    }
    s.kv("Bytecode size", human_size(d.len() as u64));
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }

    #[test]
    fn timestamp_pyc_from_cpython_313() {
        let d = include_bytes!("testdata/py_ts.pyc");
        assert!(sniff(d) && label() == "Python bytecode (.pyc)");
        let s = parse(d).unwrap();
        assert_eq!((row(&s, "Python version"), row(&s, "Magic number")), ("3.13", "3571"));
        assert_eq!(row(&s, "Source modified"), "2023-11-14 22:13:20 UTC");
        assert_eq!(row(&s, "Source size"), "28 bytes");
    }

    #[test]
    fn hash_based_pyc() {
        let c = parse(include_bytes!("testdata/py_checked.pyc")).unwrap();
        assert_eq!(row(&c, "Source hash"), "835b5325d317d4f9");
        assert!(row(&c, "Validation").starts_with("checked"));
        let u = parse(include_bytes!("testdata/py_unchecked.pyc")).unwrap();
        assert!(row(&u, "Validation").starts_with("unchecked"));
    }

    #[test]
    fn older_interpreters() {
        assert_eq!(row(&parse(include_bytes!("testdata/py_311.pyc")).unwrap(), "Python version"), "3.11");
        assert_eq!(row(&parse(include_bytes!("testdata/py_312.pyc")).unwrap(), "Python version"), "3.12");
    }

    #[test]
    fn rejects_lookalikes_and_truncation() {
        assert!(!sniff(b"\xf3\r\r\n\x07\x00\x00\x00aaaaaaaa"));
        assert!(!sniff(b"\x00\x00\r\n"));
        for cut in 0..16 { let _ = parse(&include_bytes!("testdata/py_ts.pyc")[..cut]); }
    }
}
