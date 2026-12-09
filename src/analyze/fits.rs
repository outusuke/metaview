//! FITS astronomy files: the header cards of every HDU, read without touching the data.
use crate::model::*;

const BLOCK: usize = 2880;
const MAX_HDUS: usize = 1000;
const OBS_KEYS: [(&str, &str); 12] = [
    ("OBJECT", "Object"), ("TELESCOP", "Telescope"), ("INSTRUME", "Instrument"), ("OBSERVER", "Observer"), ("DATE-OBS", "Observed"), ("EXPTIME", "Exposure time (s)"),
    ("FILTER", "Filter"), ("ORIGIN", "Origin"), ("CREATOR", "Created by"), ("BUNIT", "Pixel unit"), ("RA", "RA"), ("DEC", "Dec"),
];

pub fn sniff(d: &[u8]) -> bool { d.len() >= BLOCK && d.starts_with(b"SIMPLE  =") && d.get(10..30).is_some_and(|v| v.iter().all(|&b| b == b' ' || b == b'T')) && d[29] == b'T' }

pub fn label() -> &'static str { "FITS file" }

struct Hdu { cards: Vec<(String, String)>, data_len: u64 }

impl Hdu {
    fn get(&self, k: &str) -> Option<&str> { self.cards.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()) }
    fn int(&self, k: &str) -> Option<i64> { self.get(k)?.parse().ok() }
}

fn value(raw: &str) -> String {
    let v = raw.trim_start();
    if let Some(rest) = v.strip_prefix('\'') {
        let mut out = String::new();
        let mut it = rest.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\'' { if it.peek() == Some(&'\'') { it.next(); out.push('\''); } else { break } } else { out.push(c) }
        }
        return out.trim_end().to_string();
    }
    v.split('/').next().unwrap_or("").trim().to_string()
}

fn read_hdu(d: &[u8], mut off: usize) -> Option<(Hdu, usize)> {
    let mut cards = Vec::new();
    loop {
        let block = d.get(off..off.checked_add(BLOCK)?)?;
        off += BLOCK;
        for c in block.chunks(80) {
            let key = String::from_utf8_lossy(&c[..8]).trim_end().to_string();
            if key == "END" { return Some((finish(cards), off)) }
            if key.is_empty() || key == "COMMENT" || key == "HISTORY" { continue }
            if &c[8..10] == b"= " && cards.len() < 5000 { cards.push((key, value(&String::from_utf8_lossy(&c[10..])))); }
        }
        if cards.len() >= 5000 { return None }
    }
}

fn finish(cards: Vec<(String, String)>) -> Hdu {
    let mut h = Hdu { cards, data_len: 0 };
    let naxis = h.int("NAXIS").unwrap_or(0).clamp(0, 999);
    let bits = h.int("BITPIX").unwrap_or(0).unsigned_abs() as u128;
    let (pc, gc) = (h.int("PCOUNT").unwrap_or(0).max(0) as u128, h.int("GCOUNT").unwrap_or(1).max(1) as u128);
    let mut elems: u128 = if naxis == 0 { 0 } else { 1 };
    for i in 1..=naxis { elems = elems.saturating_mul(h.int(&format!("NAXIS{i}")).unwrap_or(0).max(0) as u128); }
    let bytes = bits.saturating_mul(gc).saturating_mul(pc.saturating_add(elems)) / 8;
    h.data_len = bytes.min(u64::MAX as u128) as u64;
    h
}

fn dims(h: &Hdu) -> String {
    let n = h.int("NAXIS").unwrap_or(0).clamp(0, 16);
    if n == 0 { return "no data".into() }
    (1..=n).map(|i| h.int(&format!("NAXIS{i}")).unwrap_or(0).to_string()).collect::<Vec<_>>().join(" x ")
}

fn bitpix(h: &Hdu) -> &'static str {
    match h.int("BITPIX") { Some(8) => "uint8", Some(16) => "int16", Some(32) => "int32", Some(64) => "int64", Some(-32) => "float32", Some(-64) => "float64", _ => "unknown type" }
}

fn describe(i: usize, h: &Hdu) -> String {
    let name = h.get("EXTNAME").map(|n| format!(" {n:?}")).unwrap_or_default();
    match h.get("XTENSION") {
        None => format!("{i}: primary image{name}, {}, {}", dims(h), bitpix(h)),
        Some(x @ ("BINTABLE" | "TABLE")) => {
            let cols: Vec<String> = (1..=h.int("TFIELDS").unwrap_or(0).clamp(0, 50)).filter_map(|c| h.get(&format!("TTYPE{c}")).map(String::from)).collect();
            format!("{i}: {x}{name}, {} rows, {} columns ({})", h.int("NAXIS2").unwrap_or(0), h.int("TFIELDS").unwrap_or(0), cols.join(", "))
        }
        Some(x) => format!("{i}: {x}{name}, {}, {}", dims(h), bitpix(h)),
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a FITS file".into()) }
    let (mut hdus, mut off, mut cut) = (Vec::new(), 0usize, false);
    while off < d.len() && hdus.len() < MAX_HDUS {
        let Some((h, next)) = read_hdu(d, off) else { cut = true; break };
        let padded = h.data_len.div_ceil(BLOCK as u64).saturating_mul(BLOCK as u64);
        off = match usize::try_from(padded).ok().and_then(|p| next.checked_add(p)) { Some(o) => o, None => { hdus.push(h); cut = true; break } };
        if off > d.len() { cut = true; }
        hdus.push(h);
        if cut { break }
    }
    let primary = hdus.first().ok_or("no FITS header")?;
    let mut s = Section::new("FITS file");
    s.kv("HDUs", hdus.len());
    for (k, name) in OBS_KEYS { if let Some(v) = primary.get(k).filter(|v| !v.is_empty()) { s.kv(name, v.chars().filter(|c| !c.is_control()).take(100).collect::<String>()); } }
    s.list("Contents", hdus.iter().enumerate().map(|(i, h)| describe(i, h)).collect());
    if cut { s.kv("Note", "file ends inside an HDU or is truncated"); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: &[u8] = include_bytes!("testdata/sci_test.fits");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn headers_match_astropy() {
        assert!(sniff(F) && !sniff(b"SIMPLE  =                    F") && !sniff(&F[..100]));
        let s = parse(F).unwrap();
        assert_eq!(kv(&s, "HDUs"), "2");
        assert_eq!(kv(&s, "Object"), "M31");
        assert_eq!(kv(&s, "Telescope"), "Test Scope");
        assert_eq!(kv(&s, "Observed"), "2026-01-02T03:04:05");
        assert_eq!(kv(&s, "Exposure time (s)"), "30.5");
        assert_eq!(kv(&s, "Contents"), "0: primary image, 4 x 3, int16 | 1: BINTABLE \"CATALOG\", 4 rows, 2 columns (ID, FLUX)");
    }

    #[test]
    fn truncated_files_are_flagged_and_never_panic() {
        assert_eq!(kv(&parse(&F[..BLOCK * 3]).unwrap(), "Note"), "file ends inside an HDU or is truncated");
        for cut in (0..F.len()).step_by(211) { let _ = sniff(&F[..cut]); let _ = parse(&F[..cut]); }
    }
}
