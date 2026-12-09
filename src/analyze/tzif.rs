//! Compiled time zone files (TZif, as found in /usr/share/zoneinfo).
use crate::model::*;

const PADDING_TRANSITION: i64 = i32::MAX as i64;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 44 && d.starts_with(b"TZif") && matches!(d[4], 0 | b'2' | b'3' | b'4') && d[5..20].iter().all(|&b| b == 0) }

pub fn label() -> &'static str { "Time zone data (TZif)" }

struct Counts { isut: usize, isstd: usize, leap: usize, time: usize, ty: usize, chars: usize }

fn counts(d: &[u8], at: usize) -> Option<Counts> {
    let r = |i: usize| Some(u32::from_be_bytes(d.get(at + 20 + 4 * i..at + 24 + 4 * i)?.try_into().ok()?) as usize);
    Some(Counts { isut: r(0)?, isstd: r(1)?, leap: r(2)?, time: r(3)?, ty: r(4)?, chars: r(5)? })
}

fn block_len(c: &Counts, wide: bool) -> usize {
    let t = if wide { 8 } else { 4 };
    c.time * t + c.time + c.ty * 6 + c.chars + c.leap * (t + 4) + c.isstd + c.isut
}

fn offset(secs: i32) -> String {
    let (sign, a) = (if secs < 0 { '-' } else { '+' }, secs.unsigned_abs());
    if a % 60 != 0 { format!("{sign}{:02}:{:02}:{:02}", a / 3600, a / 60 % 60, a % 60) } else { format!("{sign}{:02}:{:02}", a / 3600, a / 60 % 60) }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a TZif file".into()) }
    let bad = || "truncated TZif data".to_string();
    let version = d[4];
    let v1 = counts(d, 0).ok_or_else(bad)?;
    let (at, wide) = if version >= b'2' { (44 + block_len(&v1, false), true) } else { (0, false) };
    let c = if wide { if d.get(at..at + 4) != Some(b"TZif") { return Err(bad()) } counts(d, at).ok_or_else(bad)? } else { v1 };
    let t = if wide { 8 } else { 4 };
    let base = at + 44;
    if c.ty == 0 || c.ty > 256 || c.time > 1_000_000 { return Err(bad()) }
    let times: Vec<i64> = (0..c.time).map(|i| {
        let o = base + i * t;
        if wide { d.get(o..o + 8).map(|b| i64::from_be_bytes(b.try_into().unwrap())) } else { d.get(o..o + 4).map(|b| i32::from_be_bytes(b.try_into().unwrap()) as i64) }
    }).collect::<Option<_>>().ok_or_else(bad)?;
    let tys = base + c.time * t + c.time;
    let chars_at = tys + c.ty * 6;
    let chars = d.get(chars_at..chars_at + c.chars).ok_or_else(bad)?;
    let mut types = Vec::new();
    for i in 0..c.ty {
        let b = d.get(tys + i * 6..tys + i * 6 + 6).ok_or_else(bad)?;
        let off = i32::from_be_bytes(b[..4].try_into().unwrap());
        let start = (b[5] as usize).min(chars.len());
        let name: String = chars[start..].iter().take_while(|&&x| x != 0).take(16).map(|&x| if x.is_ascii_graphic() { x as char } else { '?' }).collect();
        types.push(format!("{name}: UTC{}{}", offset(off), if b[4] != 0 { " (DST)" } else { "" }));
    }
    let leap_at = chars_at + c.chars;
    let footer_at = leap_at + c.leap * (t + 4) + c.isstd + c.isut;
    let footer = if wide { d.get(footer_at..).filter(|f| f.first() == Some(&b'\n')).and_then(|f| f[1..].split(|&b| b == b'\n').next()).map(|f| String::from_utf8_lossy(f).chars().filter(|c| !c.is_control()).take(100).collect::<String>()).filter(|f| !f.is_empty()) } else { None };

    let mut s = Section::new("Time zone");
    s.kv("Version", if version == 0 { "1".to_string() } else { (version as char).to_string() });
    s.kv("Transitions", times.iter().filter(|&&x| x != PADDING_TRANSITION).count());
    if let Some(f) = times.first().filter(|&&x| x != PADDING_TRANSITION) { s.kv("First transition", fmt_unix(*f)); }
    if let Some(l) = times.iter().rev().find(|&&x| x != PADDING_TRANSITION) { s.kv("Last transition", fmt_unix(*l)); }
    s.list("Local time types", types);
    if c.leap > 0 { s.kv("Leap seconds", c.leap); }
    if let Some(f) = footer { s.kv("Rule after the last transition (POSIX TZ)", f); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SP: &[u8] = include_bytes!("testdata/tz_dst.tzif");
    const UTC: &[u8] = include_bytes!("testdata/tz_utc.tzif");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn dst_zone_matches_zdump() {
        assert!(sniff(SP) && sniff(UTC) && !sniff(b"TZifx"));
        let s = parse(SP).unwrap();
        assert_eq!(kv(&s, "Version"), "2");
        assert_eq!(kv(&s, "Transitions"), "91");
        assert_eq!(kv(&s, "First transition"), fmt_unix(-1767214412));
        assert_eq!(kv(&s, "Last transition"), fmt_unix(1550368800));
        assert_eq!(kv(&s, "Local time types"), "LMT: UTC-03:06:28 | -02: UTC-02:00 (DST) | -03: UTC-03:00");
        assert_eq!(kv(&s, "Rule after the last transition (POSIX TZ)"), "<-03>3");
    }

    #[test]
    fn utc_has_no_transitions() {
        let s = parse(UTC).unwrap();
        assert_eq!(kv(&s, "Transitions"), "0");
        assert_eq!(kv(&s, "Local time types"), "UTC: UTC+00:00");
        assert_eq!(kv(&s, "Rule after the last transition (POSIX TZ)"), "UTC0");
        assert!(s[0].rows.iter().all(|(k, _)| k != "First transition"));
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [SP, UTC] { for cut in 0..f.len() { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
        let mut b = SP.to_vec();
        b[20 + 12..20 + 16].copy_from_slice(&u32::MAX.to_be_bytes());
        let _ = parse(&b);
    }
}
