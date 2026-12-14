//! SPSS (.sav, .zsav) and SAS transport (.xpt) data files: variables, labels and sizes. Data values are never read.
use crate::model::*;

#[derive(PartialEq, Clone, Copy)]
enum F { Sav, Xpt }

fn kind(d: &[u8]) -> Option<F> {
    if (d.starts_with(b"$FL2") || d.starts_with(b"$FL3")) && d.len() >= 176 && (matches!(le32(d, 64), Some(2 | 3)) || matches!(be32(d, 64), Some(2 | 3))) { return Some(F::Sav) }
    (d.starts_with(b"HEADER RECORD*******LIBRARY HEADER RECORD!!!!!!!") || d.starts_with(b"HEADER RECORD*******LIBV8   HEADER RECORD!!!!!!!")).then_some(F::Xpt)
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { if kind(d) == Some(F::Xpt) { "SAS transport file (.xpt)" } else if d.starts_with(b"$FL3") { "SPSS compressed data (.zsav)" } else { "SPSS data file (.sav)" } }

fn txt(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(200).collect() }

fn sav(d: &[u8], s: &mut Section) -> Option<()> {
    let le = matches!(le32(d, 64), Some(2 | 3));
    let u32_ = |o: usize| if le { le32(d, o) } else { be32(d, o) };
    let i32_ = |o: usize| u32_(o).map(|x| x as i32);
    s.kv("Created with", txt(&d[4..64])).kv("Byte order", if le { "little-endian" } else { "big-endian" });
    s.kv("Compression", if d.starts_with(b"$FL3") { "zlib (.zsav)" } else { match u32_(72)? { 0 => "none", 1 => "bytecode", 2 => "zlib", _ => "other" } });
    match i32_(80)? { n if n >= 0 => { s.kv("Cases", n); } _ => { s.kv("Cases", "not recorded"); } }
    let (date, time, lab) = (txt(&d[92..101]), txt(&d[101..109]), txt(&d[109..173]));
    if !date.is_empty() { s.kv("Created", format!("{date} {time}")); }
    if !lab.is_empty() { s.kv("File label", lab); }
    let (mut p, mut vars, mut sets, mut labels, mut doc, mut long) = (176usize, Vec::<(String, String, String)>::new(), 0u64, 0u64, 0u32, std::collections::HashMap::<String, String>::new());
    let mut enc = None;
    for _ in 0..200_000 {
        match u32_(p)? {
            2 => {
                let (t, hl, nm, pf) = (i32_(p + 4)?, i32_(p + 8)?, i32_(p + 12)?, u32_(p + 16)?);
                let name = txt(d.get(p + 24..p + 32)?);
                p += 32;
                let mut lbl = String::new();
                if hl == 1 { let l = u32_(p)? as usize; lbl = txt(d.get(p + 4..p + 4 + l.min(255))?); p += 4 + l.div_ceil(4) * 4; }
                if nm != 0 { p += nm.unsigned_abs() as usize * 8 }
                if t != -1 {
                    let ty = if t > 0 { format!("string({t})") } else { match (pf >> 16) & 0xff { 20 | 22 | 23 | 24 | 38 | 39 | 40 => "date".to_string(), _ => "numeric".to_string() } };
                    vars.push((name, ty, lbl));
                }
            }
            3 => {
                let n = u32_(p + 4)?.min(100_000) as usize;
                p += 8;
                for _ in 0..n { let l = *d.get(p + 8)? as usize; p += 8 + (1 + l).div_ceil(8) * 8; labels += 1; }
                if u32_(p)? != 4 { return None }
                p += 8 + u32_(p + 4)? as usize * 4;
                sets += 1;
            }
            6 => { let n = u32_(p + 4)?; doc += n; p += 8 + n as usize * 80 }
            7 => {
                let (sub, sz, n) = (u32_(p + 4)?, u32_(p + 8)? as usize, u32_(p + 12)? as usize);
                let len = sz.checked_mul(n)?;
                let body = d.get(p + 16..p + 16 + len)?;
                if sub == 13 { for pair in String::from_utf8_lossy(body).split('\t') { if let Some((k, v)) = pair.split_once('=') { long.insert(txt(k.as_bytes()), txt(v.as_bytes())); } } }
                if sub == 3 && len >= 32 { enc = if le { le32(body, 28) } else { be32(body, 28) }; }
                p += 16 + len;
            }
            999 => break,
            _ => return None,
        }
    }
    s.kv("Variables", vars.len());
    if let Some(e) = enc { s.kv("Character code page", match e { 65001 => "UTF-8".to_string(), 1252 => "Windows-1252".to_string(), x => x.to_string() }); }
    if sets > 0 { s.kv("Value label sets", sets).kv("Value labels", labels); }
    if doc > 0 { s.kv("Document lines", doc); }
    s.list("Variables (name: type)", cap(vars.iter().map(|(n, t, _)| format!("{}: {t}", long.get(n).unwrap_or(n))).collect(), 500));
    s.list("Variable labels", cap(vars.iter().filter(|v| !v.2.is_empty()).map(|(n, _, l)| format!("{}: {l}", long.get(n).unwrap_or(n))).collect(), 200));
    Some(())
}

fn xpt(d: &[u8], s: &mut Section) -> Option<()> {
    let v8 = d.get(20..27)? == b"LIBV8  ";
    s.kv("Format", if v8 { "SAS transport v8" } else { "SAS transport v5" });
    let g = |a: usize, b: usize| txt(d.get(a..b).unwrap_or(&[]));
    s.kv("SAS version", g(104, 112)).kv("Created", g(144, 160));
    let mut p = 240usize;
    while d.get(p..p + 80).is_some_and(|r| !r.starts_with(b"HEADER RECORD*******NAM")) { p += 80; if p > 1200 { return None } }
    let dp = d.get(..p)?.windows(7).rposition(|w| w == b"DSCPTV8" || w == b"DESCRPT");
    if let Some(i) = dp {
        let r = (i / 80 + 1) * 80;
        let nm = if v8 { g(r + 8, r + 40) } else { g(r + 8, r + 16) };
        s.kv("Dataset name", nm);
        s.kv("Dataset label", g(r + 112, r + 152));
    }
    let n: usize = std::str::from_utf8(d.get(p + 54..p + 58)?).ok()?.trim().parse().ok()?;
    s.kv("Variables", n);
    let mut vars = vec![];
    for i in 0..n.min(10_000) {
        let o = p + 80 + i * 140;
        let b = d.get(o..o + 140)?;
        let ty = match be16(b, 0)? { 1 => "numeric".to_string(), 2 => format!("character({})", be16(b, 4)?), _ => "other".into() };
        let (name, lab) = (txt(&b[8..16]), txt(&b[16..56]));
        vars.push((name, ty, lab));
    }
    s.list("Variables (name: type)", cap(vars.iter().map(|(n, t, _)| format!("{n}: {t}")).collect(), 500));
    s.list("Variable labels", cap(vars.iter().filter(|v| !v.2.is_empty()).map(|(n, _, l)| format!("{n}: {l}")).collect(), 200));
    s.kv("Note", "observation count is not stored in transport files");
    Some(())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let k = kind(d).ok_or("not an SPSS or SAS transport file")?;
    let mut s = Section::new(label(d));
    let ok = if k == F::Sav { sav(d, &mut s) } else { xpt(d, &mut s) };
    if ok.is_none() && s.rows.len() < 3 { return Err("truncated or damaged file".into()) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: &[u8] = include_bytes!("testdata/sci_survey.sav");
    const X: &[u8] = include_bytes!("testdata/sci_survey.xpt");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn spss_matches_pyreadstat() {
        assert_eq!((label(S), kv(S, "Cases").as_str(), kv(S, "Variables").as_str(), kv(S, "File label").as_str(), kv(S, "Compression").as_str()), ("SPSS data file (.sav)", "3", "4", "Test survey", "none"));
        assert_eq!(kv(S, "Variables (name: type)"), "age: numeric | name: string(3) | score: numeric | grp: numeric");
        assert_eq!((kv(S, "Variable labels").as_str(), kv(S, "Value label sets").as_str(), kv(S, "Value labels").as_str(), kv(S, "Character code page").as_str()), ("age: Age in years | name: Name | score: Score | grp: Group", "1", "2", "UTF-8"));
        assert_eq!(kv(S, "Created"), "14 Dec 26 11:41:04");
    }

    #[test]
    fn sas_transport_matches_pyreadstat() {
        assert_eq!((label(X), kv(X, "Format").as_str(), kv(X, "Dataset name").as_str(), kv(X, "Dataset label").as_str(), kv(X, "Variables").as_str()), ("SAS transport file (.xpt)", "SAS transport v8", "SURVEY", "Test survey", "4"));
        assert_eq!((kv(X, "Variables (name: type)").as_str(), kv(X, "Variable labels").as_str()), ("age: numeric | name: character(3) | score: numeric | grp: numeric", "age: Age in years | name: Name | score: Score | grp: Group"));
    }

    #[test]
    fn damage_is_safe() {
        for f in [S, X] { assert!(sniff(f)); for c in 0..f.len() { if sniff(&f[..c]) { let _ = parse(&f[..c]); } } let mut m = f.to_vec(); for i in (170..m.len().min(900)).step_by(3) { m[i] = 0xff; } let _ = parse(&m); }
        assert!(!sniff(b"$FL2") && !sniff(&[0u8; 300]));
    }
}
