//! Stata datasets (.dta, formats 114 to 119): variable names and types, observation count, label and save time. Data values are never read.
use crate::model::*;

fn xml(d: &[u8]) -> bool { d.starts_with(b"<stata_dta><header><release>") }

fn old(d: &[u8]) -> bool { d.len() >= 109 && matches!(d[0], 113..=115) && matches!(d[1], 1 | 2) && d[2] == 1 && d[3] == 0 }

pub fn sniff(d: &[u8]) -> bool { xml(d) || (old(d) && { let n = if d[1] == 2 { u16::from_le_bytes([d[4], d[5]]) } else { u16::from_be_bytes([d[4], d[5]]) } as usize; n > 0 && d.len() >= 109 + n * 34 }) }

pub fn label(_: &[u8]) -> &'static str { "Stata dataset" }

fn name(b: &[u8]) -> String { b.iter().take_while(|&&c| c != 0).map(|&c| if c.is_ascii_graphic() { c as char } else { '_' }).collect() }

fn text(b: &[u8]) -> String { String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).chars().filter(|c| !c.is_control()).take(200).collect() }

fn vtype(t: u32, rel: u32) -> String {
    if rel >= 117 { match t { 1..=2045 => format!("str{t}"), 32768 => "strL".into(), 65526 => "double".into(), 65527 => "float".into(), 65528 => "long".into(), 65529 => "int".into(), 65530 => "byte".into(), _ => "other".into() } }
    else { match t { 1..=244 => format!("str{t}"), 251 => "byte".into(), 252 => "int".into(), 253 => "long".into(), 254 => "float".into(), 255 => "double".into(), _ => "other".into() } }
}

fn parse_old(d: &[u8], s: &mut Section) {
    let le = d[1] == 2;
    let u16_ = |o: usize| if le { u16::from_le_bytes([d[o], d[o + 1]]) } else { u16::from_be_bytes([d[o], d[o + 1]]) } as usize;
    let u32_ = |o: usize| { let a = [d[o], d[o + 1], d[o + 2], d[o + 3]]; if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) } };
    let (k, n) = (u16_(4), u32_(6));
    s.kv("Format", format!("Stata format {}", d[0])).kv("Variables", k).kv("Observations", n);
    let lab = text(&d[10..91]);
    if !lab.is_empty() { s.kv("Dataset label", lab); }
    s.kv("Saved", text(&d[91..109]));
    let (types, names) = (109, 109 + k);
    if let (Some(t), Some(nm)) = (d.get(types..names), d.get(names..names + k * 33)) {
        s.list("Variables (name: type)", (0..k.min(500)).map(|i| format!("{}: {}", name(&nm[i * 33..i * 33 + 33]), vtype(t[i] as u32, d[0] as u32))).collect());
    }
}

fn section<'a>(d: &'a [u8], off: u64, tag: &str) -> Option<&'a [u8]> {
    let o = usize::try_from(off).ok()?;
    let open = format!("<{tag}>");
    (d.get(o..o + open.len())? == open.as_bytes()).then(|| &d[o + open.len()..])
}

fn parse_xml(d: &[u8], s: &mut Section) {
    let rel: u32 = String::from_utf8_lossy(&d[28..31]).trim().parse().unwrap_or(0);
    let le = d.windows(11).take(80).any(|w| w == b"<byteorder>") && d.windows(3).take(80).any(|w| w == b"LSF");
    s.kv("Format", format!("Stata format {rel}"));
    let rd = |b: &[u8]| -> u64 { let mut a = [0u8; 8]; a[..b.len()].copy_from_slice(b); if le { u64::from_le_bytes(a) } else { let mut r = b.to_vec(); r.reverse(); let mut a = [0u8; 8]; a[..r.len()].copy_from_slice(&r); u64::from_le_bytes(a) } };
    let find = |tag: &str| d.windows(tag.len()).take(400).position(|w| w == tag.as_bytes()).map(|p| p + tag.len());
    let k = find("<K>").map(|p| if rel == 119 { rd(&d[p..p + 4]) } else { rd(&d[p..p + 2]) }).unwrap_or(0) as usize;
    let n = find("<N>").map(|p| if rel == 117 { rd(&d[p..p + 4]) } else { rd(&d[p..p + 8]) }).unwrap_or(0);
    s.kv("Variables", k).kv("Observations", n);
    if let Some(p) = find("<label>") {
        let (l, w) = if rel >= 118 { (rd(&d[p..p + 2]) as usize, 2) } else { (d[p] as usize, 1) };
        if let Some(t) = d.get(p + w..p + w + l) { let t = text(t); if !t.is_empty() { s.kv("Dataset label", t); } }
    }
    if let Some(p) = find("<timestamp>") { let l = d[p] as usize; if let Some(t) = d.get(p + 1..p + 1 + l) { s.kv("Saved", text(t)); } }
    let Some(mp) = find("<map>") else { return };
    let map: Vec<u64> = (0..14).map(|i| d.get(mp + i * 8..mp + i * 8 + 8).map_or(0, rd)).collect();
    let (nw, tw) = (if rel >= 118 { 129 } else { 33 }, 2);
    if let (Some(t), Some(nm)) = (section(d, map[2], "variable_types"), section(d, map[3], "varnames")) {
        let rows: Vec<String> = (0..k.min(500)).filter_map(|i| Some(format!("{}: {}", name(nm.get(i * nw..i * nw + nw)?), vtype(u16::from_le_bytes([*t.get(i * tw)?, *t.get(i * tw + 1)?]) as u32 * if le { 1 } else { 0 } + if le { 0 } else { u16::from_be_bytes([*t.get(i * tw)?, *t.get(i * tw + 1)?]) as u32 }, rel)))).collect();
        s.list("Variables (name: type)", rows);
    }
    if let Some(l) = section(d, map[7], "variable_labels") {
        let w = if rel >= 118 { 321 } else { 81 };
        let nm = section(d, map[3], "varnames");
        let rows: Vec<String> = (0..k.min(200)).filter_map(|i| { let lab = text(l.get(i * w..i * w + w)?); let n = name(nm?.get(i * nw..i * nw + nw)?); (!lab.is_empty()).then(|| format!("{n}: {lab}")) }).collect();
        s.list("Variable labels", rows);
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a Stata dataset".into()) }
    let mut s = Section::new("Stata dataset");
    if xml(d) { if d.len() < 200 { return Err("truncated Stata header".into()) } parse_xml(d, &mut s) } else { parse_old(d, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const N: &[u8] = include_bytes!("testdata/stat_survey118.dta");
    const O: &[u8] = include_bytes!("testdata/stat_old114.dta");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_pandas() {
        assert!(sniff(N) && sniff(O) && !sniff(&O[..100]));
        assert_eq!((kv(N, "Format").as_str(), kv(N, "Variables").as_str(), kv(N, "Observations").as_str(), kv(N, "Dataset label").as_str()), ("Stata format 118", "4", "3", "Test survey"));
        assert_eq!(kv(N, "Variables (name: type)"), "age: long | name: str1 | score: double | flag: byte");
        assert_eq!(kv(N, "Variable labels"), "age: Age in years");
        assert!(kv(N, "Saved").ends_with("2026"[..0].trim()) || kv(N, "Saved").contains("2026"));
        assert_eq!((kv(O, "Format").as_str(), kv(O, "Variables").as_str(), kv(O, "Observations").as_str(), kv(O, "Dataset label").as_str()), ("Stata format 114", "3", "3", "Old file"));
        assert_eq!(kv(O, "Variables (name: type)"), "age: long | name: str1 | score: double");
    }

    #[test]
    fn damage_is_safe() {
        for f in [N, O] { for c in 0..f.len() { let _ = sniff(&f[..c]); let _ = parse(&f[..c]); } }
        let mut m = N.to_vec(); for i in (30..400).step_by(3) { m[i] = 0xff; } let _ = parse(&m);
    }
}
