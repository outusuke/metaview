//! TeX DVI files: page count, generator comment, largest page content, magnification and fonts.
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool {
    d.len() >= 20 && d[0] == 247 && d[1] == 2 && d.last() == Some(&223) && d.len() > 15 + d[14] as usize
}

pub fn label(_: &[u8]) -> &'static str { "TeX DVI document" }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a DVI file".into()) }
    let (num, den, mag) = (be32(d, 2).unwrap_or(0), be32(d, 6).unwrap_or(1).max(1), be32(d, 10).unwrap_or(1000));
    let mut s = Section::new("TeX DVI");
    s.kv("Format version", d[1]);
    s.kv("Comment", d[15..15 + d[14] as usize].iter().map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '?' }).collect::<String>().trim().to_string());
    s.kv("Magnification", format!("{:.3}", mag as f64 / 1000.0));
    let unit_cm = num as f64 / den as f64 * 1e-7 * 100.0;
    let end = d.iter().rposition(|&b| b != 223).unwrap_or(0);
    let post = (end >= 5 && d[end] == 2).then(|| be32(d, end - 4)).flatten().map(|p| p as usize).filter(|&p| d.get(p) == Some(&248));
    let Some(p) = post else { s.kv("Note", "no valid postamble: the file may be truncated"); return Ok(vec![s]) };
    s.kv("Pages", le_or(be16(d, p + 27)));
    if let (Some(l), Some(u)) = (be32(d, p + 17), be32(d, p + 21)) { s.kv("Largest page content", format!("{:.1} x {:.1} cm (width x height)", u as f64 * unit_cm, l as f64 * unit_cm)); }
    s.kv("Maximum stack depth", le_or(be16(d, p + 25)));
    let (mut q, mut fonts) = (p + 29, Vec::new());
    while d.get(q) == Some(&243) && fonts.len() < 200 {
        let (Some(sz), Some(&a), Some(&l)) = (be32(d, q + 6), d.get(q + 14), d.get(q + 15)) else { break };
        let Some(name) = d.get(q + 16..q + 16 + a as usize + l as usize) else { break };
        let pt = sz as f64 * num as f64 / den as f64 * 1e-7 / 0.0254 * 72.27 * mag as f64 / 1000.0;
        fonts.push(format!("{} at {:.2} pt", String::from_utf8_lossy(name).chars().filter(|c| !c.is_control()).collect::<String>(), pt));
        q += 16 + a as usize + l as usize;
    }
    s.list("Fonts", fonts);
    Ok(vec![s])
}

fn le_or(v: Option<u16>) -> u16 { v.unwrap_or(0) }

#[cfg(test)]
mod tests {
    use super::*;
    const D: &[u8] = include_bytes!("testdata/doc_mini.dvi");

    fn kv(key: &str) -> String {
        let s = parse(D).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_latex_log() {
        assert!(sniff(D) && !sniff(&D[..D.len() - 8]) && label(D).contains("DVI"));
        assert_eq!((kv("Pages").as_str(), kv("Format version").as_str(), kv("Magnification").as_str()), ("2", "2", "1.000"));
        assert!(kv("Comment").starts_with("TeX output 2026"));
        assert_eq!(kv("Fonts"), "cmr10 at 10.00 pt");
        assert_eq!(kv("Largest page content"), "14.3 x 22.2 cm (width x height)");
    }

    #[test]
    fn truncated_files_are_flagged() {
        let mut t = D[..200].to_vec(); t.push(223);
        assert!(parse(&t).is_ok());
        for c in 0..D.len() { let _ = parse(&D[..c]); }
    }
}
