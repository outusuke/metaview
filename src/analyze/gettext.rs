//! GNU gettext message catalogs (.mo): the catalog header and entry counts. Message text is not shown.
use crate::model::*;

const MAX_ENTRIES: usize = 5_000_000;
const HEADER_FIELDS: [(&str, &str); 8] = [
    ("Language", "Language"), ("Project-Id-Version", "Project"), ("Report-Msgid-Bugs-To", "Report bugs to"), ("POT-Creation-Date", "Template created"),
    ("PO-Revision-Date", "Translation revised"), ("Last-Translator", "Last translator"), ("Language-Team", "Language team"), ("Plural-Forms", "Plural forms"),
];

fn order(d: &[u8]) -> Option<bool> {
    match d.get(..4)? { [0xde, 0x12, 0x04, 0x95] => Some(false), [0x95, 0x04, 0x12, 0xde] => Some(true), _ => None }
}

pub fn sniff(d: &[u8]) -> bool { d.len() >= 28 && order(d).is_some() }

pub fn label() -> &'static str { "gettext message catalog (.mo)" }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let big = order(d).ok_or("not a gettext catalog")?;
    let rd = |o: usize| le32(d, o).map(|v| if big { v.swap_bytes() } else { v }).ok_or_else(|| "truncated .mo header".to_string());
    let (rev, n, orig, trans, hash) = (rd(4)?, rd(8)? as usize, rd(12)? as usize, rd(16)? as usize, rd(20)? as usize);
    if n > MAX_ENTRIES { return Err("implausible entry count".into()) }
    let entry = |table: usize, i: usize| -> Option<&[u8]> {
        let len = rd(table.checked_add(i.checked_mul(8)?)?).ok()? as usize;
        let off = rd(table.checked_add(i.checked_mul(8)?)?.checked_add(4)?).ok()? as usize;
        d.get(off..off.checked_add(len)?)
    };
    let (mut plurals, mut contexts, mut untranslated, mut header) = (0usize, 0usize, 0usize, None);
    for i in 0..n {
        let (Some(id), Some(tr)) = (entry(orig, i), entry(trans, i)) else { return Err("string table points outside the file".into()) };
        if id.is_empty() { if header.is_none() { header = Some(tr.to_vec()); } continue }
        if id.contains(&0) { plurals += 1 }
        if id.contains(&4) { contexts += 1 }
        if tr.is_empty() { untranslated += 1 }
    }
    let mut s = Section::new("gettext catalog");
    s.kv("Format revision", format!("{}.{}", rev >> 16, rev & 0xffff));
    s.kv("Byte order", if big { "big-endian" } else { "little-endian" });
    s.kv("Messages", n - header.is_some() as usize).kv("With plural forms", plurals).kv("With context", contexts);
    if untranslated > 0 { s.kv("Empty translations", untranslated); }
    s.kv("Hash table", yn(hash != 0));
    if let Some(h) = header {
        let text = String::from_utf8_lossy(&h[..h.len().min(65536)]).into_owned();
        let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix(':'))).map(|v| v.trim().chars().filter(|c| !c.is_control()).take(150).collect::<String>()).filter(|v| !v.is_empty());
        for (k, name) in HEADER_FIELDS { if let Some(v) = field(k) { s.kv(name, v); } }
        if let Some(cs) = field("Content-Type").and_then(|c| c.split("charset=").nth(1).map(|x| x.trim().to_string())) { s.kv("Charset", cs); }
    } else { s.kv("Note", "no catalog header entry"); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const MO: &[u8] = include_bytes!("testdata/i18n_test.mo");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn catalog_matches_polib() {
        assert!(sniff(MO));
        let s = parse(MO).unwrap();
        assert_eq!((kv(&s, "Messages").as_str(), kv(&s, "With plural forms").as_str(), kv(&s, "With context").as_str()), ("4", "1", "1"));
        assert_eq!(kv(&s, "Language"), "pt_BR");
        assert_eq!(kv(&s, "Project"), "demo 1.0");
        assert_eq!(kv(&s, "Last translator"), "Test Person <test@example.com>");
        assert_eq!(kv(&s, "Plural forms"), "nplurals=2; plural=(n > 1);");
        assert_eq!(kv(&s, "Charset"), "UTF-8");
        assert_eq!(kv(&s, "Format revision"), "0.0");
        assert_eq!(kv(&s, "Byte order"), "little-endian");
    }

    #[test]
    fn damaged_input_never_panics() {
        for cut in 0..MO.len() { let _ = sniff(&MO[..cut]); let _ = parse(&MO[..cut]); }
        let mut b = MO.to_vec();
        b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&b).is_err());
    }
}
