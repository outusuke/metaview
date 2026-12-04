//! SQLite database header (first 100 bytes).
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool { d.starts_with(b"SQLite format 3\0") && d.len() >= 100 }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("truncated SQLite header".into()) }
    let mut s = Section::new("SQLite database");
    let ps = be16(d, 16).unwrap_or(0);
    s.kv("Page size", if ps == 1 { 65536 } else { ps as u32 });
    s.kv("Pages (header)", be32(d, 28).unwrap_or(0));
    s.kv("Journal mode", if d[18] == 2 { "WAL" } else { "rollback journal" });
    s.kv("Text encoding", match be32(d, 56) { Some(1) => "UTF-8", Some(2) => "UTF-16le", Some(3) => "UTF-16be", _ => "unknown" });
    s.kv("Schema format", be32(d, 44).unwrap_or(0));
    s.kv("Freelist pages", be32(d, 36).unwrap_or(0));
    s.kv("Auto-vacuum", yn(be32(d, 52).unwrap_or(0) != 0));
    s.kv("User version", be32(d, 60).unwrap_or(0) as i32);
    let app = be32(d, 68).unwrap_or(0);
    if app != 0 {
        let tag: String = app.to_be_bytes().iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '.' }).collect();
        s.kv("Application ID", format!("{app:#010x} ({tag})"));
    }
    let v = be32(d, 96).unwrap_or(0);
    s.kv("Written by SQLite", format!("{}.{}.{}", v / 1_000_000, v / 1000 % 1000, v % 1000));
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields() {
        let d = include_bytes!("testdata/db_test.sqlite");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        let t = |k: &str| match s[0].rows.iter().find(|(x, _)| x == k) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t("Page size").as_str(), t("Text encoding").as_str(), t("User version").as_str()), ("4096", "UTF-8", "7"));
        assert!(t("Application ID").contains("0x47503130"));
    }

    #[test]
    fn truncated_header_is_an_error() {
        assert!(parse(&include_bytes!("testdata/db_test.sqlite")[..50]).is_err());
    }
}
