//! Windows Installer (.msi) via the msi crate: summary info, Property table, custom actions.
use crate::model::*;
use msi::{Package, Select};
use std::io::Cursor;

pub fn sniff(d: &[u8]) -> bool {
    d.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) && Package::open(Cursor::new(d)).is_ok()
}

const PROPS: [&str; 10] = ["ProductName", "ProductVersion", "Manufacturer", "ProductCode", "UpgradeCode", "ProductLanguage", "ARPCONTACT", "ARPHELPLINK", "ARPURLINFOABOUT", "ALLUSERS"];

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut p = Package::open(Cursor::new(d)).map_err(|e| e.to_string())?;
    let mut s = Section::new("Windows Installer");
    s.kv("Package type", format!("{:?}", p.package_type()));
    let si = p.summary_info();
    for (v, label) in [(si.title(), "Title"), (si.subject(), "Subject"), (si.author(), "Author"), (si.comments(), "Comments"), (si.creating_application(), "Created with"), (si.arch(), "Platform")] {
        if let Some(v) = v.filter(|v| !v.is_empty()) { s.kv(label, v); }
    }
    if let Some(u) = si.uuid() { s.kv("Package code", format!("{{{}}}", u.to_string().to_uppercase())); }
    if let Some(t) = si.creation_time().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()) { s.kv("Created", fmt_unix(t.as_secs() as i64)); }
    let langs: Vec<String> = si.languages().iter().map(|l| l.tag().to_string()).collect();
    if !langs.is_empty() { s.kv("Languages", langs.join(", ")); }

    let mut prop = Section::new("Installer properties");
    if p.has_table("Property") {
        if let Ok(rows) = p.select_rows(Select::table("Property")) {
            for r in rows {
                let (Some(k), Some(v)) = (r["Property"].as_str(), r["Value"].as_str()) else { continue };
                if PROPS.contains(&k) { prop.kv(k, v.chars().take(300).collect::<String>()); }
            }
        }
    }
    let mut c = Section::new("Contents");
    let tables: Vec<String> = p.tables().map(|t| t.name().to_string()).collect();
    c.kv("Tables", tables.len());
    let count = |p: &mut Package<Cursor<&[u8]>>, t: &str| p.has_table(t).then(|| p.select_rows(Select::table(t)).map(|r| r.count()).unwrap_or(0));
    for (t, label) in [("File", "Files"), ("Component", "Components"), ("Feature", "Features"), ("Registry", "Registry entries"), ("Binary", "Embedded binaries"), ("Service" , "Service entries")] {
        if let Some(n) = count(&mut p, t) { c.kv(label, n); }
    }
    let mut actions = Vec::new();
    if p.has_table("CustomAction") {
        if let Ok(rows) = p.select_rows(Select::table("CustomAction")) {
            for r in rows {
                if let (Some(a), Some(t)) = (r["Action"].as_str(), r["Type"].as_int()) { actions.push(format!("{a}  (type {t})")); }
            }
        }
    }
    c.list("Custom actions", actions);
    Ok(vec![s, prop, c])
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSI: &[u8] = include_bytes!("testdata/inst_test.msi");

    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match secs.iter().find(|s| s.title == title).and_then(|s| s.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn summary_properties_and_custom_actions() {
        assert!(sniff(MSI));
        let s = parse(MSI).unwrap();
        assert_eq!(text(&s, "Windows Installer", "Title"), "Test Installer");
        assert_eq!(text(&s, "Windows Installer", "Platform"), "x64");
        assert_eq!(text(&s, "Installer properties", "ProductName"), "MetaView Test App");
        assert_eq!(text(&s, "Installer properties", "ProductVersion"), "1.2.3");
        assert!(matches!(s[2].rows.iter().find(|(k, _)| k.starts_with("Custom actions")), Some((_, Value::List(l))) if l[0].starts_with("RunSetup")));
    }

    #[test]
    fn plain_ole_and_damage_are_not_msi() {
        assert!(!sniff(&MSI[..300]));
        assert!(!sniff(b"not a compound file"));
        let mut bad = MSI.to_vec();
        for i in (600..bad.len()).step_by(13) { bad[i] ^= 0xff; }
        let _ = parse(&bad);
    }
}
