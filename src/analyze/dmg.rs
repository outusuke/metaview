//! Apple disk images (UDIF .dmg): trailer fields and partition names; encrypted images are identified by their header.
use crate::model::*;
use roxmltree::Document;

fn trailer(d: &[u8]) -> Option<&[u8]> { d.len().checked_sub(512).map(|o| &d[o..]).filter(|t| t.starts_with(b"koly")) }

pub fn sniff(d: &[u8]) -> bool { trailer(d).is_some() || d.starts_with(b"encrcdsa") || d.starts_with(b"cdsaencr") }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Disk image");
    if d.starts_with(b"encrcdsa") || d.starts_with(b"cdsaencr") {
        s.kv("Encrypted", "yes (contents cannot be read without the passphrase)");
        return Ok(vec![s]);
    }
    let t = trailer(d).ok_or("no UDIF trailer")?;
    s.kv("Version", be32(t, 4).unwrap_or(0));
    let flags = be32(t, 12).unwrap_or(0);
    s.kv("Flattened", yn(flags & 1 != 0));
    s.kv("Internet-enabled", yn(flags & 4 != 0));
    let sectors = t.get(492..500).map(|b| u64::from_be_bytes(b.try_into().unwrap())).unwrap_or(0);
    s.kv("Uncompressed size", human_size(sectors.saturating_mul(512)));
    let be64 = |o: usize| t.get(o..o + 8).map(|b| u64::from_be_bytes(b.try_into().unwrap())).unwrap_or(0) as usize;
    let (xo, xl) = (be64(216), be64(224));
    let mut out = vec![s];
    if let Some(x) = xo.checked_add(xl).and_then(|e| d.get(xo..e)).and_then(|b| std::str::from_utf8(b).ok()) {
        if let Ok(doc) = Document::parse_with_options(x, roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() }) {
            let names: Vec<String> = doc.descendants().filter(|n| n.tag_name().name() == "key" && n.text() == Some("Name"))
                .filter_map(|k| k.next_siblings().skip(1).find(|n| n.is_element()).and_then(|v| v.text()).map(|v| v.chars().filter(|c| !c.is_control()).take(200).collect())).collect();
            let mut p = Section::new("Partitions");
            p.kv("Count", names.len());
            p.list("Names", names);
            out.push(p);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udif_trailer_and_partitions() {
        let d = include_bytes!("testdata/disk_test.dmg");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        let t = |k: &str| match s[0].rows.iter().find(|(x, _)| x == k) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t("Version").as_str(), t("Internet-enabled").as_str()), ("4", "no"));
        assert_eq!(t("Flattened"), "yes");
        assert!(matches!(s[1].rows.iter().find(|(k, _)| k.starts_with("Names")), Some((_, Value::List(l))) if l.iter().any(|n| n.contains("Apple_HFS"))));
    }

    #[test]
    fn encrypted_and_garbage() {
        assert!(parse(b"encrcdsa\0\0\0\0").is_ok());
        assert!(!sniff(&[0u8; 600]));
        let d = include_bytes!("testdata/disk_test.dmg");
        let _ = parse(&d[d.len() - 512..]);
    }
}
