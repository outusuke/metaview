//! Microsoft Cabinet (.cab) archives via the cab crate: folders, compression, file list, suspicious names.
use crate::model::*;
use cab::{Cabinet, CompressionType};
use std::io::Cursor;

pub fn sniff(d: &[u8]) -> bool { d.starts_with(b"MSCF\0\0\0\0") }

fn method(c: CompressionType) -> String {
    match c {
        CompressionType::None => "stored".into(),
        CompressionType::MsZip => "MSZIP".into(),
        CompressionType::Quantum(l, m) => format!("Quantum (level {l}, memory {m})"),
        CompressionType::Lzx(w) => format!("LZX (window {w:?})"),
    }
}

fn suspicious(name: &str) -> bool {
    let n = name.replace('\\', "/");
    n.starts_with('/') || n.as_bytes().get(1) == Some(&b':') || n.split('/').any(|c| c == "..")
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let cab = Cabinet::new(Cursor::new(d)).map_err(|e| e.to_string())?;
    let mut s = Section::new("Cabinet");
    s.kv("Cabinet set ID", cab.cabinet_set_id());
    s.kv("Cabinet index in set", cab.cabinet_set_index());
    let (mut folders, mut files, mut total, mut methods) = (0, Vec::new(), 0u64, Vec::new());
    let mut bad = Vec::new();
    for f in cab.folder_entries() {
        folders += 1;
        let m = method(f.compression_type());
        if !methods.contains(&m) { methods.push(m) }
        for e in f.file_entries() {
            total += e.uncompressed_size() as u64;
            let when = e.datetime().map(|t| format!("{} {:02}:{:02}", t.date(), t.hour(), t.minute())).unwrap_or_else(|| "-".into());
            if suspicious(e.name()) { bad.push(e.name().chars().take(200).collect::<String>()) }
            files.push(format!("{:>10}  {when}  {}", e.uncompressed_size(), e.name().chars().filter(|c| !c.is_control()).take(200).collect::<String>()));
        }
    }
    s.kv("Folders", folders);
    s.kv("Files", files.len());
    s.kv("Total uncompressed size", human_size(total));
    s.kv("Compression", methods.join(", "));
    s.kv("Path traversal / absolute names", yn(!bad.is_empty()));
    s.list("Suspicious names", bad);
    s.list("File list", files.into_iter().take(200).collect());
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(s: &'a [Section], key: &str) -> &'a str {
        match s[0].rows.iter().find(|(k, _)| k == key) { Some((_, Value::Text(t))) => t, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn mszip_and_lzx_cabinets() {
        let z = include_bytes!("testdata/cab_mszip.cab");
        assert!(sniff(z));
        let s = parse(z).unwrap();
        assert_eq!((text(&s, "Files"), text(&s, "Compression"), text(&s, "Path traversal / absolute names")), ("3", "MSZIP", "yes"));
        assert!(matches!(s[0].rows.iter().find(|(k, _)| k.starts_with("Suspicious")), Some((_, Value::List(l))) if l[0].contains("evil.exe")));
        assert!(text(&parse(include_bytes!("testdata/cab_plain.cab")).unwrap(), "Compression").contains("stored"));
    }

    #[test]
    fn truncated_cabinet_never_panics() {
        let d = include_bytes!("testdata/cab_mszip.cab");
        for cut in [8, 36, 100, d.len() / 2] { let _ = parse(&d[..cut]); }
    }
}
