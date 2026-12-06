//! KeePass databases (KDB 1.x, KDBX 3 and 4): the outer header is unencrypted and shows cipher, compression and key-derivation strength.
use crate::model::*;

const SIG1: u32 = 0x9AA2_D903;

pub fn sniff(d: &[u8]) -> bool { le32(d, 0) == Some(SIG1) && matches!(le32(d, 4), Some(0xB54B_FB67 | 0xB54B_FB65)) }

pub fn label(d: &[u8]) -> &'static str { if le32(d, 4) == Some(0xB54B_FB65) { "KeePass 1.x database (KDB)" } else { "KeePass database (KDBX)" } }

fn cipher(uuid: &[u8]) -> String {
    match hex(uuid).as_str() {
        "31c1f2e6bf714350be5805216afc5aff" => "AES-256".into(),
        "d6038a2b8b6f4cb5a524339a31dbb59a" => "ChaCha20".into(),
        "ad68f29f576f4bb9a36ad47af965346c" => "Twofish".into(),
        other => format!("unknown ({other})"),
    }
}

fn kdf_name(uuid: &[u8]) -> String {
    match hex(uuid).as_str() {
        "ef636ddf8c29444b91f7a9a403e30a0c" => "Argon2d".into(),
        "9e298b1956db4773b23dfc3ec6f0a1e6" => "Argon2id".into(),
        "c9d9f39a628a4460bf740d08c18a4fea" => "AES-KDF".into(),
        other => format!("unknown ({other})"),
    }
}

fn clip(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(100).collect() }

fn variant_dict(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut p = 2;
    while out.len() < 64 {
        let Some(&ty) = b.get(p) else { break };
        if ty == 0 { break }
        let Some(kl) = le32(b, p + 1).map(|n| n as usize).filter(|&n| n <= 64) else { break };
        let Some(key) = b.get(p + 5..p + 5 + kl) else { break };
        let vo = p + 5 + kl;
        let Some(vl) = le32(b, vo).map(|n| n as usize) else { break };
        let Some(val) = vo.checked_add(4).and_then(|s| b.get(s..s.checked_add(vl)?)) else { break };
        out.push((clip(key), val.to_vec()));
        p = vo + 4 + vl;
    }
    out
}

fn num(v: &[u8]) -> Option<u64> {
    match v.len() { 4 => le32(v, 0).map(u64::from), 8 => le64(v, 0), _ => None }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if le32(d, 4) == Some(0xB54B_FB65) { return kdb1(d) }
    let bad = || "truncated KeePass header".to_string();
    let (minor, major) = (le16(d, 8).ok_or_else(bad)?, le16(d, 10).ok_or_else(bad)?);
    let mut s = Section::new("KeePass database");
    s.kv("Format version", format!("KDBX {major}.{minor}"));
    s.kv("File size", human_size(d.len() as u64));
    let mut p = 12usize;
    let mut kdf = Section::new("Key derivation");
    let mut rounds: Option<u64> = None;
    while let Some(&id) = d.get(p) {
        let (len, start) = if major >= 4 { (le32(d, p + 1).map(|n| n as usize), p + 5) } else { (le16(d, p + 1).map(|n| n as usize), p + 3) };
        let Some(v) = len.and_then(|l| d.get(start..start.checked_add(l)?)) else { break };
        match id {
            0 => break,
            2 => { s.kv("Cipher", cipher(v)); }
            3 => { s.kv("Compression", match le32(v, 0) { Some(0) => "none", Some(1) => "gzip", _ => "unknown" }); }
            6 => rounds = le64(v, 0),
            10 => { s.kv("Inner stream cipher", match le32(v, 0) { Some(0) => "none", Some(1) => "ArcFour", Some(2) => "Salsa20", Some(3) => "ChaCha20", _ => "unknown" }); }
            11 => {
                let dict = variant_dict(v);
                let get = |k: &str| dict.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_slice());
                if let Some(u) = get("$UUID") { kdf.kv("Algorithm", kdf_name(u)); }
                if let Some(n) = get("I").and_then(num) { kdf.kv("Iterations", n); }
                if let Some(n) = get("M").and_then(num) { kdf.kv("Memory", human_size(n)); }
                if let Some(n) = get("P").and_then(num) { kdf.kv("Parallelism", n); }
                if let Some(n) = get("R").and_then(num) { kdf.kv("Rounds", n); }
                if let Some(n) = get("V").and_then(num) { kdf.kv("Argon2 version", format!("{n:#x}")); }
            }
            _ => {}
        }
        p = start + len.unwrap_or(0);
    }
    if let Some(r) = rounds { kdf.kv("Algorithm", "AES-KDF").kv("Rounds", r); }
    let mut out = vec![s];
    if !kdf.is_empty() { out.push(kdf) }
    Ok(out)
}

fn kdb1(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "truncated KeePass 1.x header".to_string();
    let flags = le32(d, 8).ok_or_else(bad)?;
    let mut s = Section::new("KeePass database");
    s.kv("Format version", "KeePass 1.x (KDB)");
    s.kv("Cipher", if flags & 2 != 0 { "AES (Rijndael)" } else if flags & 8 != 0 { "Twofish" } else { "unknown" });
    s.kv("Groups", le32(d, 48).ok_or_else(bad)?);
    s.kv("Entries", le32(d, 52).ok_or_else(bad)?);
    s.kv("Key transform rounds", le32(d, 120).ok_or_else(bad)?);
    s.kv("File size", human_size(d.len() as u64));
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &[u8] = include_bytes!("testdata/keepass_v4.kdbx");

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key)) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn kdbx4_argon2_parameters() {
        assert!(sniff(V4) && label(V4) == "KeePass database (KDBX)");
        let s = parse(V4).unwrap();
        assert_eq!((text(&s, "KeePass database", "Format version"), text(&s, "KeePass database", "Cipher"), text(&s, "KeePass database", "Compression")), ("KDBX 4.0", "AES-256", "gzip"));
        let k = |x| text(&s, "Key derivation", x);
        assert_eq!((k("Algorithm"), k("Iterations"), k("Memory"), k("Parallelism"), k("Argon2 version")), ("Argon2d", "14", "64.00 MiB", "2", "0x13"));
    }

    #[test]
    fn kdbx3_aes_kdf_and_kdb1() {
        let mut v3 = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 3, 0];
        let mut put = |id: u8, v: &[u8]| f_push(&mut v3, id, v);
        put(2, &[0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff]);
        put(3, &[0, 0, 0, 0]);
        put(6, &60000u64.to_le_bytes());
        put(0, &[]);
        let s = parse(&v3).unwrap();
        assert_eq!((text(&s, "KeePass database", "Format version"), text(&s, "KeePass database", "Compression")), ("KDBX 3.1", "none"));
        assert_eq!((text(&s, "Key derivation", "Algorithm"), text(&s, "Key derivation", "Rounds")), ("AES-KDF", "60000"));

        let mut k1 = vec![0u8; 124];
        k1[..8].copy_from_slice(&[0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5]);
        k1[8] = 2;
        k1[48] = 3;
        k1[52] = 9;
        k1[120..124].copy_from_slice(&50000u32.to_le_bytes());
        assert!(sniff(&k1));
        let s = parse(&k1).unwrap();
        assert_eq!((text(&s, "KeePass database", "Cipher"), text(&s, "KeePass database", "Groups"), text(&s, "KeePass database", "Entries")), ("AES (Rijndael)", "3", "9"));
    }

    fn f_push(buf: &mut Vec<u8>, id: u8, v: &[u8]) {
        buf.push(id);
        buf.extend_from_slice(&(v.len() as u16).to_le_bytes());
        buf.extend_from_slice(v);
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(!sniff(&[0x03, 0xd9, 0xa2, 0x9a, 0, 0, 0, 0]));
        for cut in (0..V4.len().min(400)).step_by(3) { let _ = parse(&V4[..cut]); }
        let mut bad = V4[..400].to_vec();
        for i in (12..bad.len()).step_by(5) { bad[i] ^= 0xff; }
        let _ = parse(&bad);
        let mut huge = V4[..300].to_vec();
        huge[13..17].copy_from_slice(&u32::MAX.to_le_bytes());
        let _ = parse(&huge);
    }
}
