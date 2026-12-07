//! Java keystores (JKS, JCEKS) and PKCS#12 (.p12 / .pfx): structure, encryption settings and any certificates that are stored unencrypted.
use super::certfile::describe;
use crate::model::*;

const JKS_MAGIC: u32 = 0xFEED_FEED;
const JCEKS_MAGIC: u32 = 0xCECE_CECE;
const MAX_CERT_SECTIONS: usize = 10;

struct Tlv<'a> { tag: u8, content: &'a [u8] }

fn read<'a>(d: &'a [u8], p: &mut usize, depth: u8) -> Option<Tlv<'a>> {
    let tag = *d.get(*p)?;
    *p += 1;
    if tag & 0x1f == 0x1f || depth > 20 { return None }
    let l = *d.get(*p)?;
    *p += 1;
    let len = if l < 0x80 { l as usize } else if l == 0x80 {
        if tag & 0x20 == 0 { return None }
        let start = *p;
        loop {
            if d.get(*p..*p + 2) == Some(&[0, 0]) { let c = &d[start..*p]; *p += 2; return Some(Tlv { tag, content: c }) }
            read(d, p, depth + 1)?;
        }
    } else {
        let n = (l & 0x7f) as usize;
        if n > 4 { return None }
        let mut v = 0usize;
        for _ in 0..n { v = (v << 8) | *d.get(*p)? as usize; *p += 1; }
        v
    };
    let end = p.checked_add(len)?;
    let c = d.get(*p..end)?;
    *p = end;
    Some(Tlv { tag, content: c })
}

fn parse_one(d: &[u8]) -> Option<Tlv<'_>> { read(d, &mut 0, 0) }

fn children<'a>(c: &'a [u8]) -> Option<Vec<Tlv<'a>>> {
    let (mut p, mut out) = (0, Vec::new());
    while p < c.len() {
        if out.len() >= 20_000 { return None }
        out.push(read(c, &mut p, 1)?);
    }
    Some(out)
}

fn kids<'a>(t: &Tlv<'a>) -> Vec<Tlv<'a>> { children(t.content).unwrap_or_default() }

fn octets(t: &Tlv, depth: u8) -> Vec<u8> {
    match t.tag {
        0x04 => t.content.to_vec(),
        0x24 if depth < 3 => kids(t).iter().flat_map(|k| octets(k, depth + 1)).collect(),
        _ => vec![],
    }
}

fn integer(t: &Tlv) -> Option<u64> { (t.tag == 0x02 && t.content.len() <= 8).then(|| t.content.iter().fold(0u64, |a, &b| (a << 8) | b as u64)) }

fn oid(t: &Tlv) -> Option<String> {
    if t.tag != 0x06 || t.content.is_empty() { return None }
    let mut parts = vec![(t.content[0] / 40).to_string(), (t.content[0] % 40).to_string()];
    let mut v = 0u64;
    for &b in &t.content[1..] {
        v = v.checked_mul(128)?.checked_add((b & 0x7f) as u64)?;
        if b & 0x80 == 0 { parts.push(v.to_string()); v = 0 }
    }
    Some(parts.join("."))
}

fn pbe_name(o: &str) -> String {
    match o {
        "1.2.840.113549.1.12.1.1" => "pbeWithSHAAnd128BitRC4", "1.2.840.113549.1.12.1.2" => "pbeWithSHAAnd40BitRC4", "1.2.840.113549.1.12.1.3" => "pbeWithSHAAnd3-KeyTripleDES-CBC",
        "1.2.840.113549.1.12.1.4" => "pbeWithSHAAnd2-KeyTripleDES-CBC", "1.2.840.113549.1.12.1.5" => "pbeWithSHAAnd128BitRC2-CBC", "1.2.840.113549.1.12.1.6" => "pbeWithSHAAnd40BitRC2-CBC",
        "1.2.840.113549.1.5.13" => "PBES2", o => return o.to_string(),
    }.to_string()
}

fn cipher_name(o: &str) -> String {
    match o { "2.16.840.1.101.3.4.1.2" => "AES-128-CBC", "2.16.840.1.101.3.4.1.22" => "AES-192-CBC", "2.16.840.1.101.3.4.1.42" => "AES-256-CBC", "1.2.840.113549.3.7" => "3DES-CBC", o => return o.to_string() }.to_string()
}

fn prf_name(o: &str) -> String {
    match o { "1.2.840.113549.2.7" => "HMAC-SHA1", "1.2.840.113549.2.9" => "HMAC-SHA256", "1.2.840.113549.2.10" => "HMAC-SHA384", "1.2.840.113549.2.11" => "HMAC-SHA512", o => return o.to_string() }.to_string()
}

fn hash_name(o: &str) -> String {
    match o { "1.3.14.3.2.26" => "SHA-1", "2.16.840.1.101.3.4.2.1" => "SHA-256", "2.16.840.1.101.3.4.2.2" => "SHA-384", "2.16.840.1.101.3.4.2.3" => "SHA-512", "1.2.840.113549.2.5" => "MD5", o => return o.to_string() }.to_string()
}

fn describe_pbe(alg: &Tlv) -> (String, bool) {
    let k = kids(alg);
    let name = k.first().and_then(oid).unwrap_or_default();
    let params = k.get(1).map(kids).unwrap_or_default();
    if name == "1.2.840.113549.1.5.13" {
        let kdf = params.first().map(kids).unwrap_or_default();
        let kp = kdf.get(1).map(kids).unwrap_or_default();
        let rounds = kp.get(1).and_then(integer).unwrap_or(0);
        let prf = kp.iter().find(|t| t.tag == 0x30).and_then(|t| kids(t).first().and_then(oid)).map_or("HMAC-SHA1".to_string(), |o| prf_name(&o));
        let cipher = params.get(1).map(kids).and_then(|s| s.first().and_then(oid)).map_or("?".to_string(), |o| cipher_name(&o));
        (format!("PBES2 (PBKDF2 with {prf}, {rounds} iterations, {cipher})"), false)
    } else {
        let rounds = params.get(1).and_then(integer).unwrap_or(0);
        let legacy = name.starts_with("1.2.840.113549.1.12.1.");
        (format!("{} ({rounds} iterations)", pbe_name(&name)), legacy)
    }
}

fn bmp(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).take(200).collect();
    String::from_utf16_lossy(&u).chars().filter(|c| !c.is_control()).collect()
}

pub fn sniff(d: &[u8]) -> bool {
    match be32(d, 0) {
        Some(JKS_MAGIC | JCEKS_MAGIC) => matches!(be32(d, 4), Some(1 | 2)),
        _ => d.first() == Some(&0x30) && parse_one(d).is_some_and(|t| {
            let k = kids(&t);
            k.len() >= 2 && integer(&k[0]) == Some(3) && k[1].tag == 0x30 && kids(&k[1]).first().and_then(oid).as_deref() == Some("1.2.840.113549.1.7.1")
        }),
    }
}

pub fn label(d: &[u8]) -> &'static str {
    match be32(d, 0) { Some(JKS_MAGIC) => "Java keystore (JKS)", Some(JCEKS_MAGIC) => "Java keystore (JCEKS)", _ => "PKCS#12 keystore" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> { if matches!(be32(d, 0), Some(JKS_MAGIC | JCEKS_MAGIC)) { jks(d) } else { pkcs12(d) } }

fn jks(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "truncated keystore".to_string();
    let jceks = be32(d, 0) == Some(JCEKS_MAGIC);
    let count = be32(d, 8).ok_or_else(bad)?;
    let mut s = Section::new("Java keystore");
    s.kv("Type", if jceks { "JCEKS" } else { "JKS" }).kv("Version", be32(d, 4).ok_or_else(bad)?).kv("Entries", count);
    let mut p = 12usize;
    let take = |n: usize, p: &mut usize| -> Option<&[u8]> { let e = p.checked_add(n)?; let b = d.get(*p..e)?; *p = e; Some(b) };
    let (mut lines, mut certs, mut stopped) = (Vec::new(), Vec::new(), None);
    'entries: for _ in 0..count.min(5000) {
        let Some(tag) = take(4, &mut p).map(|b| u32::from_be_bytes(b.try_into().unwrap())) else { stopped = Some("truncated entry"); break };
        let alias = (|| { let n = u16::from_be_bytes(take(2, &mut p)?.try_into().ok()?) as usize; Some(String::from_utf8_lossy(take(n, &mut p)?).chars().filter(|c| !c.is_control()).take(100).collect::<String>()) })();
        let ts = take(8, &mut p).map(|b| u64::from_be_bytes(b.try_into().unwrap()) / 1000);
        let (Some(alias), Some(ts)) = (alias, ts) else { stopped = Some("truncated entry"); break };
        let when = fmt_unix(ts as i64);
        let cert = |p: &mut usize| -> Option<Vec<u8>> {
            let tn = u16::from_be_bytes(take(2, p)?.try_into().ok()?) as usize;
            take(tn, p)?;
            let n = u32::from_be_bytes(take(4, p)?.try_into().ok()?) as usize;
            take(n, p).map(<[u8]>::to_vec)
        };
        match tag {
            1 => {
                let Some(klen) = take(4, &mut p).map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize) else { stopped = Some("truncated entry"); break };
                if take(klen, &mut p).is_none() { stopped = Some("truncated key"); break }
                let n = take(4, &mut p).map(|b| u32::from_be_bytes(b.try_into().unwrap())).unwrap_or(0);
                let mut chain = Vec::new();
                for _ in 0..n.min(20) { match cert(&mut p) { Some(c) => chain.push(c), None => { stopped = Some("truncated certificate chain"); break 'entries } } }
                lines.push(format!("{alias}: private key + {} certificate(s), added {when}", chain.len()));
                if let Some(c) = chain.into_iter().next() { certs.push((format!("Certificate of \"{alias}\""), c)) }
            }
            2 => {
                let Some(c) = cert(&mut p) else { stopped = Some("truncated certificate"); break };
                lines.push(format!("{alias}: trusted certificate, added {when}"));
                certs.push((format!("Trusted certificate \"{alias}\""), c));
            }
            3 => { lines.push(format!("{alias}: secret key, added {when}")); stopped = Some("secret-key entries use Java serialization; later entries are not listed"); break }
            _ => { stopped = Some("unknown entry type"); break }
        }
    }
    if let Some(w) = stopped { s.kv("Listing stopped", w); }
    s.list("Entries", lines);
    s.list("Notes", vec![format!("{} keystores use a proprietary format with a weak password-based integrity check; PKCS#12 is the recommended replacement", if jceks { "JCEKS" } else { "JKS" })]);
    let mut out = vec![s];
    out.extend(certs.into_iter().take(MAX_CERT_SECTIONS).filter_map(|(t, c)| describe(&c, t)));
    Ok(out)
}

fn pkcs12(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "not a readable PKCS#12 file".to_string();
    let top = parse_one(d).ok_or_else(bad)?;
    let k = kids(&top);
    let auth = k.get(1).map(kids).ok_or_else(bad)?;
    let auth_bytes = auth.get(1).map(kids).and_then(|v| v.first().map(|t| octets(t, 0))).ok_or_else(bad)?;
    let mut s = Section::new("PKCS#12 keystore");
    s.kv("Version", k.first().and_then(integer).unwrap_or(0));
    match k.get(2).map(kids) {
        Some(m) if !m.is_empty() => {
            let di = kids(&m[0]);
            let alg = di.first().map(kids).and_then(|a| a.first().and_then(oid)).map_or("?".to_string(), |o| hash_name(&o));
            s.kv("Integrity MAC", alg);
            s.kv("MAC iterations", m.get(2).and_then(integer).unwrap_or(1));
        }
        _ => { s.kv("Integrity MAC", "none"); }
    }
    let (mut containers, mut keys, mut certs, mut names, mut notes) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut encrypted_containers = 0;
    let seq = parse_one(&auth_bytes).ok_or_else(bad)?;
    for ci in kids(&seq).iter().take(50) {
        let c = kids(ci);
        let kind = c.first().and_then(oid).unwrap_or_default();
        let Some(body) = c.get(1).map(kids).and_then(|v| v.into_iter().next()) else { continue };
        if kind == "1.2.840.113549.1.7.6" {
            encrypted_containers += 1;
            let eci = kids(&body).into_iter().nth(1).map(|t| kids(&t)).unwrap_or_default();
            let (text, legacy) = eci.get(1).map(describe_pbe).unwrap_or(("unknown".into(), false));
            if legacy { notes.push(format!("Legacy encryption in use: {text}")) }
            containers.push(format!("Encrypted container: {text}"));
            continue;
        }
        let inner = octets(&body, 0);
        let bags = parse_one(&inner).map(|t| kids(&t)).unwrap_or_default();
        containers.push(format!("Unencrypted container with {} item(s)", bags.len()));
        for bag in bags.iter().take(200) {
            let bk = kids(bag);
            let bag_oid = bk.first().and_then(oid).unwrap_or_default();
            let value = bk.get(1).map(kids).and_then(|v| v.into_iter().next());
            if let Some(attrs) = bk.get(2) {
                for a in kids(attrs) {
                    let ak = kids(&a);
                    if ak.first().and_then(oid).as_deref() == Some("1.2.840.113549.1.9.20") { if let Some(v) = ak.get(1).and_then(|s| kids(s).into_iter().next()) { names.push(bmp(v.content)) } }
                }
            }
            match bag_oid.as_str() {
                "1.2.840.113549.1.12.10.1.1" => { keys.push("private key stored without encryption".to_string()); notes.push("A private key is stored without any encryption".into()) }
                "1.2.840.113549.1.12.10.1.2" => {
                    let (text, legacy) = value.map(|v| kids(&v)).and_then(|v| v.first().map(describe_pbe)).unwrap_or(("unknown".into(), false));
                    if legacy { notes.push(format!("Legacy encryption in use: {text}")) }
                    keys.push(format!("private key, {text}"));
                }
                "1.2.840.113549.1.12.10.1.3" => {
                    if let Some(der) = value.map(|v| kids(&v)).and_then(|v| v.get(1).map(|t| t.content)).and_then(|c| parse_one(c)).map(|t| octets(&t, 0)) { certs.push(der) }
                }
                _ => {}
            }
        }
    }
    s.list("Containers", containers);
    s.kv("Private keys visible", keys.len());
    s.list("Private keys", keys);
    s.kv("Certificates visible", certs.len());
    if encrypted_containers > 0 { s.kv("Hidden without password", format!("{encrypted_containers} encrypted container(s); anything inside is not shown")); }
    s.list("Names (friendlyName)", names);
    notes.dedup();
    s.list("Notes", notes);
    let mut out = vec![s];
    out.extend(certs.iter().take(MAX_CERT_SECTIONS).enumerate().filter_map(|(i, c)| describe(c, format!("Certificate {}", i + 1))));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JKS: &[u8] = include_bytes!("testdata/ks_test.jks");
    const JCEKS: &[u8] = include_bytes!("testdata/ks_test.jceks");
    const JAVA_P12: &[u8] = include_bytes!("testdata/ks_java.p12");
    const LEGACY: &[u8] = include_bytes!("testdata/ks_legacy.p12");
    const MODERN: &[u8] = include_bytes!("testdata/ks_modern.p12");
    const CERT_ONLY: &[u8] = include_bytes!("testdata/ks_certonly.p12");

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        let hit = s.iter().filter(|x| x.title == title).flat_map(|x| x.rows.iter()).find(|(k, v)| k == key && matches!(v, Value::Text(_)));
        match hit { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], title: &str, key: &str) -> &'a [String] {
        let hit = s.iter().filter(|x| x.title == title).flat_map(|x| x.rows.iter()).find(|(k, v)| k.starts_with(&format!("{key} (")) && matches!(v, Value::List(_)));
        match hit { Some((_, Value::List(l))) => l, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn jks_entries_and_certificates() {
        assert!(sniff(JKS) && label(JKS) == "Java keystore (JKS)");
        let s = parse(JKS).unwrap();
        assert_eq!((text(&s, "Java keystore", "Type"), text(&s, "Java keystore", "Entries")), ("JKS", "2"));
        let e = list(&s, "Java keystore", "Entries");
        assert!(e.iter().any(|l| l.starts_with("app: private key + 1 certificate(s)")) && e.iter().any(|l| l.starts_with("trusted1: trusted certificate")), "{e:?}");
        assert!(text(&s, "Certificate of \"app\"", "Subject").contains("CN=Ada Lovelace"));
        assert_eq!(text(&s, "Trusted certificate \"trusted1\"", "Public key"), "RSA, 2048 bits");
    }

    #[test]
    fn jceks_secret_key_stops_listing_politely() {
        assert!(sniff(JCEKS) && label(JCEKS) == "Java keystore (JCEKS)");
        let s = parse(JCEKS).unwrap();
        assert_eq!(text(&s, "Java keystore", "Type"), "JCEKS");
        assert_eq!(text(&s, "Java keystore", "Entries"), "2");
    }

    #[test]
    fn pkcs12_java_modern_and_legacy_settings() {
        for d in [JAVA_P12, LEGACY, MODERN, CERT_ONLY] { assert!(sniff(d) && label(d) == "PKCS#12 keystore"); }
        let j = parse(JAVA_P12).unwrap();
        assert_eq!((text(&j, "PKCS#12 keystore", "Integrity MAC"), text(&j, "PKCS#12 keystore", "MAC iterations")), ("SHA-256", "10000"));
        assert!(list(&j, "PKCS#12 keystore", "Containers").iter().any(|c| c == "Encrypted container: PBES2 (PBKDF2 with HMAC-SHA256, 10000 iterations, AES-256-CBC)"), "{:?}", list(&j, "PKCS#12 keystore", "Containers"));
        assert!(list(&j, "PKCS#12 keystore", "Private keys")[0].contains("AES-256-CBC"));

        let l = parse(LEGACY).unwrap();
        assert_eq!((text(&l, "PKCS#12 keystore", "Integrity MAC"), text(&l, "PKCS#12 keystore", "MAC iterations")), ("SHA-1", "2048"));
        assert!(list(&l, "PKCS#12 keystore", "Notes").iter().any(|n| n.contains("pbeWithSHAAnd40BitRC2-CBC")), "{:?}", list(&l, "PKCS#12 keystore", "Notes"));
        assert_eq!(list(&l, "PKCS#12 keystore", "Names (friendlyName)"), ["legacy-bundle"]);

        let m = parse(MODERN).unwrap();
        assert_eq!(list(&m, "PKCS#12 keystore", "Names (friendlyName)"), ["modern-bundle"]);
        assert_eq!(text(&m, "PKCS#12 keystore", "MAC iterations"), "2048");
    }

    #[test]
    fn unencrypted_container_shows_certificate() {
        let s = parse(CERT_ONLY).unwrap();
        assert_eq!(text(&s, "PKCS#12 keystore", "Certificates visible"), "1");
        assert!(text(&s, "Certificate 1", "Subject").contains("CN=Legacy Test"));
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(!sniff(&[0x30, 0x03, 0x02, 0x01, 0x03]));
        for f in [JKS, JCEKS, JAVA_P12, LEGACY, CERT_ONLY] {
            for cut in (0..f.len()).step_by(17) { let _ = parse(&f[..cut]); let _ = sniff(&f[..cut]); }
            let mut bad = f.to_vec();
            for i in (8..bad.len()).step_by(13) { bad[i] ^= 0x7f; }
            let _ = parse(&bad);
        }
        let _ = parse(&[0x30, 0x80, 0x30, 0x80, 0x30, 0x80, 0x30, 0x80]);
    }
}
