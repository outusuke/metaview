//! OpenPGP data (RFC 4880 / 9580), armored or binary: keys with fingerprints and expiry, signatures and encrypted-message recipients.
use crate::model::*;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine};
use sha1::{Digest, Sha1};

const MAX_PACKETS: usize = 5000;
const MAX_KEYS: usize = 30;

pub fn sniff(d: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&d[..d.len().min(128)]);
    if head.trim_start().starts_with("-----BEGIN PGP ") { return true }
    let Some(&b) = d.first() else { return false };
    // Binary: a key, signature or encrypted-session packet whose header and first bytes are plausible.
    let tag = if b & 0xC0 == 0xC0 { b & 0x3f } else if b & 0xC0 == 0x80 { (b >> 2) & 0xf } else { return false };
    match packets(d).first() {
        Some(&(t, body)) if t == tag => match t {
            5 | 6 => matches!(body.first(), Some(3..=6)) && body.get(5).is_some_and(|a| matches!(a, 1..=3 | 16..=19 | 22 | 25..=28)),
            2 => matches!(body.first(), Some(3..=6)),
            1 | 3 | 18 => matches!(body.first(), Some(1..=6)),
            _ => false,
        },
        _ => false,
    }
}

pub fn label(d: &[u8]) -> &'static str {
    let t = String::from_utf8_lossy(&d[..d.len().min(128)]);
    let t = t.trim_start();
    if t.starts_with("-----BEGIN PGP PRIVATE") { "OpenPGP private key" } else if t.starts_with("-----BEGIN PGP PUBLIC") { "OpenPGP public key" }
    else if t.starts_with("-----BEGIN PGP MESSAGE") { "OpenPGP message" } else if t.starts_with("-----BEGIN PGP SIGNED") { "OpenPGP signed text" }
    else if t.starts_with("-----BEGIN PGP SIGNATURE") { "OpenPGP signature" } else { "OpenPGP data (binary)" }
}

fn engine() -> GeneralPurpose { GeneralPurpose::new(&alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent)) }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn dearmor(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut inside, mut body) = (false, false);
    let mut b64 = String::new();
    for line in text.lines().take(200_000).map(str::trim_end) {
        if line.starts_with("-----BEGIN PGP ") && !line.contains("SIGNED MESSAGE") { inside = true; body = false; b64.clear(); continue }
        if line.starts_with("-----END PGP ") {
            if inside { if let Ok(b) = engine().decode(b64.as_bytes()) { out.extend(b) } }
            inside = false;
            continue;
        }
        if !inside { continue }
        if !body { if line.is_empty() { body = true } else if !line.contains(": ") && !line.starts_with("Comment") { body = true; b64.push_str(line) } continue }
        if line.starts_with('=') { continue }
        b64.push_str(line);
    }
    out
}

fn packets(d: &[u8]) -> Vec<(u8, &[u8])> {
    let (mut p, mut out) = (0usize, Vec::new());
    while p < d.len() && out.len() < MAX_PACKETS {
        let b = d[p];
        if b & 0x80 == 0 { break }
        p += 1;
        let (tag, len) = if b & 0x40 != 0 {
            let Some(&l) = d.get(p) else { break };
            p += 1;
            let len = match l {
                0..=191 => l as usize,
                192..=223 => { let Some(&n) = d.get(p) else { break }; p += 1; ((l as usize - 192) << 8) + n as usize + 192 }
                255 => { let Some(n) = be32(d, p) else { break }; p += 4; n as usize }
                _ => d.len() - p,
            };
            (b & 0x3f, len)
        } else {
            let len = match b & 3 {
                0 => { let Some(&n) = d.get(p) else { break }; p += 1; n as usize }
                1 => { let Some(n) = be16(d, p) else { break }; p += 2; n as usize }
                2 => { let Some(n) = be32(d, p) else { break }; p += 4; n as usize }
                _ => d.len() - p,
            };
            ((b >> 2) & 0xf, len)
        };
        let Some(body) = p.checked_add(len).and_then(|e| d.get(p..e)) else { break };
        out.push((tag, body));
        p += len;
    }
    out
}

fn pubkey_algo(a: u8) -> String {
    match a {
        1 => "RSA", 2 => "RSA (encrypt only)", 3 => "RSA (sign only)", 16 => "ElGamal", 17 => "DSA", 18 => "ECDH", 19 => "ECDSA", 22 => "EdDSA (legacy)",
        25 => "X25519", 26 => "X448", 27 => "Ed25519", 28 => "Ed448", n => return format!("algorithm {n}"),
    }.to_string()
}

fn hash_algo(a: u8) -> String {
    match a { 1 => "MD5", 2 => "SHA-1", 3 => "RIPEMD-160", 8 => "SHA-256", 9 => "SHA-384", 10 => "SHA-512", 11 => "SHA-224", 12 => "SHA3-256", 14 => "SHA3-512", n => return format!("hash {n}") }.to_string()
}

fn curve(oid: &[u8]) -> String {
    match hex(oid).as_str() {
        "2a8648ce3d030107" => "NIST P-256", "2b81040022" => "NIST P-384", "2b81040023" => "NIST P-521", "2b8104000a" => "secp256k1",
        "2b06010401da470f01" => "Ed25519", "2b060104019755010501" => "Curve25519", "2b2403030208010107" => "brainpoolP256r1", "2b240303020801010b" => "brainpoolP384r1",
        "2b240303020801010d" => "brainpoolP512r1", o => return format!("OID {o}"),
    }.to_string()
}

fn mpi(b: &[u8], p: usize) -> Option<(u32, usize)> {
    let bits = be16(b, p)? as u32;
    let end = p.checked_add(2 + (bits as usize).div_ceil(8))?;
    (end <= b.len()).then_some((bits, end))
}

struct PubInfo { created: u32, algo: u8, detail: String, end: usize }

fn read_public(b: &[u8]) -> Option<PubInfo> {
    if b.first() != Some(&4) { return None }
    let (created, algo) = (be32(b, 1)?, *b.get(5)?);
    let mut p = 6;
    let detail = match algo {
        1..=3 => { let (bits, e) = mpi(b, p)?; p = mpi(b, e)?.1; format!("{bits} bits") }
        16 => { for _ in 0..3 { p = mpi(b, p)?.1 } String::new() }
        17 => { let (bits, e) = mpi(b, p)?; p = e; for _ in 0..3 { p = mpi(b, p)?.1 } format!("{bits} bits") }
        18 | 19 | 22 => {
            let n = *b.get(p)? as usize;
            let c = curve(b.get(p + 1..p + 1 + n)?);
            p = mpi(b, p + 1 + n)?.1;
            if algo == 18 { let k = *b.get(p)? as usize; p = p.checked_add(1 + k).filter(|&e| e <= b.len())?; }
            c
        }
        25 | 27 => { p += 32; String::new() }
        26 => { p += 56; String::new() }
        28 => { p += 57; String::new() }
        _ => return None,
    };
    (p <= b.len()).then_some(PubInfo { created, algo, detail, end: p })
}

fn fingerprint(public_body: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update([0x99]);
    h.update((public_body.len() as u16).to_be_bytes());
    h.update(public_body);
    h.finalize().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().chunks(2).map(|c| c.concat()).collect::<Vec<_>>().join(" ")
}

fn subpackets(b: &[u8]) -> Vec<(u8, &[u8])> {
    let (mut p, mut out) = (0usize, Vec::new());
    while p < b.len() && out.len() < 64 {
        let (len, n) = match b[p] { 0..=191 => (b[p] as usize, 1), 192..=254 => (((b[p] as usize - 192) << 8) + *b.get(p + 1).unwrap_or(&0) as usize + 192, 2), _ => (be32(b, p + 1).unwrap_or(0) as usize, 5) };
        let Some(body) = (p + n).checked_add(len).and_then(|e| b.get(p + n..e)).filter(|x| !x.is_empty()) else { break };
        out.push((body[0] & 0x7f, &body[1..]));
        p += n + len;
    }
    out
}

struct Sig { kind: u8, algo: u8, hash: u8, created: Option<u32>, expires: Option<u32>, flags: Option<u8>, issuer: Option<String> }

fn read_sig(b: &[u8]) -> Option<Sig> {
    if b.first() != Some(&4) { return None }
    let hashed_len = be16(b, 4)? as usize;
    let hashed = b.get(6..6 + hashed_len)?;
    let unhashed_len = be16(b, 6 + hashed_len)? as usize;
    let unhashed = b.get(8 + hashed_len..8 + hashed_len + unhashed_len)?;
    let mut s = Sig { kind: b[1], algo: b[2], hash: b[3], created: None, expires: None, flags: None, issuer: None };
    for (t, v) in subpackets(hashed).into_iter().chain(subpackets(unhashed)) {
        match t {
            2 => s.created = s.created.or(be32(v, 0)),
            9 => s.expires = be32(v, 0),
            27 => s.flags = v.first().copied(),
            16 => s.issuer = s.issuer.take().or(Some(hex(v).to_uppercase())),
            33 if v.len() == 21 => s.issuer = Some(hex(&v[1..]).to_uppercase()),
            _ => {}
        }
    }
    Some(s)
}

fn flags(f: u8) -> String {
    [(0x01, "certify"), (0x02, "sign"), (0x04, "encrypt communications"), (0x08, "encrypt storage"), (0x20, "authenticate")].iter().filter(|(m, _)| f & m != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
}

fn date(t: i64) -> String { fmt_unix(t) }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let text = String::from_utf8_lossy(&d[..d.len().min(8 << 20)]);
    let armored = text.trim_start().starts_with("-----BEGIN PGP ");
    let bin = if armored { dearmor(&text) } else { d.to_vec() };
    let pk = packets(&bin);
    if pk.is_empty() { return Err("no OpenPGP packets found".into()) }

    let mut summary = Section::new("OpenPGP data");
    summary.kv("Armored (ASCII)", yn(armored));
    let mut counts = std::collections::BTreeMap::new();
    let names = |t: u8| match t { 1 => "public-key encrypted session key", 2 => "signature", 3 => "passphrase encrypted session key", 5 => "secret key", 6 => "public key", 7 => "secret subkey", 8 => "compressed data",
        9 => "symmetrically encrypted data", 11 => "literal data", 13 => "user ID", 14 => "public subkey", 17 => "user attribute", 18 => "encrypted data (integrity protected)", 20 => "AEAD encrypted data", _ => "other" };
    for (t, _) in &pk { *counts.entry(names(*t)).or_insert(0u32) += 1 }
    summary.list("Packets", counts.iter().map(|(k, v)| format!("{k}: {v}")).collect());
    if armored && text.contains("BEGIN PGP SIGNED MESSAGE") { summary.kv("Cleartext signed text", "yes"); }
    let mut out = vec![summary];

    struct KeyRow { title: &'static str, secret: bool, info: PubInfo, fp: String, protected: Option<bool>, expires: Option<u32>, flags: Option<u8>, revoked: bool, uids: Vec<String> }
    let mut keys: Vec<KeyRow> = Vec::new();
    let mut sigs_alone: Vec<Sig> = Vec::new();
    for (t, b) in &pk {
        match t {
            5 | 6 | 7 | 14 => {
                let Some(info) = read_public(b) else { continue };
                let secret = matches!(t, 5 | 7);
                let protected = secret.then(|| b.get(info.end).map(|&u| u != 0)).flatten();
                keys.push(KeyRow { title: match t { 5 | 6 => "Primary key", _ => "Subkey" }, secret, fp: fingerprint(&b[..info.end]), info, protected, expires: None, flags: None, revoked: false, uids: vec![] });
            }
            13 => { if let Some(k) = keys.iter_mut().rev().find(|k| k.title == "Primary key") { k.uids.push(clip(&String::from_utf8_lossy(b), 200)) } }
            2 => {
                let Some(s) = read_sig(b) else { continue };
                match keys.last_mut() {
                    Some(k) if matches!(s.kind, 0x10..=0x13 | 0x18 | 0x1f | 0x20 | 0x28) => {
                        if matches!(s.kind, 0x20 | 0x28) { k.revoked = true } else {
                            if k.expires.is_none() { k.expires = s.expires }
                            if k.flags.is_none() { k.flags = s.flags }
                        }
                    }
                    _ => sigs_alone.push(s),
                }
            }
            _ => {}
        }
    }
    for k in keys.iter().take(MAX_KEYS) {
        let mut s = Section::new(k.title);
        s.kv("Algorithm", pubkey_algo(k.info.algo));
        if !k.info.detail.is_empty() { s.kv(if k.info.algo == 18 || k.info.algo == 19 || k.info.algo == 22 { "Curve" } else { "Size" }, &k.info.detail); }
        s.kv("Fingerprint", &k.fp);
        s.kv("Key ID", k.fp.replace(' ', "").chars().skip(24).collect::<String>());
        s.kv("Created", date(k.info.created as i64));
        match k.expires.filter(|&e| e > 0) {
            Some(e) => { s.kv("Expires", date(k.info.created as i64 + e as i64)); }
            None => { s.kv("Expires", "never"); }
        }
        if let Some(f) = k.flags.map(flags).filter(|f| !f.is_empty()) { s.kv("Usage", f); }
        if k.revoked { s.kv("Revoked", "yes"); }
        if k.secret { s.kv("Secret key material", match k.protected { Some(true) => "protected by a passphrase", Some(false) => "NOT protected (no passphrase)", None => "unknown" }); }
        s.list("User IDs", k.uids.clone());
        let mut notes = Vec::new();
        if k.info.algo <= 3 && k.info.detail.trim_end_matches(" bits").parse::<u32>().is_ok_and(|b| b < 2048) { notes.push("RSA keys under 2048 bits are considered weak".to_string()) }
        if matches!(k.info.algo, 16 | 17) { notes.push("DSA and ElGamal keys are deprecated".to_string()) }
        s.list("Notes", notes);
        out.push(s);
    }

    let recipients: Vec<String> = pk.iter().filter(|(t, b)| *t == 1 && b.first() == Some(&3)).filter_map(|(_, b)| b.get(1..9)).map(|k| { let h = hex(k).to_uppercase(); if h.bytes().all(|c| c == b'0') { "anonymous (hidden recipient)".to_string() } else { h } }).collect();
    let (skesk, seipd) = (pk.iter().filter(|(t, _)| *t == 3).count(), pk.iter().any(|(t, _)| matches!(t, 18 | 20)));
    if !recipients.is_empty() || skesk > 0 || pk.iter().any(|(t, _)| matches!(t, 9 | 18 | 20)) {
        let mut m = Section::new("Encrypted message");
        m.list("Recipient key IDs", recipients);
        m.kv("Passphrase-encrypted copies", skesk);
        m.kv("Integrity protected", yn(seipd));
        out.push(m);
    }
    for (i, s) in sigs_alone.iter().take(5).enumerate() {
        let title = if sigs_alone.len() > 1 { format!("Signature {}", i + 1) } else { "Signature".to_string() };
        let mut g = Section::new(&title);
        g.kv("Type", match s.kind { 0 => "binary document", 1 => "text document", 2 => "standalone", 0x10..=0x13 => "key certification", 0x18 => "subkey binding", 0x1f => "direct key", 0x20 => "key revocation", 0x28 => "subkey revocation", 0x30 => "certification revocation", 0x40 => "timestamp", _ => "other" });
        g.kv("Public-key algorithm", pubkey_algo(s.algo));
        g.kv("Hash", hash_algo(s.hash));
        if let Some(t) = s.created { g.kv("Created", date(t as i64)); }
        if let Some(i) = &s.issuer { g.kv("Issuer", i); }
        if matches!(s.hash, 1 | 2) { g.kv("Note", "MD5 and SHA-1 signatures are no longer considered safe"); }
        out.push(g);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA_PUB: &[u8] = include_bytes!("testdata/pgp_rsa_pub.asc");
    const ED_BIN: &[u8] = include_bytes!("testdata/pgp_ed_pub.gpg");
    const ED_ARMOR: &[u8] = include_bytes!("testdata/pgp_ed_pub.asc");
    const RSA_SECRET: &[u8] = include_bytes!("testdata/pgp_rsa_secret_nopass.asc");
    const ED_SECRET: &[u8] = include_bytes!("testdata/pgp_ed_secret_pw.gpg");
    const SIG: &[u8] = include_bytes!("testdata/pgp_detached.asc");
    const ENC: &[u8] = include_bytes!("testdata/pgp_message.asc");
    const CLEAR: &[u8] = include_bytes!("testdata/pgp_clearsigned.asc");

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], title: &str, key: &str) -> &'a [String] {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::List(l))) => l, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn rsa_key_matches_gpg() {
        assert!(sniff(RSA_PUB) && label(RSA_PUB) == "OpenPGP public key");
        let s = parse(RSA_PUB).unwrap();
        let k = |x| text(&s, "Primary key", x);
        assert_eq!((k("Algorithm"), k("Size"), k("Key ID"), k("Fingerprint")), ("RSA", "3072 bits", "39B8E63E540122EB", "0F15 0BB7 FB19 0606 C7C1 1A38 39B8 E63E 5401 22EB"));
        assert_eq!((k("Created"), k("Expires"), k("Usage")), ("2026-12-07 01:22:47 UTC", "2028-12-06 01:22:47 UTC", "certify, sign"));
        assert!(list(&s, "Primary key", "User IDs").contains(&"Ada Lovelace <ada@example.org>".to_string()));
        assert_eq!(text(&s, "Subkey", "Key ID"), "39E2571A61809AE9");
        assert_eq!(text(&s, "Subkey", "Usage"), "encrypt communications, encrypt storage");
    }

    #[test]
    fn ed25519_binary_and_armored_agree() {
        assert!(sniff(ED_BIN) && sniff(ED_ARMOR));
        for d in [ED_BIN, ED_ARMOR] {
            let s = parse(d).unwrap();
            assert_eq!((text(&s, "Primary key", "Curve"), text(&s, "Primary key", "Key ID")), ("Ed25519", "E6BFD0A69CCB96A1"));
            assert_eq!(text(&s, "Primary key", "Fingerprint"), "E550 3082 26DF D304 4D98 275C E6BF D0A6 9CCB 96A1");
            assert_eq!((text(&s, "Subkey", "Algorithm"), text(&s, "Subkey", "Curve")), ("ECDH", "Curve25519"));
        }
        assert_eq!(text(&parse(ED_BIN).unwrap(), "OpenPGP data", "Armored"), "no");
    }

    #[test]
    fn secret_key_protection() {
        assert_eq!(label(RSA_SECRET), "OpenPGP private key");
        assert_eq!(text(&parse(RSA_SECRET).unwrap(), "Primary key", "Secret key material"), "NOT protected (no passphrase)");
        assert!(sniff(ED_SECRET));
        assert_eq!(text(&parse(ED_SECRET).unwrap(), "Primary key", "Secret key material"), "protected by a passphrase");
    }

    #[test]
    fn signatures_and_messages() {
        let s = parse(SIG).unwrap();
        assert_eq!((text(&s, "Signature", "Type"), text(&s, "Signature", "Issuer"), text(&s, "Signature", "Hash")), ("binary document", "0F150BB7FB190606C7C11A3839B8E63E540122EB", "SHA-512"));
        let c = parse(CLEAR).unwrap();
        assert_eq!((text(&c, "OpenPGP data", "Cleartext signed text"), text(&c, "Signature", "Type")), ("yes", "text document"));
        let e = parse(ENC).unwrap();
        let r = list(&e, "Encrypted message", "Recipient key IDs");
        assert!(r.contains(&"65BA0B9E7077F264".to_string()) && r.contains(&"39E2571A61809AE9".to_string()), "{r:?}");
        assert_eq!(text(&e, "Encrypted message", "Integrity protected"), "yes");
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(!sniff(b"\x99\x00\x05hello") && !sniff(b"plain text"));
        for f in [RSA_PUB, ED_BIN, ED_SECRET, SIG, ENC, CLEAR] {
            for cut in [0, 1, 3, 10, 60, 200, f.len() / 2, f.len() - 1] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (10..bad.len()).step_by(7) { bad[i] ^= 0x5a; }
            let _ = parse(&bad);
        }
    }
}
