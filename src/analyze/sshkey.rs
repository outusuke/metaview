//! OpenSSH public keys, authorized_keys lines, SSH certificates and OpenSSH-format private keys (the public half and KDF settings are not encrypted).
use crate::model::*;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine};
use sha2::{Digest, Sha256};

const PRIVATE_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PRIVATE_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const PPK_PREFIX: &str = "PuTTY-User-Key-File-";
const MAGIC: &[u8] = b"openssh-key-v1\0";
const CERT_SUFFIX: &str = "-cert-v01@openssh.com";
const MAX_LINES: usize = 200;

fn is_key_type(t: &str) -> bool { t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-") || t.starts_with("sk-") }

pub fn sniff(d: &[u8]) -> bool {
    let head = &d[..d.len().min(256)];
    let t = String::from_utf8_lossy(head);
    let t = t.trim_start();
    t.starts_with(PRIVATE_BEGIN) || t.starts_with(PPK_PREFIX) || (d.len() < (1 << 20) && t.split_once(' ').is_some_and(|(k, rest)| is_key_type(k) && rest.starts_with("AAAA")))
}

pub fn label(d: &[u8]) -> &'static str {
    if String::from_utf8_lossy(&d[..d.len().min(64)]).trim_start().starts_with(PPK_PREFIX) { "PuTTY private key (PPK)" }
    else if String::from_utf8_lossy(&d[..d.len().min(64)]).trim_start().starts_with(PRIVATE_BEGIN) { "OpenSSH private key" }
    else if String::from_utf8_lossy(&d[..d.len().min(128)]).contains(CERT_SUFFIX) { "SSH certificate" } else { "SSH public key" }
}

struct Rd<'a> { d: &'a [u8], p: usize }

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let e = self.p.checked_add(n)?;
        let s = self.d.get(self.p..e)?;
        self.p = e;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> { self.take(4).map(|b| u32::from_be_bytes(b.try_into().unwrap())) }
    fn u64(&mut self) -> Option<u64> { self.take(8).map(|b| u64::from_be_bytes(b.try_into().unwrap())) }
    fn string(&mut self) -> Option<&'a [u8]> { let n = self.u32()? as usize; self.take(n) }
    fn text(&mut self) -> Option<String> { self.string().map(|b| clip(&String::from_utf8_lossy(b), 300)) }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn mpint_bits(b: &[u8]) -> u32 {
    let b = &b[b.iter().take_while(|&&x| x == 0).count()..];
    b.first().map_or(0, |f| (b.len() as u32) * 8 - f.leading_zeros())
}

fn when(t: u64) -> String {
    if t == u64::MAX { "forever".into() } else if t < 253_402_300_799 { fmt_unix(t as i64) } else { format!("{t}") }
}

fn packed_strings(b: &[u8]) -> Vec<String> {
    let mut r = Rd { d: b, p: 0 };
    let mut out = Vec::new();
    while out.len() < 100 { match r.text() { Some(s) => out.push(s), None => break } }
    out
}

fn fingerprint(blob: &[u8]) -> String { format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob))) }

struct Key { ty: String, bits: Option<u32>, fingerprint: String, extra: Vec<(String, String)>, lists: Vec<(String, Vec<String>)>, notes: Vec<String> }

fn friendly(base: &str) -> &'static str {
    match base {
        "ssh-rsa" => "RSA", "ssh-dss" => "DSA", "ssh-ed25519" => "Ed25519", "sk-ssh-ed25519@openssh.com" => "Ed25519 (FIDO security key)",
        "sk-ecdsa-sha2-nistp256@openssh.com" => "ECDSA P-256 (FIDO security key)", b if b.starts_with("ecdsa-sha2-") => "ECDSA", _ => "unknown",
    }
}

fn read_key_fields(r: &mut Rd, base: &str) -> Option<Option<u32>> {
    Some(match base {
        "ssh-rsa" => { r.string()?; Some(mpint_bits(r.string()?)) }
        "ssh-dss" => { let p = mpint_bits(r.string()?); for _ in 0..3 { r.string()?; } Some(p) }
        "ssh-ed25519" => { r.string()?; Some(256) }
        "sk-ssh-ed25519@openssh.com" => { r.string()?; r.string()?; Some(256) }
        "sk-ecdsa-sha2-nistp256@openssh.com" => { r.string()?; r.string()?; r.string()?; Some(256) }
        b if b.starts_with("ecdsa-sha2-nistp") => { let c = r.text()?; r.string()?; c.strip_prefix("nistp").and_then(|n| n.parse().ok()) }
        _ => return None,
    })
}

fn describe(blob: &[u8]) -> Option<Key> {
    let mut r = Rd { d: blob, p: 0 };
    let ty = r.text()?;
    let (base, cert) = ty.strip_suffix(CERT_SUFFIX).map_or((ty.as_str(), false), |b| (b, true));
    if cert { r.string()?; }
    let fields_at = r.p;
    let bits = read_key_fields(&mut r, base)?;
    let mut k = Key { ty: friendly(base).into(), bits, fingerprint: fingerprint(blob), extra: vec![], lists: vec![], notes: vec![] };
    if cert {
        // Like ssh-keygen, fingerprint the embedded key, not the certificate.
        let mut plain = (base.len() as u32).to_be_bytes().to_vec();
        plain.extend_from_slice(base.as_bytes());
        plain.extend_from_slice(&blob[fields_at..r.p]);
        k.extra.push(("Certificate fingerprint".into(), std::mem::replace(&mut k.fingerprint, fingerprint(&plain))));
    }
    if k.ty == "RSA" && bits.is_some_and(|b| b < 2048) { k.notes.push("RSA keys under 2048 bits are considered weak".into()) }
    if k.ty == "DSA" { k.notes.push("DSA keys are disabled by default in current OpenSSH".into()) }
    if cert {
        let serial = r.u64()?;
        let kind = r.u32()?;
        k.extra.push(("Certificate type".into(), match kind { 1 => "user".into(), 2 => "host".into(), n => format!("unknown ({n})") }));
        k.extra.push(("Key ID".into(), r.text()?));
        k.extra.push(("Serial".into(), serial.to_string()));
        k.lists.push(("Principals".into(), packed_strings(r.string()?)));
        let (after, before) = (r.u64()?, r.u64()?);
        k.extra.push(("Valid from".into(), when(after)));
        k.extra.push(("Valid until".into(), when(before)));
        let mut opts = Rd { d: r.string()?, p: 0 };
        let mut critical = Vec::new();
        while critical.len() < 50 {
            let Some(name) = opts.text() else { break };
            let data = opts.string().map(|d| clip(&String::from_utf8_lossy(d.get(4..).unwrap_or(d)), 200)).unwrap_or_default();
            critical.push(if data.is_empty() { name } else { format!("{name}={data}") });
        }
        k.lists.push(("Critical options".into(), critical));
        k.lists.push(("Extensions".into(), packed_strings(r.string()?).into_iter().take(50).collect()));
        r.string()?;
        let ca = r.string()?;
        if let Some(c) = describe(ca) { k.extra.push(("Signed by CA".into(), format!("{} {}", c.ty, c.fingerprint))); }
    }
    Some(k)
}

fn engine() -> GeneralPurpose { GeneralPurpose::new(&alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent)) }

fn key_section(title: &str, k: &Key, comment: Option<String>, options: Option<String>) -> Section {
    let mut s = Section::new(title);
    s.kv("Type", &k.ty);
    if let Some(b) = k.bits { s.kv("Size", format!("{b} bits")); }
    s.kv("Fingerprint", &k.fingerprint);
    if let Some(c) = comment.filter(|c| !c.is_empty()) { s.kv("Comment", c); }
    if let Some(o) = options { s.kv("Options", o); }
    for (a, b) in &k.extra { s.kv(a, b); }
    for (a, l) in &k.lists { s.list(a, l.clone()); }
    s.list("Notes", k.notes.clone());
    s
}

fn public_keys(text: &str) -> Vec<Section> {
    let mut out = Vec::new();
    let mut total = 0;
    for line in text.lines().take(MAX_LINES).map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let Some(i) = toks.iter().position(|t| is_key_type(t)) else { continue };
        let Some(blob) = toks.get(i + 1).and_then(|b| engine().decode(b).ok()) else { continue };
        total += 1;
        if out.len() >= 20 { continue }
        if let Some(k) = describe(&blob) {
            let options = (i > 0).then(|| clip(&toks[..i].join(" "), 300));
            out.push(key_section(&format!("SSH key {}", out.len() + 1), &k, Some(clip(&toks[i + 2..].join(" "), 200)), options));
        }
    }
    if total > 1 { let mut s = Section::new("Keys in file"); s.kv("Count", total); out.insert(0, s); }
    if out.len() == 1 { out[0].title = "SSH public key".into() }
    out
}

fn private_key(text: &str) -> Result<Vec<Section>, String> {
    let body: String = text.lines().map(str::trim).skip_while(|l| *l != PRIVATE_BEGIN).skip(1).take_while(|l| *l != PRIVATE_END).collect();
    let raw = engine().decode(body.as_bytes()).map_err(|_| "private key body is not valid base64")?;
    let bad = || "truncated OpenSSH private key".to_string();
    let mut r = Rd { d: raw.strip_prefix(MAGIC).ok_or("not an OpenSSH private key")?, p: 0 };
    let (cipher, kdf, kdf_opts) = (r.text().ok_or_else(bad)?, r.text().ok_or_else(bad)?, r.string().ok_or_else(bad)?);
    let n = r.u32().ok_or_else(bad)?;
    let mut s = Section::new("OpenSSH private key");
    let encrypted = cipher != "none";
    s.kv("Passphrase protected", yn(encrypted));
    if encrypted { s.kv("Cipher", &cipher); }
    if kdf != "none" {
        s.kv("Key derivation", &kdf);
        let mut o = Rd { d: kdf_opts, p: 0 };
        if o.string().is_some() { if let Some(rounds) = o.u32() { s.kv("KDF rounds", rounds); } }
    }
    s.kv("Keys in file", n);
    let mut out = vec![s];
    let mut first = None;
    for i in 0..n.min(8) {
        let blob = r.string().ok_or_else(bad)?;
        if i == 0 { first = Some(blob); }
        if let Some(k) = describe(blob) { out.push(key_section(&format!("Public key {}", i + 1), &k, None, None)); }
    }
    if !encrypted {
        if let (Some(blob), Some(mut p)) = (first, r.string().map(|b| Rd { d: b, p: 0 })) {
            let comment = (|| {
                let (a, b) = (p.u32()?, p.u32()?);
                if a != b { return None }
                let ty = p.text()?;
                let skip = match ty.as_str() { "ssh-rsa" => 6, "ssh-dss" => 5, "ssh-ed25519" => 2, t if t.starts_with("ecdsa-sha2-") => 3, _ => return None };
                for _ in 0..skip { p.string()?; }
                p.text()
            })();
            let _ = blob;
            if let Some(c) = comment.filter(|c| !c.is_empty()) { out[0].kv("Comment", c); }
        }
    }
    Ok(out)
}

fn ppk(text: &str) -> Result<Vec<Section>, String> {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let field = |k: &str| lines.iter().find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix(": ")));
    let first = lines.first().copied().unwrap_or("");
    let version = first.strip_prefix(PPK_PREFIX).and_then(|r| r.split(':').next()).unwrap_or("?");
    let n: usize = field("Public-Lines").and_then(|v| v.trim().parse().ok()).filter(|&n| n > 0 && n < 200).ok_or("missing Public-Lines")?;
    let at = lines.iter().position(|l| l.starts_with("Public-Lines:")).ok_or("missing Public-Lines")?;
    let blob = engine().decode(lines.get(at + 1..at + 1 + n).ok_or("truncated public key")?.concat().as_bytes()).map_err(|_| "public key is not valid base64")?;
    let key = describe(&blob).ok_or("unreadable public key blob")?;
    let mut s = key_section("PuTTY private key", &key, field("Comment").map(|c| clip(c, 300)), None);
    let enc = field("Encryption").unwrap_or("none");
    s.kv("Format version", version).kv("Passphrase protected", yn(enc != "none")).kv("Encryption", enc);
    match field("Key-Derivation") {
        Some(k) => {
            s.kv("Key derivation", k);
            for (label, key) in [("Argon2 memory (KiB)", "Argon2-Memory"), ("Argon2 passes", "Argon2-Passes"), ("Argon2 parallelism", "Argon2-Parallelism")] { if let Some(v) = field(key) { s.kv(label, clip(v, 12)); } }
        }
        None if enc != "none" => { s.kv("Key derivation", "SHA-1 (legacy, format 2)"); }
        None => {}
    }
    s.kv("Integrity MAC", yn(field("Private-MAC").is_some() || field("Private-Hash").is_some()));
    Ok(vec![s])
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let text = String::from_utf8_lossy(&d[..d.len().min(1 << 20)]);
    let secs = if text.trim_start().starts_with(PPK_PREFIX) { ppk(&text)? } else if text.trim_start().starts_with(PRIVATE_BEGIN) { private_key(&text)? } else { public_keys(&text) };
    if secs.is_empty() { Err("no readable SSH keys".into()) } else { Ok(secs) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &[u8] = include_bytes!("testdata/ssh_ed25519.pub");
    const CERT: &[u8] = include_bytes!("testdata/ssh_ed25519-cert.pub");
    const RSA: &[u8] = include_bytes!("testdata/ssh_rsa.pub");
    const EC: &[u8] = include_bytes!("testdata/ssh_ecdsa.pub");
    const PRIV: &[u8] = include_bytes!("testdata/ssh_ed25519_plain.key");
    const PRIV_PW: &[u8] = include_bytes!("testdata/ssh_ed25519_pw.key");
    const PRIV_RSA: &[u8] = include_bytes!("testdata/ssh_rsa.key");

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn public_keys_match_ssh_keygen() {
        for (d, ty, bits, fp, c) in [
            (ED, "Ed25519", "256 bits", "SHA256:B9HTjZnF/llQMGqT0iSzRdJnjwc4ONBNiHdzbf528Jw", "ada@laptop"),
            (RSA, "RSA", "2048 bits", "SHA256:krje/HEAzItX/GwGJ+eUe2F3p3wm+374I80puWUsgJ4", "ada rsa"),
            (EC, "ECDSA", "384 bits", "SHA256:nMJIgkmaM758CKj3usF3GhFAByrzwVsEDIlfQ/M+i10", "ecdsa"),
        ] {
            assert!(sniff(d));
            let s = parse(d).unwrap();
            let t = |k| text(&s, "SSH public key", k);
            assert_eq!((t("Type"), t("Size"), t("Fingerprint"), t("Comment")), (ty, bits, fp, c));
        }
    }

    #[test]
    fn certificate_fields() {
        assert_eq!(label(CERT), "SSH certificate");
        let s = parse(CERT).unwrap();
        let t = |k| text(&s, "SSH public key", k);
        assert_eq!((t("Certificate type"), t("Key ID"), t("Serial"), t("Fingerprint")), ("user", "ada-cert", "7", "SHA256:B9HTjZnF/llQMGqT0iSzRdJnjwc4ONBNiHdzbf528Jw"));
        assert_eq!((t("Valid from"), t("Valid until")), ("2026-12-06 13:11:00 UTC", "2027-12-05 13:12:07 UTC"));
        assert_eq!(t("Signed by CA"), "Ed25519 SHA256:IH2GPFmVE8xSy69xDNFqAv9POza2azLleLSHZc+s0M0");
        assert!(matches!(s[0].rows.iter().find(|(k, _)| k.starts_with("Principals")), Some((_, Value::List(l))) if l == &["ada", "root"]));
        assert!(matches!(s[0].rows.iter().find(|(k, _)| k.starts_with("Extensions")), Some((_, Value::List(l))) if l.contains(&"permit-pty".to_string())));
    }

    #[test]
    fn private_keys_expose_protection_and_public_half() {
        assert!(sniff(PRIV) && label(PRIV) == "OpenSSH private key");
        let p = parse(PRIV).unwrap();
        assert_eq!((text(&p, "OpenSSH private key", "Passphrase protected"), text(&p, "OpenSSH private key", "Comment")), ("no", "ada@laptop"));
        assert_eq!(text(&p, "Public key 1", "Fingerprint"), "SHA256:B9HTjZnF/llQMGqT0iSzRdJnjwc4ONBNiHdzbf528Jw");
        let w = parse(PRIV_PW).unwrap();
        let t = |k| text(&w, "OpenSSH private key", k);
        assert_eq!((t("Passphrase protected"), t("Cipher"), t("Key derivation"), t("KDF rounds")), ("yes", "aes256-ctr", "bcrypt", "32"));
        assert_eq!(text(&w, "Public key 1", "Fingerprint"), "SHA256:5Ex/TYS+sNjih0060SILjyw5iYgMOcKTvFz/QjkoChk");
        assert!(w[0].rows.iter().all(|(k, _)| k != "Comment"));
        let r = parse(PRIV_RSA).unwrap();
        assert_eq!(text(&r, "Public key 1", "Size"), "2048 bits");
    }

    #[test]
    fn authorized_keys_with_options() {
        let line = format!("# comment\nfrom=\"10.0.0.0/8\",no-pty {}\n{}", String::from_utf8_lossy(ED), String::from_utf8_lossy(EC));
        let s = parse(line.as_bytes()).unwrap();
        assert_eq!(text(&s, "Keys in file", "Count"), "2");
        assert_eq!(text(&s, "SSH key 1", "Options"), "from=\"10.0.0.0/8\",no-pty");
        assert_eq!(text(&s, "SSH key 2", "Type"), "ECDSA");
    }

    #[test]
    fn putty_keys_match_puttygen() {
        let rows = |d: &[u8]| parse(d).unwrap().remove(0).rows;
        let get = |r: &[(String, Value)], k: &str| match r.iter().find(|(n, _)| n == k).map(|(_, v)| v) { Some(Value::Text(t)) => t.clone(), _ => panic!("{k}") };
        for (d, ty, fp, enc) in [(&include_bytes!("testdata/ssh_ed.ppk")[..], "Ed25519", "SHA256:Zjw9nAhGaVOjsoPwNKb/6liiT+Ijnlp9e5wCIX+5pOI", "none"), (include_bytes!("testdata/ssh_rsa.ppk"), "RSA", "SHA256:SQdgkZPpRv/Ix5Wj8Haw0S3fOvRcDeWWDxQHio6e/w8", "none"),
            (include_bytes!("testdata/ssh_enc.ppk"), "Ed25519", "SHA256:6rvQNl7y5R52OTiZ5PaOeKG6R8LjsMZ8PZ3f4/VpeKE", "aes256-cbc"), (include_bytes!("testdata/ssh_ec2.ppk"), "ECDSA", "SHA256:S0gfZua5ETHC+thPXNBKBDoHs9oxsPzbkcHv2rxzYqQ", "none")] {
            assert_eq!(label(d), "PuTTY private key (PPK)");
            let r = rows(d);
            assert_eq!((get(&r, "Type").as_str(), get(&r, "Fingerprint").as_str(), get(&r, "Encryption").as_str()), (ty, fp, enc));
        }
        let enc = rows(include_bytes!("testdata/ssh_enc.ppk"));
        assert_eq!((get(&enc, "Key derivation").as_str(), get(&enc, "Argon2 memory (KiB)").as_str(), get(&enc, "Passphrase protected").as_str()), ("Argon2id", "8192", "yes"));
        assert_eq!(get(&rows(include_bytes!("testdata/ssh_ec2.ppk")), "Format version"), "2");
    }

    #[test]
    fn putty_private_half_is_never_shown() {
        let d = include_bytes!("testdata/ssh_ed.ppk");
        let text = String::from_utf8_lossy(d).to_string();
        let private = text.lines().skip_while(|l| !l.starts_with("Private-Lines")).nth(1).unwrap().to_string();
        let dump = format!("{:?}", parse(d).unwrap());
        assert!(!dump.contains(&private));
        for n in (0..d.len()).step_by(17) { let _ = parse(&d[..n]); }
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(!sniff(b"ssh-rsa is a protocol name"));
        for f in [ED, CERT, PRIV, PRIV_PW] {
            for cut in [0, 10, 40, 80, 150, f.len() / 2, f.len() - 2] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (30..bad.len()).step_by(9) { bad[i] = b'A'; }
            let _ = parse(&bad);
        }
        let blob = engine().decode(String::from_utf8_lossy(CERT).split_whitespace().nth(1).unwrap()).unwrap();
        for cut in 0..blob.len() { let _ = describe(&blob[..cut]); }
    }
}
