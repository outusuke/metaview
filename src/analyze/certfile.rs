//! Standalone X.509 certificates (PEM or DER) and PEM key files, via x509-parser.
use crate::model::*;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;
use x509_parser::pem::Pem;
use x509_parser::public_key::PublicKey;

pub fn sniff(d: &[u8]) -> bool {
    let t = d.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(0);
    d[t..].starts_with(b"-----BEGIN ") || (d.first() == Some(&0x30) && X509Certificate::from_der(d).is_ok_and(|(rest, _)| rest.is_empty()))
}

fn alg(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA", "1.2.840.113549.1.1.5" => "SHA-1 with RSA", "1.2.840.113549.1.1.11" => "SHA-256 with RSA", "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA", "1.2.840.113549.1.1.10" => "RSASSA-PSS", "1.2.840.10045.2.1" => "EC", "1.2.840.10045.4.3.2" => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384", "1.2.840.10045.4.3.4" => "ECDSA with SHA-512", "1.3.101.112" => "Ed25519", "1.2.840.113549.1.1.4" => "MD5 with RSA",
        o => return o.to_string(),
    }.to_string()
}

pub(crate) fn describe(der: &[u8], title: String) -> Option<Section> {
    let (_, c) = X509Certificate::from_der(der).ok()?;
    let mut s = Section::new(&title);
    s.kv("Subject", c.subject());
    s.kv("Issuer", c.issuer());
    s.kv("Self-signed", yn(c.subject().as_raw() == c.issuer().as_raw()));
    s.kv("Serial", c.raw_serial_as_string());
    s.kv("Valid", format!("{} → {}", c.validity().not_before, c.validity().not_after));
    s.kv("Expired", yn(!c.validity().is_valid()));
    s.kv("Signature algorithm", alg(&c.signature_algorithm.algorithm.to_id_string()));
    let spki = c.public_key();
    let bits = match spki.parsed() { Ok(PublicKey::RSA(r)) => format!(", {} bits", r.key_size()), Ok(PublicKey::EC(e)) => format!(", {} bits", e.key_size()), _ => String::new() };
    s.kv("Public key", format!("{}{bits}", alg(&spki.algorithm.algorithm.to_id_string())));
    if let Ok(Some(bc)) = c.basic_constraints() { s.kv("CA", yn(bc.value.ca)); }
    if let Ok(Some(san)) = c.subject_alternative_name() {
        s.list("Alternative names", san.value.general_names.iter().map(|n| n.to_string()).collect());
    }
    s.kv("SHA-256", hex(&Sha256::digest(der)));
    s.kv("SHA-1", hex(&Sha1::digest(der)));
    Some(s)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !d.starts_with(&[0x30]) {
        let mut f = Section::new("PEM file");
        let mut certs = Vec::new();
        let mut labels: Vec<String> = Vec::new();
        for p in Pem::iter_from_buffer(d).take(50).flatten() {
            labels.push(p.label.clone());
            if p.label == "CERTIFICATE" || p.label == "TRUSTED CERTIFICATE" { certs.push(p.contents) }
        }
        f.list("Blocks", labels.clone());
        f.kv("Contains private key", yn(labels.iter().any(|l| l.contains("PRIVATE KEY"))));
        let mut out = vec![f];
        out.extend(certs.iter().take(10).enumerate().filter_map(|(i, c)| describe(c, format!("Certificate {}", i + 1))));
        return Ok(out);
    }
    describe(d, "Certificate".into()).map(|s| vec![s]).ok_or_else(|| "unreadable certificate".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(s: &'a Section, key: &str) -> &'a str {
        match s.rows.iter().find(|(k, _)| k == key) { Some((_, Value::Text(t))) => t, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn pem_certificate_and_key_bundle() {
        let d = include_bytes!("testdata/cert_bundle.pem");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert_eq!(text(&s[0], "Contains private key"), "yes");
        assert!(text(&s[1], "Subject").contains("metaview.test"));
        assert_eq!(text(&s[1], "Self-signed"), "yes");
        assert_eq!(text(&s[1], "Public key"), "EC, 256 bits");
        assert_eq!(text(&s[1], "Signature algorithm"), "ECDSA with SHA-256");
    }

    #[test]
    fn der_certificate() {
        let d = include_bytes!("testdata/cert_test.der");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert_eq!(text(&s[0], "CA"), "yes");
        assert!(matches!(s[0].rows.iter().find(|(k, _)| k.starts_with("Alternative names")), Some((_, Value::List(l))) if l.iter().any(|n| n.contains("metaview.test"))));
    }

    #[test]
    fn rsa_key_size_and_garbage() {
        let s = parse(include_bytes!("testdata/cert_rsa.pem")).unwrap();
        assert_eq!(text(&s[1], "Public key"), "RSA, 2048 bits");
        assert!(!sniff(&[0x30, 0x82, 0x01]));
        let _ = parse(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    }
}
