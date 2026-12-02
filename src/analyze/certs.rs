//! Find X.509 certificates embedded in PKCS#7 blobs (APK v1 signatures, PE Authenticode).
use crate::model::*;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub sha256: String,
    pub serial: String,
}

/// Heuristic DER scan: try parsing a certificate at every `30 82` sequence header.
pub fn scan(blob: &[u8]) -> Vec<CertInfo> {
    let mut out: Vec<CertInfo> = Vec::new();
    let mut i = 0;
    while i + 4 < blob.len() {
        if blob[i] == 0x30 && blob[i + 1] == 0x82 {
            let len = ((blob[i + 2] as usize) << 8) | blob[i + 3] as usize;
            let end = i + 4 + len;
            if len > 200 && end <= blob.len() {
                if let Ok((_, cert)) = X509Certificate::from_der(&blob[i..end]) {
                    let sha = hex(&Sha256::digest(&blob[i..end]));
                    if !out.iter().any(|c| c.sha256 == sha) {
                        out.push(CertInfo {
                            subject: cert.subject().to_string(),
                            issuer: cert.issuer().to_string(),
                            not_before: cert.validity().not_before.to_string(),
                            not_after: cert.validity().not_after.to_string(),
                            sha256: sha,
                            serial: cert.raw_serial_as_string(),
                        });
                    }
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

pub fn to_section(title: &str, certs: &[CertInfo]) -> Section {
    let mut s = Section::new(title);
    for (n, c) in certs.iter().enumerate() {
        let p = format!("Cert {}", n + 1);
        s.kv(&format!("{p} subject"), &c.subject);
        s.kv(&format!("{p} issuer"), &c.issuer);
        s.kv(&format!("{p} serial"), &c.serial);
        s.kv(&format!("{p} valid"), format!("{} → {}", c.not_before, c.not_after));
        s.kv(&format!("{p} SHA-256"), &c.sha256);
    }
    s
}
