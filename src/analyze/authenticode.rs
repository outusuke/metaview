//! Authenticode check for PE files: image hash and CMS signature; the certificate chain, timestamps and revocation are not checked.
use super::jarsig::{check_block, kids, tlv, ctx, Res, H};
use crate::model::{le16, le32};
use x509_parser::der_parser::oid;

struct Layout {
    checksum: usize,
    entry: usize,
    headers: usize,
    sections: Vec<(usize, usize)>,
    cert: (usize, usize),
}

fn layout(d: &[u8]) -> Option<Layout> {
    let pe = le32(d, 0x3c)? as usize;
    if d.get(pe..pe.checked_add(4)?)? != b"PE\0\0" { return None; }
    let (coff, nsec) = (pe + 4, le16(d, pe + 6)? as usize);
    let (opt, osize) = (coff + 20, le16(d, coff + 16)? as usize);
    let dd = opt + match le16(d, opt)? { 0x10b => 0x60, 0x20b => 0x70, _ => return None };
    if le32(d, dd - 4)? < 5 { return None; }
    let sec_at = opt + osize;
    let mut sections = Vec::new();
    for i in 0..nsec.min(96) {
        let s = sec_at + i * 40;
        let (size, ptr) = (le32(d, s + 16)? as usize, le32(d, s + 20)? as usize);
        if size > 0 { sections.push((ptr, size)); }
    }
    sections.sort();
    Some(Layout { checksum: opt + 64, entry: dd + 32, headers: le32(d, opt + 60)? as usize, sections, cert: (le32(d, dd + 32)? as usize, le32(d, dd + 36)? as usize) })
}

fn image_hash(d: &[u8], l: &Layout, h: H) -> Option<Vec<u8>> {
    let mut x = h.new();
    x.update(d.get(..l.checksum)?);
    x.update(d.get(l.checksum + 4..l.entry)?);
    x.update(d.get(l.entry + 8..l.headers)?);
    let mut sum = l.headers;
    for &(ptr, size) in &l.sections {
        x.update(d.get(ptr..ptr.checked_add(size)?)?);
        sum += size;
    }
    if d.len() > sum {
        let end = if l.cert.1 > 0 && l.cert.0 >= sum && l.cert.0 <= d.len() { l.cert.0 } else { d.len() };
        x.update(&d[sum..end]);
    }
    Some(x.finalize().to_vec())
}

fn check_one(d: &[u8], l: &Layout, sig: &[u8]) -> Result<String, String> {
    let bad = || "malformed Authenticode signature".to_string();
    let (top, _, _) = tlv(sig).ok_or_else(bad)?;
    let k = kids(top.data).ok_or_else(bad)?;
    let (sd, _, _) = tlv(k.get(1).filter(|(a, _)| ctx(a, 0)).ok_or_else(bad)?.0.data).ok_or_else(bad)?;
    let encap = kids(sd.data).ok_or_else(bad)?.into_iter().nth(2).ok_or_else(bad)?;
    let e = kids(encap.0.data).ok_or_else(bad)?;
    if e.first().map(|(o, _)| o.data) != Some(oid!(1.3.6.1.4.1.311.2.1.4).as_bytes()) { return Err("signed content is not SpcIndirectData".into()); }
    let (spc, _, _) = tlv(e.get(1).ok_or_else(bad)?.0.data).ok_or_else(bad)?;
    let info = kids(kids(spc.data).ok_or_else(bad)?.get(1).ok_or_else(bad)?.0.data).ok_or_else(bad)?;
    let alg = kids(info.first().ok_or_else(bad)?.0.data).and_then(|v| v.into_iter().next()).and_then(|(o, _)| H::from_oid(&o));
    let want = info.get(1).ok_or_else(bad)?.0.data;

    let (res, _) = check_block(sig, spc.data)?;
    let mut names = Vec::new();
    let mut skip = None;
    for r in res {
        match r {
            Res::Invalid(m) => return Err(m),
            Res::Skip(m) => skip = Some(m),
            Res::Ok(n) => names.push(n),
        }
    }
    let Some(alg) = alg else { return Err("unsupported image digest algorithm".into()) };
    let got = image_hash(d, l, alg).ok_or("image is truncated or its sections are out of range")?;
    if got != want {
        return Err(format!("the {} image digest does not match the signed one (file changed after signing?)", alg.label()));
    }
    match skip {
        Some(m) => Ok(format!("not verified: {m} (image {} digest matches)", alg.label())),
        None => Ok(format!("valid ({} signer{}, {}, image {})", names.len(), if names.len() == 1 { "" } else { "s" }, names.join(", "), alg.label())),
    }
}

pub fn verify(d: &[u8]) -> Option<String> {
    let l = layout(d)?;
    if l.cert.1 == 0 { return None; }
    let Some(blob) = l.cert.0.checked_add(l.cert.1).and_then(|e| d.get(l.cert.0..e)) else { return Some("INVALID: certificate table lies outside the file".into()) };
    let (mut pos, mut ok) = (0, Vec::new());
    while pos + 8 <= blob.len() {
        let len = le32(blob, pos)? as usize;
        if len < 8 || pos + len > blob.len() { return Some("INVALID: malformed certificate table".into()); }
        if le16(blob, pos + 6)? == 2 {
            match check_one(d, &l, &blob[pos + 8..pos + len]) {
                Ok(t) if t.starts_with("valid") => ok.push(t),
                Ok(t) => return Some(t),
                Err(e) => return Some(format!("INVALID: {e}")),
            }
        }
        pos = (pos + len + 7) & !7;
    }
    Some(match ok.len() {
        0 => "not verified: no PKCS#7 signature in the certificate table".to_string(),
        1 => ok.remove(0),
        n => format!("valid ({n} signatures)"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const R256: &[u8] = include_bytes!("testdata/pe64-rsa-sha256.exe");
    const R1: &[u8] = include_bytes!("testdata/pe32-rsa-sha1.exe");
    const EC384: &[u8] = include_bytes!("testdata/pe64-overlay-ec384-sha384.exe");
    const R512: &[u8] = include_bytes!("testdata/pe64-rsa-sha512.exe");

    fn patched(d: &[u8], f: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let mut v = d.to_vec();
        f(&mut v);
        v
    }

    fn cert_table(d: &[u8]) -> (usize, usize, usize) {
        let l = layout(d).unwrap();
        (l.entry, l.cert.0, l.cert.1)
    }

    #[test]
    fn valid_signatures_match_osslsigncode() {
        assert_eq!(verify(R256).unwrap(), "valid (1 signer, RSA SHA-256, image SHA-256)");
        assert_eq!(verify(R1).unwrap(), "valid (1 signer, RSA SHA-1, image SHA-1)");
        assert_eq!(verify(EC384).unwrap(), "valid (1 signer, ECDSA P-384 SHA-384, image SHA-384)");
        assert_eq!(verify(R512).unwrap(), "valid (1 signer, RSA SHA-512, image SHA-512)");
    }

    #[test]
    fn checksum_is_not_hashed_but_everything_else_is() {
        let ck = layout(R256).unwrap().checksum;
        assert!(verify(&patched(R256, |v| v[ck] ^= 0xff)).unwrap().starts_with("valid"));
        for at in [ck - 60, 0x205, 0x405] {
            let t = verify(&patched(R256, |v| v[at] ^= 1)).unwrap();
            assert!(t.starts_with("INVALID: the SHA-256 image digest does not match"), "{at}: {t}");
        }
    }

    #[test]
    fn overlay_is_hashed() {
        let i = EC384.windows(13).position(|w| w == b"overlay-bytes").unwrap();
        assert!(verify(&patched(EC384, |v| v[i] ^= 1)).unwrap().starts_with("INVALID: the SHA-384 image digest"));
    }

    #[test]
    fn changed_signature_is_invalid() {
        for d in [R256, R1, EC384] {
            let (_, off, size) = cert_table(d);
            let t = verify(&patched(d, |v| v[off + size - 40] ^= 1)).unwrap();
            assert_eq!(t, "INVALID: signature does not verify");
        }
    }

    #[test]
    fn unsigned_and_bad_tables() {
        let (entry, _, _) = cert_table(R256);
        assert!(verify(&patched(R256, |v| v[entry..entry + 8].fill(0))).is_none());
        let t = verify(&patched(R256, |v| v[entry + 4..entry + 8].copy_from_slice(&u32::MAX.to_le_bytes()))).unwrap();
        assert_eq!(t, "INVALID: certificate table lies outside the file");
        assert!(verify(b"MZ").is_none() && verify(&R256[..0x60]).is_none());
    }

    #[test]
    fn corrupt_signature_never_panics() {
        let (_, off, size) = cert_table(R256);
        for i in (0..size).step_by(5) {
            let _ = verify(&patched(R256, |v| v[off + i] ^= 0x55));
        }
        let _ = verify(&R256[..off + size / 2]);
    }

    #[test]
    fn shown_in_pe_hardening_section() {
        let secs = crate::analyze::pe::parse(R256).unwrap();
        let row = secs.iter().flat_map(|s| s.rows.iter()).find(|(k, _)| k == "Authenticode verification").expect("row");
        assert!(matches!(&row.1, crate::model::Value::Text(t) if t.starts_with("valid (")));
    }
}
