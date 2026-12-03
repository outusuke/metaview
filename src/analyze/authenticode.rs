//! Authenticode check for PE files: image hash and CMS signature; the certificate chain, timestamps and revocation are not checked.
use super::jarsig::{check_block, kids, tlv, ctx, Res, H};
use crate::model::{le16, le32};
use x509_parser::der_parser::{asn1_rs::{Any, Class, Oid}, oid};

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

type Parts<'a> = Vec<(Any<'a>, &'a [u8])>;

fn parts(blk: &[u8]) -> Option<Parts<'_>> {
    let (top, _, _) = tlv(blk)?;
    let k = kids(top.data)?;
    let (sd, _, _) = tlv(k.get(1).filter(|(a, _)| ctx(a, 0))?.0.data)?;
    kids(sd.data)
}

fn asn1_time(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) if s.len() >= 14 && s[..14].bytes().all(|c| c.is_ascii_digit()) => format!("{}-{}-{} {}:{}:{} UTC", &s[0..4], &s[4..6], &s[6..8], &s[8..10], &s[10..12], &s[12..14]),
        _ => "unknown time".into(),
    }
}

fn unsigned_values<'a>(si: &Parts<'a>, attr: Oid) -> Parts<'a> {
    let Some((u, _)) = si.iter().find(|(a, _)| ctx(a, 1)) else { return Vec::new() };
    let mut out = Vec::new();
    for (a, _) in kids(u.data).unwrap_or_default() {
        let Some(k) = kids(a.data) else { continue };
        if k.first().map(|(o, _)| o.data) == Some(attr.as_bytes()) {
            out.extend(k.get(1).and_then(|(set, _)| kids(set.data)).unwrap_or_default());
        }
    }
    out
}

fn check_timestamp(sig: &[u8], token: &[u8]) -> Result<String, String> {
    let bad = || "malformed timestamp token".to_string();
    let p = parts(token).ok_or_else(bad)?;
    let e = kids(p.get(2).ok_or_else(bad)?.0.data).ok_or_else(bad)?;
    if e.first().map(|(o, _)| o.data) != Some(oid!(1.2.840.113549.1.9.16.1.4).as_bytes()) { return Err("timestamp content is not TSTInfo".into()); }
    let (os, _, _) = tlv(e.get(1).ok_or_else(bad)?.0.data).ok_or_else(bad)?;
    let (res, _) = check_block(token, os.data)?;
    let mut skip = None;
    for r in res {
        match r {
            Res::Invalid(m) => return Err(m),
            Res::Skip(m) => skip = Some(m),
            Res::Ok(_) => {}
        }
    }
    let (t, _, _) = tlv(os.data).ok_or_else(bad)?;
    let tk = kids(t.data).ok_or_else(bad)?;
    let imprint = kids(tk.get(2).ok_or_else(bad)?.0.data).ok_or_else(bad)?;
    let alg = kids(imprint.first().ok_or_else(bad)?.0.data).and_then(|v| v.into_iter().next()).and_then(|(o, _)| H::from_oid(&o));
    let (Some(alg), Some((digest, _))) = (alg, imprint.get(1)) else { return Err("unsupported timestamp imprint algorithm".into()) };
    if alg.sum(sig) != digest.data { return Err("the timestamp does not cover this signature".into()); }
    let when = asn1_time(tk.get(4).ok_or_else(bad)?.0.data);
    Ok(match skip {
        Some(m) => format!("{when} (RFC 3161), imprint matches; token signature not verified: {m}"),
        None => format!("{when} (RFC 3161), token signature and imprint valid; timestamp authority not checked"),
    })
}

struct Checked {
    text: String,
    timestamp: Option<String>,
    nested: Vec<String>,
}

fn check_one(d: &[u8], l: &Layout, sig: &[u8], nested_ok: bool) -> Result<Checked, String> {
    let bad = || "malformed Authenticode signature".to_string();
    let p = parts(sig).ok_or_else(bad)?;
    let e = kids(p.get(2).ok_or_else(bad)?.0.data).ok_or_else(bad)?;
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
    let text = match skip {
        Some(m) => format!("not verified: {m} (image {} digest matches)", alg.label()),
        None => format!("valid ({} signer{}, {}, image {})", names.len(), if names.len() == 1 { "" } else { "s" }, names.join(", "), alg.label()),
    };

    let si = p.last().and_then(|(set, _)| kids(set.data)).and_then(|v| v.into_iter().next()).and_then(|(si, _)| kids(si.data)).ok_or_else(bad)?;
    let value = si.iter().rev().find(|(a, _)| a.class() == Class::Universal && a.tag().0 == 4).map_or(&[][..], |(a, _)| a.data);
    let timestamp = match unsigned_values(&si, oid!(1.3.6.1.4.1.311.3.3.1)).first() {
        Some((_, raw)) => Some(check_timestamp(value, raw).unwrap_or_else(|e| format!("INVALID: {e}"))),
        None if !unsigned_values(&si, oid!(1.2.840.113549.1.9.6)).is_empty() => Some("legacy Authenticode counter-signature present; not verified".into()),
        None => None,
    };
    let mut nested = Vec::new();
    if nested_ok {
        for (_, raw) in unsigned_values(&si, oid!(1.3.6.1.4.1.311.2.4.1)) {
            nested.push(match check_one(d, l, raw, false) {
                Ok(c) => c.text,
                Err(e) => format!("INVALID: {e}"),
            });
        }
    }
    Ok(Checked { text, timestamp, nested })
}

pub fn verify(d: &[u8]) -> Option<Vec<(&'static str, String)>> {
    let l = layout(d)?;
    if l.cert.1 == 0 { return None; }
    let row = |t: String| Some(vec![("Authenticode verification", t)]);
    let Some(blob) = l.cert.0.checked_add(l.cert.1).and_then(|e| d.get(l.cert.0..e)) else { return row("INVALID: certificate table lies outside the file".into()) };
    let (mut pos, mut ok) = (0, Vec::new());
    while pos + 8 <= blob.len() {
        let len = le32(blob, pos)? as usize;
        if len < 8 || pos + len > blob.len() { return row("INVALID: malformed certificate table".into()); }
        if le16(blob, pos + 6)? == 2 {
            match check_one(d, &l, &blob[pos + 8..pos + len], true) {
                Ok(c) if c.text.starts_with("valid") => ok.push(c),
                Ok(c) => return row(c.text),
                Err(e) => return row(format!("INVALID: {e}")),
            }
        }
        pos = (pos + len + 7) & !7;
    }
    if ok.is_empty() { return row("not verified: no PKCS#7 signature in the certificate table".into()); }
    let n = ok.len();
    let first = ok.remove(0);
    let mut rows = vec![("Authenticode verification", if n == 1 { first.text } else { format!("valid ({n} signatures)") })];
    if let Some(t) = first.timestamp { rows.push(("Authenticode timestamp", t)); }
    if !first.nested.is_empty() { rows.push(("Authenticode nested signatures", first.nested.join("; "))); }
    Some(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    const R256: &[u8] = include_bytes!("testdata/pe64-rsa-sha256.exe");
    const R1: &[u8] = include_bytes!("testdata/pe32-rsa-sha1.exe");
    const EC384: &[u8] = include_bytes!("testdata/pe64-overlay-ec384-sha384.exe");
    const R512: &[u8] = include_bytes!("testdata/pe64-rsa-sha512.exe");
    const TS: &[u8] = include_bytes!("testdata/pe64-rsa-sha256-rfc3161.exe");
    const DUAL: &[u8] = include_bytes!("testdata/pe64-dual-sha1-sha256.exe");

    fn main(d: &[u8]) -> Option<String> {
        verify(d).map(|r| r[0].1.clone())
    }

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
        assert_eq!(main(R256).unwrap(), "valid (1 signer, RSA SHA-256, image SHA-256)");
        assert_eq!(main(R1).unwrap(), "valid (1 signer, RSA SHA-1, image SHA-1)");
        assert_eq!(main(EC384).unwrap(), "valid (1 signer, ECDSA P-384 SHA-384, image SHA-384)");
        assert_eq!(main(R512).unwrap(), "valid (1 signer, RSA SHA-512, image SHA-512)");
    }

    #[test]
    fn checksum_is_not_hashed_but_everything_else_is() {
        let ck = layout(R256).unwrap().checksum;
        assert!(main(&patched(R256, |v| v[ck] ^= 0xff)).unwrap().starts_with("valid"));
        for at in [ck - 60, 0x205, 0x405] {
            let t = main(&patched(R256, |v| v[at] ^= 1)).unwrap();
            assert!(t.starts_with("INVALID: the SHA-256 image digest does not match"), "{at}: {t}");
        }
    }

    #[test]
    fn overlay_is_hashed() {
        let i = EC384.windows(13).position(|w| w == b"overlay-bytes").unwrap();
        assert!(main(&patched(EC384, |v| v[i] ^= 1)).unwrap().starts_with("INVALID: the SHA-384 image digest"));
    }

    #[test]
    fn changed_signature_is_invalid() {
        for d in [R256, R1, EC384] {
            let (_, off, size) = cert_table(d);
            let t = main(&patched(d, |v| v[off + size - 40] ^= 1)).unwrap();
            assert_eq!(t, "INVALID: signature does not verify");
        }
    }

    #[test]
    fn unsigned_and_bad_tables() {
        let (entry, _, _) = cert_table(R256);
        assert!(main(&patched(R256, |v| v[entry..entry + 8].fill(0))).is_none());
        let t = main(&patched(R256, |v| v[entry + 4..entry + 8].copy_from_slice(&u32::MAX.to_le_bytes()))).unwrap();
        assert_eq!(t, "INVALID: certificate table lies outside the file");
        assert!(main(b"MZ").is_none() && main(&R256[..0x60]).is_none());
    }

    #[test]
    fn corrupt_signature_never_panics() {
        let (_, off, size) = cert_table(R256);
        for i in (0..size).step_by(5) {
            let _ = main(&patched(R256, |v| v[off + i] ^= 0x55));
        }
        let _ = main(&R256[..off + size / 2]);
    }

    #[test]
    fn shown_in_pe_hardening_section() {
        let secs = crate::analyze::pe::parse(R256).unwrap();
        let row = secs.iter().flat_map(|s| s.rows.iter()).find(|(k, _)| k == "Authenticode verification").expect("row");
        assert!(matches!(&row.1, crate::model::Value::Text(t) if t.starts_with("valid (")));
    }

    fn row(d: &[u8], k: &str) -> Option<String> {
        verify(d)?.into_iter().find(|(n, _)| *n == k).map(|(_, v)| v)
    }

    #[test]
    fn rfc3161_timestamp_matches_osslsigncode() {
        assert_eq!(
            row(TS, "Authenticode timestamp").unwrap(),
            "2026-12-03 11:56:31 UTC (RFC 3161), token signature and imprint valid; timestamp authority not checked"
        );
        assert!(row(R256, "Authenticode timestamp").is_none());
    }

    #[test]
    fn changed_timestamp_token_is_invalid_but_signature_stays_valid() {
        let i = TS.windows(14).position(|w| w == b"20261203115631").unwrap();
        let d = patched(TS, |v| v[i + 13] ^= 1);
        assert!(main(&d).unwrap().starts_with("valid ("));
        assert!(row(&d, "Authenticode timestamp").unwrap().starts_with("INVALID: signed message digest does not match"));
    }

    #[test]
    fn timestamp_must_cover_this_signature() {
        let l = layout(TS).unwrap();
        let blob = &TS[l.cert.0 + 8..l.cert.0 + l.cert.1];
        let p = parts(blob).unwrap();
        let si = kids(kids(p.last().unwrap().0.data).unwrap()[0].0.data).unwrap();
        let sig = si.iter().rev().find(|(a, _)| a.class() == Class::Universal && a.tag().0 == 4).unwrap().0.data;
        let token = unsigned_values(&si, oid!(1.3.6.1.4.1.311.3.3.1))[0].1;
        assert!(check_timestamp(sig, token).is_ok());
        assert_eq!(check_timestamp(b"another signature", token).unwrap_err(), "the timestamp does not cover this signature");
    }

    #[test]
    fn nested_signature_is_verified() {
        assert_eq!(main(DUAL).unwrap(), "valid (1 signer, RSA SHA-1, image SHA-1)");
        assert_eq!(row(DUAL, "Authenticode nested signatures").unwrap(), "valid (1 signer, RSA SHA-256, image SHA-256)");
        let l = layout(DUAL).unwrap();
        let d = patched(DUAL, |v| v[l.cert.0 + l.cert.1 - 40] ^= 1);
        assert!(main(&d).unwrap().starts_with("valid ("));
        assert!(row(&d, "Authenticode nested signatures").unwrap().starts_with("INVALID: "));
    }

    #[test]
    fn corrupt_timestamped_and_nested_never_panic() {
        for d in [TS, DUAL] {
            let l = layout(d).unwrap();
            for i in (0..l.cert.1).step_by(11) {
                let _ = verify(&patched(d, |v| v[l.cert.0 + i] ^= 0x55));
            }
        }
    }
}
