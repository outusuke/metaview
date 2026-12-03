//! v1 (JAR) signature check; certificate trust is not checked.
use super::apksig::{self, Curve};
use ring::signature as rs;
use sha1::Sha1;
use sha2::{digest::DynDigest, Digest, Sha256, Sha384, Sha512};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};
use std::ops::Range;
use x509_parser::der_parser::{asn1_rs::{Any, Class, FromBer, Oid}, oid};
use x509_parser::prelude::*;

const HASH_CAP: u64 = 4 << 30;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum H {
    S1,
    S256,
    S384,
    S512,
}

impl H {
    fn from_name(n: &str) -> Option<H> {
        Some(match n {
            "sha1" | "sha-1" => H::S1,
            "sha256" | "sha-256" => H::S256,
            "sha384" | "sha-384" => H::S384,
            "sha512" | "sha-512" => H::S512,
            _ => return None,
        })
    }
    pub(super) fn from_oid(a: &Any) -> Option<H> {
        let is = |o: Oid| a.data == o.as_bytes();
        if is(oid!(1.3.14.3.2.26)) { Some(H::S1) }
        else if is(oid!(2.16.840.1.101.3.4.2.1)) { Some(H::S256) }
        else if is(oid!(2.16.840.1.101.3.4.2.2)) { Some(H::S384) }
        else if is(oid!(2.16.840.1.101.3.4.2.3)) { Some(H::S512) }
        else { None }
    }
    pub(super) fn label(self) -> &'static str {
        match self { H::S1 => "SHA-1", H::S256 => "SHA-256", H::S384 => "SHA-384", H::S512 => "SHA-512" }
    }
    pub(super) fn new(self) -> Box<dyn DynDigest> {
        match self {
            H::S1 => Box::new(Sha1::new()),
            H::S256 => Box::new(Sha256::new()),
            H::S384 => Box::new(Sha384::new()),
            H::S512 => Box::new(Sha512::new()),
        }
    }
    pub(super) fn sum(self, d: &[u8]) -> Vec<u8> {
        let mut h = self.new();
        h.update(d);
        h.finalize().to_vec()
    }
}

fn b64(d: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

struct Sect {
    attrs: Vec<(String, String)>,
    range: Range<usize>,
}

impl Sect {
    fn get(&self, k: &str) -> Option<&str> {
        self.attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
}

/// Keeps raw byte ranges: the .SF digests cover each manifest section verbatim.
fn sections(d: &[u8]) -> Vec<Sect> {
    let eol = |p: usize| -> (usize, usize) {
        let e = d[p..].iter().position(|&b| b == b'\n' || b == b'\r').map_or(d.len(), |i| p + i);
        let next = match d.get(e) {
            Some(b'\r') if d.get(e + 1) == Some(&b'\n') => e + 2,
            Some(_) => e + 1,
            None => e,
        };
        (e, next)
    };
    let (mut out, mut cur, mut start, mut pos) = (Vec::new(), Vec::new(), 0, 0);
    while pos < d.len() {
        let (e, mut next) = eol(pos);
        if e == pos {
            if !cur.is_empty() || out.is_empty() {
                out.push(Sect { attrs: std::mem::take(&mut cur), range: start..next });
            }
            start = next;
            pos = next;
            continue;
        }
        let mut line = d[pos..e].to_vec();
        while d.get(next) == Some(&b' ') {
            let (e2, n2) = eol(next);
            line.extend_from_slice(&d[next + 1..e2]);
            next = n2;
        }
        let s = String::from_utf8_lossy(&line);
        if let Some((k, v)) = s.split_once(": ") {
            cur.push((k.to_ascii_lowercase(), v.to_string()));
        }
        pos = next;
    }
    if !cur.is_empty() {
        out.push(Sect { attrs: cur, range: start..d.len() });
    }
    out
}

fn digest_attrs<'a>(s: &'a Sect, suffix: &'a str) -> impl Iterator<Item = (H, &'a str)> {
    s.attrs.iter().filter_map(move |(k, v)| Some((H::from_name(k.strip_suffix(suffix)?)?, v.trim())))
}

pub(super) fn tlv(d: &[u8]) -> Option<(Any<'_>, &[u8], &[u8])> {
    let (rest, a) = Any::from_ber(d).ok()?;
    Some((a, &d[..d.len() - rest.len()], rest))
}

pub(super) fn kids(mut d: &[u8]) -> Option<Vec<(Any<'_>, &[u8])>> {
    let mut v = Vec::new();
    while !d.is_empty() {
        let (a, raw, rest) = tlv(d)?;
        v.push((a, raw));
        d = rest;
    }
    Some(v)
}

pub(super) fn ctx(a: &Any, tag: u32) -> bool {
    a.class() == Class::ContextSpecific && a.tag().0 == tag
}

fn trim0(mut b: &[u8]) -> &[u8] {
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

pub(super) enum Res {
    Ok(String),
    Invalid(String),
    Skip(String),
}

fn find_cert<'a>(certs: &[&'a [u8]], sid: &Any) -> Option<(&'a [u8], X509Certificate<'a>)> {
    let parsed = certs.iter().filter_map(|&c| X509Certificate::from_der(c).ok().map(|(_, x)| (c, x)));
    if ctx(sid, 0) {
        return parsed.into_iter().find(|(_, x)| {
            x.extensions().iter().any(|e| matches!(e.parsed_extension(), ParsedExtension::SubjectKeyIdentifier(k) if k.0 == sid.data))
        });
    }
    let k = kids(sid.data)?;
    let (issuer, serial) = (k.first()?.1, k.get(1)?.0.data);
    parsed.into_iter().find(|(_, x)| x.tbs_certificate.issuer.as_raw() == issuer && trim0(x.raw_serial()) == trim0(serial))
}

fn rsa_bits(key: &[u8]) -> Option<usize> {
    let (seq, _, _) = tlv(key)?;
    let n = kids(seq.data)?.into_iter().next()?.0.data;
    let n = trim0(n);
    if n.is_empty() { return None; }
    Some((n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize))
}

fn check_signer(sf: &[u8], certs: &[&[u8]], si: &Any) -> Res {
    let bad = |m: &str| Res::Invalid(m.to_string());
    let Some(k) = kids(si.data) else { return bad("malformed signer info") };
    let mut it = k.iter().skip(1);
    let (Some((sid, _)), Some((dalg, _))) = (it.next(), it.next()) else { return bad("malformed signer info") };
    let mut next = it.next();
    let attrs = next.filter(|(a, _)| ctx(a, 0));
    if attrs.is_some() {
        next = it.next();
    }
    let (Some((salg, _)), Some((sig, _))) = (next, it.next()) else { return bad("malformed signer info") };
    let first_oid = |a: &Any| kids(a.data).and_then(|v| v.into_iter().next()).map(|(o, _)| o.data.to_vec());
    let (Some(dh), Some(so)) = (kids(dalg.data).and_then(|v| v.into_iter().next()).and_then(|(o, _)| H::from_oid(&o)), first_oid(salg)) else {
        return Res::Skip("unsupported digest or signature algorithm".into());
    };
    let Some((_, cert)) = find_cert(certs, sid) else { return bad("signer certificate is not in the signature block") };

    let signed: Vec<u8>;
    let msg: &[u8] = match attrs {
        None => sf,
        Some((a, raw)) => {
            let md = kids(a.data).and_then(|v| {
                v.into_iter().find_map(|(at, _)| {
                    let c = kids(at.data)?;
                    if c.first()?.0.data != oid!(1.2.840.113549.1.9.4).as_bytes() { return None; }
                    let set = kids(c.get(1)?.0.data)?;
                    Some(set.first()?.0.data.to_vec())
                })
            });
            if md.as_deref() != Some(&dh.sum(sf)[..]) {
                return bad("signed message digest does not match the signed content");
            }
            signed = [&[0x31u8][..], &raw[1..]].concat();
            &signed
        }
    };

    let spki = &cert.tbs_certificate.subject_pki;
    let key = &*spki.subject_public_key.data;
    let ka = spki.algorithm.algorithm.as_bytes();
    let so_is = |o: Oid| so == o.as_bytes();
    let hash_of = |rsa: bool| -> Option<H> {
        if so_is(oid!(1.2.840.113549.1.1.1)) || so_is(oid!(1.2.840.10045.2.1)) { return Some(dh); }
        let t = if rsa {
            [(oid!(1.2.840.113549.1.1.5), H::S1), (oid!(1.2.840.113549.1.1.11), H::S256), (oid!(1.2.840.113549.1.1.12), H::S384), (oid!(1.2.840.113549.1.1.13), H::S512)]
        } else {
            [(oid!(1.2.840.10045.4.1), H::S1), (oid!(1.2.840.10045.4.3.2), H::S256), (oid!(1.2.840.10045.4.3.3), H::S384), (oid!(1.2.840.10045.4.3.4), H::S512)]
        };
        t.into_iter().find(|(o, _)| so_is(o.clone())).map(|(_, h)| h)
    };
    let (name, ok) = if ka == oid!(1.2.840.113549.1.1.1).as_bytes() {
        let Some(h) = hash_of(true) else { return Res::Skip("unsupported RSA signature algorithm".into()) };
        let Some(bits) = rsa_bits(key) else { return bad("unparsable RSA public key") };
        let alg: &dyn rs::VerificationAlgorithm = match h {
            H::S1 => &rs::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            H::S256 => &rs::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            H::S512 => &rs::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            H::S384 if bits >= 2048 => &rs::RSA_PKCS1_2048_8192_SHA384,
            H::S384 => return Res::Skip("RSA keys below 2048 bits with SHA-384 are not supported".into()),
        };
        if !(1024..=8192).contains(&bits) {
            return Res::Skip(format!("{bits}-bit RSA key is outside the supported 1024-8192 range"));
        }
        (format!("RSA {}", h.label()), rs::UnparsedPublicKey::new(alg, key).verify(msg, &sig.data).is_ok())
    } else if ka == oid!(1.2.840.10045.2.1).as_bytes() {
        let Some(h) = hash_of(false) else { return Res::Skip("unsupported ECDSA signature algorithm".into()) };
        match apksig::curve(spki) {
            Curve::P256 if h == H::S256 || h == H::S384 => {
                let alg: &dyn rs::VerificationAlgorithm = if h == H::S256 { &rs::ECDSA_P256_SHA256_ASN1 } else { &rs::ECDSA_P256_SHA384_ASN1 };
                (format!("ECDSA P-256 {}", h.label()), rs::UnparsedPublicKey::new(alg, key).verify(msg, &sig.data).is_ok())
            }
            Curve::P384 if h != H::S1 => (format!("ECDSA P-384 {}", h.label()), apksig::p384_prehash_ok(key, &h.sum(msg), &sig.data)),
            _ => return Res::Skip(format!("ECDSA with {} on this curve is not supported", h.label())),
        }
    } else if ka == oid!(1.2.840.10040.4.1).as_bytes() {
        return Res::Skip("DSA signatures are not supported".into());
    } else {
        return Res::Skip("unsupported signer key type".into());
    };
    if ok { Res::Ok(name) } else { bad("signature does not verify") }
}

pub(super) fn check_block(blk: &[u8], sf: &[u8]) -> Result<(Vec<Res>, Vec<u8>), String> {
    let bad = || "malformed PKCS#7 signature block".to_string();
    let (top, _, _) = tlv(blk).ok_or_else(bad)?;
    let k = kids(top.data).ok_or_else(bad)?;
    if k.first().map(|(o, _)| o.data) != Some(oid!(1.2.840.113549.1.7.2).as_bytes()) || k.get(1).map_or(true, |(a, _)| !ctx(a, 0)) {
        return Err(bad());
    }
    let (sd, _, _) = tlv(k[1].0.data).ok_or_else(bad)?;
    let parts = kids(sd.data).ok_or_else(bad)?;
    let mut certs: Vec<&[u8]> = Vec::new();
    if let Some((c, _)) = parts.iter().find(|(a, _)| ctx(a, 0)) {
        certs = kids(c.data).ok_or_else(bad)?.into_iter().map(|(_, raw)| raw).collect();
    }
    let (signers, _) = parts.last().filter(|(a, _)| a.class() == Class::Universal && a.tag().0 == 17).ok_or_else(bad)?;
    let infos = kids(signers.data).ok_or_else(bad)?;
    if infos.is_empty() {
        return Err("signature block has no signers".into());
    }
    let first = infos.first().and_then(|(si, _)| kids(si.data)).and_then(|v| find_cert(&certs, &v.get(1)?.0)).map(|(raw, _)| raw.to_vec());
    let res = infos.iter().map(|(si, _)| check_signer(sf, &certs, si)).collect();
    Ok((res, first.unwrap_or_default()))
}

fn needs_digest(n: &str) -> bool {
    if n.ends_with('/') {
        return false;
    }
    let Some(f) = n.strip_prefix("META-INF/") else { return true };
    if f.contains('/') {
        return true;
    }
    let up = f.to_ascii_uppercase();
    !(up == "MANIFEST.MF" || up.starts_with("SIG-") || [".SF", ".RSA", ".DSA", ".EC"].iter().any(|e| up.ends_with(e)))
}

fn trusted(sf: &[u8], mf: &[u8], msec: &[Sect]) -> Result<Option<HashSet<String>>, String> {
    let ss = sections(sf);
    let main = ss.first().ok_or("empty .SF file")?;
    let (mut whole, mut mismatch) = (false, false);
    for (h, v) in digest_attrs(main, "-digest-manifest") {
        if b64(&h.sum(mf)) == v { whole = true } else { mismatch = true }
    }
    if let Some(m) = msec.first() {
        for (h, v) in digest_attrs(main, "-digest-manifest-main-attributes") {
            if b64(&h.sum(&mf[m.range.clone()])) != v {
                return Err("manifest main attributes do not match the .SF file".into());
            }
        }
    }
    if whole && !mismatch {
        return Ok(None);
    }
    let by_name: HashMap<&str, &Sect> = msec.iter().skip(1).filter_map(|s| Some((s.get("name")?, s))).collect();
    let mut ok = HashSet::new();
    for s in ss.iter().skip(1) {
        let Some(n) = s.get("name") else { continue };
        let Some(m) = by_name.get(n) else { continue };
        for (h, v) in digest_attrs(s, "-digest") {
            if b64(&h.sum(&mf[m.range.clone()])) != v {
                return Err(format!("manifest entry {n} does not match the .SF file"));
            }
            ok.insert(n.to_string());
        }
    }
    if ok.is_empty() {
        return Err("the .SF file has no usable digest of the manifest".into());
    }
    Ok(Some(ok))
}

pub struct Outcome {
    pub text: String,
    pub cert: Option<Vec<u8>>,
    /// From X-Android-APK-Signed: other schemes the APK claims to carry.
    pub also_signed: Vec<u32>,
}

fn read_all<R: Read + Seek>(z: &mut zip::ZipArchive<R>, name: &str, cap: u64) -> Option<Vec<u8>> {
    let f = z.by_name(name).ok()?;
    let mut v = Vec::new();
    f.take(cap).read_to_end(&mut v).ok()?;
    Some(v)
}

/// strict = Android rules (unsigned entry is fatal); otherwise jarsigner's (warning).
pub fn verify<R: Read + Seek>(z: &mut zip::ZipArchive<R>, strict: bool) -> Option<Outcome> {
    let names: Vec<String> = (0..z.len()).filter_map(|i| z.by_index_raw(i).ok().map(|f| f.name().to_string())).collect();
    let sigfile = |n: &str, e: &[&str]| n.starts_with("META-INF/") && !n[9..].contains('/') && e.iter().any(|x| n.ends_with(x));
    let mut blocks: Vec<&String> = names.iter().filter(|n| sigfile(n, &[".RSA", ".DSA", ".EC"])).collect();
    let sfs: Vec<&String> = names.iter().filter(|n| sigfile(n, &[".SF"])).collect();
    if blocks.is_empty() && sfs.is_empty() {
        return None;
    }
    blocks.sort();
    let out = |text: String| Some(Outcome { text, cert: None, also_signed: Vec::new() });
    let invalid = |m: String| out(format!("INVALID: {m}"));

    let mut seen = HashSet::new();
    if let Some(d) = names.iter().find(|n| !seen.insert(n.as_str())) {
        return invalid(format!("duplicate zip entry {d}"));
    }
    let Some(mf) = read_all(z, "META-INF/MANIFEST.MF", 64 << 20) else { return invalid("META-INF/MANIFEST.MF is missing or unreadable".into()) };
    let msec = sections(&mf);

    let (mut good, mut skips, mut covers, mut cert, mut also) = (Vec::<String>::new(), Vec::<String>::new(), Vec::<Option<HashSet<String>>>::new(), None, Vec::<u32>::new());
    for b in &blocks {
        let sfn = format!("{}.SF", &b[..b.rfind('.').unwrap()]);
        let Some(sf) = read_all(z, &sfn, 64 << 20) else { return invalid(format!("{b} has no matching {sfn}")) };
        let blk = read_all(z, b, 16 << 20).unwrap_or_default();
        let (res, c) = match check_block(&blk, &sf) {
            Ok(r) => r,
            Err(e) => return invalid(format!("{b}: {e}")),
        };
        for r in res {
            match r {
                Res::Invalid(m) => return invalid(format!("{b}: {m}")),
                Res::Skip(m) => skips.push(m),
                Res::Ok(n) => match trusted(&sf, &mf, &msec) {
                    Ok(t) => {
                        if let Some(v) = sections(&sf).first().and_then(|m| m.get("x-android-apk-signed")) {
                            also.extend(v.split(',').filter_map(|x| x.trim().parse::<u32>().ok()));
                        }
                        good.push(n);
                        covers.push(t);
                        if cert.is_none() && !c.is_empty() { cert = Some(c.clone()); }
                    }
                    Err(e) => return invalid(format!("{sfn}: {e}")),
                },
            }
        }
    }
    skips.sort();
    skips.dedup();
    if good.is_empty() {
        let why = if skips.is_empty() { format!("{} has no signature block", sfs[0]) } else { skips.join("; ") };
        return out(format!("not verified: {why}"));
    }

    let manifest: HashMap<&str, &Sect> = msec.iter().skip(1).filter_map(|s| Some((s.get("name")?, s))).collect();
    let total: u64 = (0..z.len()).filter_map(|i| z.by_index_raw(i).ok().map(|f| f.size())).sum();
    if total > HASH_CAP {
        return out(format!("not verified: entries total over {} GiB", HASH_CAP >> 30));
    }
    let (mut uncovered, mut checked) = (Vec::<String>::new(), 0usize);
    let mut buf = vec![0u8; 1 << 16];
    for i in 0..z.len() {
        let Ok(f) = z.by_index(i) else { return invalid(format!("entry {i} is unreadable")) };
        let (n, sz) = (f.name().to_string(), f.size());
        if !needs_digest(&n) {
            continue;
        }
        let want: Vec<(H, &str)> = manifest.get(n.as_str()).map(|s| digest_attrs(s, "-digest").collect()).unwrap_or_default();
        if want.is_empty() || !covers.iter().all(|c| c.as_ref().map_or(true, |s| s.contains(&n))) {
            uncovered.push(n);
            continue;
        }
        let mut hs: Vec<Box<dyn DynDigest>> = want.iter().map(|(h, _)| h.new()).collect();
        let mut f = f.take(sz.saturating_add(1));
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => hs.iter_mut().for_each(|h| h.update(&buf[..k])),
                Err(e) => return invalid(format!("{n} could not be read: {e}")),
            }
        }
        for ((h, v), d) in want.iter().zip(hs) {
            if b64(&d.finalize()) != *v {
                return invalid(format!("{n} does not match its {} digest in MANIFEST.MF", h.label()));
            }
        }
        checked += 1;
    }
    if strict && !uncovered.is_empty() {
        return invalid(format!("unsigned entries: {} (first: {})", uncovered.len(), uncovered[0]));
    }
    good.sort();
    good.dedup();
    let mut t = format!("valid ({} signer{}, {}, {checked} entries", covers.len(), if covers.len() == 1 { "" } else { "s" }, good.join(", "));
    if !uncovered.is_empty() {
        t += &format!(", unsigned entries: {} (first: {})", uncovered.len(), uncovered[0]);
    }
    if !skips.is_empty() {
        t += &format!(", not verified: {}", skips.join("; "));
    }
    also.sort();
    also.dedup();
    Some(Outcome { text: t + ")", cert, also_signed: also })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    const RSA: &[u8] = include_bytes!("testdata/rsa2048-sha256.jar");
    const EC384: &[u8] = include_bytes!("testdata/ec384-sha512.jar");
    const EC256: &[u8] = include_bytes!("testdata/ec256-sha384.jar");
    const RSA1024: &[u8] = include_bytes!("testdata/rsa1024-sha1.jar");
    const DSA: &[u8] = include_bytes!("testdata/dsa2048.jar");
    const OSSL_DER: &[u8] = include_bytes!("testdata/openssl-der.jar");
    const OSSL_BER: &[u8] = include_bytes!("testdata/openssl-ber.jar");
    const APK: &[u8] = include_bytes!("testdata/v1only-rsa.apk");

    fn run(d: &[u8], strict: bool) -> String {
        let mut z = zip::ZipArchive::new(Cursor::new(d)).unwrap();
        verify(&mut z, strict).expect("signed").text
    }

    fn rewrite(d: &[u8], f: impl Fn(&str, Vec<u8>) -> Option<Vec<u8>>, extra: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = zip::ZipArchive::new(Cursor::new(d)).unwrap();
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for i in 0..z.len() {
            let mut e = z.by_index(i).unwrap();
            let name = e.name().to_string();
            let mut b = Vec::new();
            e.read_to_end(&mut b).unwrap();
            if let Some(b) = f(&name, b) {
                w.start_file(name, zip::write::FileOptions::default()).unwrap();
                w.write_all(&b).unwrap();
            }
        }
        for (n, b) in extra {
            w.start_file(*n, zip::write::FileOptions::default()).unwrap();
            w.write_all(b).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn edit(d: &[u8], file: &str, f: impl Fn(Vec<u8>) -> Vec<u8>) -> Vec<u8> {
        rewrite(d, |n, b| Some(if n.ends_with(file) { f(b) } else { b }), &[])
    }

    #[test]
    fn valid_signatures() {
        for (d, alg) in [
            (RSA, "RSA SHA-256"),
            (EC384, "ECDSA P-384 SHA-512"),
            (EC256, "ECDSA P-256 SHA-384"),
            (RSA1024, "RSA SHA-1"),
            (OSSL_DER, "RSA SHA-256"),
            (OSSL_BER, "RSA SHA-384"),
        ] {
            let t = run(d, true);
            assert!(t.starts_with("valid (1 signer, ") && t.contains(alg) && t.contains("3 entries"), "{t}");
        }
    }

    #[test]
    fn dsa_is_not_verified() {
        assert_eq!(run(DSA, true), "not verified: DSA signatures are not supported");
    }

    #[test]
    fn unsigned_zip_has_no_outcome() {
        let d = rewrite(RSA, |n, b| if n.starts_with("META-INF/") && n != "META-INF/MANIFEST.MF" { None } else { Some(b) }, &[]);
        let mut z = zip::ZipArchive::new(Cursor::new(&d[..])).unwrap();
        assert!(verify(&mut z, true).is_none());
    }

    #[test]
    fn changed_entry_is_invalid() {
        let d = edit(RSA, "a.txt", |b| b.iter().map(|c| c ^ 1).collect());
        assert_eq!(run(&d, false), "INVALID: a.txt does not match its SHA-256 digest in MANIFEST.MF");
    }

    #[test]
    fn changed_sf_is_invalid() {
        let d = edit(RSA, ".SF", |b| String::from_utf8(b).unwrap().replace("Digest-Manifest: ", "Digest-Manifest: A").into_bytes());
        assert!(run(&d, false).starts_with("INVALID: META-INF/RSA.RSA: signed message digest"));
    }

    #[test]
    fn changed_signature_is_invalid() {
        for d in [RSA, EC384, EC256, RSA1024] {
            let d = rewrite(d, |n, mut b| { if n.ends_with(".RSA") || n.ends_with(".EC") { *b.last_mut().unwrap() ^= 1; } Some(b) }, &[]);
            assert!(run(&d, false).contains("signature does not verify"), "{}", run(&d, false));
        }
    }

    #[test]
    fn changed_main_attributes_are_invalid() {
        let d = edit(RSA, "MANIFEST.MF", |b| String::from_utf8(b).unwrap().replace("Main-Class: A", "Main-Class: B").into_bytes());
        assert!(run(&d, false).contains("manifest main attributes do not match"));
    }

    #[test]
    fn missing_pieces() {
        let no = |s: &'static str| rewrite(RSA, move |n, b| if n.ends_with(s) { None } else { Some(b) }, &[]);
        assert!(run(&no(".SF"), false).starts_with("INVALID: META-INF/RSA.RSA has no matching"));
        assert_eq!(run(&no(".RSA"), false), "not verified: META-INF/RSA.SF has no signature block");
        assert!(run(&no("MANIFEST.MF"), false).starts_with("INVALID: META-INF/MANIFEST.MF is missing"));
    }

    #[test]
    fn duplicate_entry_is_invalid() {
        let d = rewrite(RSA, |_, b| Some(b), &[("a.txt", b"x")]);
        assert_eq!(run(&d, false), "INVALID: duplicate zip entry a.txt");
    }

    #[test]
    fn unsigned_entry_warns_for_jar_and_fails_for_apk() {
        let d = rewrite(RSA, |_, b| Some(b), &[("evil.txt", b"x")]);
        assert!(run(&d, false).starts_with("valid (") && run(&d, false).contains("unsigned entries: 1 (first: evil.txt)"));
        assert_eq!(run(&d, true), "INVALID: unsigned entries: 1 (first: evil.txt)");
    }

    #[test]
    fn manifest_entry_added_after_signing_falls_back_to_section_digests() {
        let extra = b"extra";
        let line = format!("Name: extra.txt\r\nSHA-256-Digest: {}\r\n\r\n", b64(&Sha256::digest(extra)));
        let d = rewrite(RSA, |n, mut b| { if n == "META-INF/MANIFEST.MF" { b.extend_from_slice(line.as_bytes()); } Some(b) }, &[("extra.txt", extra)]);
        let t = run(&d, false);
        assert!(t.starts_with("valid (") && t.contains("unsigned entries: 1 (first: extra.txt)"), "{t}");
    }

    #[test]
    fn changed_manifest_section_is_invalid() {
        let d = edit(RSA, "MANIFEST.MF", |b| String::from_utf8(b).unwrap().replace("Name: a.txt\r\n", "Name: a.txt\r\nX-Extra: 1\r\n").into_bytes());
        assert_eq!(run(&d, false), "INVALID: META-INF/RSA.SF: manifest entry a.txt does not match the .SF file");
    }

    #[test]
    fn corrupt_blocks_never_panic() {
        for d in [RSA, EC384, OSSL_BER, DSA] {
            let blk = {
                let mut z = zip::ZipArchive::new(Cursor::new(d)).unwrap();
                let name = z.file_names().find(|n| n.ends_with(".RSA") || n.ends_with(".EC") || n.ends_with(".DSA")).unwrap().to_string();
                (name.clone(), read_all(&mut z, &name, 1 << 20).unwrap())
            };
            for i in (0..blk.1.len()).step_by(7) {
                let t = rewrite(d, |name, mut b| { if name == blk.0 { b[i] ^= 0x55; } Some(b) }, &[]);
                let _ = run(&t, true);
            }
            let t = rewrite(d, |name, b| Some(if name == blk.0 { b[..b.len() / 2].to_vec() } else { b }), &[]);
            assert!(run(&t, true).starts_with("INVALID"));
        }
    }

    #[test]
    fn manifest_parsing() {
        let m = b"Manifest-Version: 1.0\r\nLong: aaaa\r\n bbbb\r\n\r\nName: x\r\nK: v\r\n\r\nName: y\nK: w\n";
        let s = sections(m);
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].get("long"), Some("aaaabbbb"));
        assert_eq!(&m[s[1].range.clone()], b"Name: x\r\nK: v\r\n\r\n");
        assert_eq!(s[2].get("name"), Some("y"));
        assert_eq!(s[2].range.end, m.len());
    }

    #[test]
    fn base64_encoding() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
    }

    fn signing_row(d: &[u8], key: &str) -> String {
        let secs = crate::analyze::apk::parse(d, false).unwrap();
        let sg = secs.iter().find(|s| s.title == "Signing").unwrap();
        match &sg.rows.iter().find(|(k, _)| k == key).unwrap().1 {
            crate::model::Value::Text(t) => t.clone(),
            _ => panic!("not text"),
        }
    }

    #[test]
    fn stripped_v2_block_is_invalid() {
        let apk = include_bytes!("testdata/rsa2048.apk");
        assert!(signing_row(apk, "v1 verification").starts_with("valid ("));
        let stripped = rewrite(apk, |_, b| Some(b), &[]);
        assert!(signing_row(&stripped, "v1 verification").contains("also signed with scheme v2, but that block is missing"));
    }

    #[test]
    fn apk_v1_only() {
        assert!(run(APK, true).starts_with("valid (1 signer, RSA SHA-256, 2 entries)"));
        let d = edit(APK, "classes.dex", |b| b.iter().map(|c| c ^ 1).collect());
        assert!(run(&d, true).starts_with("INVALID: classes.dex"));
    }
}
