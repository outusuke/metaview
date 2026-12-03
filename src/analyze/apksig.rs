//! APK v2/v3 verification: signature over the signed data plus the chunked content digest (certificate trust is not checked).
use crate::model::*;
use ring::signature as rs;
use sha2::{Digest, Sha256, Sha512};
use x509_parser::der_parser::oid;
use x509_parser::prelude::*;

const SCHEMES: [(u32, &str); 3] = [(0x7109871a, "v2"), (0xf05368c0, "v3"), (0x1b93ad61, "v3.1")];
const CHUNK: usize = 1 << 20;

struct Layout {
    sb: usize,
    cd: usize,
    eocd: usize,
}

fn layout(d: &[u8]) -> Option<Layout> {
    let last = d.len().checked_sub(22)?;
    let eocd = (last.saturating_sub(0xffff)..=last).rev().find(|&p| {
        d[p..p + 4] == [0x50, 0x4b, 0x05, 0x06] && le16(d, p + 20).map_or(false, |c| p + 22 + c as usize == d.len())
    })?;
    let cd = le32(d, eocd + 16)? as usize;
    if cd < 32 || cd > eocd || d.get(cd - 16..cd)? != b"APK Sig Block 42" {
        return None;
    }
    let size = le64(d, cd - 24)? as usize;
    let sb = cd.checked_sub(size.checked_add(8)?)?;
    (le64(d, sb)? as usize == size).then_some(Layout { sb, cd, eocd })
}

fn pairs<'a>(d: &'a [u8], l: &Layout) -> Vec<(u32, &'a [u8])> {
    let end = l.cd - 24;
    let (mut p, mut v) = (l.sb + 8, Vec::new());
    while p + 12 <= end {
        let Some(len) = le64(d, p) else { break };
        let Some(next) = (len as usize).checked_add(p + 8).filter(|&n| len >= 4 && n <= end) else { break };
        let Some(id) = le32(d, p + 8) else { break };
        v.push((id, &d[p + 12..next]));
        p = next;
    }
    v
}

pub fn block_ids(d: &[u8]) -> Vec<u32> {
    layout(d).map(|l| pairs(d, &l).into_iter().map(|(id, _)| id).collect()).unwrap_or_default()
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn u32(&mut self) -> Option<u32> {
        let v = le32(self.0, 0)?;
        self.0 = &self.0[4..];
        Some(v)
    }
    fn lp(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let s: &'a [u8] = self.0;
        let b = s.get(..n)?;
        self.0 = &s[n..];
        Some(b)
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

fn chunked<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let (mut all, mut n) = (Vec::new(), 0u32);
    for c in parts.iter().flat_map(|p| p.chunks(CHUNK)) {
        let mut h = D::new();
        h.update([0xa5]);
        h.update((c.len() as u32).to_le_bytes());
        h.update(c);
        all.extend_from_slice(&h.finalize());
        n += 1;
    }
    let mut h = D::new();
    h.update([0x5a]);
    h.update(n.to_le_bytes());
    h.update(&all);
    h.finalize().to_vec()
}

struct Digests<'a> {
    d: &'a [u8],
    l: &'a Layout,
    sha256: Option<Vec<u8>>,
    sha512: Option<Vec<u8>>,
}

impl Digests<'_> {
    fn get(&mut self, sha512: bool) -> &[u8] {
        let (d, l) = (self.d, self.l);
        let slot = if sha512 { &mut self.sha512 } else { &mut self.sha256 };
        slot.get_or_insert_with(|| {
            // The central directory offset is signed as if the signing block were absent.
            let mut eocd = d[l.eocd..].to_vec();
            eocd[16..20].copy_from_slice(&(l.sb as u32).to_le_bytes());
            let parts = [&d[..l.sb], &d[l.cd..l.eocd], &eocd[..]];
            if sha512 { chunked::<Sha512>(&parts) } else { chunked::<Sha256>(&parts) }
        })
    }
}

enum Ver {
    Ring(&'static dyn rs::VerificationAlgorithm),
    P384,
}

pub(super) enum Curve {
    P256,
    P384,
    Other,
}

pub(super) fn curve(spki: &SubjectPublicKeyInfo) -> Curve {
    match spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()) {
        Some(o) if o == oid!(1.2.840.10045.3.1.7) => Curve::P256,
        Some(o) if o == oid!(1.3.132.0.34) => Curve::P384,
        _ => Curve::Other,
    }
}

fn alg(id: u32, c: &Curve) -> Option<(&'static str, bool, Ver)> {
    Some(match (id, c) {
        (0x0101, _) => ("RSA-PSS SHA-256", false, Ver::Ring(&rs::RSA_PSS_2048_8192_SHA256)),
        (0x0102, _) => ("RSA-PSS SHA-512", true, Ver::Ring(&rs::RSA_PSS_2048_8192_SHA512)),
        (0x0103, _) => ("RSA PKCS#1 SHA-256", false, Ver::Ring(&rs::RSA_PKCS1_2048_8192_SHA256)),
        (0x0104, _) => ("RSA PKCS#1 SHA-512", true, Ver::Ring(&rs::RSA_PKCS1_2048_8192_SHA512)),
        (0x0201, Curve::P256) => ("ECDSA P-256 SHA-256", false, Ver::Ring(&rs::ECDSA_P256_SHA256_ASN1)),
        (0x0201, Curve::P384) => ("ECDSA P-384 SHA-256", false, Ver::P384),
        (0x0202, Curve::P384) => ("ECDSA P-384 SHA-512", true, Ver::P384),
        _ => return None,
    })
}

fn p384_ok(key: &[u8], msg: &[u8], sha512: bool, sig: &[u8]) -> bool {
    let h = if sha512 { Sha512::digest(msg).to_vec() } else { Sha256::digest(msg).to_vec() };
    p384_prehash_ok(key, &h, sig)
}

pub(super) fn p384_prehash_ok(key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    use p384::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
    let (Ok(k), Ok(s)) = (VerifyingKey::from_sec1_bytes(key), Signature::from_der(sig)) else { return false };
    k.verify_prehash(hash, &s).is_ok()
}

enum Fail {
    Invalid(String),
    Skipped(String),
}

fn invalid<T>(m: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Invalid(m.into()))
}

fn scheme(val: &[u8], v3: bool, dg: &mut Digests) -> Result<(String, Option<Vec<u8>>), Fail> {
    let bad = || Fail::Invalid("malformed signing block".into());
    let mut signers = Rd(Rd(val).lp().ok_or_else(bad)?);
    let (mut names, mut skipped, mut count, mut first_cert) = (Vec::<&str>::new(), Vec::<u32>::new(), 0, None);
    while !signers.done() {
        let mut sr = Rd(signers.lp().ok_or_else(bad)?);
        let signed = sr.lp().ok_or_else(bad)?;
        let range = if v3 { Some((sr.u32().ok_or_else(bad)?, sr.u32().ok_or_else(bad)?)) } else { None };
        let sigs = sr.lp().ok_or_else(bad)?;
        let pubkey = sr.lp().ok_or_else(bad)?;

        let mut sd = Rd(signed);
        let digests = sd.lp().ok_or_else(bad)?;
        let certs = sd.lp().ok_or_else(bad)?;
        if v3 && range != Some((sd.u32().ok_or_else(bad)?, sd.u32().ok_or_else(bad)?)) {
            return invalid("SDK range in signed data differs from the signer's");
        }
        let cert = Rd(certs).lp().ok_or_else(|| Fail::Invalid("signer has no certificate".into()))?;
        let Ok((_, x)) = X509Certificate::from_der(cert) else { return invalid("unparsable signer certificate") };
        if x.tbs_certificate.subject_pki.raw != pubkey {
            return invalid("signer public key does not match its first certificate");
        }
        let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(pubkey) else { return invalid("unparsable public key") };
        let key = &*spki.subject_public_key.data;
        let curve = curve(&spki);

        let (mut sg, mut ok) = (Rd(sigs), 0);
        while !sg.done() {
            let mut one = Rd(sg.lp().ok_or_else(bad)?);
            let (id, sig) = (one.u32().ok_or_else(bad)?, one.lp().ok_or_else(bad)?);
            let Some((name, sha512, ver)) = alg(id, &curve) else { skipped.push(id); continue };
            let good = match ver {
                Ver::Ring(a) => rs::UnparsedPublicKey::new(a, key).verify(signed, sig).is_ok(),
                Ver::P384 => p384_ok(key, signed, sha512, sig),
            };
            if !good {
                return invalid(format!("{name} signature does not verify (or the RSA key is outside 2048-8192 bits)"));
            }
            let mut dr = Rd(digests);
            let mut expected = None;
            while !dr.done() {
                let mut e = Rd(dr.lp().ok_or_else(bad)?);
                if e.u32() == Some(id) { expected = e.lp(); }
            }
            let Some(expected) = expected else { return invalid(format!("no content digest for {name}")) };
            if dg.get(sha512) != expected {
                return invalid("APK contents do not match the signed digest");
            }
            names.push(name);
            ok += 1;
        }
        if ok == 0 {
            let ids: Vec<String> = skipped.iter().map(|i| format!("0x{i:04x}")).collect();
            return Err(Fail::Skipped(format!("unsupported signature algorithm {}", ids.join(", "))));
        }
        count += 1;
        first_cert.get_or_insert_with(|| cert.to_vec());
    }
    if count == 0 {
        return invalid("no signers");
    }
    names.sort();
    names.dedup();
    Ok((format!("valid ({} signer{}, {})", count, if count == 1 { "" } else { "s" }, names.join(", ")), first_cert))
}

pub struct Outcome {
    pub rows: Vec<(String, String)>,
    pub cert: Option<Vec<u8>>,
}

pub fn verify(d: &[u8]) -> Outcome {
    let mut out = Outcome { rows: Vec::new(), cert: None };
    let Some(l) = layout(d) else { return out };
    let ps = pairs(d, &l);
    let mut dg = Digests { d, l: &l, sha256: None, sha512: None };
    for (id, name) in SCHEMES {
        let Some((_, val)) = ps.iter().find(|(i, _)| *i == id) else { continue };
        let text = match scheme(val, id != SCHEMES[0].0, &mut dg) {
            Ok((t, cert)) => {
                out.cert = out.cert.take().or(cert);
                t
            }
            Err(Fail::Invalid(m)) => format!("INVALID: {m}"),
            Err(Fail::Skipped(m)) => format!("not verified: {m}"),
        };
        out.rows.push((format!("{name} verification"), text));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA: &[u8] = include_bytes!("testdata/rsa2048.apk");
    const P256: &[u8] = include_bytes!("testdata/ec-p256.apk");
    const P384: &[u8] = include_bytes!("testdata/ec-p384.apk");

    fn row<'a>(o: &'a Outcome, k: &str) -> &'a str {
        o.rows.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap_or("")
    }

    fn v2_value_range(d: &[u8]) -> std::ops::Range<usize> {
        let l = layout(d).unwrap();
        let v = pairs(d, &l).into_iter().find(|(id, _)| *id == 0x7109871a).unwrap().1;
        let start = v.as_ptr() as usize - d.as_ptr() as usize;
        start..start + v.len()
    }

    #[test]
    fn valid_signatures() {
        for d in [RSA, P256, P384] {
            let o = verify(d);
            assert!(row(&o, "v2 verification").starts_with("valid"), "{:?}", o.rows);
            assert!(row(&o, "v3 verification").starts_with("valid"), "{:?}", o.rows);
            assert!(o.cert.is_some());
        }
        let o = verify(P384);
        assert!(row(&o, "v2 verification").contains("ECDSA P-384 SHA-512"), "{:?}", o.rows);
    }

    #[test]
    fn block_ids_lists_schemes() {
        let ids = block_ids(RSA);
        assert!(ids.contains(&0x7109871a) && ids.contains(&0xf05368c0));
        assert!(block_ids(b"not a zip").is_empty());
    }

    fn first_sig_id_offset(d: &[u8]) -> usize {
        let r = v2_value_range(d);
        let mut signers = Rd(Rd(&d[r]).lp().unwrap());
        let mut signer = Rd(signers.lp().unwrap());
        signer.lp().unwrap();
        let first = Rd(signer.lp().unwrap()).lp().unwrap();
        first.as_ptr() as usize - d.as_ptr() as usize
    }

    #[test]
    fn unsupported_algorithm_is_not_reported_valid() {
        for d in [RSA, P256, P384] {
            let mut t = d.to_vec();
            let at = first_sig_id_offset(&t);
            t[at..at + 4].copy_from_slice(&0x0301u32.to_le_bytes());
            let o = verify(&t);
            assert_eq!(row(&o, "v2 verification"), "not verified: unsupported signature algorithm 0x0301");
            assert!(row(&o, "v3 verification").starts_with("valid"), "{:?}", o.rows);
        }
    }

    #[test]
    fn p384_sha512_id_on_p256_key_is_skipped() {
        let mut t = P256.to_vec();
        let at = first_sig_id_offset(&t);
        t[at..at + 4].copy_from_slice(&0x0202u32.to_le_bytes());
        assert!(row(&verify(&t), "v2 verification").starts_with("not verified"));
    }

    #[test]
    fn p384_sha256_matches_openssl() {
        let un = |h: &str| -> Vec<u8> { (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect() };
        let key = un("04bfd3bb1acdea9758dbc22125e0d729a815e236b99e6322fdb8c49ad1fae6fd8e71fc5dd4c7fd1b6e8ceab8f342cc76b0966e8561af2806bcbf47b6159092a8e3e9f51ca48bfb1b8e50e6f5d3f7348a7c098640c2f11ed2c6a1f889ba3d7ba8ec");
        let sig = un("3066023100b04f31e28333823cf5d9ffcdc243165eb8601114edfec3fbd94d6ddf6fcb8f03a08d29208f9e30d7bdb4c6b6f3391744023100f103437ea0ee7d3d5b1dcb3c9e2be5c68e662a357ea9cee109c8625e073330ea950b4a37744f2a786ffacd164e7ace8c");
        assert!(p384_ok(&key, b"metaview p384 sha256 vector", false, &sig));
        assert!(!p384_ok(&key, b"tampered", false, &sig));
        assert!(!p384_ok(&key, b"metaview p384 sha256 vector", true, &sig));
    }

    #[test]
    fn changed_contents_are_invalid() {
        for d in [RSA, P256, P384] {
            let mut t = d.to_vec();
            let at = t.windows(7).position(|w| w == b"dex\n035").unwrap();
            t[at + 4] ^= 1;
            let o = verify(&t);
            assert!(row(&o, "v2 verification").starts_with("INVALID"), "{:?}", o.rows);
            assert!(row(&o, "v3 verification").starts_with("INVALID"), "{:?}", o.rows);
        }
    }

    #[test]
    fn changed_signature_data_is_invalid() {
        for d in [RSA, P256, P384] {
            let r = v2_value_range(d);
            let mut t = d.to_vec();
            t[(r.start + r.end) / 2] ^= 1;
            let o = verify(&t);
            assert!(row(&o, "v2 verification").starts_with("INVALID"), "{:?}", o.rows);
            assert!(row(&o, "v3 verification").starts_with("valid"), "{:?}", o.rows);
        }
    }

    #[test]
    fn truncated_input_never_panics() {
        for n in (0..RSA.len()).step_by(11) {
            let _ = verify(&RSA[..n]);
            let _ = block_ids(&RSA[..n]);
        }
    }

    #[test]
    fn no_block_means_no_rows() {
        let mut eocd = b"PK\x05\x06".to_vec();
        eocd.resize(22, 0);
        assert!(verify(&eocd).rows.is_empty());
    }

    #[test]
    fn chunked_digest_matches_reference() {
        let a: Vec<u8> = (0..2_500_000usize).map(|i| (i * 7 + 3) as u8).collect();
        let parts: [&[u8]; 3] = [&a, &[0x11; 100], &[0x22; 22]];
        assert_eq!(hex(&chunked::<Sha256>(&parts)), "8d03aa0c94edae3beb016971f18a3e0670b4fd5c83d44cec8fd95f83e3da060f");
        assert_eq!(
            hex(&chunked::<Sha512>(&parts)),
            "2bd22a045905deb461fcc5463cf242765ae1a657bc7cd349cb628b5d23339250a52219466a6d33b8ff91c33f56447fef16ed3fff7046663abfdcc6c11b5e686d"
        );
    }
}
