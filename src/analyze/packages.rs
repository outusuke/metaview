//! Linux/Android package & container formats: deb, rpm, SquashFS (snap), Java class, DEX, scripts, jar/zip.
use crate::model::*;
use std::collections::HashMap;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io::{self, Cursor, Read, Write};

// ------------------------------------------------------------------ deb
pub(super) const MAX_UNPACKED: usize = 512 << 20;

struct Capped {
    buf: Vec<u8>,
    limit: usize,
    hit: bool,
}

impl Write for Capped {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.buf.len() + b.len() > self.limit {
            self.hit = true;
            return Err(io::Error::new(io::ErrorKind::OutOfMemory, "limit"));
        }
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

pub(super) fn decompress(name: &str, body: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Capped { buf: Vec::new(), limit, hit: false };
    let r = if name.ends_with(".gz") {
        io::copy(&mut flate2::read::GzDecoder::new(body), &mut out).map(drop).map_err(|e| e.to_string())
    } else if name.ends_with(".xz") {
        lzma_rs::xz_decompress(&mut &body[..], &mut out).map_err(|e| format!("{e:?}"))
    } else if name.ends_with(".zst") {
        let mut d = ruzstd::StreamingDecoder::new(body).map_err(|e| e.to_string())?;
        io::copy(&mut d, &mut out).map(drop).map_err(|e| e.to_string())
    } else if name.ends_with(".tar") {
        out.buf = body.to_vec();
        Ok(())
    } else {
        return Err(format!("unsupported compression for {name}"));
    };
    if out.hit {
        return Err(format!("unpacked size exceeds {} MiB limit", limit >> 20));
    }
    r.map(|_| out.buf)
}

pub fn deb(data: &[u8]) -> Result<Vec<Section>, String> {
    let mut pos = 8;
    let mut members: Vec<(String, &[u8])> = Vec::new();
    while pos + 60 <= data.len() {
        let h = &data[pos..pos + 60];
        let name = String::from_utf8_lossy(&h[0..16]).trim().trim_end_matches('/').to_string();
        let size: usize = String::from_utf8_lossy(&h[48..58]).trim().parse().map_err(|_| "bad ar header")?;
        pos += 60;
        let end = (pos + size).min(data.len());
        members.push((name, &data[pos..end]));
        pos += size + (size & 1);
    }
    let mut s = Section::new("Debian package");
    s.list("ar members", members.iter().map(|(n, b)| format!("{n}  ({})", human_size(b.len() as u64))).collect());
    if let Some((_, b)) = members.iter().find(|(n, _)| n == "debian-binary") {
        s.kv("Format version", String::from_utf8_lossy(b).trim());
    }
    let mut out = Vec::new();
    let mut files = Section::new("Package contents");
    let mut md5sums: Option<String> = None;
    if let Some((n, b)) = members.iter().find(|(n, _)| n.starts_with("control.tar")) {
        let tar = decompress(n, b, MAX_UNPACKED)?;
        let mut ar = tar::Archive::new(Cursor::new(tar));
        let mut ctl = String::new();
        let mut ctl_files = Vec::new();
        let mut md5s: Option<String> = None;
        for e in ar.entries().map_err(|e| e.to_string())?.flatten() {
            let mut e = e;
            let path = e.path().map(|p| p.to_string_lossy().trim_start_matches("./").to_string()).unwrap_or_default();
            if path.is_empty() { continue; }
            ctl_files.push(path.clone());
            if path == "control" { e.read_to_string(&mut ctl).ok(); }
            if path == "md5sums" { md5s = Some(String::new()); e.read_to_string(md5s.as_mut().unwrap()).ok(); }
        }
        let mut c = Section::new("Control");
        let mut fields: Vec<(String, String)> = Vec::new();
        for line in ctl.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some(l) = fields.last_mut() { l.1.push('\n'); l.1.push_str(line.trim()); }
            } else if let Some((k, v)) = line.split_once(':') {
                fields.push((k.to_string(), v.trim().to_string()));
            }
        }
        for (k, v) in fields {
            if matches!(k.as_str(), "Depends" | "Pre-Depends" | "Recommends" | "Suggests" | "Conflicts" | "Provides" | "Replaces" | "Breaks") {
                c.list(&k, v.split(',').map(|x| x.trim().to_string()).collect());
            } else if k == "Description" {
                c.kv("Description", v.lines().next().unwrap_or(""));
            } else {
                c.kv(&k, v);
            }
        }
        out.push(c);
        let scripts: Vec<String> = ctl_files.iter().filter(|f| ["preinst", "postinst", "prerm", "postrm", "config", "triggers"].contains(&f.as_str())).cloned().collect();
        s.kv("Maintainer scripts", if scripts.is_empty() { "none".into() } else { scripts.join(", ") });
        files.list("Control files", ctl_files);
        md5sums = md5s;
    }
    if let Some((n, b)) = members.iter().find(|(n, _)| n.starts_with("data.tar")) {
        match decompress(n, b, MAX_UNPACKED) {
            Ok(tar) => {
                let mut ar = tar::Archive::new(Cursor::new(tar));
                let (mut total, mut list) = (0u64, Vec::new());
                let mut sums: HashMap<String, String> = HashMap::new();
                if let Ok(es) = ar.entries() {
                    for mut e in es.flatten() {
                        total += e.size();
                        let path = e.path().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                        list.push(format!("{path}  ({})", human_size(e.size())));
                        let key = path.trim_start_matches("./").to_string();
                        match e.header().entry_type() {
                            tar::EntryType::Regular | tar::EntryType::Continuous => {
                                let mut h = Md5::new();
                                if io::copy(&mut e, &mut h).is_ok() { sums.insert(key, hex(&h.finalize())); }
                            }
                            // md5sums lists hardlinked names, but tar stores no data for the second one
                            tar::EntryType::Link => {
                                let t = e.link_name().ok().flatten().map(|l| l.to_string_lossy().trim_start_matches("./").to_string());
                                if let Some(v) = t.and_then(|t| sums.get(&t).cloned()) { sums.insert(key, v); }
                            }
                            _ => {}
                        }
                    }
                }
                if let Some(m) = &md5sums { s.kv("md5sums", check_md5sums(m, &sums)); }
                s.kv("Installed size (payload)", human_size(total));
                files.list("Files", list);
            }
            Err(e) => {
                s.kv("Payload", format!("not listed: {e}"));
                if md5sums.is_some() { s.kv("md5sums", "not verified: payload could not be unpacked"); }
            }
        }
    }
    let mut v = vec![s];
    v.extend(out);
    if !files.is_empty() { v.push(files); }
    Ok(v)
}

fn check_md5sums(list: &str, sums: &HashMap<String, String>) -> String {
    let (mut ok, mut bad, mut missing) = (0, Vec::new(), Vec::new());
    for l in list.lines() {
        let Some((h, p)) = l.split_once("  ") else { continue };
        match sums.get(p.trim_start_matches("./")) {
            Some(s) if s.eq_ignore_ascii_case(h.trim()) => ok += 1,
            Some(_) => bad.push(p),
            None => missing.push(p),
        }
    }
    match (bad.first(), missing.first()) {
        (None, None) => format!("valid ({ok} files)"),
        _ => format!("INVALID: {} differ, {} missing from data.tar (first: {})", bad.len(), missing.len(), bad.first().or(missing.first()).unwrap()),
    }
}

// ------------------------------------------------------------------ rpm
enum Tag { S(String), A(Vec<String>), I(Vec<u64>), B(Vec<u8>) }

fn rpm_header(d: &[u8], pos: usize) -> Result<(HashMap<u32, Tag>, usize), String> {
    if d.get(pos..pos + 3) != Some(&[0x8e, 0xad, 0xe8]) { return Err("bad RPM header magic".into()); }
    let n = be32(d, pos + 8).ok_or("truncated")? as usize;
    let hsize = be32(d, pos + 12).ok_or("truncated")? as usize;
    let idx = pos + 16;
    let store = idx + n * 16;
    let mut m = HashMap::new();
    for i in 0..n {
        let o = idx + i * 16;
        let (tag, ty, off, cnt) = (be32(d, o).ok_or("t")?, be32(d, o + 4).ok_or("t")?, be32(d, o + 8).ok_or("t")? as usize, be32(d, o + 12).ok_or("t")? as usize);
        let at = store + off;
        let cstr = |p: usize| -> (String, usize) {
            let sl = d.get(p..).unwrap_or(&[]);
            let e = sl.iter().position(|&c| c == 0).unwrap_or(sl.len());
            (String::from_utf8_lossy(&sl[..e]).into_owned(), p + e + 1)
        };
        let v = match ty {
            6 | 9 => Tag::S(cstr(at).0),
            8 => { let mut p = at; let mut v = vec![]; for _ in 0..cnt.min(100_000) { let (s, np) = cstr(p); v.push(s); p = np; } Tag::A(v) }
            3 => Tag::I((0..cnt.min(10_000)).filter_map(|k| be16(d, at + k * 2).map(|x| x as u64)).collect()),
            4 => Tag::I((0..cnt.min(10_000)).filter_map(|k| be32(d, at + k * 4).map(|x| x as u64)).collect()),
            7 => match d.get(at..at.saturating_add(cnt.min(1 << 20))) { Some(b) => Tag::B(b.to_vec()), None => continue },
            5 => Tag::I((0..cnt.min(10_000)).filter_map(|k| d.get(at + k * 8..at + k * 8 + 8).map(|b| u64::from_be_bytes(b.try_into().unwrap()))).collect()),
            _ => continue,
        };
        m.insert(tag, v);
    }
    Ok((m, store + hsize))
}

pub fn rpm(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("RPM package");
    s.kv("Kind", if be16(d, 6) == Some(1) { "source RPM" } else { "binary RPM" });
    let (sig, end) = rpm_header(d, 96)?;
    let hstart = (end + 7) & !7;
    let (h, hend) = rpm_header(d, hstart)?;
    let st = |t: u32| match h.get(&t) { Some(Tag::S(x)) => Some(x.clone()), _ => None };
    let ar = |t: u32| match h.get(&t) { Some(Tag::A(x)) => x.clone(), _ => vec![] };
    let n = |t: u32| match h.get(&t) { Some(Tag::I(x)) => x.first().copied(), _ => None };
    for (t, l) in [(1000, "Name"), (1001, "Version"), (1002, "Release"), (1022, "Architecture"), (1021, "OS"), (1004, "Summary"),
        (1014, "License"), (1011, "Vendor"), (1015, "Packager"), (1020, "URL"), (1016, "Group"), (1044, "Source RPM"), (1007, "Build host"),
        (1125, "Payload compressor"), (1124, "Payload format")] {
        if let Some(v) = st(t) { s.kv(l, v); }
    }
    if let Some(t) = n(1006) { s.kv("Build time", fmt_unix(t as i64)); }
    if let Some(t) = n(1009) { s.kv("Installed size", human_size(t)); }
    let mut scripts = Vec::new();
    for (t, l) in [(1023, "preinstall"), (1024, "postinstall"), (1025, "preuninstall"), (1026, "postuninstall"), (1151, "pretrans"), (1152, "posttrans")] {
        if st(t).is_some() { scripts.push(l); }
    }
    s.kv("Scriptlets", if scripts.is_empty() { "none".into() } else { scripts.join(", ") });
    s.kv("Signed (RSA/PGP header)", yn(PGP_TAGS.iter().any(|(t, _)| sig.contains_key(t))));
    rpm_integrity(d, &sig, &h, hstart, hend, &mut s);
    let mut dep = Section::new("Dependencies & files");
    dep.list("Requires", ar(1049));
    dep.list("Provides", ar(1047));
    dep.list("Conflicts", ar(1054));
    dep.list("Obsoletes", ar(1090));
    let (dirs, idx) = (ar(1118), match h.get(&1116) { Some(Tag::I(x)) => x.clone(), _ => vec![] });
    let files: Vec<String> = ar(1117).iter().enumerate().map(|(i, b)| {
        let d = idx.get(i).and_then(|&k| dirs.get(k as usize)).cloned().unwrap_or_default();
        format!("{d}{b}")
    }).collect();
    dep.list("Files", files);
    Ok(vec![s, dep])
}

const PGP_TAGS: [(u32, &str); 4] = [(268, "header"), (267, "header"), (1002, "header and payload"), (1005, "header and payload")];

fn digest_by_id(id: u64, data: &[u8]) -> Option<String> {
    Some(match id {
        2 => hex(&Sha1::digest(data)),
        8 => hex(&Sha256::digest(data)),
        9 => hex(&Sha384::digest(data)),
        10 => hex(&Sha512::digest(data)),
        _ => return None,
    })
}

fn rpm_integrity(d: &[u8], sig: &HashMap<u32, Tag>, h: &HashMap<u32, Tag>, hstart: usize, hend: usize, s: &mut Section) {
    let text = |m: &HashMap<u32, Tag>, t: u32| match m.get(&t) { Some(Tag::S(x)) => Some(x.to_ascii_lowercase()), _ => None };
    let num = |t: u32| match sig.get(&t) { Some(Tag::I(x)) => x.first().copied(), _ => None };
    let Some(header) = d.get(hstart..hend) else {
        s.kv("Header digest", "INVALID: header is truncated");
        return;
    };
    let hd: Vec<(&str, String, String)> = [(273, "SHA-256", 8), (269, "SHA-1", 2)].into_iter()
        .filter_map(|(t, n, id)| Some((n, text(sig, t)?, digest_by_id(id, header)?))).collect();
    match hd.iter().find(|(_, want, got)| want != got) {
        Some((n, ..)) => { s.kv("Header digest", format!("INVALID: {n} does not match")); }
        None if !hd.is_empty() => { s.kv("Header digest", format!("valid ({})", hd.iter().map(|x| x.0).collect::<Vec<_>>().join(", "))); }
        None => {}
    }
    let rest = &d[hstart..];
    let (mut parts, mut bad) = (Vec::new(), Vec::new());
    if let Some(want) = num(1000).or(num(270)) {
        if want == rest.len() as u64 { parts.push(format!("size {}", rest.len())) } else { bad.push("size") }
    }
    if let Some(Tag::B(m)) = sig.get(&1004) {
        if m[..] == Md5::digest(rest)[..] { parts.push("MD5".into()) } else { bad.push("MD5") }
    }
    if !bad.is_empty() {
        s.kv("Header+payload", format!("INVALID: {} does not match", bad.join(", ")));
    } else if !parts.is_empty() {
        s.kv("Header+payload", format!("valid ({})", parts.join(", ")));
    }
    let (digs, algo) = (match h.get(&5092) { Some(Tag::A(x)) => x.clone(), _ => vec![] }, match h.get(&5093) { Some(Tag::I(x)) => x.first().copied(), _ => None });
    if let (Some(want), Some(id)) = (digs.first(), algo) {
        match digest_by_id(id, &d[hend..]) {
            Some(got) if got.eq_ignore_ascii_case(want) => { s.kv("Payload digest", "valid"); }
            Some(_) => { s.kv("Payload digest", "INVALID: does not match"); }
            None => { s.kv("Payload digest", format!("not verified: unsupported digest algorithm {id}")); }
        }
    }
    for (t, scope) in PGP_TAGS {
        if let Some(Tag::B(b)) = sig.get(&t) {
            let who = pgp_sig(b).map_or("unreadable OpenPGP signature".to_string(), |p| p.describe());
            s.kv("PGP signature", format!("{who}; covers {scope}; the signature itself is not verified (no keyring)"));
            break;
        }
    }
}

struct Pgp { algo: u8, hash: u8, key_id: Option<[u8; 8]>, created: Option<u32> }

impl Pgp {
    fn describe(&self) -> String {
        let a = match self.algo { 1 => "RSA".into(), 17 => "DSA".into(), 19 => "ECDSA".into(), 22 => "EdDSA".into(), n => format!("algorithm {n}") };
        let h = match self.hash { 1 => "MD5".into(), 2 => "SHA-1".into(), 8 => "SHA-256".into(), 9 => "SHA-384".into(), 10 => "SHA-512".into(), 11 => "SHA-224".into(), n => format!("hash {n}") };
        let mut t = format!("{a}/{h}");
        match self.key_id { Some(k) => t += &format!(", key ID {}", hex(&k).to_uppercase()), None => t += ", no key ID" }
        if let Some(c) = self.created { t += &format!(", created {}", fmt_unix(c as i64)); }
        t
    }
}

fn pgp_sig(b: &[u8]) -> Option<Pgp> {
    let tag = *b.first()?;
    let (len, off): (usize, usize) = match (tag & 0x80 != 0, tag & 0x40 != 0) {
        (true, true) if tag & 0x3f == 2 => match *b.get(1)? as usize {
            l @ 0..=191 => (l, 2),
            l @ 192..=223 => (((l - 192) << 8) + *b.get(2)? as usize + 192, 3),
            255 => (be32(b, 2)? as usize, 6),
            _ => return None,
        },
        (true, false) if (tag >> 2) & 0xf == 2 => match tag & 3 {
            0 => (*b.get(1)? as usize, 2),
            1 => (be16(b, 1)? as usize, 3),
            2 => (be32(b, 1)? as usize, 5),
            _ => return None,
        },
        _ => return None,
    };
    let body = b.get(off..off.checked_add(len)?.min(b.len()))?;
    match *body.first()? {
        3 => Some(Pgp { algo: *body.get(15)?, hash: *body.get(16)?, key_id: body.get(7..15)?.try_into().ok(), created: be32(body, 3) }),
        4 => {
            let hl = be16(body, 4)? as usize;
            let ul = be16(body, 6 + hl)? as usize;
            let (hashed, unhashed) = (body.get(6..6 + hl)?, body.get(8 + hl..8 + hl + ul)?);
            let mut p = Pgp { algo: *body.get(2)?, hash: *body.get(3)?, key_id: None, created: None };
            for mut sp in [hashed, unhashed] {
                while let Some(&l) = sp.first() {
                    let (n, o): (usize, usize) = match l { 0..=191 => (l as usize, 1), 192..=254 => ((((l as usize) - 192) << 8) + *sp.get(1)? as usize + 192, 2), _ => (be32(sp, 1)? as usize, 5) };
                    let Some(d) = sp.get(o..o.checked_add(n)?) else { break };
                    match (d.first().map(|t| t & 0x7f), d.get(1..)) {
                        (Some(16), Some(v)) if v.len() == 8 => p.key_id = p.key_id.or(v.try_into().ok()),
                        (Some(33), Some(v)) if v.len() == 21 => p.key_id = p.key_id.or(v[13..].try_into().ok()),
                        (Some(2), Some(v)) if v.len() == 4 => p.created = be32(v, 0),
                        _ => {}
                    }
                    sp = &sp[o + n..];
                }
            }
            Some(p)
        }
        _ => None,
    }
}

// ------------------------------------------------------------- squashfs
pub fn squashfs(d: &[u8], label: &str) -> Option<Section> {
    if d.get(0..4) != Some(b"hsqs") { return None; }
    let mut s = Section::new(label);
    s.kv("Format", format!("SquashFS {}.{}", le16(d, 28)?, le16(d, 30)?));
    s.kv("Inodes", le32(d, 4)?);
    s.kv("Created", fmt_unix(le32(d, 8)? as i64));
    s.kv("Block size", human_size(le32(d, 12)? as u64));
    s.kv("Compression", match le16(d, 20)? { 1 => "gzip", 2 => "lzma", 3 => "lzo", 4 => "xz", 5 => "lz4", 6 => "zstd", _ => "unknown" });
    s.kv("Image size", human_size(le64(d, 40)?));
    s.kv("Note", "Snap packages and AppImages use SquashFS; mount with `unsquashfs -l` for contents");
    Some(s)
}

// ----------------------------------------------------------------- misc
pub fn java_class(d: &[u8]) -> Vec<Section> {
    let mut s = Section::new("Java class file");
    if let (Some(minor), Some(major)) = (be16(d, 4), be16(d, 6)) {
        s.kv("Class version", format!("{major}.{minor}"));
        s.kv("Targets Java", major.saturating_sub(44));
    }
    if let Some(c) = be16(d, 8) { s.kv("Constant pool entries", c); }
    vec![s]
}

pub fn dex(d: &[u8]) -> Vec<Section> {
    let mut s = Section::new("Dalvik DEX");
    s.kv("Version", String::from_utf8_lossy(&d[4..7.min(d.len())]));
    if let Some(v) = le32(d, 8) { s.kv("Adler32 checksum", format!("{v:#010x}")); }
    if let Some(b) = d.get(12..32) { s.kv("SHA-1 signature", hex(b)); }
    for (o, l) in [(56, "Strings"), (64, "Types"), (72, "Prototypes"), (80, "Fields"), (88, "Methods"), (96, "Classes")] {
        if let Some(v) = le32(d, o) { s.kv(l, v); }
    }
    if let Some(v) = le32(d, 88) { s.kv("Method-limit usage", format!("{:.1}% of 65536", v as f64 * 100.0 / 65536.0)); }
    vec![s]
}

pub fn script(d: &[u8]) -> Vec<Section> {
    let mut s = Section::new("Script");
    let line = d.split(|&c| c == b'\n').next().unwrap_or(&[]);
    s.kv("Shebang", String::from_utf8_lossy(line));
    s.kv("Lines", d.iter().filter(|&&c| c == b'\n').count() + 1);
    s.kv("CRLF line endings", yn(d.windows(2).any(|w| w == b"\r\n")));
    vec![s]
}

pub fn zip_generic(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = zip::ZipArchive::new(Cursor::new(d)).map_err(|e| e.to_string())?;
    let mut s = Section::new("ZIP archive");
    let (mut comp, mut unc) = (0u64, 0u64);
    let mut list = Vec::new();
    for i in 0..z.len() {
        if let Ok(f) = z.by_index_raw(i) {
            comp += f.compressed_size();
            unc += f.size();
            list.push(format!("{}  ({})", f.name(), human_size(f.size())));
        }
    }
    s.kv("Entries", z.len());
    s.kv("Compressed size", human_size(comp));
    s.kv("Uncompressed size", human_size(unc));
    if comp > 0 { s.kv("Compression ratio", format!("{:.1}×", unc as f64 / comp as f64)); }
    let comment = String::from_utf8_lossy(z.comment()).trim().to_string();
    if !comment.is_empty() { s.kv("Comment", comment); }
    let mut out = vec![s];

    // JAR manifest
    if let Ok(mut f) = z.by_name("META-INF/MANIFEST.MF") {
        let mut txt = String::new();
        f.read_to_string(&mut txt).ok();
        let mut j = Section::new("JAR manifest");
        let flat = txt.replace("\r\n ", "").replace("\n ", "");
        for line in flat.lines().take(60) {
            if let Some((k, v)) = line.split_once(": ") {
                if ["Main-Class", "Implementation-Title", "Implementation-Version", "Implementation-Vendor", "Created-By", "Build-Jdk", "Build-Jdk-Spec",
                    "Multi-Release", "Automatic-Module-Name", "Bundle-SymbolicName", "Bundle-Version", "Class-Path", "Premain-Class", "Agent-Class", "Launcher-Agent-Class"].contains(&k) {
                    j.kv(k, v);
                }
            }
        }
        if !j.is_empty() { out.push(j); }
    }
    if let Some(v) = super::jarsig::verify(&mut z, false) {
        let mut sg = Section::new("JAR signature");
        sg.kv("v1 verification", &v.text);
        sg.kv("Trust", "the signing certificate is not checked against any trust store");
        out.push(sg);
        if let Some(der) = &v.cert {
            let cs = super::certs::to_section("Signing certificate", &super::certs::scan(der));
            if !cs.is_empty() { out.push(cs); }
        }
    }
    let mut c = Section::new("Contents");
    c.list("Entries", list);
    out.push(c);
    let names: Vec<String> = z.file_names().map(String::from).collect();
    out.extend(super::opc::properties(&mut z, &names));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn ar_member(name: &str, body: &[u8]) -> Vec<u8> {
        let mut m = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, "100644", body.len()).into_bytes();
        m.extend_from_slice(body);
        if body.len() % 2 == 1 { m.push(b'\n'); }
        m
    }

    fn tar_with(name: &str, content: &[u8]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(content.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, content).unwrap();
        b.into_inner().unwrap()
    }

    #[test]
    fn gzip_within_limit() {
        let out = decompress("data.tar.gz", &gzip(&[7u8; 4096]), 8192).unwrap();
        assert_eq!(out.len(), 4096);
    }

    #[test]
    fn gzip_bomb_is_rejected() {
        let bomb = gzip(&vec![0u8; 4 << 20]);
        assert!(bomb.len() < 64 << 10);
        let err = decompress("data.tar.gz", &bomb, 1 << 20).unwrap_err();
        assert!(err.contains("limit"), "{err}");
    }

    #[test]
    fn unknown_compression_is_an_error() {
        assert!(decompress("data.tar.bz2", b"x", 1024).is_err());
    }

    #[test]
    fn deb_control_fields() {
        let ctl = tar_with("./control", b"Package: demo\nVersion: 1.2\nDepends: libc6, libfoo\nDescription: test\n");
        let data = tar_with("./usr/bin/demo", b"x");
        let mut deb = b"!<arch>\n".to_vec();
        deb.extend(ar_member("debian-binary", b"2.0\n"));
        deb.extend(ar_member("control.tar.gz", &gzip(&ctl)));
        deb.extend(ar_member("data.tar.gz", &gzip(&data)));
        let secs = super::deb(&deb).unwrap();
        let control = secs.iter().find(|s| s.title == "Control").expect("Control section");
        let pkg = control.rows.iter().find(|(k, _)| k == "Package").map(|(_, v)| v.clone());
        assert!(matches!(pkg, Some(Value::Text(t)) if t == "demo"));
        assert!(secs.iter().any(|s| s.title == "Package contents"));
    }

    #[test]
    fn deb_truncated_header_is_an_error_not_a_panic() {
        let mut deb = b"!<arch>\n".to_vec();
        deb.extend(ar_member("debian-binary", b"2.0\n"));
        deb.extend_from_slice(b"control.tar.gz  not-a-number-here");
        deb.resize(deb.len() + 40, b' ');
        assert!(super::deb(&deb).is_err());
    }

    const RPM_SIGNED: &[u8] = include_bytes!("testdata/hello-signed.rpm");
    const RPM_UNSIGNED: &[u8] = include_bytes!("testdata/hello-unsigned.rpm");
    const DEB: &[u8] = include_bytes!("testdata/hello.deb");

    fn text(secs: &[Section], k: &str) -> String {
        secs.iter().flat_map(|s| s.rows.iter()).find_map(|(n, v)| match v { Value::Text(t) if n == k => Some(t.clone()), _ => None }).unwrap_or_default()
    }

    fn rpm_row(d: &[u8], k: &str) -> String {
        text(&super::rpm(d).unwrap(), k)
    }

    fn patched(d: &[u8], f: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let mut v = d.to_vec();
        f(&mut v);
        v
    }

    #[test]
    fn rpm_digests_are_valid() {
        for d in [RPM_SIGNED, RPM_UNSIGNED] {
            assert_eq!(rpm_row(d, "Header digest"), "valid (SHA-256, SHA-1)");
            assert!(rpm_row(d, "Header+payload").starts_with("valid (size ") && rpm_row(d, "Header+payload").ends_with("MD5)"));
            assert_eq!(rpm_row(d, "Payload digest"), "valid");
        }
    }

    #[test]
    fn rpm_header_digest_is_not_a_signature() {
        assert_eq!(rpm_row(RPM_UNSIGNED, "Signed (RSA/PGP header)"), "no");
        assert_eq!(rpm_row(RPM_UNSIGNED, "PGP signature"), "");
        assert_eq!(rpm_row(RPM_SIGNED, "Signed (RSA/PGP header)"), "yes");
    }

    #[test]
    fn rpm_pgp_key_id_matches_rpm_k() {
        let t = rpm_row(RPM_SIGNED, "PGP signature");
        assert!(t.starts_with("RSA/SHA-512, key ID 96D63B14ABD9305C, created ") && t.contains("not verified"), "{t}");
    }

    #[test]
    fn rpm_changed_header_is_invalid() {
        let d = patched(RPM_SIGNED, |v| { let i = v.windows(12).position(|w| w == b"Test package").unwrap(); v[i] = b'X'; });
        assert_eq!(rpm_row(&d, "Header digest"), "INVALID: SHA-256 does not match");
        assert_eq!(rpm_row(&d, "Header+payload"), "INVALID: MD5 does not match");
        assert_eq!(rpm_row(&d, "Payload digest"), "valid");
    }

    #[test]
    fn rpm_changed_payload_is_invalid() {
        let d = patched(RPM_SIGNED, |v| *v.last_mut().unwrap() ^= 1);
        assert_eq!(rpm_row(&d, "Header digest"), "valid (SHA-256, SHA-1)");
        assert_eq!(rpm_row(&d, "Header+payload"), "INVALID: MD5 does not match");
        assert_eq!(rpm_row(&d, "Payload digest"), "INVALID: does not match");
    }

    #[test]
    fn rpm_truncated_payload_fails_size() {
        let d = &RPM_SIGNED[..RPM_SIGNED.len() - 7];
        assert_eq!(rpm_row(d, "Header+payload"), "INVALID: size, MD5 does not match");
    }

    #[test]
    fn pgp_v3_and_v4_key_ids() {
        let mut v3 = vec![0x89, 0, 19, 3, 5, 0];
        v3.extend([0, 0, 0, 1]);
        v3.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        v3.extend([1, 8, 0, 0, 0]);
        assert_eq!(pgp_sig(&v3).unwrap().describe(), format!("RSA/SHA-256, key ID 0102030405060708, created {}", fmt_unix(1)));
        let mut body = vec![4, 0, 1, 2, 0, 0, 0, 23, 22, 33, 4];
        body.extend(0..20u8);
        let mut v4 = vec![0xc2, body.len() as u8];
        v4.extend(body);
        assert_eq!(pgp_sig(&v4).unwrap().describe(), "RSA/SHA-1, key ID 0C0D0E0F10111213");
        assert!(pgp_sig(&v4[..9]).is_none());
        assert!(pgp_sig(b"").is_none());
    }

    fn tar_files(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (n, c) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(c.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, n, *c).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn deb_with(md5sums: &str, files: &[(&str, &[u8])]) -> Vec<Section> {
        let ctl = tar_files(&[("./control", b"Package: d\nVersion: 1\n"), ("./md5sums", md5sums.as_bytes())]);
        let mut deb = b"!<arch>\n".to_vec();
        deb.extend(ar_member("debian-binary", b"2.0\n"));
        deb.extend(ar_member("control.tar.gz", &gzip(&ctl)));
        deb.extend(ar_member("data.tar.gz", &gzip(&tar_files(files))));
        super::deb(&deb).unwrap()
    }

    #[test]
    fn deb_md5sums_from_dpkg_deb_incl_hardlink() {
        assert_eq!(text(&super::deb(DEB).unwrap(), "md5sums"), "valid (3 files)");
    }

    #[test]
    fn deb_md5sums_mismatch_and_missing() {
        let good = hex(&Md5::digest(b"x"));
        let ok = deb_with(&format!("{good}  usr/bin/demo\n"), &[("./usr/bin/demo", b"x")]);
        assert_eq!(text(&ok, "md5sums"), "valid (1 files)");
        let bad = deb_with(&format!("{good}  usr/bin/demo\n"), &[("./usr/bin/demo", b"y")]);
        assert_eq!(text(&bad, "md5sums"), "INVALID: 1 differ, 0 missing from data.tar (first: usr/bin/demo)");
        let gone = deb_with(&format!("{good}  usr/bin/gone\n"), &[("./usr/bin/demo", b"x")]);
        assert_eq!(text(&gone, "md5sums"), "INVALID: 0 differ, 1 missing from data.tar (first: usr/bin/gone)");
    }
}
