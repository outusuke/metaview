//! Linux/Android package & container formats: deb, rpm, SquashFS (snap), Java class, DEX, scripts, jar/zip.
use crate::model::*;
use std::collections::HashMap;
use std::io::{self, Cursor, Read, Write};

// ------------------------------------------------------------------ deb
const MAX_UNPACKED: usize = 512 << 20;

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

fn decompress(name: &str, body: &[u8], limit: usize) -> Result<Vec<u8>, String> {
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
    if let Some((n, b)) = members.iter().find(|(n, _)| n.starts_with("control.tar")) {
        let tar = decompress(n, b, MAX_UNPACKED)?;
        let mut ar = tar::Archive::new(Cursor::new(tar));
        let mut ctl = String::new();
        let mut ctl_files = Vec::new();
        for e in ar.entries().map_err(|e| e.to_string())?.flatten() {
            let mut e = e;
            let path = e.path().map(|p| p.to_string_lossy().trim_start_matches("./").to_string()).unwrap_or_default();
            if path.is_empty() { continue; }
            ctl_files.push(path.clone());
            if path == "control" { e.read_to_string(&mut ctl).ok(); }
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
    }
    if let Some((n, b)) = members.iter().find(|(n, _)| n.starts_with("data.tar")) {
        match decompress(n, b, MAX_UNPACKED) {
            Ok(tar) => {
                let mut ar = tar::Archive::new(Cursor::new(tar));
                let (mut total, mut list) = (0u64, Vec::new());
                if let Ok(es) = ar.entries() {
                    for e in es.flatten() {
                        total += e.size();
                        list.push(format!("{}  ({})", e.path().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(), human_size(e.size())));
                    }
                }
                s.kv("Installed size (payload)", human_size(total));
                files.list("Files", list);
            }
            Err(e) => { s.kv("Payload", format!("not listed: {e}")); }
        }
    }
    let mut v = vec![s];
    v.extend(out);
    if !files.is_empty() { v.push(files); }
    Ok(v)
}

// ------------------------------------------------------------------ rpm
enum Tag { S(String), A(Vec<String>), I(Vec<u64>) }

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
    let (h, _) = rpm_header(d, (end + 7) & !7)?;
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
    s.kv("Signed (RSA/PGP header)", yn(sig.contains_key(&268) || sig.contains_key(&269) || sig.contains_key(&1002) || sig.contains_key(&1003)));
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
}
