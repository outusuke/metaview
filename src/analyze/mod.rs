mod apk;
mod apksig;
mod authenticode;
mod axml;
mod bundles;
mod certs;
mod elf;
mod jarsig;
mod macho;
mod packages;
mod pe;
mod plist;

use crate::model::*;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

#[derive(Clone, Copy, PartialEq)]
enum Kind { Elf, Pe, MachO, Apk, Aab, Ipa, SplitBundle, Msix, MsixBundle, Wheel, Jar, Zip, Deb, Rpm, SquashFs, JavaClass, Dex, Script, Unknown }

fn label(k: Kind, data: &[u8]) -> &'static str {
    match k {
        Kind::Elf if data.get(8..10) == Some(b"AI") => "AppImage (ELF + SquashFS)",
        Kind::Elf => "Linux/Unix ELF binary", Kind::Pe => "Windows PE (EXE/DLL/SYS)", Kind::MachO => "macOS/iOS Mach-O",
        Kind::Apk => "Android APK", Kind::Aab => "Android App Bundle (AAB)",
        Kind::Ipa => "iOS app (IPA)", Kind::SplitBundle => "Android split APK bundle (XAPK/APKS)", Kind::Msix => "MSIX / APPX package", Kind::MsixBundle => "MSIX / APPX bundle", Kind::Wheel => "Python wheel",
        Kind::Jar => "Java JAR", Kind::Zip => "ZIP archive",
        Kind::Deb => "Debian package (.deb)", Kind::Rpm => "RPM package", Kind::SquashFs => "SquashFS image (snap)",
        Kind::JavaClass => "Java class file", Kind::Dex => "Android DEX", Kind::Script => "Script (shebang)", Kind::Unknown => "Other / unknown",
    }
}

fn detect(d: &[u8]) -> Kind {
    if d.starts_with(b"\x7fELF") { return Kind::Elf; }
    if d.starts_with(b"MZ") { return Kind::Pe; }
    if d.starts_with(b"!<arch>\n") && d.windows(13).take(200).any(|w| w == b"debian-binary") { return Kind::Deb; }
    if d.starts_with(&[0xed, 0xab, 0xee, 0xdb]) { return Kind::Rpm; }
    if d.starts_with(b"hsqs") { return Kind::SquashFs; }
    if d.starts_with(b"dex\n") { return Kind::Dex; }
    if d.starts_with(b"#!") { return Kind::Script; }
    if d.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        return if be32(d, 4).unwrap_or(0) >= 45 { Kind::JavaClass } else { Kind::MachO };
    }
    if [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe]].iter().any(|m| d.starts_with(m)) { return Kind::MachO; }
    if d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06") {
        if let Ok(z) = zip::ZipArchive::new(std::io::Cursor::new(d)) {
            let has = |n: &str| z.file_names().any(|f| f == n);
            if has("AndroidManifest.xml") { return Kind::Apk; }
            if has("BundleConfig.pb") { return Kind::Aab; }
            let any = |f: &dyn Fn(&str) -> bool| z.file_names().any(f);
            if any(&|n| n.starts_with("Payload/") && n.ends_with(".app/Info.plist") && n.matches('/').count() == 2) { return Kind::Ipa; }
            if has("AppxMetadata/AppxBundleManifest.xml") { return Kind::MsixBundle; }
            if has("AppxManifest.xml") { return Kind::Msix; }
            if has("toc.pb") || (has("manifest.json") && any(&|n| n.ends_with(".apk"))) { return Kind::SplitBundle; }
            if any(&|n| n.ends_with(".dist-info/WHEEL")) { return Kind::Wheel; }
            if has("META-INF/MANIFEST.MF") { return Kind::Jar; }
        }
        return Kind::Zip;
    }
    Kind::Unknown
}

fn mode_string(m: u32) -> String {
    let mut s = String::new();
    for (i, c) in "rwxrwxrwx".chars().enumerate() {
        s.push(if m & (1 << (8 - i)) != 0 { c } else { '-' });
    }
    format!("{s} ({:04o})", m & 0o7777)
}

fn generic(path: &Path, data: &[u8], kind_label: &str) -> Result<Vec<Section>, String> {
    let md = std::fs::metadata(path).map_err(|e| e.to_string())?;
    let mut g = Section::new("General");
    g.kv("Name", path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
    g.kv("Path", path.display());
    g.kv("Detected type", kind_label);
    let mime = gtk::gio::content_type_guess(Some(path), &data[..data.len().min(4096)]).0;
    g.kv("MIME type", mime);
    g.kv("Size", format!("{} ({} bytes)", human_size(md.len()), md.len()));
    g.kv("Permissions", mode_string(md.permissions().mode()));
    g.kv("Owner UID:GID", format!("{}:{}", md.uid(), md.gid()));
    g.kv("Modified", fmt_unix(md.mtime()));
    g.kv("Accessed", fmt_unix(md.atime()));
    g.kv("Status changed", fmt_unix(md.ctime()));
    g.kv("Inode / links", format!("{} / {}", md.ino(), md.nlink()));
    g.kv("Entropy", format!("{:.3} bits/byte", entropy(&data[..data.len().min(8 << 20)])));
    if let Ok(t) = md.created() { if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) { g.kv("Created (birth)", fmt_unix(d.as_secs() as i64)); } }
    Ok(vec![g])
}

fn hashes(path: &Path) -> Section {
    let mut h = Section::new("Hashes");
    if let Ok(mut f) = std::fs::File::open(path) {
        let (mut a, mut b, mut c) = (Md5::new(), Sha1::new(), Sha256::new());
        let mut buf = vec![0u8; 1 << 20];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 { break; }
            a.update(&buf[..n]); b.update(&buf[..n]); c.update(&buf[..n]);
        }
        h.kv("MD5", format!("{:x}", a.finalize()));
        h.kv("SHA-1", format!("{:x}", b.finalize()));
        h.kv("SHA-256", format!("{:x}", c.finalize()));
    }
    h
}

pub fn analyze(path: &Path) -> Result<Report, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    // mmap of an empty file fails; a file truncated while mapped can SIGBUS.
    let map = if len == 0 { None } else { Some(unsafe { memmap2::Mmap::map(&file) }.map_err(|e| e.to_string())?) };
    let data: &[u8] = map.as_deref().unwrap_or(&[]);
    let kind = detect(&data);
    let kl = label(kind, &data);
    let mut sections = generic(path, &data, kl)?;
    sections.push(hashes(path));

    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<Section>, String> {
        Ok(match kind {
            Kind::Elf => {
                let mut v = elf::parse(&data)?;
                if let Some(off) = elf::appimage_squashfs_offset(&data) {
                    if let Some(s) = data.get(off..).and_then(|d| packages::squashfs(d, "Embedded SquashFS (AppImage payload)")) { v.push(s); }
                }
                v
            }
            Kind::Pe => pe::parse(&data)?,
            Kind::MachO => macho::parse(&data)?,
            Kind::Apk => apk::parse(&data, false)?,
            Kind::Aab => apk::parse(&data, true)?,
            Kind::Ipa => bundles::ipa(&data)?,
            Kind::SplitBundle => bundles::split_bundle(&data)?,
            Kind::Msix => bundles::msix(&data)?,
            Kind::MsixBundle => bundles::msix_bundle(&data)?,
            Kind::Wheel => bundles::wheel(&data)?,
            Kind::Jar | Kind::Zip => packages::zip_generic(&data)?,
            Kind::Deb => packages::deb(&data)?,
            Kind::Rpm => packages::rpm(&data)?,
            Kind::SquashFs => packages::squashfs(&data, "SquashFS image").into_iter().collect(),
            Kind::JavaClass => packages::java_class(&data),
            Kind::Dex => packages::dex(&data),
            Kind::Script => packages::script(&data),
            Kind::Unknown => vec![],
        })
    }));
    match result {
        Ok(Ok(v)) => sections.extend(v),
        Ok(Err(e)) => { let mut s = Section::new("Parser error"); s.kv("Error", e); sections.push(s); }
        Err(_) => { let mut s = Section::new("Parser error"); s.kv("Error", "the file is malformed (parser aborted)"); sections.push(s); }
    }
    // APK/AAB/JAR are zips: also describe the container when it is a plain zip-derived type
    Ok(Report { kind: kl.into(), sections })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn aborted(r: &Report) -> bool {
        r.sections.iter().flat_map(|s| &s.rows).any(|(_, v)| matches!(v, Value::Text(t) if t.contains("parser aborted")))
    }

    fn with_file<T>(name: &str, bytes: &[u8], f: impl FnOnce(&Path) -> T) -> T {
        let p = std::env::temp_dir().join(format!("metaview-test-{}-{name}", std::process::id()));
        std::fs::File::create(&p).unwrap().write_all(bytes).unwrap();
        let r = f(&p);
        let _ = std::fs::remove_file(&p);
        r
    }

    #[test]
    fn detects_by_magic() {
        assert!(detect(b"\x7fELF....") == Kind::Elf);
        assert!(detect(b"MZ\x90\x00") == Kind::Pe);
        assert!(detect(b"hsqs....") == Kind::SquashFs);
        assert!(detect(b"#!/bin/sh\n") == Kind::Script);
        assert!(detect(b"dex\n035\0") == Kind::Dex);
        assert!(detect(b"plain text") == Kind::Unknown);
    }

    #[test]
    fn cafebabe_splits_java_and_fat_macho() {
        assert!(detect(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]) == Kind::JavaClass);
        assert!(detect(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]) == Kind::MachO);
    }

    #[test]
    fn empty_file() {
        let r = with_file("empty", b"", |p| analyze(p)).unwrap();
        assert_eq!(r.kind, "Other / unknown");
    }

    #[test]
    fn unknown_file_gets_generic_sections() {
        let r = with_file("text", b"hello\n", |p| analyze(p)).unwrap();
        assert!(r.sections.iter().any(|s| s.title == "Hashes"));
    }

    #[test]
    fn apk_report_includes_signature_verification() {
        let apk = include_bytes!("testdata/ec-p256.apk");
        let r = with_file("signed.apk", apk, |p| analyze(p)).unwrap();
        assert_eq!(r.kind, "Android APK");
        let sg = r.sections.iter().find(|s| s.title == "Signing").unwrap();
        assert!(sg.rows.iter().any(|(k, v)| k == "v2 verification" && matches!(v, Value::Text(t) if t.starts_with("valid"))));
        assert!(r.sections.iter().any(|s| s.title == "Signing certificate"));
    }

    #[test]
    fn missing_file_is_an_error() {
        assert!(analyze(Path::new("/nonexistent/metaview-test")).is_err());
    }

    #[test]
    fn truncated_elf_never_aborts_the_parser() {
        let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        for cut in [4, 16, 52, 64, 120, 1000, exe.len() / 3, exe.len() - 1] {
            let r = with_file("elf", &exe[..cut], |p| analyze(p)).unwrap();
            assert!(!aborted(&r), "parser aborted at cut {cut}");
        }
    }

    #[test]
    fn garbage_after_each_magic_never_aborts_the_parser() {
        let magics: [&[u8]; 8] = [b"\x7fELF", b"MZ", b"PK\x03\x04", b"!<arch>\ndebian-binary", &[0xed, 0xab, 0xee, 0xdb], b"hsqs", &[0xca, 0xfe, 0xba, 0xbe], b"dex\n"];
        for (i, m) in magics.iter().enumerate() {
            let mut b = m.to_vec();
            b.extend((0..4096u32).map(|x| (x.wrapping_mul(2654435761) >> 24) as u8));
            let r = with_file(&format!("g{i}"), &b, |p| analyze(p)).unwrap();
            assert!(!aborted(&r), "parser aborted for magic #{i}");
        }
    }
}
