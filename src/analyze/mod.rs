mod animation;
mod apk;
mod apkres;
mod apksig;
mod archives;
mod audio;
mod authenticode;
mod axml;
mod bundles;
mod cabfile;
mod certfile;
mod container;
mod certs;
mod cicfg;
mod credfile;
mod docs;
mod dmg;
mod fonts;
mod images;
mod imgextra;
mod dsstore;
mod elf;
mod elfcore;
mod jarsig;
mod macho;
mod dex;
mod diskimg;
mod email;
mod extfs;
mod fits;
mod gettext;
mod flatpak;
mod appentry;
mod kdbx;
mod cad;
mod bio;
mod calendar;
mod comics;
mod configtext;
mod geo;
mod gitfiles;
mod javaclass;
mod har;
mod keystore;
mod arrow;
mod avro;
mod orc;
mod parquet;
mod pyc;
mod rawcam;
mod regfile;
mod rtf;
mod sbom;
mod textdata;
mod tfstate;
mod tzif;
mod vpnconf;
mod asf;
mod audiometa;
mod audiomisc;
mod binmisc;
mod oldarch;
mod docmisc;
mod dotnet;
mod devfiles;
mod gobuild;
mod rustaudit;
mod scene3d;
mod mdmprofile;
mod avi;
mod dicom;
mod djvu;
mod dvi;
mod gis;
mod imgmisc;
mod mpegps;
mod nifti;
mod oggvideo;
mod evtx;
mod playlist;
mod postscript;
mod prefetch;
mod stata;
mod statpkg;
mod tiff;
mod warc;
mod zim;
mod shortcut;
mod streams;
mod subtitle;
mod unixarch;
mod linuxfs;
mod kube;
mod lnk;
mod mesh3d;
mod mbox;
mod extrafmt;
mod minidump;
mod ovf;
mod creative;
mod feeds;
mod opc;
mod imgvec;
mod partitions;
mod threemf;
mod tnef;
mod mobi;
mod midi;
mod netcdf;
mod matfile;
mod notebook;
mod onnx;
mod pgp;
mod pydata;
mod sshkey;
mod netcap;
mod lockfiles;
mod manifests;
mod mlmodel;
mod officereview;
mod ole;
mod packages;
mod pdf;
mod pdfstruct;
mod pe;
mod pehash;
mod plist;
mod sqlite;
mod svg;
mod torrent;
mod video;
mod videometa;
mod wasm;
mod xar;
mod winmsi;

use crate::model::*;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

#[derive(Clone, Copy, PartialEq)]
enum Kind { Elf, Pe, MachO, Apk, Aab, Ipa, SplitBundle, Msix, MsixBundle, Audio, Video, Font, Epub, Msi, Ole, Cert, Sqlite, Torrent, Svg, Cab, Wasm, WebExt, Xar, Dmg, Lnk, Flatpak, DiskImage, MlModel, Netcap, AppEntry, SshKey, Kdbx, PyData, Pgp, Onnx, Notebook, Calendar, Geo, Keystore, Pyc, Subtitle, UnixArchive, Parquet, Avro, Orc, GitFile, Email, Container, Manifest, Lockfile, Sbom, Arrow, Har, ExtFs, LinuxFs, Fits, Mat, NetCdf, Mesh, Cad, Profile, Tzif, Gettext, Vpn, Cred, Reg, TfState, Kube, CiCfg, RawCam, Midi, Rtf, Flv, Ts, DsStore, Mbox, Shortcut, Warc, Djvu, Evtx, Prefetch, Avi, Asf, ImgMisc, BinMisc, OldArch, DocMisc, DevFile, Scene3d, Mdm, MpegPs, OggVideo, AudioMisc, PostScript, Dvi, Gis, Zim, Bio, Comic, Icc, Playlist, Mobi, Text, Config, Minidump, Extra, Ovf, Partitions, Threemf, Tnef, Feed, ImgVec, Creative, Opc, StatPkg, Dicom, Nifti, Stata, Tar, Gzip, Xz, Zstd, SevenZ, Rar, Iso, Pdf, Image, Wheel, Docx, Xlsx, Pptx, Odf, Nupkg, Vsix, Crx, Jar, Zip, Deb, Rpm, SquashFs, JavaClass, Dex, Script, Unknown }

fn label(k: Kind, data: &[u8]) -> &'static str {
    match k {
        Kind::Elf if data.get(8..10) == Some(b"AI") => "AppImage (ELF + SquashFS)",
        Kind::Elf => if data.get(16) == Some(&4) { "Linux core dump" } else { "Linux/Unix ELF binary" }, Kind::Pe => "Windows PE (EXE/DLL/SYS)", Kind::MachO => "macOS/iOS Mach-O",
        Kind::Apk => "Android APK", Kind::Aab => "Android App Bundle (AAB)",
        Kind::Ipa => "iOS app (IPA)", Kind::SplitBundle => "Android split APK bundle (XAPK/APKS)", Kind::Msix => "MSIX / APPX package", Kind::MsixBundle => "MSIX / APPX bundle", Kind::Pdf => "PDF document", Kind::Audio => audio_label(data), Kind::Video => "Video (MP4 / QuickTime / Matroska / WebM)", Kind::Font => fonts::label(data), Kind::Lnk => "Windows shortcut (.lnk)", Kind::Flatpak => "Flatpak bundle", Kind::DiskImage => diskimg::label(data), Kind::MlModel => mlmodel::label(data), Kind::Netcap => netcap::label(data), Kind::AppEntry => appentry::label(data), Kind::SshKey => sshkey::label(data), Kind::Kdbx => kdbx::label(data), Kind::PyData => pydata::label(data), Kind::Pgp => pgp::label(data), Kind::Onnx => "ONNX model", Kind::Notebook => "Jupyter notebook", Kind::Calendar => calendar::label(data), Kind::Geo => geo::label(data), Kind::Keystore => keystore::label(data), Kind::Pyc => pyc::label(), Kind::Subtitle => subtitle::label(data), Kind::UnixArchive => unixarch::label(data), Kind::Parquet => parquet::label(), Kind::Avro => avro::label(), Kind::Orc => orc::label(), Kind::GitFile => gitfiles::label(data), Kind::Email => email::label(), Kind::Container => container::label(), Kind::Manifest => manifests::label(data), Kind::Lockfile => lockfiles::label(data), Kind::Sbom => sbom::label(data), Kind::Arrow => arrow::label(data), Kind::Har => har::label(), Kind::ExtFs => extfs::label(data), Kind::LinuxFs => linuxfs::label(data), Kind::Fits => fits::label(), Kind::Mat => matfile::label(data), Kind::NetCdf => netcdf::label(data), Kind::Mesh => mesh3d::label(data), Kind::Cad => cad::label(data), Kind::Profile => bundles::profile_label(data), Kind::Mdm => mdmprofile::label(), Kind::Tzif => tzif::label(), Kind::Gettext => gettext::label(), Kind::Vpn => vpnconf::label(data), Kind::Cred => credfile::label(data), Kind::Reg => regfile::label(), Kind::TfState => tfstate::label(), Kind::Kube => kube::label(data), Kind::CiCfg => cicfg::label(data), Kind::RawCam => rawcam::label(data), Kind::Midi => midi::label(), Kind::Rtf => rtf::label(), Kind::Flv => streams::label_flv(), Kind::Ts => streams::label_ts(data), Kind::DsStore => dsstore::label(), Kind::Mbox => mbox::label(), Kind::Shortcut => shortcut::label(data), Kind::Warc => warc::label(data), Kind::Djvu => djvu::label(data), Kind::Evtx => evtx::label(data), Kind::Prefetch => prefetch::label(data), Kind::Avi => avi::label(data), Kind::Asf => asf::label(data), Kind::ImgMisc => imgmisc::label(data), Kind::BinMisc => binmisc::label(data), Kind::OldArch => oldarch::label(data), Kind::DocMisc => docmisc::label(data), Kind::DevFile => devfiles::label(data), Kind::Scene3d => scene3d::label(data), Kind::MpegPs => mpegps::label(data), Kind::OggVideo => oggvideo::label(data), Kind::AudioMisc => audiomisc::label(data), Kind::PostScript => postscript::label(data), Kind::Dvi => dvi::label(data), Kind::Gis => gis::label(data), Kind::Zim => zim::label(data), Kind::Bio => bio::label(data), Kind::Comic => comics::label(), Kind::Icc => "ICC colour profile", Kind::Playlist => playlist::label(data), Kind::Mobi => mobi::label(data), Kind::Text => textdata::label(data), Kind::Config => configtext::label(data), Kind::Minidump => minidump::label(data), Kind::Extra => extrafmt::label(data), Kind::Ovf => ovf::label(data), Kind::Partitions => partitions::label(data), Kind::Threemf => threemf::label(), Kind::Tnef => tnef::label(), Kind::Feed => feeds::label(data), Kind::ImgVec => imgvec::label(data), Kind::Creative => creative::label(data), Kind::Opc => opc::label(data), Kind::StatPkg => statpkg::label(data), Kind::Dicom => dicom::label(data), Kind::Nifti => nifti::label(data), Kind::Stata => stata::label(data), Kind::Epub => "EPUB e-book", Kind::Msi => "Windows Installer (MSI)", Kind::Cert => "X.509 certificate / PEM file", Kind::Sqlite => "SQLite database", Kind::Ole => ole::kind_label(data), Kind::Torrent => "BitTorrent metainfo (.torrent)", Kind::Svg => "SVG image", Kind::Cab => "Microsoft Cabinet (.cab)", Kind::Wasm => "WebAssembly module", Kind::WebExt => "Browser extension (WebExtension)", Kind::Xar => xar::label(data), Kind::Dmg => "Apple disk image (DMG)", Kind::Image => image_label(data), Kind::Tar => "tar archive", Kind::Gzip => "gzip compressed data", Kind::Xz => "xz compressed data", Kind::Zstd => "Zstandard compressed data", Kind::SevenZ => "7-Zip archive", Kind::Rar => "RAR archive", Kind::Iso => "ISO 9660 disc image", Kind::Wheel => "Python wheel",
        Kind::Docx => "Word document (OOXML)", Kind::Xlsx => "Excel workbook (OOXML)", Kind::Pptx => "PowerPoint presentation (OOXML)", Kind::Odf => "OpenDocument file", Kind::Nupkg => "NuGet package",
        Kind::Vsix => "VS Code / Visual Studio extension (VSIX)", Kind::Crx => "Chrome extension (CRX)",
        Kind::Jar => "Java JAR", Kind::Zip => "ZIP archive",
        Kind::Deb => "Debian package (.deb)", Kind::Rpm => "RPM package", Kind::SquashFs => "SquashFS image (snap)",
        Kind::JavaClass => "Java class file", Kind::Dex => "Android DEX", Kind::Script => "Script (shebang)", Kind::Unknown => "Other / unknown",
    }
}

fn audio_label(d: &[u8]) -> &'static str { audio::sniff(d).map_or("Audio", audio::label) }
fn image_label(d: &[u8]) -> &'static str { images::sniff(d).map_or("Image", images::label) }

fn detect(d: &[u8]) -> Kind {
    if warc::sniff(d) { return Kind::Warc; }
    if djvu::sniff(d) { return Kind::Djvu; }
    if evtx::sniff(d) { return Kind::Evtx; }
    if prefetch::sniff(d) { return Kind::Prefetch; }
    if avi::sniff(d) { return Kind::Avi; }
    if asf::sniff(d) { return Kind::Asf; }
    if mpegps::sniff(d) { return Kind::MpegPs; }
    if oggvideo::sniff(d) { return Kind::OggVideo; }
    if audiomisc::sniff(d) { return Kind::AudioMisc; }
    if postscript::sniff(d) { return Kind::PostScript; }
    if dvi::sniff(d) { return Kind::Dvi; }
    if gis::sniff(d) { return Kind::Gis; }
    if zim::sniff(d) { return Kind::Zim; }
    if dicom::sniff(d) { return Kind::Dicom; }
    if bio::sniff(d) { return Kind::Bio; }
    if mobi::sniff(d) { return Kind::Mobi; }
    if minidump::sniff(d) { return Kind::Minidump; }
    if extrafmt::sniff(d) { return Kind::Extra; }
    if ovf::sniff_xml(d) { return Kind::Ovf; }
    if imgextra::icc_sniff(d) { return Kind::Icc; }
    if playlist::sniff(d) { return Kind::Playlist; }
    if stata::sniff(d) { return Kind::Stata; }
    if statpkg::sniff(d) { return Kind::StatPkg; }
    if nifti::sniff(d) { return Kind::Nifti; }
    if regfile::sniff(d) { return Kind::Reg; }
    if arrow::sniff(d) { return Kind::Arrow; }
    if mdmprofile::sniff(d) { return Kind::Mdm; }
    if bundles::profile_sniff(d) { return Kind::Profile; }
    if tzif::sniff(d) { return Kind::Tzif; }
    if gettext::sniff(d) { return Kind::Gettext; }
    if extfs::sniff(d) { return Kind::ExtFs; }
    if linuxfs::sniff(d) { return Kind::LinuxFs; }
    if fits::sniff(d) { return Kind::Fits; }
    if matfile::sniff(d) { return Kind::Mat; }
    if netcdf::sniff(d) { return Kind::NetCdf; }
    if d.starts_with(b"\x7fELF") { return Kind::Elf; }
    if d.starts_with(b"MZ") { return Kind::Pe; }
    if d.starts_with(b"!<arch>\n") && d.windows(13).take(200).any(|w| w == b"debian-binary") { return Kind::Deb; }
    if d.starts_with(&[0xed, 0xab, 0xee, 0xdb]) { return Kind::Rpm; }
    if d.starts_with(b"Cr24") { return Kind::Crx; }
    if rawcam::sniff(d) { return Kind::RawCam; }
    if midi::sniff(d) { return Kind::Midi; }
    if dsstore::sniff(d) { return Kind::DsStore; }
    if shortcut::sniff(d) { return Kind::Shortcut; }
    if mbox::sniff(d) { return Kind::Mbox; }
    if streams::sniff_flv(d) { return Kind::Flv; }
    if streams::sniff_ts(d) { return Kind::Ts; }
    if rtf::sniff(d) { return Kind::Rtf; }
    if images::sniff(d).is_some() { return Kind::Image; }
    if imgmisc::sniff(d) { return Kind::ImgMisc; }
    if binmisc::sniff(d) { return Kind::BinMisc; }
    if oldarch::sniff(d) { return Kind::OldArch; }
    if docmisc::sniff(d) { return Kind::DocMisc; }
    if devfiles::sniff(d) { return Kind::DevFile; }
    if scene3d::sniff(d) { return Kind::Scene3d; }
    if d.starts_with(&[0x1f, 0x8b, 0x08]) { return Kind::Gzip; }
    if d.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) { return Kind::Xz; }
    if d.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) { return Kind::Zstd; }
    if d.starts_with(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]) { return Kind::SevenZ; }
    if d.starts_with(b"Rar!\x1a\x07") { return Kind::Rar; }
    if d.get(0x8001..0x8006) == Some(b"CD001") { return Kind::Iso; }
    if d.starts_with(b"hsqs") { return Kind::SquashFs; }
    if d.starts_with(b"dex\n") { return Kind::Dex; }
    if d.starts_with(b"#!") { return Kind::Script; }
    if d.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        return if be32(d, 4).unwrap_or(0) >= 45 { Kind::JavaClass } else { Kind::MachO };
    }
    if [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe]].iter().any(|m| d.starts_with(m)) { return Kind::MachO; }
    if d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06") {
        if let Ok(mut z) = zip::ZipArchive::new(std::io::Cursor::new(d)) {
            let mime = z.by_name("mimetype").ok().map(|f| {
                let mut m = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(f, 128), &mut m).ok();
                m
            }).unwrap_or_default();
            if mime.starts_with(b"application/vnd.oasis.opendocument.") { return Kind::Odf; }
            if mime == b"application/epub+zip" { return Kind::Epub; }
            let has = |n: &str| z.file_names().any(|f| f == n);
            if has("AndroidManifest.xml") { return Kind::Apk; }
            if has("BundleConfig.pb") { return Kind::Aab; }
            let any = |f: &dyn Fn(&str) -> bool| z.file_names().any(f);
            if any(&|n| n.starts_with("Payload/") && n.ends_with(".app/Info.plist") && n.matches('/').count() == 2) { return Kind::Ipa; }
            if has("AppxMetadata/AppxBundleManifest.xml") { return Kind::MsixBundle; }
            if has("AppxManifest.xml") { return Kind::Msix; }
            if has("toc.pb") || (has("manifest.json") && any(&|n| n.ends_with(".apk"))) { return Kind::SplitBundle; }
            if any(&|n| n.ends_with(".dist-info/WHEEL")) { return Kind::Wheel; }
            if has("extension.vsixmanifest") { return Kind::Vsix; }
            if any(&|n| !n.contains('/') && n.ends_with(".nuspec")) { return Kind::Nupkg; }
            if has("word/document.xml") { return Kind::Docx; }
            if has("xl/workbook.xml") || has("xl/workbook.bin") { return Kind::Xlsx; }
            if has("ppt/presentation.xml") { return Kind::Pptx; }
            let manifest = has("manifest.json");
            if has("META-INF/MANIFEST.MF") { return Kind::Jar; }
            if geo::is_kmz(z.file_names()) { return Kind::Geo; }
            if pydata::is_torch_zip(z.file_names()) || pydata::is_npz(z.file_names()) { return Kind::PyData; }
            if manifest && docs::webext_manifest(&mut z).is_some() { return Kind::WebExt; }
            if threemf::is_3mf(z.file_names()) { return Kind::Threemf; }
            if creative::zip_kind(z.file_names()).is_some() { return Kind::Creative; }
            if opc::kind(z.file_names()).is_some() { return Kind::Opc; }
            if scene3d::zip_names_are_usdz(z.file_names()) { return Kind::Scene3d; }
            if comics::is_comic(z.file_names()) { return Kind::Comic; }
        }
        return Kind::Zip;
    }
    if tnef::sniff(d) { return Kind::Tnef; }
    if imgvec::sniff(d) { return Kind::ImgVec; }
    if ovf::sniff_ova(d) { return Kind::Ovf; }
    if archives::is_tar(d) { return if container::sniff(d) { Kind::Container } else { Kind::Tar }; }
    if video::is_matroska(d) || (video::is_iso_bmff(d) && video::has_video_track(d)) { return Kind::Video; }
    if audio::sniff(d).is_some() { return Kind::Audio; }
    if fonts::sniff(d) { return Kind::Font; }
    if sqlite::sniff(d) { return Kind::Sqlite; }
    if winmsi::sniff(d) { return Kind::Msi; }
    if lnk::sniff(d) { return Kind::Lnk; }
    if flatpak::sniff(d) { return Kind::Flatpak; }
    if diskimg::sniff(d) { return Kind::DiskImage; }
    if netcap::sniff(d) { return Kind::Netcap; }
    if appentry::which(d).is_some() { return Kind::AppEntry; }
    if mlmodel::is_gguf(d) || mlmodel::is_safetensors(d) { return Kind::MlModel; }
    if xar::sniff(d) { return Kind::Xar; }
    if dmg::sniff(d) { return Kind::Dmg; }
    if cabfile::sniff(d) { return Kind::Cab; }
    if wasm::sniff(d) { return Kind::Wasm; }
    if ole::sniff(d) { return Kind::Ole; }
    if sshkey::sniff(d) { return Kind::SshKey; }
    if pgp::sniff(d) { return Kind::Pgp; }
    if notebook::sniff(d) { return Kind::Notebook; }
    if calendar::sniff(d) { return Kind::Calendar; }
    if geo::sniff(d).is_some() { return Kind::Geo; }
    if onnx::sniff(d) { return Kind::Onnx; }
    if kdbx::sniff(d) { return Kind::Kdbx; }
    if pydata::is_npy(d) || pydata::is_pickle(d) { return Kind::PyData; }
    if keystore::sniff(d) { return Kind::Keystore; }
    if pyc::sniff(d) { return Kind::Pyc; }
    if parquet::sniff(d) { return Kind::Parquet; }
    if avro::sniff(d) { return Kind::Avro; }
    if orc::sniff(d) { return Kind::Orc; }
    if gitfiles::sniff(d) { return Kind::GitFile; }
    if unixarch::sniff(d) { return Kind::UnixArchive; }
    if subtitle::sniff(d) { return Kind::Subtitle; }
    if email::sniff(d) { return Kind::Email; }
    if cad::sniff(d) { return Kind::Cad; }
    if vpnconf::sniff(d) { return Kind::Vpn; }
    if credfile::sniff(d) { return Kind::Cred; }
    if tfstate::sniff(d) { return Kind::TfState; }
    if kube::sniff(d) { return Kind::Kube; }
    if cicfg::sniff(d) { return Kind::CiCfg; }
    if har::sniff(d) { return Kind::Har; }
    if sbom::sniff(d) { return Kind::Sbom; }
    if lockfiles::sniff(d) { return Kind::Lockfile; }
    if manifests::sniff(d) { return Kind::Manifest; }
    if certfile::sniff(d) { return Kind::Cert; }
    if torrent::sniff(d) { return Kind::Torrent; }
    if svg::sniff(d) { return Kind::Svg; }
    if mesh3d::sniff(d) { return Kind::Mesh; }
    if d[..d.len().min(1024)].windows(5).any(|w| w == b"%PDF-") { return Kind::Pdf; }
    if configtext::sniff(d) { return Kind::Config; }
    if feeds::sniff(d) { return Kind::Feed; }
    if creative::sniff_fb2(d) { return Kind::Creative; }
    if textdata::sniff(d) { return Kind::Text; }
    if partitions::sniff(d) { return Kind::Partitions; }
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

pub fn analyze(path: &Path) -> Result<Report, String> { run(path, false) }

/// Format-specific details only: no general file facts and no hashing, so it stays fast on large files.
pub fn summarize(path: &Path) -> Result<Report, String> { run(path, true) }

fn run(path: &Path, summary: bool) -> Result<Report, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    // mmap of an empty file fails; a file truncated while mapped can SIGBUS.
    let map = if len == 0 { None } else { Some(unsafe { memmap2::Mmap::map(&file) }.map_err(|e| e.to_string())?) };
    let data: &[u8] = map.as_deref().unwrap_or(&[]);
    let kind = detect(&data);
    let kl = label(kind, &data);
    let mut sections = if summary { Vec::new() } else { generic(path, &data, kl)? };
    if !summary { sections.push(hashes(path)); }

    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<Section>, String> {
        Ok(match kind {
            Kind::Elf => {
                let mut v = elf::parse(&data)?;
                if let Some(off) = elf::appimage_squashfs_offset(&data) {
                    if let Some(s) = data.get(off..).and_then(|d| packages::squashfs(d, "Embedded SquashFS (AppImage payload)")) { v.push(s); }
                }
                v.extend(gobuild::sections(&data));
                v.extend(rustaudit::sections(&data));
                v
            }
            Kind::Pe => { let mut v = pe::parse(&data)?; v.extend(gobuild::sections(&data)); v }
            Kind::MachO => { let mut v = macho::parse(&data)?; v.extend(gobuild::sections(&data)); v }
            Kind::Apk => apk::parse(&data, false)?,
            Kind::Aab => apk::parse(&data, true)?,
            Kind::Ipa => bundles::ipa(&data)?,
            Kind::SplitBundle => bundles::split_bundle(&data)?,
            Kind::Msix => bundles::msix(&data)?,
            Kind::MsixBundle => bundles::msix_bundle(&data)?,
            Kind::Pdf => pdf::parse(&data)?,
            Kind::Tar => archives::tar(&data)?,
            Kind::Audio => audio::parse(&data)?,
            Kind::Gzip => archives::compressed(&data, "gz", &|r| label(detect(r), r))?,
            Kind::Xz => archives::compressed(&data, "xz", &|r| label(detect(r), r))?,
            Kind::Zstd => archives::compressed(&data, "zst", &|r| label(detect(r), r))?,
            Kind::SevenZ => archives::sevenz(&data)?,
            Kind::Rar => archives::rar(&data)?,
            Kind::Iso => archives::iso(&data)?,
            Kind::Image => images::parse(&data)?,
            Kind::Wheel => bundles::wheel(&data)?,
            Kind::Docx | Kind::Xlsx | Kind::Pptx => docs::ooxml(&data)?,
            Kind::Odf => docs::odf(&data)?,
            Kind::Epub => docs::epub(&data)?,
            Kind::Video => if video::is_matroska(&data) { video::matroska(&data)? } else { video::mp4(&data)? },
            Kind::Font => fonts::parse(&data)?,
            Kind::Msi => winmsi::parse(&data)?,
            Kind::Cert => certfile::parse(&data)?,
            Kind::Sqlite => sqlite::parse(&data)?,
            Kind::Ole => ole::parse(&data)?,
            Kind::Torrent => torrent::parse(&data)?,
            Kind::Svg => svg::parse(&data)?,
            Kind::Cab => cabfile::parse(&data)?,
            Kind::Wasm => wasm::parse(&data)?,
            Kind::WebExt => docs::webext(&data)?,
            Kind::Xar => xar::parse(&data)?,
            Kind::Dmg => dmg::parse(&data)?,
            Kind::Lnk => lnk::parse(&data)?,
            Kind::Flatpak => flatpak::parse(&data)?,
            Kind::DiskImage => diskimg::parse(&data)?,
            Kind::MlModel => mlmodel::parse(&data)?,
            Kind::Netcap => netcap::parse(&data)?,
            Kind::AppEntry => appentry::parse(&data)?,
            Kind::SshKey => sshkey::parse(&data)?,
            Kind::Kdbx => kdbx::parse(&data)?,
            Kind::PyData => pydata::parse(&data)?,
            Kind::Pgp => pgp::parse(&data)?,
            Kind::Onnx => onnx::parse(&data)?,
            Kind::Notebook => notebook::parse(&data)?,
            Kind::Calendar => calendar::parse(&data)?,
            Kind::Geo => geo::parse(&data)?,
            Kind::Keystore => keystore::parse(&data)?,
            Kind::Pyc => pyc::parse(&data)?,
            Kind::Subtitle => subtitle::parse(&data)?,
            Kind::UnixArchive => unixarch::parse(&data)?,
            Kind::Parquet => parquet::parse(&data)?,
            Kind::Avro => avro::parse(&data)?,
            Kind::Orc => orc::parse(&data)?,
            Kind::GitFile => gitfiles::parse(&data)?,
            Kind::Email => email::parse(&data)?,
            Kind::Container => container::parse(&data)?,
            Kind::Manifest => manifests::parse(&data)?,
            Kind::Lockfile => lockfiles::parse(&data)?,
            Kind::Sbom => sbom::parse(&data)?,
            Kind::Arrow => arrow::parse(&data)?,
            Kind::Har => har::parse(&data)?,
            Kind::ExtFs => extfs::parse(&data)?,
            Kind::LinuxFs => linuxfs::parse(&data)?,
            Kind::Fits => fits::parse(&data)?,
            Kind::Mat => matfile::parse(&data)?,
            Kind::NetCdf => netcdf::parse(&data)?,
            Kind::Mesh => mesh3d::parse(&data)?,
            Kind::Cad => cad::parse(&data)?,
            Kind::Profile => bundles::profile(&data)?,
            Kind::Mdm => mdmprofile::parse(&data)?,
            Kind::Tzif => tzif::parse(&data)?,
            Kind::Gettext => gettext::parse(&data)?,
            Kind::Vpn => vpnconf::parse(&data)?,
            Kind::Cred => credfile::parse(&data)?,
            Kind::Reg => regfile::parse(&data)?,
            Kind::TfState => tfstate::parse(&data)?,
            Kind::Kube => kube::parse(&data)?,
            Kind::CiCfg => cicfg::parse(&data)?,
            Kind::RawCam => rawcam::parse(&data)?,
            Kind::Midi => midi::parse(&data)?,
            Kind::Rtf => rtf::parse(&data)?,
            Kind::Flv => streams::parse_flv(&data)?,
            Kind::Ts => streams::parse_ts(&data)?,
            Kind::DsStore => dsstore::parse(&data)?,
            Kind::Mbox => mbox::parse(&data)?,
            Kind::Shortcut => shortcut::parse(&data)?,
            Kind::Warc => warc::parse(&data)?,
            Kind::Djvu => djvu::parse(&data)?,
            Kind::Evtx => evtx::parse(&data)?,
            Kind::Prefetch => prefetch::parse(&data)?,
            Kind::Avi => avi::parse(&data)?,
            Kind::Asf => asf::parse(&data)?,
            Kind::ImgMisc => imgmisc::parse(&data)?,
            Kind::BinMisc => binmisc::parse(&data)?,
            Kind::OldArch => oldarch::parse(&data)?,
            Kind::DocMisc => docmisc::parse(&data)?,
            Kind::DevFile => devfiles::parse(&data)?,
            Kind::Scene3d => scene3d::parse(&data)?,
            Kind::MpegPs => mpegps::parse(&data)?,
            Kind::OggVideo => oggvideo::parse(&data)?,
            Kind::AudioMisc => audiomisc::parse(&data)?,
            Kind::PostScript => postscript::parse(&data)?,
            Kind::Dvi => dvi::parse(&data)?,
            Kind::Gis => gis::parse(&data)?,
            Kind::Zim => zim::parse(&data)?,
            Kind::Dicom => dicom::parse(&data)?,
            Kind::Bio => bio::parse(&data)?,
            Kind::Comic => comics::parse(&data)?,
            Kind::Icc => imgextra::icc_section(&data).into_iter().collect(),
            Kind::Playlist => playlist::parse(&data)?,
            Kind::Mobi => mobi::parse(&data)?,
            Kind::Text => textdata::parse(&data)?,
            Kind::Config => configtext::parse(&data)?,
            Kind::Minidump => minidump::parse(&data)?,
            Kind::Extra => extrafmt::parse(&data)?,
            Kind::Ovf => ovf::parse(&data)?,
            Kind::Partitions => partitions::parse(&data)?,
            Kind::Threemf => threemf::parse(&data)?,
            Kind::Tnef => tnef::parse(&data)?,
            Kind::Feed => feeds::parse(&data)?,
            Kind::ImgVec => imgvec::parse(&data)?,
            Kind::Creative => creative::parse(&data)?,
            Kind::Opc => opc::parse(&data)?,
            Kind::StatPkg => statpkg::parse(&data)?,
            Kind::Stata => stata::parse(&data)?,
            Kind::Nifti => nifti::parse(&data)?,
            Kind::Nupkg => docs::nupkg(&data)?,
            Kind::Vsix => docs::vsix(&data)?,
            Kind::Crx => docs::crx(&data)?,
            Kind::Jar | Kind::Zip => packages::zip_generic(&data)?,
            Kind::Deb => packages::deb(&data)?,
            Kind::Rpm => packages::rpm(&data)?,
            Kind::SquashFs => packages::squashfs(&data, "SquashFS image").into_iter().collect(),
            Kind::JavaClass => javaclass::parse(&data).unwrap_or_else(|_| packages::java_class(&data)),
            Kind::Dex => dex::parse(&data).unwrap_or_else(|_| packages::dex(&data)),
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
        let noise: Vec<u8> = (0..3000u32).map(|x| (x.wrapping_mul(2654435761) >> 24) as u8).collect();
        assert!(detect(&noise) == Kind::Unknown);
    }

    #[test]
    fn detects_zip_derived_formats() {
        assert!(detect(include_bytes!("testdata/doc.docx")) == Kind::Docx);
        assert!(detect(include_bytes!("testdata/book.xlsx")) == Kind::Xlsx);
        assert!(detect(include_bytes!("testdata/deck.pptx")) == Kind::Pptx);
        assert!(detect(include_bytes!("testdata/doc.odt")) == Kind::Odf);
        assert!(detect(include_bytes!("testdata/book.epub")) == Kind::Epub);
        assert!(detect(include_bytes!("testdata/vid_test.mp4")) == Kind::Video);
        assert!(detect(include_bytes!("testdata/vid_test.mkv")) == Kind::Video);
        assert!(detect(include_bytes!("testdata/vid_test.webm")) == Kind::Video);
        assert!(detect(include_bytes!("testdata/inst_test.msi")) == Kind::Msi);
        assert!(detect(include_bytes!("testdata/legacy_test.doc")) == Kind::Ole);
        assert!(detect(include_bytes!("testdata/legacy_test.xls")) == Kind::Ole);
        assert!(detect(include_bytes!("testdata/multi_test.torrent")) == Kind::Torrent);
        assert!(detect(include_bytes!("testdata/svg_plain.svg")) == Kind::Svg);
        assert!(detect(include_bytes!("testdata/cab_mszip.cab")) == Kind::Cab);
        assert!(detect(include_bytes!("testdata/ext_test.xpi")) == Kind::WebExt);
        assert!(detect(include_bytes!("testdata/pkg_test.pkg")) == Kind::Xar);
        assert!(detect(include_bytes!("testdata/disk_test.dmg")) == Kind::Dmg);
        assert!(detect(include_bytes!("testdata/link_test.lnk")) == Kind::Lnk);
        assert!(detect(include_bytes!("testdata/flatpak_basic.flatpak")) == Kind::Flatpak);
        assert!(detect(include_bytes!("testdata/disk_child.qcow2")) == Kind::DiskImage);
        assert!(detect(include_bytes!("testdata/model_tiny.gguf")) == Kind::MlModel);
        assert!(detect(include_bytes!("testdata/net_test.pcapng")) == Kind::Netcap);
        assert!(detect(b"[Desktop Entry]\nName=x\nExec=x\n") == Kind::AppEntry);
        assert!(detect(include_bytes!("testdata/ssh_ed25519_pw.key")) == Kind::SshKey);
        assert!(detect(include_bytes!("testdata/keepass_v4.kdbx")) == Kind::Kdbx);
        assert!(detect(include_bytes!("testdata/model_tiny.onnx")) == Kind::Onnx);
        assert!(detect(include_bytes!("testdata/notebook_test.ipynb")) == Kind::Notebook);
        for f in [&include_bytes!("testdata/ks_test.jks")[..], include_bytes!("testdata/ks_java.p12"), include_bytes!("testdata/ks_legacy.p12")] { assert!(detect(f) == Kind::Keystore); }
        for (f, k) in [(&include_bytes!("testdata/cal_test.ics")[..], Kind::Calendar), (include_bytes!("testdata/contacts_test.vcf"), Kind::Calendar), (include_bytes!("testdata/geo_run.gpx"), Kind::Geo), (include_bytes!("testdata/geo_places.kml"), Kind::Geo), (include_bytes!("testdata/geo_places.kmz"), Kind::Geo)] { assert!(detect(f) == k); }
        for f in [&include_bytes!("testdata/py_ts.pyc")[..], include_bytes!("testdata/py_checked.pyc"), include_bytes!("testdata/py_312.pyc")] { assert!(detect(f) == Kind::Pyc); }
        for f in [&include_bytes!("testdata/sub_test.srt")[..], include_bytes!("testdata/sub_test.vtt"), include_bytes!("testdata/sub_test.ass")] { assert!(detect(f) == Kind::Subtitle); }
        for f in [&include_bytes!("testdata/arc_test.bz2")[..], include_bytes!("testdata/arc_test.lz4"), include_bytes!("testdata/arc_test.newc"), include_bytes!("testdata/arc_test.odc"), include_bytes!("testdata/arc_test.a")] { assert!(detect(f) == Kind::UnixArchive); }
        assert!(detect(include_bytes!("testdata/pq_test.parquet")) == Kind::Parquet);
        assert!(detect(include_bytes!("testdata/orc_zlib.orc")) == Kind::Orc);
        assert!(detect(include_bytes!("testdata/net_test.har")) == Kind::Har);
        assert!(detect(include_bytes!("testdata/fs_ext4.bin")) == Kind::ExtFs);
        assert!(detect(include_bytes!("testdata/fs_test.cramfs")) == Kind::LinuxFs);
        assert!(detect(include_bytes!("testdata/fs_test.swap")) == Kind::LinuxFs);
        assert!(detect(include_bytes!("testdata/sci_test.fits")) == Kind::Fits);
        assert!(detect(include_bytes!("testdata/sci_test.mat")) == Kind::Mat);
        assert!(detect(include_bytes!("testdata/sci_zip.mat")) == Kind::Mat);
        assert!(detect(include_bytes!("testdata/sci_test.nc")) == Kind::NetCdf);
        assert!(detect(include_bytes!("testdata/sci_h5v3.h5")) == Kind::NetCdf);
        assert!(detect(include_bytes!("testdata/cad_test.dxf")) == Kind::Cad);
        assert!(detect(include_bytes!("testdata/prof_test.mobileprovision")) == Kind::Profile);
        assert!(detect(include_bytes!("testdata/tz_dst.tzif")) == Kind::Tzif);
        assert!(detect(include_bytes!("testdata/i18n_test.mo")) == Kind::Gettext);
        assert!(detect(include_bytes!("testdata/vpn_test.conf")) == Kind::Vpn);
        assert!(detect(include_bytes!("testdata/vpn_test.ovpn")) == Kind::Vpn);
        assert!(detect(include_bytes!("testdata/reg_test.reg")) == Kind::Reg);
        assert!(detect(include_bytes!("testdata/reg_old.reg")) == Kind::Reg);
        assert!(detect(include_bytes!("testdata/iac_test.tfstate")) == Kind::TfState);
        assert!(detect(include_bytes!("testdata/k8s_test.kubeconfig")) == Kind::Kube);
        assert!(detect(include_bytes!("testdata/k8s_test.yaml")) == Kind::Kube);
        assert!(detect(include_bytes!("testdata/ci_test.workflow.yml")) == Kind::CiCfg);
        assert!(detect(include_bytes!("testdata/ci_test.compose.yml")) == Kind::CiCfg);
        for f in [&include_bytes!("testdata/cred_test.env")[..], include_bytes!("testdata/cred_test.netrc"), include_bytes!("testdata/cred_test.gitcred"), include_bytes!("testdata/cred_test.npmrc")] { assert!(detect(f) == Kind::Cred); }
        assert!(detect(include_bytes!("testdata/cad_hdr.dwg")) == Kind::Cad);
        for f in [&include_bytes!("testdata/mesh_bin.stl")[..], include_bytes!("testdata/mesh_ascii.stl"), include_bytes!("testdata/mesh_bin.ply"), include_bytes!("testdata/mesh_test.obj"), include_bytes!("testdata/mesh_test.glb"), include_bytes!("testdata/mesh_test.gltf")] { assert!(detect(f) == Kind::Mesh); }
        for f in [&include_bytes!("testdata/arrow_plain.arrow")[..], include_bytes!("testdata/arrow_test.arrows")] { assert!(detect(f) == Kind::Arrow); }
        for f in [&include_bytes!("testdata/sbom_cdx_env.json")[..], include_bytes!("testdata/sbom_cdx_req.json"), include_bytes!("testdata/sbom_spdx.json")] { assert!(detect(f) == Kind::Sbom); }
        for f in [&include_bytes!("testdata/lock_npm.json")[..], include_bytes!("testdata/lock_yarn.lock"), include_bytes!("testdata/lock_cargo.lock"), include_bytes!("testdata/lock_uv.lock"), include_bytes!("testdata/lock_poetry.lock")] { assert!(detect(f) == Kind::Lockfile); }
        for f in [&include_bytes!("testdata/proj_package.json")[..], include_bytes!("testdata/proj_crate.toml"), include_bytes!("testdata/proj_uv.toml"), include_bytes!("testdata/proj_go.mod")] { assert!(detect(f) == Kind::Manifest); }
        for f in [&include_bytes!("testdata/img_docker.tar")[..], include_bytes!("testdata/img_oci.tar"), include_bytes!("testdata/img_oci_gz.tar")] { assert!(detect(f) == Kind::Container); }
        assert!(detect(include_bytes!("testdata/mail_test.eml")) == Kind::Email && detect(include_bytes!("testdata/mail_plain.eml")) == Kind::Email);
        for f in [&include_bytes!("testdata/git_test.pack")[..], include_bytes!("testdata/git_test.idx"), include_bytes!("testdata/git_test.bundle"), include_bytes!("testdata/git_test.index"), include_bytes!("testdata/git_v4.index")] { assert!(detect(f) == Kind::GitFile); }
        assert!(detect(include_bytes!("testdata/avro_null.avro")) == Kind::Avro && detect(include_bytes!("testdata/py_arrays.npz")) == Kind::PyData);
        for f in [&include_bytes!("testdata/pgp_rsa_pub.asc")[..], include_bytes!("testdata/pgp_ed_pub.gpg"), include_bytes!("testdata/pgp_message.asc")] { assert!(detect(f) == Kind::Pgp); }
        for f in [&include_bytes!("testdata/py_evil_p4.pkl")[..], include_bytes!("testdata/py_array.npy"), include_bytes!("testdata/py_checkpoint.pt")] { assert!(detect(f) == Kind::PyData); }
        assert!(detect(include_bytes!("testdata/model_tiny.safetensors")) == Kind::MlModel);
        assert!(detect(include_bytes!("testdata/font_test.woff")) == Kind::Font);
        assert!(detect(include_bytes!("testdata/font_test.woff2")) == Kind::Font);
        assert!(detect(include_bytes!("testdata/mod_test.wasm")) == Kind::Wasm);
        assert!(detect(include_bytes!("testdata/img_test.bmp")) == Kind::Image);
        assert!(detect(include_bytes!("testdata/img_test.ico")) == Kind::Image);
        assert!(detect(include_bytes!("testdata/img_test.psd")) == Kind::Image);
        assert!(detect(include_bytes!("testdata/cert_bundle.pem")) == Kind::Cert);
        assert!(detect(include_bytes!("testdata/cert_test.der")) == Kind::Cert);
        assert!(detect(include_bytes!("testdata/db_test.sqlite")) == Kind::Sqlite);
        assert!(detect(include_bytes!("testdata/font_test.ttf")) == Kind::Font);
        assert!(detect(include_bytes!("testdata/font_test.otf")) == Kind::Font);
        assert!(detect(include_bytes!("testdata/pkg.nupkg")) == Kind::Nupkg);
        assert!(detect(include_bytes!("testdata/ext.vsix")) == Kind::Vsix);
        assert!(detect(include_bytes!("testdata/ext3.crx")) == Kind::Crx);
        assert!(detect(include_bytes!("testdata/pdf_plain.pdf")) == Kind::Pdf);
        assert!(detect(include_bytes!("testdata/arc_plain.tar")) == Kind::Tar);
        assert!(detect(include_bytes!("testdata/arc_named.tar.gz")) == Kind::Gzip);
        assert!(detect(include_bytes!("testdata/arc_plain.tar.xz")) == Kind::Xz);
        assert!(detect(include_bytes!("testdata/arc_plain.tar.zst")) == Kind::Zstd);
        assert!(detect(include_bytes!("testdata/arc_enc.7z")) == Kind::SevenZ);
        assert!(detect(include_bytes!("testdata/arc_v5.rar")) == Kind::Rar);
        assert!(detect(include_bytes!("testdata/arc_plain.iso")) == Kind::Iso);
        assert!(detect(include_bytes!("testdata/au_cbr.mp3")) == Kind::Audio);
        assert!(detect(include_bytes!("testdata/au_tags23.mp3")) == Kind::Audio);
        assert!(detect(include_bytes!("testdata/au_tags.flac")) == Kind::Audio);
        assert!(detect(include_bytes!("testdata/au_vorbis.ogg")) == Kind::Audio);
        assert!(detect(include_bytes!("testdata/au_info.wav")) == Kind::Audio);
        assert!(detect(include_bytes!("testdata/au_tags.m4a")) == Kind::Audio);
        assert!(detect(include_bytes!("testdata/au_tags.aiff")) == Kind::Audio);
        assert!(detect(include_bytes!("testdata/img_photo.jpg")) == Kind::Image);
        assert!(detect(include_bytes!("testdata/aud_test.mid")) == Kind::Midi);
        assert!(detect(include_bytes!("testdata/doc_test.rtf")) == Kind::Rtf);
        assert!(detect(include_bytes!("testdata/vid_test.flv")) == Kind::Flv);
        assert!(detect(include_bytes!("testdata/vid_test.ts")) == Kind::Ts);
        assert!(detect(include_bytes!("testdata/mac_test.DS_Store")) == Kind::DsStore);
        assert!(detect(include_bytes!("testdata/mail_test.mbox")) == Kind::Mbox);
        assert!(detect(include_bytes!("testdata/web_test.warc")) == Kind::Warc);
        assert!(detect(include_bytes!("testdata/web_test.warc.gz")) == Kind::Warc);
        assert!(detect(include_bytes!("testdata/doc_one.djvu")) == Kind::Djvu);
        assert!(detect(include_bytes!("testdata/log_two_chunks.evtx")) == Kind::Evtx);
        assert!(detect(include_bytes!("testdata/prog_v26.pf")) == Kind::Prefetch);
        assert!(detect(include_bytes!("testdata/clip_mpeg4.avi")) == Kind::Avi);
        assert!(detect(include_bytes!("testdata/clip_wm.wmv")) == Kind::Asf);
        assert!(detect(include_bytes!("testdata/clip_mpeg1.mpg")) == Kind::MpegPs);
        assert!(detect(include_bytes!("testdata/clip_mpeg2.vob")) == Kind::MpegPs);
        assert!(detect(include_bytes!("testdata/clip_theora.ogv")) == Kind::OggVideo);
        for f in [&include_bytes!("testdata/aud_mono48.ac3")[..], include_bytes!("testdata/aud_mono48.eac3"), include_bytes!("testdata/aud_stereo48.dts"), include_bytes!("testdata/aud_tone.caf"), include_bytes!("testdata/aud_mulaw.au"), include_bytes!("testdata/aud_u8.voc"), include_bytes!("testdata/aud_tone.tta")] { assert!(detect(f) == Kind::AudioMisc); }
        assert!(detect(include_bytes!("testdata/doc_mini.ps")) == Kind::PostScript);
        assert!(detect(include_bytes!("testdata/figure_pil.eps")) == Kind::PostScript);
        assert!(detect(include_bytes!("testdata/doc_mini.dvi")) == Kind::Dvi);
        for f in [&include_bytes!("testdata/gis_places.shp")[..], include_bytes!("testdata/gis_places.shx"), include_bytes!("testdata/gis_places.dbf"), include_bytes!("testdata/gis_places.prj"), include_bytes!("testdata/gis_sites.geojson")] { assert!(detect(f) == Kind::Gis); }
        assert!(detect(include_bytes!("testdata/wiki_sample.zim")) == Kind::Zim);
        assert!(detect(include_bytes!("testdata/med_ct_explicit.dcm")) == Kind::Dicom);
        assert!(detect(include_bytes!("testdata/stat_survey118.dta")) == Kind::Stata);
        assert!(detect(include_bytes!("testdata/stat_old114.dta")) == Kind::Stata);
        assert!(detect(include_bytes!("testdata/med_vol.nii")) == Kind::Nifti);
        assert!(detect(include_bytes!("testdata/cmx_issue.cbz")) == Kind::Comic && detect(include_bytes!("testdata/cmx_plain.cbz")) == Kind::Comic);
        assert!(detect(include_bytes!("testdata/doc_srgb.icc")) == Kind::Icc);
        assert!(detect(include_bytes!("testdata/win_crash.dmp")) == Kind::Minidump);
        assert!(detect(include_bytes!("testdata/disk_dynamic.vhdx")) == Kind::DiskImage);
        assert!(detect(include_bytes!("testdata/disk_dynamic.vdi")) == Kind::DiskImage);
        assert!(["book_sample.fb2", "paint_sample.kra", "paint_sample.ora", "iwork_pages.pages", "design_sample.sketch", "design_sample.fig"].iter().all(|f| detect(&std::fs::read(format!("src/analyze/testdata/{f}")).unwrap()) == Kind::Creative));
        assert!(detect(include_bytes!("testdata/opc_sample.vsdx")) == Kind::Opc && detect(include_bytes!("testdata/opc_sample.xps")) == Kind::Opc);
        assert!(detect(include_bytes!("testdata/img_vector.emf")) == Kind::ImgVec && detect(include_bytes!("testdata/img_vector.wmf")) == Kind::ImgVec && detect(include_bytes!("testdata/img_half_rle.exr")) == Kind::ImgVec);
        assert!(detect(include_bytes!("testdata/mesh_meta.3mf")) == Kind::Threemf && detect(include_bytes!("testdata/em_winmail.dat")) == Kind::Tnef);
        assert!(detect(include_bytes!("testdata/feed_podcast.rss")) == Kind::Feed && detect(include_bytes!("testdata/feed_blog.atom")) == Kind::Feed && detect(include_bytes!("testdata/feed_list.opml")) == Kind::Feed);
        assert!(detect(include_bytes!("testdata/disk_gpt.img")) == Kind::Partitions && detect(include_bytes!("testdata/disk_mbr.img")) == Kind::Partitions);
        assert!(detect(include_bytes!("testdata/vm_sample.ova")) == Kind::Ovf && detect(include_bytes!("testdata/vm_sample.ovf")) == Kind::Ovf);
        assert!(detect(include_bytes!("testdata/img_test.jxl")) == Kind::Image);
        assert!(detect(b"BLENDER-v293REND\0\0\0\0") == Kind::Extra);
        assert!(detect(include_bytes!("testdata/sci_survey.sav")) == Kind::StatPkg && detect(include_bytes!("testdata/sci_survey.xpt")) == Kind::StatPkg);
        for f in [&include_bytes!("testdata/cfg_post.md")[..], include_bytes!("testdata/cfg_app.yaml"), include_bytes!("testdata/cfg_site.toml"), include_bytes!("testdata/cfg_app.ini")] { assert!(detect(f) == Kind::Config, "{}", f.len()); }
        for f in [&include_bytes!("testdata/txt_people.csv")[..], include_bytes!("testdata/txt_table.tsv"), include_bytes!("testdata/txt_obj.json"), include_bytes!("testdata/txt_lines.ndjson"), include_bytes!("testdata/txt_doc.xml"), include_bytes!("testdata/txt_page.html")] { assert!(detect(f) == Kind::Text, "{}", f.len()); }
        assert!(detect(include_bytes!("testdata/cmx_book.mobi")) == Kind::Mobi && detect(include_bytes!("testdata/cmx_locked.azw3")) == Kind::Mobi);
        for f in [&include_bytes!("testdata/pl_music.m3u")[..], include_bytes!("testdata/pl_set.pls"), include_bytes!("testdata/pl_master.m3u8"), include_bytes!("testdata/pl_media.m3u8")] { assert!(detect(f) == Kind::Playlist); }
        for f in [&include_bytes!("testdata/bio_seqs.fasta")[..], include_bytes!("testdata/bio_reads.fastq"), include_bytes!("testdata/bio_aln.sam"), include_bytes!("testdata/bio_aln.bam"), include_bytes!("testdata/bio_calls.vcf"), include_bytes!("testdata/bio_feat.gff3")] { assert!(detect(f) == Kind::Bio); }
        assert!(detect(include_bytes!("testdata/med_vol.nii.gz")) == Kind::Nifti);
        for f in [&include_bytes!("testdata/scene_cube.fbx")[..], include_bytes!("testdata/scene_cube_ascii.fbx"), include_bytes!("testdata/scene_demo.usda"), include_bytes!("testdata/scene_demo.usdc"), include_bytes!("testdata/scene_demo.usdz")] { assert!(detect(f) == Kind::Scene3d); }
        assert!(detect(include_bytes!("testdata/mdm_setup.mobileconfig")) == Kind::Mdm && detect(include_bytes!("testdata/mdm_setup_signed.mobileconfig")) == Kind::Profile);
        for f in [&include_bytes!("testdata/ssh_ed.ppk")[..], include_bytes!("testdata/ssh_rsa.ppk"), include_bytes!("testdata/ssh_enc.ppk"), include_bytes!("testdata/ssh_ec2.ppk")] { assert!(detect(f) == Kind::SshKey); }
        for f in [&include_bytes!("testdata/fw_board.dtb")[..], include_bytes!("testdata/fw_overlay.dtbo"), include_bytes!("testdata/fw_images.fit"), include_bytes!("testdata/fw_kernel.uimg"), include_bytes!("testdata/fw_boot_v0.img"), include_bytes!("testdata/fw_boot_v2.img"), include_bytes!("testdata/fw_boot_v4.img"), include_bytes!("testdata/dev_sample.pdb")] { assert!(detect(f) == Kind::DevFile); }
        for f in [&include_bytes!("testdata/sheet_book.gnumeric")[..], include_bytes!("testdata/doc_page.abw"), include_bytes!("testdata/snd_bank.sf2")] { assert!(detect(f) == Kind::DocMisc); }
        for f in [&include_bytes!("testdata/arc_blocks.lzo")[..], include_bytes!("testdata/arc_small.lzo"), include_bytes!("testdata/arc_one.lz"), include_bytes!("testdata/arc_two.lz"), include_bytes!("testdata/arc_three.arj"), include_bytes!("testdata/arc_level2.lzh"), include_bytes!("testdata/arc_level0.lzh")] { assert!(detect(f) == Kind::OldArch); }
        for f in [&include_bytes!("testdata/flash_video.swf")[..], include_bytes!("testdata/trk_sample.mod"), include_bytes!("testdata/trk_sample.xm"), include_bytes!("testdata/trk_sample.it"), include_bytes!("testdata/trk_sample.s3m"), include_bytes!("testdata/help_sample.chm"), include_bytes!("testdata/img_plain.qoi"), include_bytes!("testdata/img_footer.tga"), include_bytes!("testdata/tex_sample.ktx"), include_bytes!("testdata/tex_sample.ktx2")] { assert!(detect(f) == Kind::BinMisc); }
        for f in [&include_bytes!("testdata/img_misc.dds")[..], include_bytes!("testdata/img_misc.icns"), include_bytes!("testdata/img_misc.ppm"), include_bytes!("testdata/img_misc.pcx")] { assert!(detect(f) == Kind::ImgMisc); }
        assert!(detect(b"[InternetShortcut]\nURL=https://example.test/\n") == Kind::Shortcut);
        for f in [&include_bytes!("testdata/raw_test.dng")[..], include_bytes!("testdata/raw_test.cr2"), include_bytes!("testdata/raw_test.raf")] { assert!(detect(f) == Kind::RawCam); }
        assert!(detect(include_bytes!("testdata/img_photo.png")) == Kind::Image);
        assert!(detect(include_bytes!("testdata/img_anim.gif")) == Kind::Image);
        assert!(detect(include_bytes!("testdata/img_photo.webp")) == Kind::Image);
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
    fn summary_skips_general_facts_and_hashes() {
        let p = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/analyze/testdata/clip_mpeg4.avi"));
        let r = summarize(p).unwrap();
        assert_eq!(r.kind, "AVI video");
        assert!(r.sections.iter().all(|s| s.title != "General" && s.title != "Hashes"));
        assert!(r.sections.iter().any(|s| s.title == "AVI"));
        assert!(analyze(p).unwrap().sections.iter().any(|s| s.title == "Hashes"));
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
