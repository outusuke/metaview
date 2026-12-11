//! `metaview --install` / `--uninstall`: per-user install, no root needed.
//!
//! Binary:        ~/.local/bin/metaview
//! App menu:      $XDG_DATA_HOME/applications/<APP_ID>.desktop (also gives "Open With")
//! Nautilus:      $XDG_DATA_HOME/nautilus/scripts/Inspect with MetaView
//! Nemo:          $XDG_DATA_HOME/nemo/scripts/Inspect with MetaView
//! Dolphin:       $XDG_DATA_HOME/kio/servicemenus/metaview.desktop
//! Properties:    $XDG_DATA_HOME/nautilus-python/extensions/metaview_properties.py (needs nautilus-python)

use std::{
    env, fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const BIN: &str = "metaview";
const SCRIPT_NAME: &str = "Inspect with MetaView";
const PROPERTIES_EXTENSION: &str = include_str!("../data/nautilus/metaview_properties.py");

const MIMES: &[&str] = &[
    "application/octet-stream",
    "application/x-executable",
    "application/x-pie-executable",
    "application/x-sharedlib",
    "application/x-object",
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
    "application/x-msdownload",
    "application/x-mach-binary",
    "application/vnd.android.package-archive",
    "application/java-archive",
    "application/x-java-archive",
    "application/java-vm",
    "application/x-java",
    "application/zip",
    "application/vnd.debian.binary-package",
    "application/x-deb",
    "application/x-rpm",
    "application/vnd.squashfs",
    "application/x-iso9660-appimage",
    "application/vnd.appimage",
    "application/x-snap",
    "application/x-shellscript",
    "text/x-shellscript",
];

fn home() -> io::Result<PathBuf> {
    env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))
}

fn data_home() -> io::Result<PathBuf> {
    match env::var_os("XDG_DATA_HOME") {
        Some(v) if !v.is_empty() => Ok(PathBuf::from(v)),
        _ => Ok(home()?.join(".local/share")),
    }
}

struct Paths {
    bin: PathBuf,
    desktop: PathBuf,
    nautilus: PathBuf,
    nemo: PathBuf,
    dolphin: PathBuf,
    properties: PathBuf,
}

impl Paths {
    fn new() -> io::Result<Self> {
        let data = data_home()?;
        Ok(Paths {
            bin: home()?.join(".local/bin").join(BIN),
            desktop: data.join("applications").join(format!("{}.desktop", crate::APP_ID)),
            nautilus: data.join("nautilus/scripts").join(SCRIPT_NAME),
            nemo: data.join("nemo/scripts").join(SCRIPT_NAME),
            dolphin: data.join("kio/servicemenus/metaview.desktop"),
            properties: data.join("nautilus-python/extensions/metaview_properties.py"),
        })
    }
}

/// Quote a path for the Exec key of a .desktop file.
fn exec_quote(p: &Path) -> io::Result<String> {
    let s = p.to_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "install path is not valid UTF-8"))?;
    if s.chars().any(|c| matches!(c, '"' | '`' | '$' | '\\')) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "install path contains a character that cannot be quoted in a .desktop file"));
    }
    Ok(format!("\"{}\"", s.replace('%', "%%")))
}

fn sh_quote(p: &Path) -> io::Result<String> {
    let s = p.to_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "install path is not valid UTF-8"))?;
    Ok(format!("'{}'", s.replace('\'', "'\\''")))
}

fn write(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    println!("wrote  {}", path.display());
    Ok(())
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            println!("removed {}", path.display());
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn copy_binary(dst: &Path) -> io::Result<()> {
    let src = env::current_exe()?;
    if fs::canonicalize(&src).ok() == fs::canonicalize(dst).ok() {
        return Ok(());
    }
    let dir = dst.parent().expect("bin path has a parent");
    fs::create_dir_all(dir)?;
    // Copy to a temp name and rename so replacing a running binary works.
    let tmp = dir.join(format!(".{BIN}.new"));
    fs::copy(&src, &tmp)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    fs::rename(&tmp, dst)?;
    println!("copied {} -> {}", src.display(), dst.display());
    Ok(())
}

fn desktop_entry(exec: &str) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=MetaView\n\
         GenericName=File Metadata Inspector\n\
         Comment=Inspect ELF, PE, Mach-O, APK, deb, rpm and other file metadata\n\
         Exec={exec} %f\n\
         Icon=document-properties\n\
         Terminal=false\n\
         Categories=Utility;GTK;\n\
         Keywords=metadata;elf;pe;apk;binary;inspect;\n\
         MimeType={};\n",
        MIMES.join(";")
    )
}

fn dolphin_entry(exec: &str) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Service\n\
         ServiceTypes=KonqPopupMenu/Plugin\n\
         MimeType=all/allfiles;\n\
         Actions=metaview;\n\
         \n\
         [Desktop Action metaview]\n\
         Name={SCRIPT_NAME}\n\
         Icon=document-properties\n\
         Exec={exec} %f\n"
    )
}

fn file_manager_script(bin: &Path) -> io::Result<String> {
    Ok(format!("#!/bin/sh\nexec {} \"$1\"\n", sh_quote(bin)?))
}

fn refresh_desktop_db(apps_dir: &Path) {
    let _ = Command::new("update-desktop-database").arg(apps_dir).status();
}

pub fn install() -> io::Result<()> {
    let p = Paths::new()?;
    copy_binary(&p.bin)?;
    let exec = exec_quote(&p.bin)?;
    write(&p.desktop, &desktop_entry(&exec), 0o644)?;
    let script = file_manager_script(&p.bin)?;
    write(&p.nautilus, &script, 0o755)?;
    write(&p.nemo, &script, 0o755)?;
    write(&p.dolphin, &dolphin_entry(&exec), 0o755)?;
    write(&p.properties, PROPERTIES_EXTENSION, 0o644)?;
    eprintln!("note: the Nautilus Properties extension needs the nautilus-python package; restart Nautilus with `nautilus -q`");
    refresh_desktop_db(p.desktop.parent().expect("desktop path has a parent"));

    let on_path = env::var_os("PATH")
        .map(|v| env::split_paths(&v).any(|d| d == p.bin.parent().unwrap()))
        .unwrap_or(false);
    if !on_path {
        eprintln!("note: {} is not in PATH", p.bin.parent().unwrap().display());
    }
    Ok(())
}

pub fn uninstall() -> io::Result<()> {
    let p = Paths::new()?;
    for f in [&p.bin, &p.desktop, &p.nautilus, &p.nemo, &p.dolphin, &p.properties] {
        remove(f)?;
    }
    refresh_desktop_db(p.desktop.parent().expect("desktop path has a parent"));
    Ok(())
}
