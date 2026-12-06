use super::{apksig, axml, certs, jarsig};
use crate::model::*;
use std::io::Read;
use zip::ZipArchive;

fn zread<R: Read + std::io::Seek>(z: &mut ZipArchive<R>, name: &str, limit: u64) -> Option<Vec<u8>> {
    let mut f = z.by_name(name).ok()?;
    let mut v = Vec::new();
    f.by_ref().take(limit).read_to_end(&mut v).ok()?;
    Some(v)
}

fn native_libs<R: Read + std::io::Seek>(z: &mut ZipArchive<R>, names: &[String]) -> Option<Section> {
    use goblin::{container::{Container, Ctx, Endian}, elf::{header, program_header::{ProgramHeader, PT_LOAD}}};
    let libs: Vec<&String> = names.iter().filter(|n| n.ends_with(".so")).collect();
    if libs.is_empty() { return None; }
    let (mut lines, mut analyzed, mut small_align, mut misaligned64, mut big) = (Vec::new(), 0, Vec::new(), Vec::new(), 0);
    for n in libs.iter().take(400) {
        let Ok(f) = z.by_name(n) else { continue };
        let (stored, start) = (f.compression() == zip::CompressionMethod::Stored, f.data_start());
        let mut head = Vec::new();
        if f.take(16 << 10).read_to_end(&mut head).is_err() { continue; }
        let Ok(h) = goblin::elf::Elf::parse_header(&head) else { continue };
        let ctx = Ctx::new(if h.e_ident[4] == 2 { Container::Big } else { Container::Little }, if h.e_ident[5] == 2 { Endian::Big } else { Endian::Little });
        let Ok(ph) = ProgramHeader::parse(&head, h.e_phoff as usize, h.e_phnum as usize, ctx) else { continue };
        let Some(align) = ph.iter().filter(|p| p.p_type == PT_LOAD).map(|p| p.p_align).min() else { continue };
        analyzed += 1;
        let is64 = h.e_ident[4] == 2;
        if is64 {
            big += 1;
            if align < 0x4000 { small_align.push(n.to_string()); }
            if stored && start % 0x4000 != 0 { misaligned64.push(n.to_string()); }
        }
        lines.push(format!("{n}  {} {}-bit, LOAD align {} KiB{}", header::machine_to_str(h.e_machine), if is64 { 64 } else { 32 },
            align / 1024, if stored { if start % 0x4000 == 0 { ", stored, 16 KiB-aligned in zip" } else { ", stored, not 16 KiB-aligned in zip" } } else { "" }));
    }
    let mut s = Section::new("Native libraries (ELF)");
    s.kv("Libraries analyzed", format!("{analyzed} of {}", libs.len()));
    if big > 0 {
        s.kv("16 KiB page-size ready", if small_align.is_empty() { "yes".to_string() } else { format!("no, {} of {big} 64-bit libraries use LOAD alignment below 16 KiB", small_align.len()) });
        s.kv("Stored libraries 16 KiB-aligned in zip", if misaligned64.is_empty() { "yes".to_string() } else { format!("no, {} libraries", misaligned64.len()) });
    }
    s.list("Below 16 KiB alignment", small_align);
    s.list("Libraries", lines);
    Some(s)
}

pub fn parse(data: &[u8], is_aab: bool) -> Result<Vec<Section>, String> {
    let mut z = ZipArchive::new(std::io::Cursor::new(data)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().map(String::from).collect();
    let mut out = Vec::new();

    // ---- Manifest (APK only: AXML; AAB stores protobuf)
    if !is_aab {
        if let Some(buf) = zread(&mut z, "AndroidManifest.xml", 32 << 20) {
            match axml::parse(&buf) {
                Ok(el) => {
                    let mut secs = manifest_sections(&el);
                    if let Some(table) = zread(&mut z, "resources.arsc", 32 << 20) { resolve_app_resources(&mut secs, &el, &table) }
                    out.extend(secs)
                }
                Err(e) => { let mut s = Section::new("Manifest"); s.kv("Error", e); out.push(s); }
            }
        }
    } else {
        let mut s = Section::new("App Bundle");
        s.kv("Bundle config", yn(names.iter().any(|n| n == "BundleConfig.pb")));
        let mut modules: Vec<String> = names.iter().filter_map(|n| n.split('/').next())
            .filter(|m| !["BUNDLE-METADATA", "META-INF", "BundleConfig.pb"].contains(m) && names.iter().any(|x| x.starts_with(&format!("{m}/manifest/")))).map(String::from).collect();
        modules.sort(); modules.dedup();
        s.list("Modules", modules);
        s.kv("Note", "AAB manifests are protobuf; use bundletool for full manifest details");
        out.push(s);
    }

    // ---- Archive contents
    let mut ar = Section::new("Archive");
    ar.kv("Entries", names.len());
    let dex: Vec<String> = names.iter().filter(|n| n.ends_with(".dex")).cloned().collect();
    ar.kv("DEX files", if dex.is_empty() { "none".into() } else { dex.join(", ") });
    let mut abis: Vec<String> = names.iter().filter_map(|n| {
        let p: Vec<&str> = n.split('/').collect();
        p.iter().position(|x| *x == "lib").and_then(|i| p.get(i + 1)).filter(|_| n.ends_with(".so")).map(|s| s.to_string())
    }).collect();
    abis.sort(); abis.dedup();
    ar.kv("Native ABIs", if abis.is_empty() { "none (pure Java/Kotlin)".into() } else { abis.join(", ") });
    ar.kv("resources.arsc", yn(names.iter().any(|n| n == "resources.arsc")));
    let libs: Vec<String> = names.iter().filter(|n| n.ends_with(".so")).cloned().collect();
    ar.list("Native libraries", libs.clone());
    let assets = names.iter().filter(|n| n.starts_with("assets/")).count();
    ar.kv("Asset files", assets);
    let has = |s: &str| names.iter().any(|n| n.contains(s));
    let mut fw = Vec::new();
    if has("libflutter.so") { fw.push("Flutter"); }
    if has("libreactnativejni.so") || has("index.android.bundle") { fw.push("React Native"); }
    if has("libunity.so") { fw.push("Unity"); }
    if has("libmonodroid.so") || has("Xamarin.Android") { fw.push("Xamarin / .NET MAUI"); }
    if has("libgodot") { fw.push("Godot"); }
    if has("assets/www/") { fw.push("Cordova / Ionic"); }
    if has(".kotlin_module") || has("kotlin/") { fw.push("Kotlin"); }
    if has("libil2cpp.so") { fw.push("IL2CPP"); }
    if has("libapp.so") && has("libflutter.so") { fw.push("Dart AOT"); }
    if !fw.is_empty() { ar.kv("Framework hints", fw.join(", ")); }
    out.push(ar);
    out.extend(native_libs(&mut z, &names));

    // ---- Signing
    let mut sg = Section::new("Signing");
    let v1: Vec<String> = names.iter().filter(|n| n.starts_with("META-INF/") && [".RSA", ".DSA", ".EC", ".SF"].iter().any(|e| n.ends_with(e))).cloned().collect();
    let ids = apksig::block_ids(data);
    sg.kv("v1 (JAR)", yn(!v1.is_empty()));
    sg.kv("v2", yn(ids.contains(&0x7109871a)));
    sg.kv("v3", yn(ids.contains(&0xf05368c0)));
    sg.kv("v3.1", yn(ids.contains(&0x1b93ad61)));
    sg.kv("Source stamp", yn(ids.contains(&0x2b09189e)));
    sg.kv("Verity padding", yn(ids.contains(&0x42726577)));
    let sig = apksig::verify(data);
    for (k, v) in &sig.rows { sg.kv(k, v); }
    if !sig.rows.is_empty() { sg.kv("Trust", "the signing certificate is not checked against any trust store"); }
    let v1sig = if v1.is_empty() { None } else { jarsig::verify(&mut z, !is_aab) };
    if let Some(o) = &v1sig {
        let stripped = o.also_signed.iter().find(|n| match n { 2 => !ids.contains(&0x7109871a), 3 => !ids.contains(&0xf05368c0), _ => false });
        match stripped {
            Some(n) if o.text.starts_with("valid") => sg.kv("v1 verification", format!("INVALID: the signature file says the APK is also signed with scheme v{n}, but that block is missing (stripped?)")),
            _ => sg.kv("v1 verification", &o.text),
        };
    } else if !v1.is_empty() {
        sg.kv("v1 verification", "not verified");
    }
    sg.list("Signature files", v1.clone());
    out.push(sg);
    let mut have_cert = false;
    for n in &v1 {
        if [".RSA", ".DSA", ".EC"].iter().any(|e| n.ends_with(e)) {
            if let Some(buf) = zread(&mut z, n, 1 << 20) {
                let cs = certs::to_section("Signing certificate", &certs::scan(&buf));
                if !cs.is_empty() { out.push(cs); have_cert = true; }
                break;
            }
        }
    }
    if !have_cert {
        if let Some(der) = &sig.cert {
            let cs = certs::to_section("Signing certificate", &certs::scan(der));
            if !cs.is_empty() { out.push(cs); }
        }
    }
    Ok(out)
}

fn resolve_app_resources(secs: &mut [Section], el: &[axml::Element], table: &[u8]) {
    let Some(app) = el.iter().find(|e| e.name == "application") else { return };
    let Some(flags) = secs.iter_mut().find(|s| s.title == "Application flags") else { return };
    if let Some(l) = app.attr("label").and_then(|r| super::apkres::resolve(table, r)) {
        if let Some(row) = flags.rows.iter_mut().find(|(k, _)| k == "Label") { row.1 = Value::Text(l) } else { flags.kv("Label", l); }
    }
    if let Some(i) = app.attr("icon").and_then(|r| super::apkres::resolve(table, r)) { flags.kv("Icon", i); }
}

fn manifest_sections(el: &[axml::Element]) -> Vec<Section> {
    let mut m = Section::new("APK manifest");
    if let Some(r) = el.iter().find(|e| e.name == "manifest") {
        for (k, label) in [("package", "Package"), ("versionName", "Version name"), ("versionCode", "Version code"),
            ("compileSdkVersion", "Compile SDK"), ("compileSdkVersionCodename", "Compile SDK codename"),
            ("installLocation", "Install location"), ("sharedUserId", "Shared user ID")] {
            if let Some(v) = r.attr(k) { m.kv(label, v); }
        }
    }
    if let Some(u) = el.iter().find(|e| e.name == "uses-sdk") {
        for (k, label) in [("minSdkVersion", "Min SDK"), ("targetSdkVersion", "Target SDK"), ("maxSdkVersion", "Max SDK")] {
            if let Some(v) = u.attr(k) { m.kv(label, v); }
        }
    }
    let mut flags = Section::new("Application flags");
    if let Some(a) = el.iter().find(|e| e.name == "application") {
        for (k, label) in [("name", "Application class"), ("label", "Label"), ("debuggable", "Debuggable"), ("allowBackup", "Allow backup"),
            ("usesCleartextTraffic", "Cleartext traffic"), ("largeHeap", "Large heap"), ("hasCode", "Has code"),
            ("networkSecurityConfig", "Network security config"), ("testOnly", "Test only"), ("extractNativeLibs", "Extract native libs"),
            ("requestLegacyExternalStorage", "Legacy external storage")] {
            if let Some(v) = a.attr(k) { flags.kv(label, v); }
        }
    }
    let names_of = |tag: &str| -> Vec<String> {
        let mut v: Vec<String> = el.iter().filter(|e| e.name == tag).filter_map(|e| e.attr("name").map(String::from)).collect();
        v.sort(); v.dedup(); v
    };
    // launcher activity: element tree order — find activity whose subtree contains action MAIN
    let mut main = None;
    let mut current: Option<(String, usize)> = None;
    for e in el {
        if matches!(e.name.as_str(), "activity" | "activity-alias") {
            current = Some((e.attr("name").unwrap_or("").to_string(), e.depth));
        } else if let Some((_, d)) = &current { if e.depth <= *d { current = None; } }
        if e.name == "action" && e.attr("name") == Some("android.intent.action.MAIN") {
            if let Some((n, _)) = &current { main.get_or_insert(n.clone()); }
        }
    }
    if let Some(n) = main { m.kv("Launcher activity", n); }
    let perms = names_of("uses-permission");
    let dangerous: Vec<String> = perms.iter().filter(|p| [
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG", "CALL_PHONE", "RECORD_AUDIO", "CAMERA",
        "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
        "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "READ_PHONE_STATE", "QUERY_ALL_PACKAGES", "BIND_DEVICE_ADMIN",
    ].iter().any(|d| p.ends_with(d))).cloned().collect();
    let mut pm = Section::new("Permissions & components");
    pm.list("Permissions", perms);
    pm.list("Sensitive permissions", dangerous);
    pm.list("Custom permissions defined", names_of("permission"));
    pm.list("Features", names_of("uses-feature"));
    pm.list("Activities", names_of("activity"));
    pm.list("Services", names_of("service"));
    pm.list("Receivers", names_of("receiver"));
    pm.list("Providers", names_of("provider"));
    pm.list("Intent actions", names_of("action"));
    pm.list("Queried packages", names_of("package"));
    let mut v = vec![m];
    if !flags.is_empty() { v.push(flags); }
    v.push(pm);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{write::FileOptions, CompressionMethod, ZipWriter};

    #[test]
    fn label_and_icon_come_from_resources_arsc() {
        let secs = parse(include_bytes!("testdata/apk_label.apk"), false).unwrap();
        let rows: Vec<_> = secs.iter().flat_map(|s| s.rows.iter()).collect();
        let get = |k: &str| rows.iter().find(|(n, _)| n == k).map(|(_, v)| format!("{v:?}"));
        assert!(get("Label").is_some_and(|v| v.contains("Label Test")), "{:?}", get("Label"));
        assert!(get("Icon").is_some_and(|v| v.contains("res/mipmap-mdpi-v4/ic_launcher.png")));
    }

    fn elf64(machine: u16, align: u64) -> Vec<u8> {
        let mut e = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        e.resize(16, 0);
        e.extend_from_slice(&3u16.to_le_bytes());
        e.extend_from_slice(&machine.to_le_bytes());
        e.extend_from_slice(&1u32.to_le_bytes());
        e.extend_from_slice(&[0; 8]);
        e.extend_from_slice(&64u64.to_le_bytes());
        e.extend_from_slice(&[0; 8]);
        e.extend_from_slice(&0u32.to_le_bytes());
        for v in [64u16, 56, 1, 64, 0, 0] { e.extend_from_slice(&v.to_le_bytes()); }
        e.extend_from_slice(&1u32.to_le_bytes());
        e.extend_from_slice(&5u32.to_le_bytes());
        e.extend_from_slice(&[0; 8 * 5]);
        e.extend_from_slice(&align.to_le_bytes());
        e
    }

    fn apk_with(libs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (n, b) in libs {
            w.start_file(*n, FileOptions::default().compression_method(CompressionMethod::Stored)).unwrap();
            w.write_all(b).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn row(secs: &[Section], key: &str) -> String {
        let s = secs.iter().find(|s| s.title == "Native libraries (ELF)").expect("native libraries section");
        s.rows.iter().find(|(k, _)| k.starts_with(key)).map(|(_, v)| match v { Value::Text(t) => t.clone(), Value::List(l) => l.join("\n") }).unwrap_or_default()
    }

    #[test]
    fn flags_libraries_below_16k_alignment() {
        let secs = parse(&apk_with(&[("lib/arm64-v8a/ok.so", elf64(183, 0x4000)), ("lib/arm64-v8a/old.so", elf64(183, 0x1000))]), false).unwrap();
        assert!(row(&secs, "16 KiB page-size ready").starts_with("no, 1 of 2"), "{}", row(&secs, "16 KiB page-size ready"));
        assert!(row(&secs, "Below 16 KiB alignment").contains("old.so"));
        assert!(row(&secs, "Libraries (").contains("AARCH64 64-bit, LOAD align 4 KiB"));
    }

    #[test]
    fn all_aligned_libraries_are_ready() {
        let secs = parse(&apk_with(&[("lib/x86_64/a.so", elf64(62, 0x10000))]), false).unwrap();
        assert_eq!(row(&secs, "16 KiB page-size ready"), "yes");
    }

    #[test]
    fn garbage_libraries_are_skipped_without_panicking() {
        let secs = parse(&apk_with(&[("lib/arm64-v8a/bad.so", b"\x7fELF\x02\x01garbage".to_vec())]), false).unwrap();
        assert_eq!(row(&secs, "Libraries analyzed"), "0 of 1");
    }
}
