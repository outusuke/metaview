//! ZIP-based containers: IPA, XAPK/APKS, MSIX/APPX and Python wheels.
use super::{apk, certs, macho, plist::{self, Pv}};
use crate::model::*;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use zip::ZipArchive;

pub(super) type Zip<'a> = ZipArchive<Cursor<&'a [u8]>>;

pub(super) fn open(d: &[u8]) -> Result<Zip<'_>, String> {
    ZipArchive::new(Cursor::new(d)).map_err(|e| e.to_string())
}

pub(super) fn read(z: &mut Zip, name: &str, limit: u64) -> Option<Vec<u8>> {
    let f = z.by_name(name).ok()?;
    if f.size() > limit { return None; }
    let mut v = Vec::new();
    f.take(limit).read_to_end(&mut v).ok()?;
    Some(v)
}

fn names_of(z: &Zip) -> Vec<String> {
    z.file_names().map(String::from).collect()
}

fn prefixed(mut secs: Vec<Section>, prefix: &str) -> Vec<Section> {
    for s in &mut secs { s.title = format!("{prefix}: {}", s.title); }
    secs
}

// ---------------------------------------------------------------- IPA

pub fn ipa(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names = names_of(&z);
    let info_path = names.iter()
        .find(|n| n.starts_with("Payload/") && n.ends_with(".app/Info.plist") && n.matches('/').count() == 2)
        .cloned().ok_or("no Payload/*.app/Info.plist")?;
    let app = info_path.trim_end_matches("Info.plist").to_string();
    let info = plist::parse(&read(&mut z, &info_path, 8 << 20).ok_or("Info.plist is missing or too large")?)?;
    let text = |k: &str| info.get(k).map(Pv::text).filter(|t| !t.is_empty());

    let mut a = Section::new("iOS app");
    for (k, label) in [("CFBundleIdentifier", "Bundle ID"), ("CFBundleDisplayName", "Display name"), ("CFBundleName", "Name"),
        ("CFBundleShortVersionString", "Version"), ("CFBundleVersion", "Build"), ("CFBundleExecutable", "Executable"),
        ("MinimumOSVersion", "Minimum iOS"), ("DTPlatformName", "Platform"), ("DTPlatformVersion", "Platform version"),
        ("DTSDKName", "SDK"), ("DTXcode", "Xcode"), ("DTCompiler", "Compiler")] {
        if let Some(v) = text(k) { a.kv(label, v); }
    }
    if let Some(f) = info.get("UIDeviceFamily") {
        let fam: Vec<&str> = f.arr().iter().filter_map(|x| if let Pv::Int(i) = x { Some(*i) } else { None }).map(|i| match i {
            1 => "iPhone/iPod", 2 => "iPad", 3 => "Apple TV", 4 => "Apple Watch", 6 => "Mac (Catalyst)", 7 => "Apple Vision", _ => "other",
        }).collect();
        a.kv("Device families", fam.join(", "));
    }
    let list_of = |k: &str| match info.get(k) {
        Some(Pv::Dict(d)) => d.iter().map(|(k, _)| k.clone()).collect(),
        Some(v) => v.arr().iter().map(Pv::text).collect(),
        None => Vec::new(),
    };
    a.list("Required device capabilities", list_of("UIRequiredDeviceCapabilities"));
    a.list("Background modes", list_of("UIBackgroundModes"));
    let schemes: Vec<String> = info.get("CFBundleURLTypes").map(|t| t.arr().iter()
        .flat_map(|u| u.get("CFBundleURLSchemes").map(|s| s.arr().iter().map(Pv::text).collect::<Vec<_>>()).unwrap_or_default()).collect()).unwrap_or_default();
    a.list("URL schemes", schemes);
    a.list("Queried URL schemes", list_of("LSApplicationQueriesSchemes"));
    if let Some(Pv::Dict(keys)) = Some(&info) {
        let mut privacy: Vec<String> = keys.iter().map(|(k, _)| k.clone()).filter(|k| k.ends_with("UsageDescription")).collect();
        privacy.sort();
        a.list("Privacy permissions", privacy);
    }
    if let Some(ats) = info.get("NSAppTransportSecurity") {
        a.kv("ATS allows arbitrary loads", yn(ats.get("NSAllowsArbitraryLoads") == Some(&Pv::Bool(true))));
    }

    let under = |dir: &str, ext: &str| -> Vec<String> {
        let p = format!("{app}{dir}/");
        let mut v: Vec<String> = names.iter().filter_map(|n| n.strip_prefix(&p)).filter_map(|r| r.split('/').next())
            .filter(|x| x.ends_with(ext)).map(String::from).collect();
        v.sort();
        v.dedup();
        v
    };
    let mut ar = Section::new("Archive");
    ar.kv("Entries", names.len());
    ar.list("Frameworks", under("Frameworks", ".framework"));
    ar.list("App extensions", under("PlugIns", ".appex"));
    ar.kv("Code signature", yn(names.contains(&format!("{app}_CodeSignature/CodeResources"))));
    ar.kv("Provisioning profile", yn(names.contains(&format!("{app}embedded.mobileprovision"))));
    ar.kv("Swift runtime libraries", yn(names.iter().any(|n| n.contains("/Frameworks/libswift") || n.contains("SwiftSupport/"))));
    let mut out = vec![a, ar];

    if let Some(blob) = read(&mut z, &format!("{app}embedded.mobileprovision"), 4 << 20) {
        out.extend(provisioning(&blob));
    }
    if let Some(exe) = text("CFBundleExecutable") {
        match read(&mut z, &format!("{app}{exe}"), 512 << 20) {
            Some(bin) => match macho::parse(&bin) {
                Ok(s) => out.extend(prefixed(s, "Main executable")),
                Err(e) => { let mut s = Section::new("Main executable"); s.kv("Error", e); out.push(s); }
            },
            None => { let mut s = Section::new("Main executable"); s.kv("Note", "missing or larger than 512 MiB, not analyzed"); out.push(s); }
        }
    }
    Ok(out)
}

/// A standalone .mobileprovision / .provisionprofile: a CMS SignedData blob whose payload is an XML plist.
pub fn profile_sniff(d: &[u8]) -> bool {
    d.len() > 64 && d[0] == 0x30 && matches!(d[1], 0x80 | 0x82 | 0x83) && d[..24].windows(9).any(|w| w == b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02")
        && d.windows(6).take(1 << 22).any(|w| w == b"<plist")
}

pub fn profile_label(d: &[u8]) -> &'static str {
    if d.windows(14).any(|w| w == b"PayloadContent") { "Apple configuration profile (signed)" } else { "Apple provisioning profile" }
}

pub fn profile(d: &[u8]) -> Result<Vec<Section>, String> {
    let s = provisioning(d);
    if s.is_empty() { Err("no readable property list inside the profile".into()) } else { Ok(s) }
}

fn provisioning(blob: &[u8]) -> Vec<Section> {
    let start = blob.windows(5).position(|w| w == b"<?xml");
    let end = blob.windows(8).rposition(|w| w == b"</plist>");
    let (Some(a), Some(b)) = (start, end) else { return vec![] };
    let Ok(p) = blob.get(a..b + 8).ok_or(()).and_then(|x| plist::parse(x).map_err(|_| ())) else { return vec![] };
    if super::mdmprofile::is_profile(&p) { return super::mdmprofile::summarize(&p); }
    let ent = p.get("Entitlements");
    let task_allow = ent.and_then(|e| e.get("get-task-allow")) == Some(&Pv::Bool(true));
    let kind = if p.get("ProvisionsAllDevices") == Some(&Pv::Bool(true)) { "Enterprise (in-house)" }
        else if p.get("ProvisionedDevices").is_some() { if task_allow { "Development" } else { "Ad Hoc" } }
        else { "App Store" };
    let mut s = Section::new("Provisioning profile");
    s.kv("Type", kind);
    for (k, label) in [("Name", "Name"), ("AppIDName", "App ID name"), ("TeamName", "Team"), ("UUID", "UUID"),
        ("CreationDate", "Created"), ("ExpirationDate", "Expires")] {
        if let Some(v) = p.get(k) { s.kv(label, v.text()); }
    }
    if let Some(t) = p.get("TeamIdentifier") { s.kv("Team ID", t.text()); }
    s.list("Platforms", p.get("Platform").map(|x| x.arr().iter().map(Pv::text).collect()).unwrap_or_default());
    if let Some(dv) = p.get("ProvisionedDevices") { s.kv("Provisioned devices", dv.arr().len()); }
    if let Some(id) = ent.and_then(|e| e.get("application-identifier").or_else(|| e.get("com.apple.application-identifier"))) { s.kv("Application identifier", id.text()); }
    if ent.is_some() { s.kv("Debuggable (get-task-allow)", yn(task_allow)); }
    if let Some(ttl) = p.get("TimeToLive") { s.kv("Time to live (days)", ttl.text()); }
    if let Some(Pv::Dict(e)) = ent { s.list("Entitlements", e.iter().map(|(k, _)| k.clone()).collect()); }
    let mut out = vec![s];
    let der: Vec<u8> = p.get("DeveloperCertificates").map(|c| c.arr().iter().flat_map(|x| if let Pv::Data(d) = x { d.clone() } else { vec![] }).collect()).unwrap_or_default();
    let cs = certs::to_section("Provisioning certificates", &certs::scan(&der));
    if !cs.is_empty() { out.push(cs); }
    out
}

// ---------------------------------------------------------------- XAPK / APKS

fn jtext(v: &Json, k: &str) -> Option<String> {
    match v.get(k)? {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.to_string()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn split_bundle(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names = names_of(&z);
    let manifest: Option<Json> = read(&mut z, "manifest.json", 4 << 20).and_then(|b| serde_json::from_slice(&b).ok());
    let apks: Vec<String> = names.iter().filter(|n| n.ends_with(".apk")).cloned().collect();

    let mut s = Section::new("Split APK bundle");
    s.kv("Format", if names.iter().any(|n| n == "toc.pb") { "APKS (bundletool)" } else { "XAPK" });
    s.kv("APK files", apks.len());
    let sized: Vec<String> = apks.iter().map(|n| format!("{n}  ({})", human_size(z.by_name(n).map(|f| f.size()).unwrap_or(0)))).collect();
    s.list("APKs", sized);
    s.list("OBB files", names.iter().filter(|n| n.ends_with(".obb")).cloned().collect());
    if let Some(m) = &manifest {
        for (k, label) in [("package_name", "Package"), ("name", "Name"), ("version_name", "Version name"), ("version_code", "Version code"),
            ("min_sdk_version", "Min SDK"), ("target_sdk_version", "Target SDK"), ("xapk_version", "XAPK version")] {
            if let Some(v) = jtext(m, k) { s.kv(label, v); }
        }
        let perms: Vec<String> = m.get("permissions").and_then(Json::as_array).map(|a| a.iter()
            .filter_map(|p| p.as_str().map(String::from).or_else(|| jtext(p, "name"))).collect()).unwrap_or_default();
        s.list("Permissions", perms);
    }

    let from_manifest = manifest.as_ref().and_then(|m| m.get("split_apks")?.as_array()?.iter()
        .find(|x| x.get("id").and_then(Json::as_str) == Some("base")).and_then(|x| jtext(x, "file")));
    let package = manifest.as_ref().and_then(|m| jtext(m, "package_name"));
    let base = from_manifest.into_iter()
        .chain(["splits/base-master.apk", "base-master.apk", "base.apk", "universal.apk"].map(String::from))
        .chain(package.map(|p| format!("{p}.apk")))
        .find(|n| names.contains(n))
        .or_else(|| (apks.len() == 1).then(|| apks[0].clone()));
    let mut out = vec![s];
    match base.and_then(|n| read(&mut z, &n, 1 << 30).map(|b| (n, b))) {
        Some((n, bytes)) => match apk::parse(&bytes, false) {
            Ok(secs) => out.extend(prefixed(secs, &format!("Base APK {n}"))),
            Err(e) => { let mut x = Section::new("Base APK"); x.kv("Error", e); out.push(x); }
        },
        None => { let mut x = Section::new("Base APK"); x.kv("Note", "not found or larger than 1 GiB, not analyzed"); out.push(x); }
    }
    Ok(out)
}

// ---------------------------------------------------------------- MSIX / APPX

pub fn msix(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names = names_of(&z);
    let raw = read(&mut z, "AppxManifest.xml", 4 << 20).ok_or("AppxManifest.xml is missing or too large")?;
    let text = String::from_utf8_lossy(&raw);
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let all = |tag: &str| -> Vec<roxmltree::Node> { doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == tag).collect() };
    let attr = |n: &roxmltree::Node, k: &str| n.attribute(k).map(String::from);

    let mut s = Section::new("Package identity");
    if let Some(i) = all("Identity").first() {
        for (k, label) in [("Name", "Name"), ("Publisher", "Publisher"), ("Version", "Version"), ("ProcessorArchitecture", "Architecture"), ("ResourceId", "Resource ID")] {
            if let Some(v) = attr(i, k) { s.kv(label, v); }
        }
    }
    if let Some(p) = all("Properties").first() {
        for (tag, label) in [("DisplayName", "Display name"), ("PublisherDisplayName", "Publisher display name"), ("Description", "Description")] {
            if let Some(t) = p.children().find(|c| c.is_element() && c.tag_name().name() == tag).and_then(|c| c.text()) { s.kv(label, t); }
        }
    }
    let mut deps = Section::new("Requirements");
    deps.list("Target device families", all("TargetDeviceFamily").iter().map(|n| format!("{}  min {}  tested {}",
        attr(n, "Name").unwrap_or_default(), attr(n, "MinVersion").unwrap_or_default(), attr(n, "MaxVersionTested").unwrap_or_default())).collect());
    deps.list("Package dependencies", all("PackageDependency").iter().filter_map(|n| attr(n, "Name")).collect());
    let mut caps: Vec<String> = ["Capability", "DeviceCapability"].iter().flat_map(|t| all(t)).filter_map(|n| attr(&n, "Name")).collect();
    caps.sort();
    caps.dedup();
    deps.list("Capabilities", caps);
    deps.list("Applications", all("Application").iter().map(|n| format!("{}  {}", attr(n, "Id").unwrap_or_default(), attr(n, "Executable").or(attr(n, "EntryPoint")).unwrap_or_default())).collect());

    let mut ar = Section::new("Archive");
    ar.kv("Entries", names.len());
    ar.kv("Block map", yn(names.iter().any(|n| n == "AppxBlockMap.xml")));
    let sig = read(&mut z, "AppxSignature.p7x", 4 << 20);
    ar.kv("Signature", if sig.is_some() { "present (not verified)" } else { "unsigned" });
    let mut out = vec![s, deps, ar];
    if let Some(blob) = sig {
        let cs = certs::to_section("Signing certificate", &certs::scan(&blob));
        if !cs.is_empty() { out.push(cs); }
    }
    Ok(out)
}

fn all<'a, 'b>(from: roxmltree::Node<'a, 'b>, tag: &str) -> Vec<roxmltree::Node<'a, 'b>> {
    from.descendants().filter(|n| n.is_element() && n.tag_name().name() == tag).collect()
}

pub fn msix_bundle(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names = names_of(&z);
    let raw = read(&mut z, "AppxMetadata/AppxBundleManifest.xml", 4 << 20).ok_or("AppxBundleManifest.xml is missing or too large")?;
    let text = String::from_utf8_lossy(&raw);
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let attr = |n: &roxmltree::Node, k: &str| n.attribute(k).map(String::from);

    let mut s = Section::new("Bundle identity");
    if let Some(i) = all(doc.root(), "Identity").first() {
        for k in ["Name", "Publisher", "Version"] {
            if let Some(v) = attr(i, k) { s.kv(k, v); }
        }
    }
    let pkgs = all(doc.root(), "Package");
    let line = |n: &roxmltree::Node| {
        let langs: Vec<String> = all(*n, "Resource").iter().filter_map(|r| attr(r, "Language")).collect();
        let mut t = format!("{}  {}  {}  v{}", attr(n, "FileName").unwrap_or_default(), attr(n, "Type").unwrap_or_else(|| "application".into()),
            attr(n, "Architecture").or(attr(n, "ResourceId")).unwrap_or_default(), attr(n, "Version").unwrap_or_default());
        if let Some(sz) = attr(n, "Size").and_then(|v| v.parse::<u64>().ok()) { t += &format!("  ({})", human_size(sz)); }
        if !langs.is_empty() { t += &format!("  [{}]", langs.join(", ")); }
        t
    };
    s.kv("Packages", pkgs.len());
    s.list("Package files", pkgs.iter().map(line).collect());

    let mut ar = Section::new("Archive");
    ar.kv("Entries", names.len());
    ar.kv("Block map", yn(names.iter().any(|n| n == "AppxBlockMap.xml")));
    let sig = read(&mut z, "AppxSignature.p7x", 4 << 20);
    ar.kv("Signature", if sig.is_some() { "present (not verified)" } else { "unsigned" });
    let mut out = vec![s, ar];
    if let Some(blob) = sig {
        let cs = certs::to_section("Signing certificate", &certs::scan(&blob));
        if !cs.is_empty() { out.push(cs); }
    }

    let app = pkgs.iter().find(|n| attr(n, "Type").map_or(true, |t| t.eq_ignore_ascii_case("application")) && attr(n, "FileName").is_some());
    let mut note = Section::new("App package");
    match app.and_then(|n| attr(n, "FileName")) {
        None => { note.kv("Note", "the bundle lists no application package"); }
        Some(f) => match read(&mut z, &f, 1 << 30) {
            None => { note.kv("Note", format!("{f} not found in the archive or larger than 1 GiB, not analyzed")); }
            Some(bytes) => match msix(&bytes) {
                Ok(secs) => { out.extend(prefixed(secs, &format!("App package {f}"))); return Ok(out); }
                Err(e) => { note.kv("Error", format!("{f}: {e}")); }
            },
        },
    }
    out.push(note);
    Ok(out)
}

// ---------------------------------------------------------------- wheel

fn headers(t: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    for line in t.lines() {
        if line.is_empty() { break; }
        if line.starts_with([' ', '\t']) {
            if let Some(l) = v.last_mut() { l.1.push(' '); l.1.push_str(line.trim()); }
        } else if let Some((k, x)) = line.split_once(':') {
            v.push((k.trim().into(), x.trim().into()));
        }
    }
    v
}

fn b64url(d: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() { s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char); }
    }
    s
}

fn sha256_entry(z: &mut Zip, name: &str, budget: &mut u64) -> Option<Vec<u8>> {
    let mut f = z.by_name(name).ok()?;
    if f.size() > *budget { return None; }
    *budget -= f.size();
    let (mut h, mut buf) = (Sha256::new(), [0u8; 1 << 16]);
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 { break; }
        h.update(&buf[..n]);
    }
    Some(h.finalize().to_vec())
}

pub fn wheel(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names = names_of(&z);
    let dir = names.iter().find(|n| n.ends_with(".dist-info/WHEEL")).map(|n| n.trim_end_matches("WHEEL").to_string()).ok_or("no .dist-info/WHEEL")?;
    let rd = |z: &mut Zip, f: &str| read(z, &format!("{dir}{f}"), 8 << 20).map(|b| String::from_utf8_lossy(&b).into_owned());
    let meta = headers(&rd(&mut z, "METADATA").unwrap_or_default());
    let wheel = headers(&rd(&mut z, "WHEEL").unwrap_or_default());
    let get = |h: &[(String, String)], k: &str| h.iter().filter(|(n, _)| n == k).map(|(_, v)| v.clone()).collect::<Vec<_>>();

    let mut s = Section::new("Python wheel");
    for (k, label) in [("Name", "Name"), ("Version", "Version"), ("Summary", "Summary"), ("Requires-Python", "Requires Python"),
        ("License-Expression", "License"), ("License", "License text"), ("Author", "Author"), ("Author-email", "Author email"),
        ("Home-page", "Home page"), ("Metadata-Version", "Metadata version")] {
        if let Some(v) = get(&meta, k).first().filter(|v| !v.is_empty() && v.len() < 200) { s.kv(label, v); }
    }
    s.list("Requires", get(&meta, "Requires-Dist"));
    s.list("Extras", get(&meta, "Provides-Extra"));
    let classifiers = get(&meta, "Classifier").len();
    if classifiers > 0 { s.kv("Classifiers", classifiers); }

    let mut w = Section::new("Wheel");
    for (k, label) in [("Wheel-Version", "Wheel version"), ("Generator", "Generator"), ("Root-Is-Purelib", "Pure Python layout"), ("Build", "Build")] {
        if let Some(v) = get(&wheel, k).first() { w.kv(label, v); }
    }
    w.list("Tags", get(&wheel, "Tag"));
    let native: Vec<String> = names.iter().filter(|n| n.ends_with(".so") || n.contains(".so.") || n.ends_with(".pyd") || n.ends_with(".dylib")).cloned().collect();
    w.kv("Native extensions", if native.is_empty() { "none".to_string() } else { native.len().to_string() });
    w.list("Native files", native);

    let mut out = vec![s, w];
    if let Some(record) = rd(&mut z, "RECORD") {
        let (mut ok, mut bad, mut missing, mut unchecked) = (0, Vec::new(), 0, 0);
        let mut budget = 2u64 << 30;
        for line in record.lines() {
            let mut p = line.rsplitn(3, ',');
            let (_size, hash, path) = (p.next(), p.next().unwrap_or(""), p.next().unwrap_or(""));
            let Some(want) = hash.strip_prefix("sha256=") else { if !path.is_empty() && !path.ends_with("RECORD") { unchecked += 1; } continue };
            if !names.iter().any(|n| n == path) { missing += 1; continue; }
            match sha256_entry(&mut z, path, &mut budget) {
                Some(h) if b64url(&h) == want => ok += 1,
                Some(_) => bad.push(path.to_string()),
                None => unchecked += 1,
            }
        }
        let mut r = Section::new("Integrity (RECORD)");
        let verdict = if bad.is_empty() && missing == 0 { format!("valid, {ok} files match") } else { format!("INVALID: {} changed, {missing} missing", bad.len()) };
        r.kv("SHA-256 hashes", verdict);
        r.list("Changed files", bad);
        if unchecked > 0 { r.kv("Not checked", format!("{unchecked} files without a SHA-256 entry or over the size budget")); }
        r.kv("Trust", "RECORD is unsigned, so this detects accidental changes only");
        out.push(r);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{write::FileOptions, CompressionMethod, ZipWriter};

    fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (n, b) in files {
            w.start_file(*n, FileOptions::default().compression_method(CompressionMethod::Stored)).unwrap();
            w.write_all(b).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> Option<&'a str> {
        secs.iter().find(|s| s.title == title)?.rows.iter().find(|(k, _)| k.starts_with(key)).and_then(|(_, v)| match v { Value::Text(t) => Some(t.as_str()), _ => None })
    }

    fn macho64() -> Vec<u8> {
        let mut m = vec![0xcf, 0xfa, 0xed, 0xfe];
        m.extend_from_slice(&0x0100000cu32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&2u32.to_le_bytes());
        m.resize(32, 0);
        m
    }

    #[test]
    fn ipa_reports_plist_and_executable() {
        let plist = include_bytes!("testdata/info.bplist");
        let ipa_bytes = build(&[
            ("Payload/Demo.app/Info.plist", plist),
            ("Payload/Demo.app/Demo", &macho64()),
            ("Payload/Demo.app/_CodeSignature/CodeResources", b"x"),
            ("Payload/Demo.app/Frameworks/Lib.framework/Lib", b"x"),
            ("Payload/Demo.app/PlugIns/Share.appex/Share", b"x"),
        ]);
        let secs = ipa(&ipa_bytes).unwrap();
        assert_eq!(text(&secs, "iOS app", "Bundle ID"), Some("com.example.demo"));
        assert_eq!(text(&secs, "iOS app", "Device families"), Some("iPhone/iPod, iPad"));
        assert!(secs.iter().any(|s| s.rows.iter().any(|(k, v)| k.starts_with("URL schemes") && matches!(v, Value::List(l) if l == &["demo", "demo2"]))));
        assert_eq!(text(&secs, "Archive", "Code signature"), Some("yes"));
        assert_eq!(text(&secs, "Main executable: Mach-O header", "CPU"), Some("arm64"));
        assert_eq!(text(&secs, "iOS app", "Executable"), Some("Demo"));
    }

    #[test]
    fn ipa_without_info_plist_is_an_error() {
        assert!(ipa(&build(&[("Payload/Demo.app/Demo", b"x")])).is_err());
    }

    #[test]
    fn provisioning_profile_type_and_expiry() {
        let xml = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>Name</key><string>Dev</string><key>TeamName</key><string>Acme</string>
            <key>ExpirationDate</key><date>2030-01-02T03:04:05Z</date><key>ProvisionedDevices</key><array><string>a</string><string>b</string></array>
            <key>Entitlements</key><dict><key>get-task-allow</key><true/><key>aps-environment</key><string>development</string></dict></dict></plist>"#;
        let mut blob = b"\x30\x80\x06garbage".to_vec();
        blob.extend_from_slice(xml);
        blob.extend_from_slice(b"\x00\x01signature");
        let secs = provisioning(&blob);
        assert_eq!(text(&secs, "Provisioning profile", "Type"), Some("Development"));
        assert_eq!(text(&secs, "Provisioning profile", "Provisioned devices"), Some("2"));
        assert_eq!(text(&secs, "Provisioning profile", "Team"), Some("Acme"));
        assert!(provisioning(b"no plist here").is_empty());
    }

    #[test]
    fn standalone_signed_profile_from_openssl() {
        let d: &[u8] = include_bytes!("testdata/prof_test.mobileprovision");
        assert!(profile_sniff(d) && !profile_sniff(b"0\x82\x00\x10 not a profile at all, just der-looking bytes, padding padding padding"));
        let secs = profile(d).unwrap();
        for (k, v) in [("Type", "Development"), ("Name", "Demo Development"), ("Team", "Test Org"), ("Team ID", "ABCDE12345"), ("Provisioned devices", "3"), ("Application identifier", "ABCDE12345.com.example.demo"),
            ("Debuggable (get-task-allow)", "yes"), ("Time to live (days)", "365"), ("UUID", "12345678-90AB-CDEF-1234-567890ABCDEF")] {
            assert_eq!(text(&secs, "Provisioning profile", k), Some(v), "{k}");
        }
        assert!(secs.iter().any(|s| s.title == "Provisioning certificates"), "{:?}", secs.iter().map(|s| &s.title).collect::<Vec<_>>());
        assert!(profile(&d[..64]).is_err());
        for cut in (0..d.len()).step_by(97) { let _ = profile_sniff(&d[..cut]); let _ = profile(&d[..cut]); }
    }

    #[test]
    fn xapk_analyzes_the_base_apk() {
        let base: &[u8] = include_bytes!("testdata/ec-p256.apk");
        let manifest = br#"{"package_name":"com.example.demo","name":"Demo","version_code":"7","min_sdk_version":"21",
            "permissions":["android.permission.INTERNET"],"split_apks":[{"file":"com.example.demo.apk","id":"base"},{"file":"config.arm64.apk","id":"config.arm64_v8a"}]}"#;
        let secs = split_bundle(&build(&[("manifest.json", manifest), ("com.example.demo.apk", base), ("config.arm64.apk", base)])).unwrap();
        assert_eq!(text(&secs, "Split APK bundle", "Format"), Some("XAPK"));
        assert_eq!(text(&secs, "Split APK bundle", "Package"), Some("com.example.demo"));
        assert_eq!(text(&secs, "Split APK bundle", "APK files"), Some("2"));
        assert!(secs.iter().any(|s| s.title.starts_with("Base APK com.example.demo.apk: Signing")), "{:?}", secs.iter().map(|s| &s.title).collect::<Vec<_>>());
    }

    #[test]
    fn apks_falls_back_to_bundletool_names() {
        let base: &[u8] = include_bytes!("testdata/ec-p256.apk");
        let secs = split_bundle(&build(&[("toc.pb", b"x"), ("splits/base-master.apk", base)])).unwrap();
        assert_eq!(text(&secs, "Split APK bundle", "Format"), Some("APKS (bundletool)"));
        assert!(secs.iter().any(|s| s.title.starts_with("Base APK splits/base-master.apk:")));
    }

    #[test]
    fn msix_manifest_fields() {
        let xml = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?><Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\" xmlns:rescap=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities\">
          <Identity Name=\"Acme.Demo\" Publisher=\"CN=Acme\" Version=\"1.2.3.4\" ProcessorArchitecture=\"x64\"/>
          <Properties><DisplayName>Demo</DisplayName><PublisherDisplayName>Acme Inc</PublisherDisplayName></Properties>
          <Dependencies><TargetDeviceFamily Name=\"Windows.Desktop\" MinVersion=\"10.0.17763.0\" MaxVersionTested=\"10.0.19041.0\"/></Dependencies>
          <Applications><Application Id=\"App\" Executable=\"demo.exe\"/></Applications>
          <Capabilities><rescap:Capability Name=\"runFullTrust\"/></Capabilities></Package>";
        let secs = msix(&build(&[("AppxManifest.xml", xml.as_bytes()), ("AppxBlockMap.xml", b"x")])).unwrap();
        assert_eq!(text(&secs, "Package identity", "Name"), Some("Acme.Demo"));
        assert_eq!(text(&secs, "Package identity", "Architecture"), Some("x64"));
        assert_eq!(text(&secs, "Package identity", "Display name"), Some("Demo"));
        assert_eq!(text(&secs, "Archive", "Signature"), Some("unsigned"));
        assert!(secs.iter().any(|s| s.rows.iter().any(|(k, v)| k.starts_with("Capabilities") && matches!(v, Value::List(l) if l == &["runFullTrust"]))));
    }

    fn wheel_files(record_hash_for_mod: &str) -> Vec<u8> {
        let module = b"print('hi')\n";
        let record = format!("demo/__init__.py,sha256={record_hash_for_mod},12\ndemo-1.0.dist-info/METADATA,,\ndemo-1.0.dist-info/RECORD,,\n");
        build(&[
            ("demo/__init__.py", module),
            ("demo/_speed.cpython-312-x86_64-linux-gnu.so", b"\x7fELF"),
            ("demo-1.0.dist-info/METADATA", b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\nSummary: A demo\nRequires-Python: >=3.8\nRequires-Dist: requests (>=2)\nRequires-Dist: rich\nClassifier: A\nClassifier: B\n\nLong description"),
            ("demo-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\nGenerator: bdist_wheel (0.43)\nRoot-Is-Purelib: false\nTag: cp312-cp312-manylinux_2_17_x86_64\n"),
            ("demo-1.0.dist-info/RECORD", record.as_bytes()),
        ])
    }

    #[test]
    fn wheel_metadata_and_record_check() {
        // base64url(sha256("print('hi')\n")) computed with python hashlib
        let secs = wheel(&wheel_files("yvAm8l1xQCCfmAcmBTB6Q4kUuc5vPBSyPRXZZnJB3lI")).unwrap();
        assert_eq!(text(&secs, "Python wheel", "Name"), Some("demo"));
        assert_eq!(text(&secs, "Python wheel", "Classifiers"), Some("2"));
        assert_eq!(text(&secs, "Wheel", "Native extensions"), Some("1"));
        let verdict = text(&secs, "Integrity (RECORD)", "SHA-256 hashes").unwrap();
        assert!(verdict.starts_with("valid"), "{verdict}");
    }

    #[test]
    fn wheel_record_mismatch_is_invalid() {
        let secs = wheel(&wheel_files("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).unwrap();
        assert!(text(&secs, "Integrity (RECORD)", "SHA-256 hashes").unwrap().starts_with("INVALID"));
    }

    #[test]
    fn b64url_matches_python() {
        assert_eq!(b64url(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(b64url(b"ab"), "YWI");
        assert_eq!(b64url(b"a"), "YQ");
    }

    const INNER: &str = "<Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\"><Identity Name=\"Acme.Demo\" Publisher=\"CN=Acme\" Version=\"1.2.3.4\" ProcessorArchitecture=\"x64\"/><Applications><Application Id=\"App\" Executable=\"demo.exe\"/></Applications></Package>";

    fn bundle_xml(app_file: &str) -> String {
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Bundle xmlns=\"http://schemas.microsoft.com/appx/2013/bundle\" SchemaVersion=\"6.0.0.0\">\
          <Identity Name=\"Acme.Demo\" Publisher=\"CN=Acme\" Version=\"1.2.3.0\"/><Packages>\
          <Package Type=\"resource\" Version=\"1.2.3.0\" FileName=\"res.de.msix\" ResourceId=\"de\" Size=\"10\"><Resources><Resource Language=\"de\"/></Resources></Package>\
          <Package Type=\"application\" Version=\"1.2.3.0\" Architecture=\"x64\" FileName=\"{app_file}\" Size=\"2048\"><Resources><Resource Language=\"en-US\"/></Resources></Package>\
          </Packages></Bundle>")
    }

    #[test]
    fn msixbundle_lists_packages_and_analyzes_the_app_package() {
        let inner = build(&[("AppxManifest.xml", INNER.as_bytes())]);
        let d = build(&[("AppxMetadata/AppxBundleManifest.xml", bundle_xml("app.x64.msix").as_bytes()), ("AppxBlockMap.xml", b"x"), ("res.de.msix", b"r"), ("app.x64.msix", &inner)]);
        assert!(super::super::detect(&d) == super::super::Kind::MsixBundle);
        let secs = msix_bundle(&d).unwrap();
        assert_eq!(text(&secs, "Bundle identity", "Name"), Some("Acme.Demo"));
        assert_eq!(text(&secs, "Bundle identity", "Packages"), Some("2"));
        let list = secs.iter().find(|s| s.title == "Bundle identity").unwrap().rows.iter().find_map(|(k, v)| match v { Value::List(l) if k.starts_with("Package files") => Some(l.clone()), _ => None }).unwrap();
        assert_eq!(list[0], "res.de.msix  resource  de  v1.2.3.0  (10 B)  [de]");
        assert_eq!(list[1], "app.x64.msix  application  x64  v1.2.3.0  (2.00 KiB)  [en-US]");
        assert_eq!(text(&secs, "App package app.x64.msix: Package identity", "Name"), Some("Acme.Demo"));
        assert_eq!(text(&secs, "App package app.x64.msix: Package identity", "Architecture"), Some("x64"));
        assert_eq!(text(&secs, "Archive", "Signature"), Some("unsigned"));
    }

    #[test]
    fn msixbundle_package_type_is_case_insensitive() {
        let inner = build(&[("AppxManifest.xml", INNER.as_bytes())]);
        let x = bundle_xml("a.msix").replace("Type=\"application\"", "Type=\"Application\"");
        let secs = msix_bundle(&build(&[("AppxMetadata/AppxBundleManifest.xml", x.as_bytes()), ("a.msix", &inner)])).unwrap();
        assert_eq!(text(&secs, "App package a.msix: Package identity", "Name"), Some("Acme.Demo"));
    }

    #[test]
    fn msixbundle_edge_cases() {
        let x = bundle_xml("missing.msix");
        let d = build(&[("AppxMetadata/AppxBundleManifest.xml", x.as_bytes())]);
        assert!(text(&msix_bundle(&d).unwrap(), "App package", "Note").unwrap().starts_with("missing.msix not found"));
        let bad = build(&[("AppxMetadata/AppxBundleManifest.xml", x.as_bytes()), ("missing.msix", b"not a zip")]);
        assert!(text(&msix_bundle(&bad).unwrap(), "App package", "Error").unwrap().starts_with("missing.msix:"));
        assert!(msix_bundle(&build(&[("x", b"1")])).is_err());
        assert!(msix_bundle(&build(&[("AppxMetadata/AppxBundleManifest.xml", b"<Bundle")])).is_err());
        let none = build(&[("AppxMetadata/AppxBundleManifest.xml", b"<Bundle xmlns=\"urn:x\"><Packages/></Bundle>".as_slice())]);
        assert_eq!(text(&msix_bundle(&none).unwrap(), "App package", "Note"), Some("the bundle lists no application package"));
    }
}
