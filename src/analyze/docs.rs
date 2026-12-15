//! Zip-derived document/package formats: OOXML, OpenDocument, EPUB, NuGet, VSIX, WebExtension (.xpi), Chrome CRX.
use super::bundles::{open, read, Zip};
use super::certs;
use crate::model::*;
use ring::signature as rs;
use roxmltree::{Document, Node};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

fn xml(z: &mut Zip, name: &str) -> Option<String> {
    read(z, name, 8 << 20).map(|b| String::from_utf8_lossy(&b).trim_start_matches('\u{feff}').to_string())
}

fn local<'a, 'b>(n: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> {
    n.descendants().find(|c| c.is_element() && c.tag_name().name() == name)
}

fn ltext(n: Node, name: &str) -> Option<String> {
    local(n, name).and_then(|c| c.text()).map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

fn has_prefix(z: &Zip, p: &str) -> bool {
    z.file_names().any(|n| n.starts_with(p))
}

pub fn ooxml(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names: Vec<String> = z.file_names().map(String::from).collect();
    let main = ["word/document.xml", "xl/workbook.xml", "xl/workbook.bin", "ppt/presentation.xml"].iter().find(|m| names.iter().any(|n| n == *m)).copied().unwrap_or("");
    let ct = xml(&mut z, "[Content_Types].xml").unwrap_or_default();
    let ctype = Document::parse(&ct).ok().and_then(|doc| {
        doc.descendants().find(|n| n.tag_name().name() == "Override" && n.attribute("PartName").map(|p| p.trim_start_matches('/')) == Some(main))
            .and_then(|n| n.attribute("ContentType").map(String::from))
    });

    let mut s = Section::new("Office document");
    s.kv("Kind", match main { "word/document.xml" => "Word", "ppt/presentation.xml" => "PowerPoint", _ => "Excel" });
    if let Some(c) = &ctype {
        s.kv("Main content type", c);
        s.kv("Macro-enabled", yn(c.contains("macroEnabled")));
        s.kv("Template", yn(c.contains("template")));
    }
    if let Some(t) = xml(&mut z, "docProps/core.xml") {
        if let Ok(doc) = Document::parse(&t) {
            let r = doc.root_element();
            for (tag, label) in [("title", "Title"), ("subject", "Subject"), ("creator", "Author"), ("lastModifiedBy", "Last modified by"), ("keywords", "Keywords"),
                ("description", "Comments"), ("category", "Category"), ("revision", "Revision"), ("created", "Created"), ("modified", "Modified"), ("lastPrinted", "Last printed")] {
                if let Some(v) = ltext(r, tag) { s.kv(label, v); }
            }
        }
    }
    if let Some(t) = xml(&mut z, "docProps/app.xml") {
        if let Ok(doc) = Document::parse(&t) {
            let r = doc.root_element();
            for (tag, label) in [("Application", "Application"), ("AppVersion", "Application version"), ("Company", "Company"), ("Manager", "Manager"), ("Template", "Template file"),
                ("TotalTime", "Editing time (min)"), ("Pages", "Pages"), ("Words", "Words"), ("Characters", "Characters"), ("Paragraphs", "Paragraphs"), ("Slides", "Slides"), ("HiddenSlides", "Hidden slides")] {
                if let Some(v) = ltext(r, tag) { s.kv(label, v); }
            }
        }
    }
    if main == "ppt/presentation.xml" {
        s.kv("Slide parts", names.iter().filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml")).count());
    }
    if main == "xl/workbook.xml" {
        let t = xml(&mut z, main).unwrap_or_default();
        if let Ok(doc) = Document::parse(&t) {
            let sheets: Vec<String> = doc.descendants().filter(|n| n.tag_name().name() == "sheet")
                .map(|n| match n.attribute("state") { Some(st) if st != "visible" => format!("{}  [{st}]", n.attribute("name").unwrap_or("?")), _ => n.attribute("name").unwrap_or("?").to_string() }).collect();
            s.list("Sheets", sheets);
        }
    }

    let mut sec = Section::new("Embedded content");
    sec.kv("VBA macros", yn(names.iter().any(|n| n.ends_with("vbaProject.bin"))));
    sec.kv("ActiveX controls", yn(has_prefix(&z, "word/activeX/") || has_prefix(&z, "xl/activeX/") || has_prefix(&z, "ppt/activeX/")));
    sec.kv("Embedded objects", names.iter().filter(|n| n.contains("/embeddings/") && !n.ends_with('/')).count());
    sec.kv("Digital signature", if has_prefix(&z, "_xmlsignatures/") { "present (not verified)" } else { "none" });
    let mut ext = Vec::new();
    for n in names.iter().filter(|n| n.ends_with(".rels")).take(200) {
        let Some(t) = xml(&mut z, n) else { continue };
        let Ok(doc) = Document::parse(&t) else { continue };
        for r in doc.descendants().filter(|r| r.tag_name().name() == "Relationship" && r.attribute("TargetMode") == Some("External")) {
            let ty = r.attribute("Type").and_then(|t| t.rsplit('/').next()).unwrap_or("?");
            ext.push(format!("{ty}  {}", r.attribute("Target").unwrap_or("")));
        }
    }
    ext.sort();
    ext.dedup();
    sec.list("External relationships", ext);
    let mut out = vec![s, sec];
    out.extend(super::officereview::sections(&mut z, &names, main));
    Ok(out)
}

pub fn webext_manifest(z: &mut Zip) -> Option<Json> {
    let b = read(z, "manifest.json", 4 << 20)?;
    let j: Json = serde_json::from_slice(b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&b)).ok()?;
    (j.get("manifest_version").is_some() && j.get("name").is_some()).then_some(j)
}

fn strings_of(j: Option<&Json>) -> Vec<String> {
    j.and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.chars().take(200).collect())).collect()).unwrap_or_default()
}

pub fn webext(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let j = webext_manifest(&mut z).ok_or("no WebExtension manifest.json")?;
    let names: Vec<String> = z.file_names().map(String::from).collect();
    let mut s = Section::new("WebExtension");
    for (k, label) in [("name", "Name"), ("version", "Version"), ("description", "Description"), ("author", "Author"), ("homepage_url", "Homepage"), ("default_locale", "Default locale"), ("minimum_chrome_version", "Minimum Chrome"), ("update_url", "Update URL")] {
        if let Some(v) = j.get(k).and_then(|v| v.as_str()) { s.kv(label, v.chars().take(300).collect::<String>()); }
    }
    s.kv("Manifest version", j["manifest_version"].to_string());
    if let Some(g) = j.pointer("/browser_specific_settings/gecko").or_else(|| j.pointer("/applications/gecko")) {
        if let Some(id) = g.get("id").and_then(|v| v.as_str()) { s.kv("Gecko add-on ID", id); }
        if let Some(v) = g.get("strict_min_version").and_then(|v| v.as_str()) { s.kv("Firefox minimum", v); }
    }
    s.kv("Embedded public key", yn(j.get("key").is_some()));
    let perms = strings_of(j.get("permissions"));
    let mut hosts = strings_of(j.get("host_permissions"));
    hosts.extend(strings_of(j.get("optional_host_permissions")));
    let mut scripts = Vec::new();
    if let Some(cs) = j.get("content_scripts").and_then(|v| v.as_array()) { for c in cs { scripts.extend(strings_of(c.get("matches"))) } }
    let broad = |p: &String| matches!(p.as_str(), "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" | "*://*/") ;
    s.kv("Broad host access", yn(perms.iter().chain(&hosts).chain(&scripts).any(broad)));
    s.list("Permissions", perms);
    s.list("Host permissions", hosts);
    s.list("Content script matches", scripts);
    if let Some(b) = j.get("background") {
        s.kv("Background", if b.get("service_worker").is_some() { "service worker" } else if b.get("scripts").is_some() { "scripts" } else { "page" });
    }
    if let Some(csp) = j.get("content_security_policy") { s.kv("Content security policy", csp.to_string().chars().take(300).collect::<String>()); }
    let mut ar = Section::new("Archive");
    ar.kv("Entries", names.len());
    let sig = names.iter().any(|n| n.eq_ignore_ascii_case("META-INF/mozilla.rsa") || n.eq_ignore_ascii_case("META-INF/cose.sig"));
    ar.kv("Mozilla signature", if sig { "present (not verified)" } else { "unsigned" });
    Ok(vec![s, ar])
}

pub fn epub(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let container = xml(&mut z, "META-INF/container.xml").ok_or("missing META-INF/container.xml")?;
    let path = Document::parse(&container).ok().and_then(|c| local(c.root_element(), "rootfile").and_then(|r| r.attribute("full-path").map(String::from))).ok_or("no rootfile in container.xml")?;
    let opf = xml(&mut z, &path).ok_or("package document not found")?;
    let doc = Document::parse(&opf).map_err(|e| e.to_string())?;
    let r = doc.root_element();
    let mut s = Section::new("EPUB");
    s.kv("EPUB version", r.attribute("version").unwrap_or("?"));
    for (tag, label) in [("title", "Title"), ("creator", "Author"), ("publisher", "Publisher"), ("language", "Language"), ("identifier", "Identifier"), ("date", "Published"), ("rights", "Rights"), ("subject", "Subject"), ("description", "Description")] {
        if let Some(v) = ltext(r, tag) { s.kv(label, v.chars().take(300).collect::<String>()); }
    }
    if let Some(m) = r.descendants().find(|n| n.attribute("property") == Some("dcterms:modified")).and_then(|n| n.text()) { s.kv("Modified", m.trim()); }
    s.kv("Manifest items", r.descendants().filter(|n| n.tag_name().name() == "item").count());
    s.kv("Spine items", r.descendants().filter(|n| n.tag_name().name() == "itemref").count());
    s.kv("Scripted content", yn(r.descendants().any(|n| n.attribute("properties").is_some_and(|p| p.split_whitespace().any(|x| x == "scripted")))));
    s.kv("Encrypted resources (DRM / font obfuscation)", yn(z.file_names().any(|n| n == "META-INF/encryption.xml")));
    s.kv("Digital signature", if z.file_names().any(|n| n == "META-INF/signatures.xml") { "present (not verified)" } else { "none" });
    Ok(vec![s])
}

pub fn odf(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let mut s = Section::new("OpenDocument");
    if let Some(m) = read(&mut z, "mimetype", 256) { s.kv("MIME type", String::from_utf8_lossy(&m).trim()); }
    if let Some(t) = xml(&mut z, "meta.xml") {
        if let Ok(doc) = Document::parse(&t) {
            let r = doc.root_element();
            for (tag, label) in [("title", "Title"), ("subject", "Subject"), ("description", "Description"), ("initial-creator", "Created by"), ("creation-date", "Created"),
                ("creator", "Last modified by"), ("date", "Modified"), ("generator", "Generator"), ("editing-cycles", "Editing cycles"), ("editing-duration", "Editing duration")] {
                if let Some(v) = ltext(r, tag) { s.kv(label, v); }
            }
            let kw: Vec<String> = r.descendants().filter(|n| n.tag_name().name() == "keyword").filter_map(|n| n.text().map(String::from)).collect();
            if !kw.is_empty() { s.kv("Keywords", kw.join(", ")); }
            if let Some(st) = local(r, "document-statistic") {
                let v: Vec<String> = st.attributes().map(|a| format!("{}={}", a.name(), a.value())).collect();
                s.list("Statistics", v);
            }
            let custom: Vec<String> = r.descendants().filter(|n| n.tag_name().name() == "user-defined")
                .map(|n| format!("{}: {}", n.attributes().find(|a| a.name() == "name").map_or("?", |a| a.value()), n.text().unwrap_or(""))).collect();
            s.list("Custom properties", custom);
        }
    }
    let man = xml(&mut z, "META-INF/manifest.xml").unwrap_or_default();
    let mut sec = Section::new("Embedded content");
    sec.kv("Encrypted", yn(man.contains("encryption-data")));
    sec.kv("Macros / scripts", yn(has_prefix(&z, "Basic/") || has_prefix(&z, "Scripts/")));
    sec.kv("Digital signature", if z.file_names().any(|n| n == "META-INF/documentsignatures.xml") { "present (not verified)" } else { "none" });
    sec.kv("Embedded objects", z.file_names().filter(|n| n.starts_with("Object ") && n.ends_with('/') && n.matches('/').count() == 1).count());
    let mut out = vec![s, sec];
    out.extend(super::officereview::odf(&mut z));
    Ok(out)
}

fn signature_section(sig: Option<Vec<u8>>, out: &mut Vec<Section>, sec: &mut Section) {
    sec.kv("Signature", if sig.is_some() { "present (not verified)" } else { "unsigned" });
    if let Some(b) = sig {
        let cs = certs::to_section("Signing certificate", &certs::scan(&b));
        if !cs.is_empty() { out.push(cs); }
    }
}

pub fn nupkg(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names: Vec<String> = z.file_names().map(String::from).collect();
    let spec = names.iter().find(|n| !n.contains('/') && n.ends_with(".nuspec")).ok_or("no .nuspec")?.clone();
    let t = xml(&mut z, &spec).ok_or(".nuspec is missing or too large")?;
    let doc = Document::parse(&t).map_err(|e| e.to_string())?;
    let md = local(doc.root_element(), "metadata").ok_or("no <metadata> in .nuspec")?;
    let mut s = Section::new("NuGet package");
    for (tag, label) in [("id", "Id"), ("version", "Version"), ("title", "Title"), ("authors", "Authors"), ("owners", "Owners"), ("description", "Description"), ("summary", "Summary"),
        ("projectUrl", "Project URL"), ("license", "License"), ("licenseUrl", "License URL"), ("copyright", "Copyright"), ("tags", "Tags"), ("requireLicenseAcceptance", "Requires license acceptance"), ("minClientVersion", "Min client version")] {
        if let Some(v) = ltext(md, tag) { s.kv(label, v); }
    }
    if let Some(r) = local(md, "repository") {
        s.kv("Repository", format!("{}  {}", r.attribute("type").unwrap_or(""), r.attribute("url").unwrap_or("")).trim());
    }
    let mut deps = Vec::new();
    if let Some(dn) = local(md, "dependencies") {
        for dep in dn.descendants().filter(|n| n.is_element() && n.tag_name().name() == "dependency") {
            let tfm = dep.parent().and_then(|p| p.attribute("targetFramework")).unwrap_or("any");
            deps.push(format!("{tfm}: {} {}", dep.attribute("id").unwrap_or("?"), dep.attribute("version").unwrap_or("")));
        }
    }
    s.list("Dependencies", deps);
    let mut tfms: Vec<String> = names.iter().filter_map(|n| n.strip_prefix("lib/").and_then(|r| r.split('/').next()).filter(|_| n.matches('/').count() >= 2).map(String::from)).collect();
    tfms.sort();
    tfms.dedup();
    s.list("Target frameworks (lib/)", tfms);
    let mut ar = Section::new("Archive");
    ar.kv("Entries", names.len());
    let mut out = vec![s];
    let sig = read(&mut z, ".signature.p7s", 4 << 20);
    signature_section(sig, &mut out, &mut ar);
    out.insert(1, ar);
    Ok(out)
}

pub fn vsix(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = open(d)?;
    let names: Vec<String> = z.file_names().map(String::from).collect();
    let mut s = Section::new("Extension");
    if let Some(t) = xml(&mut z, "extension.vsixmanifest") {
        let doc = Document::parse(&t).map_err(|e| e.to_string())?;
        let r = doc.root_element();
        if let Some(i) = local(r, "Identity") {
            for (k, label) in [("Id", "Id"), ("Version", "Version"), ("Publisher", "Publisher"), ("Language", "Language"), ("TargetPlatform", "Target platform")] {
                if let Some(v) = i.attribute(k) { s.kv(label, v); }
            }
        }
        for (tag, label) in [("DisplayName", "Display name"), ("Description", "Description"), ("Tags", "Tags"), ("Categories", "Categories"), ("License", "License file")] {
            if let Some(v) = local(r, "Metadata").and_then(|m| ltext(m, tag)) { s.kv(label, v); }
        }
        let targets: Vec<String> = r.descendants().filter(|n| n.tag_name().name() == "InstallationTarget")
            .map(|n| format!("{}  {}", n.attribute("Id").unwrap_or("?"), n.attribute("Version").unwrap_or(""))).collect();
        s.list("Installation targets", targets);
        let props: Vec<String> = r.descendants().filter(|n| n.tag_name().name() == "Property")
            .map(|n| format!("{} = {}", n.attribute("Id").unwrap_or("?"), n.attribute("Value").unwrap_or(""))).collect();
        s.list("Properties", props);
    }
    if let Some(j) = read(&mut z, "extension/package.json", 4 << 20).and_then(|b| serde_json::from_slice::<Json>(&b).ok()) {
        for (k, label) in [("name", "package.json name"), ("displayName", "package.json display name"), ("version", "package.json version"), ("license", "License")] {
            if let Some(v) = j.get(k).and_then(|v| v.as_str()) { s.kv(label, v); }
        }
        if let Some(v) = j.pointer("/engines/vscode").and_then(|v| v.as_str()) { s.kv("VS Code engine", v); }
        if let Some(a) = j.get("activationEvents").and_then(|v| v.as_array()) { s.kv("Activation events", a.len()); }
    }
    let mut ar = Section::new("Archive");
    ar.kv("Entries", names.len());
    let mut out = vec![s];
    let sig = names.iter().find(|n| n.ends_with(".p7s") || *n == ".signature.manifest" || *n == "extension.sigzip").cloned();
    ar.kv("Signature", if sig.is_some() { "present (not verified)" } else { "unsigned" });
    out.push(ar);
    Ok(out)
}

fn varint(d: &[u8], i: &mut usize) -> Option<u64> {
    let (mut v, mut sh) = (0u64, 0);
    loop {
        let b = *d.get(*i)?;
        *i += 1;
        v |= ((b & 0x7f) as u64).checked_shl(sh)?;
        if b & 0x80 == 0 { return Some(v); }
        sh += 7;
    }
}

/// Length-delimited fields only; other wire types end the scan.
fn pb_fields(d: &[u8]) -> Vec<(u64, &[u8])> {
    let (mut i, mut out) = (0, Vec::new());
    while i < d.len() {
        let Some(tag) = varint(d, &mut i) else { break };
        match tag & 7 {
            0 => { if varint(d, &mut i).is_none() { break; } }
            2 => {
                let Some(n) = varint(d, &mut i) else { break };
                let Some(end) = i.checked_add(n as usize).filter(|e| *e <= d.len()) else { break };
                out.push((tag >> 3, &d[i..end]));
                i = end;
            }
            _ => break,
        }
    }
    out
}

fn crx_id(spki: &[u8]) -> String {
    Sha256::digest(spki)[..16].iter().flat_map(|b| [b >> 4, b & 15]).map(|n| (b'a' + n) as char).collect()
}

fn rsa_check(spki: &[u8], alg: &'static rs::RsaParameters, msg: &[u8], sig: &[u8]) -> bool {
    use x509_parser::prelude::FromDer;
    let Ok((_, info)) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki) else { return false };
    rs::UnparsedPublicKey::new(alg, &info.subject_public_key.data).verify(msg, sig).is_ok()
}

pub fn crx(d: &[u8]) -> Result<Vec<Section>, String> {
    let le = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize).ok_or("truncated CRX header");
    let ver = le(4)?;
    let mut s = Section::new("Chrome extension (CRX)");
    s.kv("CRX version", ver);
    let mut sg = Section::new("Signature");
    let zip_off;
    match ver {
        2 => {
            let (pk, sl) = (le(8)?, le(12)?);
            let key = d.get(16..16usize.checked_add(pk).ok_or("bad length")?).ok_or("truncated CRX header")?;
            let sig_end = 16usize.checked_add(pk).and_then(|x| x.checked_add(sl)).ok_or("bad length")?;
            let sig = d.get(16 + pk..sig_end).ok_or("truncated CRX header")?;
            zip_off = sig_end;
            s.kv("Extension ID", crx_id(key));
            let ok = rsa_check(key, &rs::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, &d[zip_off..], sig);
            sg.kv("RSA SHA-1 verification", if ok { "valid (archive matches the embedded key)" } else { "INVALID" });
        }
        3 => {
            let hl = le(8)?;
            zip_off = 12usize.checked_add(hl).filter(|e| *e <= d.len()).ok_or("truncated CRX header")?;
            let fields = pb_fields(&d[12..zip_off]);
            let signed = fields.iter().find(|(f, _)| *f == 10000).map(|(_, v)| *v).unwrap_or(&[]);
            let id = pb_fields(signed).into_iter().find(|(f, _)| *f == 1).map(|(_, v)| v);
            if let Some(i) = id { s.kv("Extension ID", i.iter().flat_map(|b| [b >> 4, b & 15]).map(|n| (b'a' + n) as char).collect::<String>()); }
            let mut msg = b"CRX3 SignedData\0".to_vec();
            msg.extend_from_slice(&(signed.len() as u32).to_le_bytes());
            msg.extend_from_slice(signed);
            msg.extend_from_slice(&d[zip_off..]);
            let mut n_ecdsa = 0;
            for (f, v) in &fields {
                if *f == 3 { n_ecdsa += 1; }
                if *f != 2 { continue; }
                let p = pb_fields(v);
                let (Some(key), Some(sig)) = (p.iter().find(|(k, _)| *k == 1), p.iter().find(|(k, _)| *k == 2)) else { continue };
                let ok = rsa_check(key.1, &rs::RSA_PKCS1_2048_8192_SHA256, &msg, sig.1);
                let owner = if id == Some(&Sha256::digest(key.1)[..16]) { "key matches extension ID" } else { "other key" };
                sg.kv("RSA SHA-256 proof", format!("{}  ({owner}, ID {})", if ok { "valid" } else { "INVALID" }, crx_id(key.1)));
            }
            if n_ecdsa > 0 { sg.kv("ECDSA proofs", format!("{n_ecdsa} present (not verified)")); }
        }
        v => return Err(format!("unsupported CRX version {v}")),
    }
    sg.kv("Trust", "keys are not checked against the Chrome Web Store");
    let mut out = vec![s, sg];
    let mut z = open(&d[zip_off..])?;
    if let Some(j) = read(&mut z, "manifest.json", 4 << 20).and_then(|b| serde_json::from_slice::<Json>(&b).ok()) {
        let mut m = Section::new("Extension manifest");
        for (k, label) in [("name", "Name"), ("version", "Version"), ("manifest_version", "Manifest version"), ("description", "Description"), ("minimum_chrome_version", "Min Chrome version"), ("update_url", "Update URL")] {
            if let Some(v) = j.get(k) { m.kv(label, v.as_str().map(String::from).unwrap_or_else(|| v.to_string())); }
        }
        for (k, label) in [("permissions", "Permissions"), ("optional_permissions", "Optional permissions"), ("host_permissions", "Host permissions")] {
            if let Some(a) = j.get(k).and_then(|v| v.as_array()) { m.list(label, a.iter().map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).collect()); }
        }
        let matches: Vec<String> = j.get("content_scripts").and_then(|v| v.as_array()).into_iter().flatten()
            .flat_map(|c| c.get("matches").and_then(|v| v.as_array()).into_iter().flatten()).filter_map(|v| v.as_str().map(String::from)).collect();
        m.list("Content script matches", matches);
        out.push(m);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val<'a>(secs: &'a [Section], title: &str, key: &str) -> Option<&'a Value> {
        secs.iter().find(|s| s.title == title)?.rows.iter().find(|(k, _)| k.starts_with(key)).map(|(_, v)| v)
    }
    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match val(secs, title, key) { Some(Value::Text(t)) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    fn items<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a [String] {
        match val(secs, title, key) { Some(Value::List(l)) => l, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn docx_core_props_and_external_rel() {
        let s = ooxml(include_bytes!("testdata/doc.docx")).unwrap();
        assert_eq!(text(&s, "Office document", "Title"), "Quarterly Report");
        assert_eq!(text(&s, "Office document", "Last modified by"), "Grace Hopper");
        assert_eq!(text(&s, "Office document", "Revision"), "7");
        assert_eq!(text(&s, "Office document", "Macro-enabled"), "no");
        assert_eq!(items(&s, "Embedded content", "External relationships"), ["hyperlink  http://example.com/x"]);
    }

    #[test]
    fn xlsx_hidden_sheet_and_pptx_slides() {
        let s = ooxml(include_bytes!("testdata/book.xlsx")).unwrap();
        assert_eq!(items(&s, "Office document", "Sheets"), ["Data", "Secret  [hidden]", "Plain"]);
        let p = ooxml(include_bytes!("testdata/deck.pptx")).unwrap();
        assert_eq!(text(&p, "Office document", "Slide parts"), "2");
    }

    #[test]
    fn odt_meta_and_custom_property() {
        let s = odf(include_bytes!("testdata/doc.odt")).unwrap();
        assert_eq!(text(&s, "OpenDocument", "Title"), "ODT Title");
        assert_eq!(text(&s, "OpenDocument", "MIME"), "application/vnd.oasis.opendocument.text");
        assert_eq!(items(&s, "OpenDocument", "Custom properties"), ["Project: Zeta"]);
        assert_eq!(text(&s, "Embedded content", "Encrypted"), "no");
    }

    #[test]
    fn nupkg_and_vsix_manifests() {
        let n = nupkg(include_bytes!("testdata/pkg.nupkg")).unwrap();
        assert_eq!(text(&n, "NuGet package", "Version"), "1.2.3");
        assert_eq!(items(&n, "NuGet package", "Dependencies"), ["net6.0: Newtonsoft.Json 13.0.1"]);
        assert_eq!(items(&n, "NuGet package", "Target frameworks"), ["net6.0", "netstandard2.0"]);
        let v = vsix(include_bytes!("testdata/ext.vsix")).unwrap();
        assert_eq!(text(&v, "Extension", "Publisher"), "acme");
        assert_eq!(text(&v, "Extension", "VS Code engine"), "^1.80.0");
    }

    const ID: &str = "dibhmjdapodiikklfabkodinbninbpgc";

    #[test]
    fn crx2_and_crx3_signatures_verify() {
        let a = crx(include_bytes!("testdata/ext2.crx")).unwrap();
        assert_eq!(text(&a, "Chrome extension (CRX)", "Extension ID"), ID);
        assert!(text(&a, "Signature", "RSA SHA-1").starts_with("valid"));
        let b = crx(include_bytes!("testdata/ext3.crx")).unwrap();
        assert_eq!(text(&b, "Chrome extension (CRX)", "Extension ID"), ID);
        assert!(text(&b, "Signature", "RSA SHA-256").starts_with("valid"));
        assert!(text(&b, "Signature", "RSA SHA-256").contains("key matches extension ID"));
        assert_eq!(text(&b, "Extension manifest", "Name"), "Demo CRX");
        assert_eq!(items(&b, "Extension manifest", "Permissions"), ["storage", "tabs"]);
    }

    #[test]
    fn crx_tampering_is_detected() {
        for f in [&include_bytes!("testdata/ext2.crx")[..], &include_bytes!("testdata/ext3.crx")[..]] {
            let mut t = f.to_vec();
            let i = t.windows(4).position(|w| w == b"c.js").unwrap();
            t[i] = b'd';
            let s = crx(&t).unwrap();
            assert!(text(&s, "Signature", "RSA").contains("INVALID"));
        }
        let mut t = include_bytes!("testdata/ext3.crx").to_vec();
        let n = t.len();
        t[300] ^= 1;
        assert!(n == t.len());
        let s = crx(&t).unwrap();
        assert!(!matches!(val(&s, "Signature", "RSA"), Some(Value::Text(v)) if v.starts_with("valid")));
    }

    #[test]
    fn truncated_crx_never_panics() {
        let f = include_bytes!("testdata/ext3.crx");
        for cut in 0..f.len() { let _ = crx(&f[..cut]); }
    }
}

#[cfg(test)]
mod epub_tests {
    use super::*;

    #[test]
    fn epub_metadata() {
        let s = epub(include_bytes!("testdata/book.epub")).unwrap();
        let t = |k: &str| match s[0].rows.iter().find(|(x, _)| x == k) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t("Title").as_str(), t("Author").as_str(), t("Language").as_str()), ("Sinusoids", "Ada Lovelace", "pt-BR"));
        assert_eq!((t("Spine items").as_str(), t("Scripted content").as_str(), t("EPUB version").as_str()), ("2", "yes", "3.0"));
    }
}

#[cfg(test)]
mod webext_tests {
    use super::*;

    #[test]
    fn firefox_extension_manifest() {
        let s = webext(include_bytes!("testdata/ext_test.xpi")).unwrap();
        let t = |k: &str| match s[0].rows.iter().find(|(x, _)| x == k) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t("Name").as_str(), t("Version").as_str(), t("Gecko add-on ID").as_str()), ("Test Add-on", "1.2.3", "test@metaview.example"));
        assert_eq!((t("Broad host access").as_str(), t("Manifest version").as_str()), ("yes", "2"));
        assert!(matches!(s[1].rows.iter().find(|(k, _)| k == "Mozilla signature"), Some((_, Value::Text(t))) if t.starts_with("present")));
    }

    #[test]
    fn non_extension_zip_is_rejected() {
        assert!(webext(include_bytes!("testdata/doc.odt")).is_err());
    }
}
