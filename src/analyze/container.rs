//! Container images saved as tar (docker save, OCI layout): tags, platform, runtime configuration, build history and layers.
use crate::model::*;
use serde_json::Value as J;
use std::collections::HashMap;
use std::io::{Cursor, Read};

const MAX_ENTRIES: usize = 200_000;
const MAX_JSON: u64 = 16 << 20;
const MAX_INFLATE: u64 = 1 << 30;

type Files<'a> = HashMap<String, &'a [u8]>;

fn index(d: &[u8]) -> Option<Files<'_>> {
    let mut ar = tar::Archive::new(Cursor::new(d));
    let mut out = HashMap::new();
    for e in ar.entries_with_seek().ok()?.take(MAX_ENTRIES) {
        let e = e.ok()?;
        if !e.header().entry_type().is_file() { continue }
        let name = e.path().ok()?.to_string_lossy().trim_start_matches("./").to_string();
        let (pos, size) = (usize::try_from(e.raw_file_position()).ok()?, usize::try_from(e.size()).ok()?);
        out.insert(name, d.get(pos..pos.checked_add(size)?)?);
    }
    Some(out)
}

pub fn sniff(d: &[u8]) -> bool {
    index(d).is_some_and(|f| f.contains_key("oci-layout") || (f.contains_key("manifest.json") && f.keys().any(|k| k.ends_with("layer.tar") || k.starts_with("blobs/"))))
}

pub fn label() -> &'static str { "Container image (docker save / OCI)" }

fn json(f: &Files, name: &str) -> Option<J> {
    let b = f.get(name)?;
    if b.len() as u64 > MAX_JSON { return None }
    serde_json::from_slice(b).ok()
}

fn blob<'a>(f: &Files<'a>, digest: &str) -> Option<&'a [u8]> { f.get(&format!("blobs/{}", digest.replacen(':', "/", 1))).copied() }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

struct Image { tags: Vec<String>, config: Option<J>, layers: Vec<(String, u64, Option<Vec<u8>>)>, platform: Option<String> }

fn from_manifest(f: &Files, m: &J, depth: u32, out: &mut Vec<Image>) {
    if depth > 3 || out.len() >= 20 { return }
    if let Some(list) = m["manifests"].as_array() {
        for e in list.iter().take(20) {
            let p = &e["platform"];
            let plat = p["os"].as_str().zip(p["architecture"].as_str()).map(|(o, a)| format!("{o}/{a}{}", p["variant"].as_str().map(|v| format!("/{v}")).unwrap_or_default()));
            let before = out.len();
            if let Some(sub) = e["digest"].as_str().and_then(|d| blob(f, d)).and_then(|b| serde_json::from_slice::<J>(b).ok()) { from_manifest(f, &sub, depth + 1, out) }
            if let Some(i) = out.get_mut(before) { if i.platform.is_none() { i.platform = plat } }
        }
        return;
    }
    let config = m["config"]["digest"].as_str().and_then(|d| blob(f, d)).and_then(|b| serde_json::from_slice(b).ok());
    let layers = m["layers"].as_array().map(|l| l.iter().take(500).map(|l| (l["mediaType"].as_str().unwrap_or("").to_string(), l["size"].as_u64().unwrap_or(0), l["digest"].as_str().and_then(|d| blob(f, d)).map(<[u8]>::to_vec))).collect()).unwrap_or_default();
    out.push(Image { tags: Vec::new(), config, layers, platform: None });
}

fn layer_stats(data: &[u8], budget: &mut u64) -> Option<(u64, u64)> {
    let boxed: Box<dyn Read + '_> = if data.starts_with(&[0x1f, 0x8b]) { Box::new(flate2::read::GzDecoder::new(data).take(*budget)) } else { Box::new(data) };
    let mut ar = tar::Archive::new(boxed);
    let (mut files, mut bytes) = (0u64, 0u64);
    for e in ar.entries().ok()?.take(MAX_ENTRIES) {
        let e = e.ok()?;
        if e.header().entry_type().is_file() { files += 1; bytes = bytes.saturating_add(e.size()) }
    }
    if data.starts_with(&[0x1f, 0x8b]) { *budget = budget.saturating_sub(bytes) }
    Some((files, bytes))
}

fn secret_name(n: &str) -> bool {
    let n = n.to_ascii_uppercase();
    ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "PRIVATE_KEY", "CREDENTIAL", "ACCESS_KEY"].iter().any(|k| n.contains(k))
}

fn strings(v: &J) -> Vec<String> { v.as_array().map(|a| a.iter().filter_map(J::as_str).map(|s| clip(s, 200)).collect()).unwrap_or_default() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = index(d).ok_or("not a readable tar archive")?;
    let mut images = Vec::new();
    if let Some(J::Array(list)) = json(&f, "manifest.json") {
        for e in list.iter().take(20) {
            let config = e["Config"].as_str().and_then(|c| json(&f, c));
            let layers = e["Layers"].as_array().map(|l| l.iter().filter_map(J::as_str).take(500).map(|n| (String::new(), f.get(n).map_or(0, |b| b.len() as u64), f.get(n).map(|b| b.to_vec()))).collect()).unwrap_or_default();
            images.push(Image { tags: strings(&e["RepoTags"]), config, layers, platform: None });
        }
    } else if let Some(idx) = json(&f, "index.json") {
        from_manifest(&f, &idx, 0, &mut images);
        for (i, e) in idx["manifests"].as_array().into_iter().flatten().enumerate() {
            if let (Some(img), Some(n)) = (images.get_mut(i), e["annotations"]["org.opencontainers.image.ref.name"].as_str()) { img.tags.push(clip(n, 200)) }
        }
    }
    if images.is_empty() { return Err("no image manifest found".into()) }

    let mut out = Vec::new();
    let mut budget = MAX_INFLATE;
    for (n, img) in images.iter().enumerate() {
        let suffix = if images.len() > 1 { format!(" {}", n + 1) } else { String::new() };
        let c = img.config.as_ref().unwrap_or(&J::Null);
        let mut s = Section::new(&format!("Container image{suffix}"));
        s.list("Tags", img.tags.clone());
        let plat = img.platform.clone().or_else(|| c["os"].as_str().zip(c["architecture"].as_str()).map(|(o, a)| format!("{o}/{a}{}", c["variant"].as_str().map(|v| format!("/{v}")).unwrap_or_default())));
        if let Some(p) = plat { s.kv("Platform", clip(&p, 60)); }
        if let Some(t) = c["created"].as_str() { s.kv("Created", clip(t, 40)); }
        if let Some(a) = c["author"].as_str().filter(|a| !a.is_empty()) { s.kv("Author", clip(a, 100)); }
        s.kv("Layers", img.layers.len()).kv("Layer data", human_size(img.layers.iter().map(|l| l.1).sum()));
        let mut lines = Vec::new();
        for (i, (mt, size, data)) in img.layers.iter().enumerate().take(200) {
            let kind = if mt.ends_with("gzip") || data.as_deref().is_some_and(|b| b.starts_with(&[0x1f, 0x8b])) { "gzip" } else { "tar" };
            let st = data.as_deref().and_then(|b| layer_stats(b, &mut budget)).map_or("contents not read".to_string(), |(files, bytes)| format!("{files} file(s), {} unpacked", human_size(bytes)));
            lines.push(format!("{}: {kind}, {}, {st}", i + 1, human_size(*size)));
        }
        s.list("Layer list", lines);
        out.push(s);

        let cfg = &c["config"];
        if cfg.is_object() {
            let mut r = Section::new(&format!("Runtime configuration{suffix}"));
            let user = cfg["User"].as_str().unwrap_or("");
            r.kv("User", if user.is_empty() { "not set (runs as root)".to_string() } else { clip(user, 60) });
            if let Some(w) = cfg["WorkingDir"].as_str().filter(|w| !w.is_empty()) { r.kv("Working directory", clip(w, 200)); }
            let (ep, cmd) = (strings(&cfg["Entrypoint"]), strings(&cfg["Cmd"]));
            if !ep.is_empty() { r.kv("Entrypoint", ep.join(" ")); }
            if !cmd.is_empty() { r.kv("Command", cmd.join(" ")); }
            let keys = |v: &J| { let mut k: Vec<String> = v.as_object().map(|o| o.keys().map(|k| clip(k, 100)).collect()).unwrap_or_default(); k.sort(); k };
            r.list("Exposed ports", keys(&cfg["ExposedPorts"])).list("Volumes", keys(&cfg["Volumes"]));
            let mut notes = Vec::new();
            let env: Vec<String> = strings(&cfg["Env"]).into_iter().map(|e| match e.split_once('=') {
                Some((k, v)) if secret_name(k) && !v.is_empty() => { notes.push(format!("{k} looks like a credential and is stored in the image metadata, readable by anyone who has the image")); format!("{k}=(hidden, {} characters)", v.chars().count()) }
                _ => e,
            }).collect();
            r.list("Environment", env);
            let labels: Vec<String> = cfg["Labels"].as_object().map(|o| { let mut v: Vec<_> = o.iter().map(|(k, v)| format!("{}: {}", clip(k, 100), clip(v.as_str().unwrap_or(""), 150))).collect(); v.sort(); v }).unwrap_or_default();
            r.list("Labels", labels).list("Notes", notes);
            out.push(r);
        }
        let hist: Vec<String> = c["history"].as_array().map(|h| h.iter().take(200).filter_map(|e| e["created_by"].as_str()).map(|s| clip(s.trim_start_matches("/bin/sh -c #(nop) ").trim_start_matches("/bin/sh -c "), 250)).collect()).unwrap_or_default();
        if !hist.is_empty() { let mut h = Section::new(&format!("Build history{suffix}")); h.list("Steps", hist); out.push(h); }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCKER: &[u8] = include_bytes!("testdata/img_docker.tar");
    const OCI: &[u8] = include_bytes!("testdata/img_oci.tar");
    const OCI_GZ: &[u8] = include_bytes!("testdata/img_oci_gz.tar");

    fn find<'a>(s: &'a [Section], title: &str, key: &str) -> &'a Value {
        s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v).unwrap_or_else(|| panic!("{title}/{key}"))
    }
    fn text<'a>(s: &'a [Section], t: &str, k: &str) -> &'a str { match find(s, t, k) { Value::Text(x) => x, v => panic!("{v:?}") } }
    fn list<'a>(s: &'a [Section], t: &str, k: &str) -> &'a [String] { match find(s, t, k) { Value::List(x) => x, v => panic!("{v:?}") } }

    #[test]
    fn docker_save_archive_matches_docker_inspect() {
        assert!(sniff(DOCKER) && sniff(OCI) && sniff(OCI_GZ));
        let s = parse(DOCKER).unwrap();
        assert_eq!(list(&s, "Container image", "Tags"), ["metaview/test:1.0"]);
        assert_eq!((text(&s, "Container image", "Platform"), text(&s, "Container image", "Layers")), ("linux/amd64", "3"));
        assert_eq!(text(&s, "Container image", "Created"), "2026-12-07T21:49:37.447004637-03:00");
        let l = list(&s, "Container image", "Layer list");
        assert_eq!(l[0], "1: tar, 2.50 KiB, 1 file(s), 6 B unpacked");
        assert_eq!(l[1], "2: tar, 2.00 KiB, 1 file(s), 18 B unpacked");
        assert_eq!(l[2], "3: tar, 1.00 KiB, 0 file(s), 0 B unpacked");
        let r = "Runtime configuration";
        assert_eq!((text(&s, r, "User"), text(&s, r, "Working directory"), text(&s, r, "Entrypoint"), text(&s, r, "Command")), ("1000:1000", "/data", "/app.sh", "--serve"));
        assert_eq!(list(&s, r, "Exposed ports"), ["53/udp", "8080/tcp"]);
        assert_eq!(list(&s, r, "Volumes"), ["/data"]);
        assert_eq!(list(&s, r, "Labels")[0], "maintainer: tests");
    }

    #[test]
    fn credentials_in_env_are_hidden_and_flagged() {
        let s = parse(DOCKER).unwrap();
        let env = list(&s, "Runtime configuration", "Environment");
        assert!(env.contains(&"APP_ENV=prod".to_string()) && env.contains(&"API_TOKEN=(hidden, 14 characters)".to_string()), "{env:?}");
        assert!(!format!("{env:?}").contains("supersecret123"));
        assert!(list(&s, "Runtime configuration", "Notes")[0].starts_with("API_TOKEN looks like a credential"));
    }

    #[test]
    fn build_history_shows_dockerfile_steps() {
        let s = parse(DOCKER).unwrap();
        let h = list(&s, "Build history", "Steps");
        assert!(h.iter().any(|x| x == "COPY app.sh /app.sh # buildkit") && h.iter().any(|x| x == "USER 1000:1000"), "{h:?}");
    }

    #[test]
    fn pure_oci_layout_and_gzip_layers() {
        let a = parse(OCI).unwrap();
        assert_eq!(list(&a, "Container image", "Tags"), ["1.0"]);
        assert_eq!(text(&a, "Container image", "Layers"), "3");
        let g = parse(OCI_GZ).unwrap();
        let l = list(&g, "Container image", "Layer list");
        assert!(l[0].starts_with("1: gzip, ") && l[0].ends_with("1 file(s), 6 B unpacked"), "{l:?}");
        assert_eq!(text(&g, "Runtime configuration", "User"), "1000:1000");
    }

    #[test]
    fn plain_tar_is_not_an_image_and_damage_is_safe() {
        assert!(!sniff(include_bytes!("testdata/arc_plain.tar")));
        for cut in (0..DOCKER.len()).step_by(997) { let _ = parse(&DOCKER[..cut]); let _ = sniff(&DOCKER[..cut]); }
        let mut bad = OCI_GZ.to_vec();
        for i in (0..bad.len()).step_by(61) { bad[i] ^= 0x33; }
        let _ = parse(&bad);
    }
}
