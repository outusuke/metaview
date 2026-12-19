//! 3D scene formats: FBX (binary and ASCII headers) and Pixar USD (.usda, .usdc, .usdz).
use crate::model::*;
use std::collections::BTreeMap;
use std::io::{Cursor, Read};

#[derive(PartialEq, Clone, Copy)]
enum F { Fbx, FbxAscii, Usda, Usdc, Usdz }

const FBX_MAGIC: &[u8] = b"Kaydara FBX Binary  \0\x1a\0";
const MAX_NODES: usize = 2_000_000;

fn which(d: &[u8]) -> Option<F> {
    if d.starts_with(FBX_MAGIC) && d.len() >= 27 + 13 { return Some(F::Fbx) }
    if d.starts_with(b"; FBX ") && d[..d.len().min(200)].windows(12).any(|w| w == b"project file") { return Some(F::FbxAscii) }
    if d.starts_with(b"PXR-USDC") && d.len() >= 32 { return Some(F::Usdc) }
    if d.starts_with(b"#usda ") { return Some(F::Usda) }
    if d.starts_with(b"PK\x03\x04") && usdz_layers(d).is_some_and(|n| n > 0) { return Some(F::Usdz) }
    None
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) { Some(F::Fbx) | Some(F::FbxAscii) => "Autodesk FBX scene", Some(F::Usda) => "USD scene (text, .usda)", Some(F::Usdc) => "USD scene (binary, .usdc)", Some(F::Usdz) => "USDZ package", None => "3D scene" }
}

pub fn zip_names_are_usdz<'a>(names: impl Iterator<Item = &'a str>) -> bool {
    let n: Vec<&str> = names.collect();
    !n.is_empty() && n.iter().all(|x| !x.contains("[Content_Types]") && !x.starts_with("META-INF")) && n.iter().any(|x| matches!(ext(x).as_str(), "usd" | "usda" | "usdc"))
}

fn ext(n: &str) -> String { n.rsplit('.').next().unwrap_or("").to_lowercase() }

fn usdz_layers(d: &[u8]) -> Option<usize> {
    let z = zip::ZipArchive::new(Cursor::new(d)).ok()?;
    if !zip_names_are_usdz(z.file_names()) { return None }
    Some(z.file_names().filter(|n| matches!(ext(n).as_str(), "usd" | "usda" | "usdc")).count())
}

fn clean(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(200).collect::<String>().trim().to_string() }

struct Node<'a> { name: String, props: Vec<Prop<'a>>, children: Vec<Node<'a>> }
enum Prop<'a> { Str(&'a [u8]), Array { kind: u8, len: u32, enc: u32, data: &'a [u8] }, Other }

fn read_node<'a>(d: &'a [u8], p: usize, wide: bool, budget: &mut usize, depth: u32) -> Option<(Option<Node<'a>>, usize)> {
    let (end, nprops, plen, nlen, h) = if wide { (le64(d, p)? as usize, le64(d, p + 8)? as usize, le64(d, p + 16)? as usize, *d.get(p + 24)? as usize, 25) } else { (le32(d, p)? as usize, le32(d, p + 4)? as usize, le32(d, p + 8)? as usize, *d.get(p + 12)? as usize, 13) };
    if end == 0 { return Some((None, p + h)) }
    if end > d.len() || end < p + h + nlen || depth > 32 || *budget == 0 { return None }
    *budget -= 1;
    let name = clean(d.get(p + h..p + h + nlen)?);
    let mut q = p + h + nlen;
    let mut props = Vec::new();
    for _ in 0..nprops.min(64) {
        let t = *d.get(q)?;
        q += 1;
        props.push(match t {
            b'Y' => { q += 2; Prop::Other }
            b'C' => { q += 1; Prop::Other }
            b'I' | b'F' => { q += 4; Prop::Other }
            b'L' | b'D' => { q += 8; Prop::Other }
            b'S' | b'R' => { let n = le32(d, q)? as usize; let b = d.get(q + 4..q + 4 + n)?; q += 4 + n; Prop::Str(b) }
            b'f' | b'd' | b'l' | b'i' | b'b' => { let (len, enc, clen) = (le32(d, q)?, le32(d, q + 4)?, le32(d, q + 8)? as usize); let b = d.get(q + 12..q + 12 + clen)?; q += 12 + clen; Prop::Array { kind: t, len, enc, data: b } }
            _ => return None,
        });
    }
    q = p + h + nlen + plen;
    let mut children = Vec::new();
    while q < end {
        let (n, next) = read_node(d, q, wide, budget, depth + 1)?;
        q = next;
        match n { Some(n) => children.push(n), None => break }
    }
    Some((Some(Node { name, props, children }), end))
}

fn array_i32(p: &Prop) -> Option<Vec<i32>> {
    let Prop::Array { kind: b'i', len, enc, data } = p else { return None };
    let raw: Vec<u8> = match enc { 0 => data.to_vec(), 1 => { let mut v = Vec::new(); flate2::read::ZlibDecoder::new(*data).take(32 << 20).read_to_end(&mut v).ok()?; v } _ => return None };
    Some(raw.chunks_exact(4).take(*len as usize).map(|c| i32::from_le_bytes(c.try_into().unwrap())).collect())
}

fn fbx(d: &[u8], s: &mut Section) -> Vec<Section> {
    let ver = le32(d, 23).unwrap_or(0);
    s.kv("FBX version", ver).kv("Encoding", "binary");
    let wide = ver >= 7500;
    let (mut p, mut budget) = (27usize, MAX_NODES);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let (mut verts, mut polys, mut embedded) = (0u64, 0u64, 0usize);
    let mut creator = String::new();
    let mut top = 0;
    while top < 100 {
        let Some((Some(n), next)) = read_node(d, p, wide, &mut budget, 0) else { break };
        if next <= p { break }
        p = next;
        top += 1;
        match n.name.as_str() {
            "Creator" => if let Some(Prop::Str(b)) = n.props.first() { creator = clean(b) },
            "Objects" => for o in &n.children {
                *counts.entry(o.name.clone()).or_default() += 1;
                if o.name == "Geometry" {
                    for c in &o.children {
                        match (c.name.as_str(), c.props.first()) {
                            ("Vertices", Some(Prop::Array { len, .. })) => verts += u64::from(*len) / 3,
                            ("PolygonVertexIndex", Some(pr)) => polys += array_i32(pr).map_or(0, |v| v.iter().filter(|&&i| i < 0).count() as u64),
                            _ => {}
                        }
                    }
                }
                if o.name == "Video" && o.children.iter().any(|c| c.name == "Content" && matches!(c.props.first(), Some(Prop::Str(b)) if !b.is_empty())) { embedded += 1 }
            },
            _ => {}
        }
    }
    if !creator.is_empty() { s.kv("Creator", creator); }
    for (label, key) in [("Models", "Model"), ("Geometries", "Geometry"), ("Materials", "Material"), ("Textures", "Texture"), ("Skin and blend-shape deformers", "Deformer"), ("Animation stacks", "AnimStack"), ("Cameras and lights", "NodeAttribute")] {
        if let Some(n) = counts.get(key) { s.kv(label, n); }
    }
    s.kv("Vertex positions", verts).kv("Polygons", polys).kv("Embedded media", embedded);
    Vec::new()
}

fn usda(d: &[u8], s: &mut Section) -> Vec<Section> {
    let text = String::from_utf8_lossy(&d[..d.len().min(32 << 20)]);
    let first = text.lines().next().unwrap_or("");
    s.kv("USD version", first.trim_start_matches("#usda ").trim());
    let (mut depth, mut in_meta, mut seen_meta) = (0i32, false, false);
    let mut types: BTreeMap<String, usize> = BTreeMap::new();
    let (mut overs, mut classes, mut refs, mut payloads) = (0usize, 0usize, 0usize, 0usize);
    let mut sublayers = false;
    for line in text.lines().skip(1).take(2_000_000) {
        let t = line.trim();
        if !seen_meta && depth == 0 && t == "(" { in_meta = true; seen_meta = true; continue }
        if in_meta {
            if t == ")" { in_meta = false; continue }
            if let Some((k, v)) = t.split_once('=') {
                let (k, v) = (k.trim(), v.trim().trim_matches('"'));
                match k {
                    "defaultPrim" => { s.kv("Default prim", v); }
                    "upAxis" => { s.kv("Up axis", v); }
                    "metersPerUnit" => { s.kv("Meters per unit", v); }
                    "framesPerSecond" => { s.kv("Frames per second", v); }
                    "startTimeCode" => { s.kv("Start time code", v); }
                    "endTimeCode" => { s.kv("End time code", v); }
                    "doc" => { s.kv("Documentation", v.chars().take(200).collect::<String>()); }
                    "subLayers" => sublayers = true,
                    _ => {}
                }
            }
            continue
        }
        let words: Vec<&str> = t.split_whitespace().collect();
        match words.first().copied() {
            Some("def") => { let ty = if words.len() >= 3 && !words[1].starts_with('"') { words[1] } else { "(untyped)" }; *types.entry(ty.to_string()).or_default() += 1 }
            Some("over") => overs += 1,
            Some("class") => classes += 1,
            _ => {}
        }
        if t.contains("references =") || t.contains("prepend references") || t.contains("append references") { refs += 1 }
        if t.contains("payload =") || t.contains("prepend payload") { payloads += 1 }
        depth += t.matches('{').count() as i32 - t.matches('}').count() as i32;
    }
    if sublayers { s.kv("Sublayers", "present"); }
    let prims: usize = types.values().sum();
    s.kv("Prims defined", prims).kv("Overrides", overs).kv("Classes", classes).kv("References", refs).kv("Payloads", payloads);
    if !types.is_empty() {
        let mut v: Vec<_> = types.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        s.list("Prim types", v.into_iter().map(|(k, n)| format!("{k}: {n}")).collect());
    }
    Vec::new()
}

fn usdc(d: &[u8], s: &mut Section) -> Vec<Section> {
    s.kv("Crate version", format!("{}.{}.{}", d[8], d[9], d[10]));
    let Some(toc) = le64(d, 16).map(|t| t as usize) else { return Vec::new() };
    let Some(n) = le64(d, toc).map(|n| n as usize).filter(|&n| n > 0 && n < 64) else { return Vec::new() };
    let mut names = Vec::new();
    for i in 0..n {
        let o = toc + 8 + i * 32;
        let (Some(nm), Some(start), Some(size)) = (d.get(o..o + 16), le64(d, o + 16), le64(d, o + 24)) else { break };
        let nm = clean(nm);
        match nm.as_str() {
            "PATHS" => { if let Some(c) = le64(d, start as usize) { s.kv("Paths", c); } }
            "SPECS" => { if let Some(c) = le64(d, start as usize) { s.kv("Specs", c); } }
            "TOKENS" => { if let Some(c) = le64(d, start as usize) { s.kv("Tokens", c); } }
            _ => {}
        }
        let _ = size;
        names.push(nm);
    }
    s.kv("Sections", names.join(", "));
    Vec::new()
}

fn usdz(d: &[u8], s: &mut Section) -> Vec<Section> {
    let Ok(mut z) = zip::ZipArchive::new(Cursor::new(d)) else { return Vec::new() };
    let (mut layers, mut tex, mut audio, mut other) = (Vec::new(), 0usize, 0usize, 0usize);
    for n in z.file_names().map(String::from).collect::<Vec<_>>() {
        match ext(&n).as_str() {
            "usd" | "usda" | "usdc" => layers.push(n),
            "png" | "jpg" | "jpeg" | "exr" | "hdr" | "tif" | "tiff" => tex += 1,
            "m4a" | "mp3" | "wav" | "caf" | "aac" => audio += 1,
            _ => other += 1,
        }
    }
    s.kv("Layers", layers.len()).kv("Textures", tex).kv("Audio files", audio).kv("Other files", other);
    let mut out = Vec::new();
    if let Some(first) = layers.first().cloned() {
        if let Ok(mut f) = z.by_name(&first) {
            let mut b = Vec::new();
            let _ = f.by_ref().take(32 << 20).read_to_end(&mut b);
            let mut inner = Section::new(&format!("Default layer ({})", ext(&first)));
            match which(&b) { Some(F::Usda) => { usda(&b, &mut inner); } Some(F::Usdc) => { usdc(&b, &mut inner); } _ => {} }
            if !inner.is_empty() { out.push(inner); }
        }
    }
    out
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = which(d).ok_or("not a recognised 3D scene")?;
    let mut s = Section::new(label(d));
    let extra = match f {
        F::Fbx => fbx(d, &mut s),
        F::FbxAscii => { s.kv("FBX version", d[..d.len().min(60)].split(|&c| c == b'\n').next().map(|l| clean(l).trim_start_matches("; FBX ").split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default()).kv("Encoding", "ASCII"); Vec::new() }
        F::Usda => usda(d, &mut s),
        F::Usdc => usdc(d, &mut s),
        F::Usdz => usdz(d, &mut s),
    };
    let mut out = vec![s];
    out.extend(extra);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const FBX: &[u8] = include_bytes!("testdata/scene_cube.fbx");
    const FBXA: &[u8] = include_bytes!("testdata/scene_cube_ascii.fbx");
    const USDA: &[u8] = include_bytes!("testdata/scene_demo.usda");
    const USDC: &[u8] = include_bytes!("testdata/scene_demo.usdc");
    const USDZ: &[u8] = include_bytes!("testdata/scene_demo.usdz");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s.iter().flat_map(|s| s.rows.iter()).find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            None => panic!("{key}"),
        }
    }

    #[test]
    fn fbx_matches_independent_reader() {
        assert_eq!(label(FBX), "Autodesk FBX scene");
        assert_eq!((kv(FBX, "FBX version").as_str(), kv(FBX, "Models").as_str(), kv(FBX, "Geometries").as_str(), kv(FBX, "Materials").as_str(), kv(FBX, "Vertex positions").as_str(), kv(FBX, "Polygons").as_str()), ("7500", "1", "1", "1", "24", "6"));
        assert!(kv(FBX, "Creator").starts_with("Open Asset Import Library"));
        assert_eq!((kv(FBXA, "FBX version").as_str(), kv(FBXA, "Encoding").as_str()), ("7.5.0", "ASCII"));
    }

    #[test]
    fn usd_text_and_crate() {
        assert_eq!((kv(USDA, "Default prim").as_str(), kv(USDA, "Up axis").as_str(), kv(USDA, "Meters per unit").as_str(), kv(USDA, "Prims defined").as_str()), ("World", "Y", "0.01", "6"));
        assert_eq!(kv(USDA, "Prim types"), "(untyped): 1 | Camera: 1 | Material: 1 | Mesh: 1 | Sphere: 1 | Xform: 1");
        assert_eq!((kv(USDC, "Specs").as_str(), kv(USDC, "Crate version").as_str()), ("10", "0.8.0"));
        assert!(kv(USDC, "Sections").starts_with("TOKENS, STRINGS"));
    }

    #[test]
    fn usdz_reads_default_layer() {
        assert_eq!(label(USDZ), "USDZ package");
        assert_eq!((kv(USDZ, "Layers").as_str(), kv(USDZ, "Prims defined").as_str(), kv(USDZ, "Default prim").as_str()), ("1", "6", "World"));
    }

    #[test]
    fn office_zips_are_not_usdz() {
        assert!(!zip_names_are_usdz(["[Content_Types].xml", "word/document.xml"].into_iter()));
        assert!(!sniff(include_bytes!("testdata/opc_sample.xps")));
    }

    #[test]
    fn damaged_input_does_not_panic() {
        for f in [FBX, FBXA, USDA, USDC, USDZ] {
            for n in (0..f.len().min(3000)).step_by(11) { let _ = parse(&f[..n]); }
            let mut b = f.to_vec();
            for i in (0..b.len().min(3000)).step_by(5) { b[i] ^= 0xff; let _ = parse(&b); }
        }
    }
}
