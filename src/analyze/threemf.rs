//! 3MF 3D-printing packages: units, object and triangle counts, build items, declared metadata and the extensions in use.
use crate::model::*;
use std::io::{Cursor, Read};

const MODEL: &str = "3D/3dmodel.model";
const MAX_MODEL: u64 = 256 << 20;

pub fn is_3mf<'a>(mut names: impl Iterator<Item = &'a str>) -> bool { names.any(|n| n.eq_ignore_ascii_case(MODEL)) }

pub fn label() -> &'static str { "3MF 3D model" }

fn local_tags(x: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < x.len() {
            if x[i] == b'<' {
                let s = i + 1;
                let e = x[s..].iter().position(|&b| matches!(b, b' ' | b'>' | b'/' | b'\n' | b'\t' | b'\r')).map_or(x.len(), |p| s + p);
                i = e;
                let name = &x[s..e];
                if matches!(name.first(), Some(b'?' | b'!' | b'/')) { continue }
                return Some(name.rsplit(|&b| b == b':').next().unwrap_or(name));
            }
            i += 1;
        }
        None
    })
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = zip::ZipArchive::new(Cursor::new(d)).map_err(|e| e.to_string())?;
    let idx = (0..z.len()).find(|&i| z.by_index_raw(i).is_ok_and(|f| f.name().eq_ignore_ascii_case(MODEL))).ok_or("no 3D model part")?;
    let mut s = Section::new("3MF model");
    let mut buf = vec![];
    {
        let f = z.by_index(idx).map_err(|e| e.to_string())?;
        s.kv("Model size", human_size(f.size()));
        if f.size() > MAX_MODEL { s.kv("Details", "model too large to scan"); return Ok(vec![s]) }
        f.take(MAX_MODEL).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    }
    let head_end = buf.windows(10).position(|w| w == b"<resources").unwrap_or(buf.len().min(65536));
    let mut head = buf[..head_end].to_vec();
    head.extend_from_slice(b"</model>");
    let mut meta = vec![];
    if let Ok(doc) = roxmltree::Document::parse(&String::from_utf8_lossy(&head)) {
        let root = doc.root_element();
        if let Some(u) = root.attribute("unit") { s.kv("Unit", u.chars().take(20).collect::<String>()); }
        let ext: Vec<String> = root.namespaces().filter_map(|n| n.uri().split("/3dmanufacturing/").nth(1)).filter_map(|r| r.split('/').next()).filter(|e| *e != "core").map(|e| e.to_string()).collect();
        for m in root.children().filter(|n| n.has_tag_name("metadata")) {
            if let (Some(k), Some(v)) = (m.attribute("name"), m.text()) {
                let v: String = v.trim().chars().filter(|c| !c.is_control()).take(200).collect();
                if !v.is_empty() { meta.push((k.chars().take(40).collect::<String>(), v)); }
            }
        }
        if !ext.is_empty() { s.kv("Extensions", ext.join(", ")); }
    }
    let (mut objects, mut verts, mut tris, mut comps, mut items, mut mats) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    for t in local_tags(&buf) {
        match t {
            b"object" => objects += 1, b"vertex" => verts += 1, b"triangle" => tris += 1, b"component" => comps += 1, b"item" => items += 1,
            b"basematerials" | b"colorgroup" | b"texture2dgroup" | b"compositematerials" | b"multiproperties" => mats += 1,
            _ => {}
        }
    }
    s.kv("Objects", objects);
    s.kv("Vertices", verts);
    s.kv("Triangles", tris);
    if comps > 0 { s.kv("Components", comps); }
    s.kv("Build items", items);
    if mats > 0 { s.kv("Material groups", mats); }
    let names: Vec<String> = (0..z.len()).filter_map(|i| z.by_index_raw(i).ok().map(|f| f.name().to_string())).collect();
    s.kv("Thumbnail", yn(names.iter().any(|n| n.to_ascii_lowercase().contains("thumbnail"))));
    let slicer = if names.iter().any(|n| n.ends_with("Slic3r_PE.config")) { Some("PrusaSlicer") } else if names.iter().any(|n| n.ends_with("slice_info.config")) { Some("Bambu Studio / OrcaSlicer") } else { None };
    if let Some(p) = slicer { s.kv("Slicer project data", p); }
    s.kv("Parts in package", names.len());
    let mut out = vec![s];
    if !meta.is_empty() {
        let mut m = Section::new("Declared metadata");
        for (k, v) in meta.into_iter().take(30) { m.kv(&k, v); }
        out.push(m);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], t: &str, k: &str) -> String {
        format!("{:?}", s.iter().find(|x| x.title == t).unwrap().rows.iter().find(|(n, _)| n == k).unwrap().1)
    }

    #[test]
    fn counts_and_units_from_real_writer() {
        let d = include_bytes!("testdata/mesh_two_objects.3mf");
        let z = zip::ZipArchive::new(Cursor::new(&d[..])).unwrap();
        assert!(is_3mf(z.file_names()));
        let s = parse(d).unwrap();
        assert!(val(&s, "3MF model", "Unit").contains("millimeter") && val(&s, "3MF model", "Objects").contains('2'));
        assert!(val(&s, "3MF model", "Vertices").contains("650") && val(&s, "3MF model", "Triangles").contains("1292"));
        assert!(val(&s, "3MF model", "Build items").contains('2') && val(&s, "3MF model", "Extensions").contains("production"));
    }

    #[test]
    fn declared_metadata_and_slicer_hint() {
        let s = parse(include_bytes!("testdata/mesh_meta.3mf")).unwrap();
        assert!(val(&s, "Declared metadata", "Title").contains("Sample part") && val(&s, "Declared metadata", "Application").contains("ExampleSlicer"));
        assert!(val(&s, "3MF model", "Slicer project data").contains("PrusaSlicer") && val(&s, "3MF model", "Thumbnail").contains("yes"));
    }

    #[test]
    fn damaged_packages_never_panic() {
        for f in [&include_bytes!("testdata/mesh_two_objects.3mf")[..], &include_bytes!("testdata/mesh_meta.3mf")[..]] {
            for n in [0, 30, 200, f.len() / 2, f.len() - 10] { let _ = parse(&f[..n]); }
        }
        assert!(parse(b"not a zip").is_err());
        assert!(!is_3mf(["a.txt", "b/c.model"].into_iter()));
    }
}
