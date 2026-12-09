//! 3D models: STL, PLY, Wavefront OBJ and glTF/GLB. Geometry is measured from the vertex data, not from the metadata.
use crate::model::*;
use serde_json::Value as J;
use std::collections::HashSet;

const MAX_TRIS: usize = 20_000_000;
const MAX_UNIQUE: usize = 2_000_000;
const GLB_JSON: u32 = 0x4E4F534A;
const GLB_BIN: u32 = 0x004E4942;
const OBJ_WORDS: [&[u8]; 15] = [b"v", b"vt", b"vn", b"vp", b"f", b"l", b"p", b"o", b"g", b"s", b"usemtl", b"mtllib", b"mg", b"deg", b"cstype"];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fmt { StlBinary, StlAscii, Ply, Obj, Glb, Gltf }

fn which(d: &[u8]) -> Option<Fmt> {
    if d.starts_with(b"glTF") && le32(d, 4) == Some(2) && d.len() >= 20 { return Some(Fmt::Glb) }
    if d.starts_with(b"ply") && matches!(d.get(3), Some(b'\n' | b'\r')) && d.get(..200).unwrap_or(d).windows(7).any(|w| w == b"format ") { return Some(Fmt::Ply) }
    if gltf_json(d).is_some() { return Some(Fmt::Gltf) }
    if d.len() >= 84 && le32(d, 80).is_some_and(|n| 84 + 50 * n as u64 == d.len() as u64) { return Some(Fmt::StlBinary) }
    let head = &d[..d.len().min(4096)];
    let text = head.trim_ascii_start();
    if text.starts_with(b"solid") && !head.contains(&0) && head.windows(5).any(|w| w == b"facet") { return Some(Fmt::StlAscii) }
    if looks_like_obj(head) { return Some(Fmt::Obj) }
    None
}

fn gltf_json(d: &[u8]) -> Option<J> {
    if d.len() > 256 << 20 || !d.trim_ascii_start().starts_with(b"{") { return None }
    let t = std::str::from_utf8(d).ok()?;
    if !t.contains("\"asset\"") { return None }
    let j: J = serde_json::from_str(t).ok()?;
    j["asset"]["version"].is_string().then_some(j)
}

fn looks_like_obj(head: &[u8]) -> bool {
    if head.contains(&0) || std::str::from_utf8(&head[..head.len().saturating_sub(4)]).is_err() { return false }
    let (mut verts, mut other) = (0, 0);
    let lines: Vec<&[u8]> = head.split(|&b| b == b'\n').collect();
    for l in &lines[..lines.len().saturating_sub(1)] {
        let l = l.trim_ascii();
        if l.is_empty() || l[0] == b'#' { continue }
        let w = l.split(|b| b.is_ascii_whitespace()).next().unwrap_or(&[]);
        if !OBJ_WORDS.contains(&w) { return false }
        if w == b"v" { verts += 1 } else { other += 1 }
    }
    verts >= 3 && other >= 1
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) { Some(Fmt::StlBinary | Fmt::StlAscii) => "STL 3D model", Some(Fmt::Ply) => "PLY 3D model", Some(Fmt::Obj) => "Wavefront OBJ model", Some(Fmt::Glb) => "glTF binary (GLB)", _ => "glTF 3D scene" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    match which(d).ok_or("not a recognised 3D model")? {
        Fmt::StlBinary => stl_binary(d), Fmt::StlAscii => stl_ascii(d), Fmt::Ply => ply(d), Fmt::Obj => Ok(obj(d)),
        Fmt::Glb => glb(d), Fmt::Gltf => gltf(&gltf_json(d).ok_or("invalid glTF JSON")?),
    }
}

fn num(v: f64) -> String { let s = format!("{v:.4}"); s.trim_end_matches('0').trim_end_matches('.').to_string() }

fn clean(b: &[u8], n: usize) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_string() }

#[derive(Default)]
struct Stats { tris: usize, min: [f64; 3], max: [f64; 3], area: f64, volume: f64, seen: HashSet<[u32; 3]>, any: bool }

impl Stats {
    fn point(&mut self, p: [f64; 3]) {
        if !self.any { self.min = p; self.max = p; self.any = true }
        for i in 0..3 { self.min[i] = self.min[i].min(p[i]); self.max[i] = self.max[i].max(p[i]); }
    }
    fn tri(&mut self, t: [[f32; 3]; 3]) {
        self.tris += 1;
        let p: Vec<[f64; 3]> = t.iter().map(|v| [v[0] as f64, v[1] as f64, v[2] as f64]).collect();
        for (v, q) in t.iter().zip(&p) { self.point(*q); if self.seen.len() < MAX_UNIQUE { self.seen.insert([v[0].to_bits(), v[1].to_bits(), v[2].to_bits()]); } }
        let (u, w) = ([p[1][0] - p[0][0], p[1][1] - p[0][1], p[1][2] - p[0][2]], [p[2][0] - p[0][0], p[2][1] - p[0][1], p[2][2] - p[0][2]]);
        let c = [u[1] * w[2] - u[2] * w[1], u[2] * w[0] - u[0] * w[2], u[0] * w[1] - u[1] * w[0]];
        self.area += 0.5 * (c.iter().map(|x| x * x).sum::<f64>()).sqrt();
        self.volume += (p[0][0] * (p[1][1] * p[2][2] - p[1][2] * p[2][1]) - p[0][1] * (p[1][0] * p[2][2] - p[1][2] * p[2][0]) + p[0][2] * (p[1][0] * p[2][1] - p[1][1] * p[2][0])) / 6.0;
    }
    fn section(&self, title: &str) -> Section {
        let mut s = Section::new(title);
        s.kv("Triangles", self.tris);
        if self.any {
            s.kv("Unique vertices", if self.seen.len() >= MAX_UNIQUE { format!("over {MAX_UNIQUE}") } else { self.seen.len().to_string() });
            s.kv("Dimensions", (0..3).map(|i| num(self.max[i] - self.min[i])).collect::<Vec<_>>().join(" x "));
            s.kv("Bounds min", self.min.iter().map(|&v| num(v)).collect::<Vec<_>>().join(", ")).kv("Bounds max", self.max.iter().map(|&v| num(v)).collect::<Vec<_>>().join(", "));
            s.kv("Surface area", num(self.area)).kv("Volume (valid if the mesh is closed)", num(self.volume.abs()));
        }
        s
    }
}

fn f32le(d: &[u8], o: usize) -> Option<f32> { le32(d, o).map(f32::from_bits) }

fn stl_binary(d: &[u8]) -> Result<Vec<Section>, String> {
    let n = le32(d, 80).ok_or("truncated STL")? as usize;
    if n > MAX_TRIS { return Err("STL has too many triangles to measure".into()) }
    let mut st = Stats::default();
    for i in 0..n {
        let o = 84 + 50 * i + 12;
        let mut t = [[0f32; 3]; 3];
        for (v, row) in t.iter_mut().enumerate() { for (c, x) in row.iter_mut().enumerate() { *x = f32le(d, o + 12 * v + 4 * c).ok_or("truncated STL")?; } }
        st.tri(t);
    }
    let mut s = st.section("STL model");
    s.rows.insert(0, ("Encoding".into(), Value::Text("binary".into())));
    let h = clean(&d[..80], 80);
    if !h.is_empty() { s.rows.insert(1, ("Header text".into(), Value::Text(h))); }
    Ok(vec![s])
}

fn stl_ascii(d: &[u8]) -> Result<Vec<Section>, String> {
    let text = String::from_utf8_lossy(&d[..d.len().min(1 << 30)]);
    let mut st = Stats::default();
    let (mut cur, mut name) = (Vec::new(), String::new());
    for line in text.lines() {
        let mut w = line.split_whitespace();
        match w.next() {
            Some("solid") if name.is_empty() => name = clean(line.trim_start()[5..].as_bytes(), 100),
            Some("vertex") => {
                let v: Vec<f32> = w.filter_map(|x| x.parse().ok()).collect();
                if v.len() == 3 { cur.push([v[0], v[1], v[2]]); }
                if cur.len() == 3 { if st.tris < MAX_TRIS { st.tri([cur[0], cur[1], cur[2]]); } cur.clear(); }
            }
            _ => {}
        }
    }
    let mut s = st.section("STL model");
    s.rows.insert(0, ("Encoding".into(), Value::Text("ASCII".into())));
    if !name.is_empty() { s.rows.insert(1, ("Solid name".into(), Value::Text(name))); }
    Ok(vec![s])
}

fn ply(d: &[u8]) -> Result<Vec<Section>, String> {
    let end = d.windows(11).position(|w| w == b"end_header\n" || &w[..10] == b"end_header" && w[10] == b'\r').ok_or("PLY header is not terminated")?;
    let body_at = end + if d[end + 10] == b'\r' { 12 } else { 11 };
    let head = String::from_utf8_lossy(&d[..end]).into_owned();
    let (mut format, mut comments, mut elements) = (String::new(), Vec::new(), Vec::<(String, usize, Vec<(String, String)>)>::new());
    for line in head.lines().skip(1) {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["format", f, ..] => format = f.to_string(),
            ["comment", rest @ ..] | ["obj_info", rest @ ..] => if comments.len() < 5 { comments.push(clean(rest.join(" ").as_bytes(), 120)); },
            ["element", n, c] => if elements.len() < 50 { elements.push((n.to_string(), c.parse().unwrap_or(0), Vec::new())); },
            ["property", "list", ct, it, name] => if let Some(e) = elements.last_mut() { e.2.push((name.to_string(), format!("list {ct} {it}"))); },
            ["property", ty, name] => if let Some(e) = elements.last_mut() { e.2.push((name.to_string(), ty.to_string())); },
            _ => {}
        }
    }
    let mut s = Section::new("PLY model");
    s.kv("Format", &format);
    s.list("Elements", elements.iter().map(|(n, c, p)| format!("{n}: {c} ({})", p.iter().map(|(a, t)| format!("{a} {t}")).collect::<Vec<_>>().join(", "))).collect());
    let has = |n: &str| elements.iter().flat_map(|e| e.2.iter()).any(|(p, _)| p == n);
    let mut feats = Vec::new();
    if has("nx") { feats.push("normals") }
    if has("red") || has("r") { feats.push("vertex colors") }
    if has("s") || has("u") || has("texture_u") { feats.push("texture coordinates") }
    if !feats.is_empty() { s.kv("Per-vertex data", feats.join(", ")); }
    if !comments.is_empty() { s.list("Comments", comments); }
    if let Some((c, idx)) = elements.first().filter(|e| e.0 == "vertex").map(|e| (e.1, e.2.clone())) { if let Some(b) = ply_bounds(&d[body_at..], &format, c, &idx) { s.kv("Bounds min", b.0.iter().map(|&v| num(v)).collect::<Vec<_>>().join(", ")).kv("Bounds max", b.1.iter().map(|&v| num(v)).collect::<Vec<_>>().join(", ")).kv("Dimensions", (0..3).map(|i| num(b.1[i] - b.0[i])).collect::<Vec<_>>().join(" x ")); } }
    Ok(vec![s])
}

fn ply_size(t: &str) -> Option<usize> { match t { "char" | "uchar" | "int8" | "uint8" => Some(1), "short" | "ushort" | "int16" | "uint16" => Some(2), "int" | "uint" | "float" | "int32" | "uint32" | "float32" => Some(4), "double" | "float64" => Some(8), _ => None } }

fn ply_bounds(body: &[u8], format: &str, count: usize, props: &[(String, String)]) -> Option<([f64; 3], [f64; 3])> {
    let at = |n: &str| props.iter().position(|(p, _)| p == n);
    let idx = [at("x")?, at("y")?, at("z")?];
    let count = count.min(MAX_TRIS);
    let mut st = Stats::default();
    if format == "ascii" {
        for line in body.split(|&b| b == b'\n').take(count) {
            let w: Vec<f64> = std::str::from_utf8(line).ok()?.split_whitespace().take(props.len()).map(|x| x.parse().unwrap_or(f64::NAN)).collect();
            st.point([*w.get(idx[0])?, *w.get(idx[1])?, *w.get(idx[2])?]);
        }
    } else {
        let big = format == "binary_big_endian";
        let sizes: Vec<usize> = props.iter().map(|(_, t)| ply_size(t)).collect::<Option<_>>()?;
        let offs: Vec<usize> = sizes.iter().scan(0, |a, s| { let o = *a; *a += s; Some(o) }).collect();
        let stride: usize = sizes.iter().sum();
        for i in 0..count {
            let mut p = [0f64; 3];
            for (k, &pi) in idx.iter().enumerate() {
                let o = i.checked_mul(stride)? + offs[pi];
                let b = body.get(o..o + sizes[pi])?;
                let ty = props[pi].1.as_str();
                p[k] = match (ty, sizes[pi]) {
                    ("float" | "float32", 4) => { let a: [u8; 4] = b.try_into().ok()?; f32::from_bits(if big { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }) as f64 }
                    ("double" | "float64", 8) => { let a: [u8; 8] = b.try_into().ok()?; f64::from_bits(if big { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) }) }
                    _ => return None,
                };
            }
            st.point(p);
        }
    }
    st.any.then_some((st.min, st.max))
}

fn obj(d: &[u8]) -> Vec<Section> {
    let (mut v, mut vt, mut vn, mut faces, mut tris, mut lines) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let (mut objects, mut groups, mut mats, mut libs) = (Vec::new(), 0usize, Vec::<String>::new(), Vec::<String>::new());
    let mut st = Stats::default();
    for line in d.split(|&b| b == b'\n') {
        let line = line.trim_ascii();
        let mut w = line.split(|b| b.is_ascii_whitespace()).filter(|x| !x.is_empty());
        match w.next() {
            Some(b"v") => { v += 1; let p: Vec<f64> = w.take(3).filter_map(|x| std::str::from_utf8(x).ok()?.parse().ok()).collect(); if p.len() == 3 { st.point([p[0], p[1], p[2]]); } }
            Some(b"vt") => vt += 1, Some(b"vn") => vn += 1,
            Some(b"f") => { faces += 1; tris += w.count().saturating_sub(2); }
            Some(b"l") => lines += 1,
            Some(b"o") => if objects.len() < 20 { objects.push(clean(&line[1..], 100)); },
            Some(b"g") => groups += 1,
            Some(b"usemtl") => { let n = clean(&line[6..], 100); if !mats.contains(&n) && mats.len() < 20 { mats.push(n); } }
            Some(b"mtllib") => if libs.len() < 10 { libs.push(clean(&line[6..], 100)); },
            _ => {}
        }
    }
    let mut s = Section::new("OBJ model");
    s.kv("Vertices", v).kv("Texture coordinates", vt).kv("Normals", vn).kv("Faces", faces).kv("Triangles after triangulation", tris);
    if lines > 0 { s.kv("Polylines", lines); }
    if st.any {
        s.kv("Dimensions", (0..3).map(|i| num(st.max[i] - st.min[i])).collect::<Vec<_>>().join(" x "));
        s.kv("Bounds min", st.min.iter().map(|&x| num(x)).collect::<Vec<_>>().join(", ")).kv("Bounds max", st.max.iter().map(|&x| num(x)).collect::<Vec<_>>().join(", "));
    }
    if groups > 0 { s.kv("Groups", groups); }
    s.list("Objects", objects);
    s.list("Materials used", mats);
    s.list("Material libraries", libs);
    vec![s]
}

fn glb(d: &[u8]) -> Result<Vec<Section>, String> {
    let declared = le32(d, 8).ok_or("truncated GLB")? as usize;
    let (mut off, mut json, mut chunks) = (12usize, None, Vec::new());
    while off + 8 <= d.len() && chunks.len() < 16 {
        let (len, ty) = (le32(d, off).ok_or("truncated GLB")? as usize, le32(d, off + 4).ok_or("truncated GLB")?);
        let body = d.get(off + 8..off.checked_add(8).and_then(|o| o.checked_add(len)).ok_or("bad chunk")?).ok_or("GLB chunk runs past the end of the file")?;
        chunks.push(match ty { GLB_JSON => format!("JSON, {}", human_size(len as u64)), GLB_BIN => format!("BIN, {}", human_size(len as u64)), t => format!("unknown {t:#x}, {}", human_size(len as u64)) });
        if ty == GLB_JSON && json.is_none() { json = Some(serde_json::from_slice::<J>(body).map_err(|e| format!("invalid GLB JSON: {e}"))?); }
        off += 8 + len.div_ceil(4) * 4;
    }
    let mut out = gltf(&json.ok_or("GLB has no JSON chunk")?)?;
    let c = &mut out[0];
    c.rows.insert(1, ("Container chunks".into(), Value::List(chunks)));
    if declared != d.len() { c.kv("Note", format!("header declares {declared} bytes but the file is {}", d.len())); }
    Ok(out)
}

fn gltf(j: &J) -> Result<Vec<Section>, String> {
    let arr = |k: &str| j[k].as_array().map_or(&[][..], |a| a.as_slice());
    let mut s = Section::new("glTF scene");
    s.kv("glTF version", j["asset"]["version"].as_str().unwrap_or("?").chars().take(10).collect::<String>());
    for (k, name) in [("generator", "Generator"), ("copyright", "Copyright")] { if let Some(v) = j["asset"][k].as_str() { s.kv(name, clean(v.as_bytes(), 150)); } }
    for (k, name) in [("scenes", "Scenes"), ("nodes", "Nodes"), ("meshes", "Meshes"), ("materials", "Materials"), ("textures", "Textures"), ("images", "Images"), ("animations", "Animations"), ("skins", "Skins"), ("cameras", "Cameras")] { if !arr(k).is_empty() { s.kv(name, arr(k).len()); } }
    let (mut tris, mut verts, mut seen, mut lo, mut hi) = (0u64, 0u64, HashSet::new(), [f64::MAX; 3], [f64::MIN; 3]);
    for m in arr("meshes").iter().take(100_000) {
        for p in m["primitives"].as_array().into_iter().flatten().take(100_000) {
            let count = |i: &J| i.as_u64().and_then(|i| arr("accessors").get(i as usize)).and_then(|a| a["count"].as_u64()).unwrap_or(0);
            let pos = &p["attributes"]["POSITION"];
            let n = if p.get("indices").is_some() { count(&p["indices"]) } else { count(pos) };
            tris += match p["mode"].as_u64().unwrap_or(4) { 4 => n / 3, 5 | 6 => n.saturating_sub(2), _ => 0 };
            if let Some(i) = pos.as_u64() {
                if seen.insert(i) {
                    verts += count(pos);
                    let a = arr("accessors").get(i as usize).unwrap_or(&J::Null);
                    if let (Some(mn), Some(mx)) = (a["min"].as_array(), a["max"].as_array()) { for k in 0..3 { if let (Some(x), Some(y)) = (mn.get(k).and_then(J::as_f64), mx.get(k).and_then(J::as_f64)) { lo[k] = lo[k].min(x); hi[k] = hi[k].max(y); } } }
                }
            }
        }
    }
    if tris > 0 { s.kv("Triangles", tris).kv("Vertices", verts); }
    if lo[0] <= hi[0] { s.kv("Mesh-space bounds", format!("{} to {}", lo.iter().map(|&v| num(v)).collect::<Vec<_>>().join(", "), hi.iter().map(|&v| num(v)).collect::<Vec<_>>().join(", "))); }
    let ext = |k: &str| -> Vec<String> { j[k].as_array().into_iter().flatten().filter_map(|e| e.as_str()).take(20).map(|e| clean(e.as_bytes(), 60)).collect() };
    s.list("Extensions used", ext("extensionsUsed"));
    s.list("Extensions required", ext("extensionsRequired"));
    let (mut embedded, mut external) = (0, Vec::new());
    for r in arr("buffers").iter().chain(arr("images")) { match r["uri"].as_str() { Some(u) if u.starts_with("data:") => embedded += 1, Some(u) => if external.len() < 20 { external.push(clean(u.as_bytes(), 120)); }, None => {} } }
    if embedded > 0 { s.kv("Embedded (data URI) resources", embedded); }
    s.list("External files", external);
    let total: u64 = arr("buffers").iter().filter_map(|b| b["byteLength"].as_u64()).sum();
    if total > 0 { s.kv("Buffer data", human_size(total)); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIN: &[u8] = include_bytes!("testdata/mesh_bin.stl");
    const ASCII: &[u8] = include_bytes!("testdata/mesh_ascii.stl");
    const PLYB: &[u8] = include_bytes!("testdata/mesh_bin.ply");
    const PLYA: &[u8] = include_bytes!("testdata/mesh_ascii.ply");
    const OBJ: &[u8] = include_bytes!("testdata/mesh_test.obj");
    const GLB: &[u8] = include_bytes!("testdata/mesh_test.glb");
    const GLTF: &[u8] = include_bytes!("testdata/mesh_test.gltf");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn stl_measurements_match_trimesh() {
        for (f, enc) in [(BIN, "binary"), (ASCII, "ASCII")] {
            assert_eq!(which(f), Some(if enc == "binary" { Fmt::StlBinary } else { Fmt::StlAscii }));
            let s = parse(f).unwrap();
            assert_eq!(kv(&s, "Encoding"), enc);
            assert_eq!((kv(&s, "Triangles").as_str(), kv(&s, "Unique vertices").as_str(), kv(&s, "Dimensions").as_str()), ("12", "8", "2 x 3 x 4"));
            assert_eq!((kv(&s, "Surface area").as_str(), kv(&s, "Volume (valid if the mesh is closed)").as_str()), ("52", "24"));
            assert_eq!((kv(&s, "Bounds min").as_str(), kv(&s, "Bounds max").as_str()), ("-1, -1.5, -2", "1, 1.5, 2"));
        }
        assert_eq!(label(BIN), "STL 3D model");
    }

    #[test]
    fn ply_header_and_bounds_in_both_encodings() {
        for (f, fmt) in [(PLYA, "ascii"), (PLYB, "binary_little_endian")] {
            assert_eq!(which(f), Some(Fmt::Ply));
            let s = parse(f).unwrap();
            assert_eq!(kv(&s, "Format"), fmt);
            assert_eq!(kv(&s, "Elements"), "vertex: 8 (x float, y float, z float) | face: 12 (vertex_indices list uchar int)");
            assert_eq!((kv(&s, "Bounds min").as_str(), kv(&s, "Bounds max").as_str(), kv(&s, "Dimensions").as_str()), ("-1, -1.5, -2", "1, 1.5, 2", "2 x 3 x 4"));
        }
    }

    #[test]
    fn obj_counts_match_the_file() {
        assert_eq!(which(OBJ), Some(Fmt::Obj));
        let s = parse(OBJ).unwrap();
        assert_eq!((kv(&s, "Vertices").as_str(), kv(&s, "Faces").as_str(), kv(&s, "Triangles after triangulation").as_str(), kv(&s, "Dimensions").as_str()), ("8", "12", "12", "2 x 3 x 4"));
        assert!(!sniff(b"v is for vegetable\nf is for fruit\n") && !sniff(b"hello world, nothing to see"));
    }

    #[test]
    fn glb_and_gltf_describe_the_same_scene() {
        assert_eq!(which(GLB), Some(Fmt::Glb));
        assert_eq!(which(GLTF), Some(Fmt::Gltf));
        for f in [GLB, GLTF] {
            let s = parse(f).unwrap();
            assert_eq!((kv(&s, "Meshes").as_str(), kv(&s, "Nodes").as_str(), kv(&s, "Triangles").as_str(), kv(&s, "Vertices").as_str()), ("2", "2", "92", "50"));
            assert_eq!(kv(&s, "glTF version"), "2.0");
            assert_eq!(kv(&s, "Mesh-space bounds"), "-1, -1.5, -2 to 1, 1.5, 2");
        }
        assert!(kv(&parse(GLB).unwrap(), "Container chunks").starts_with("JSON"));
        assert!(kv(&parse(GLTF).unwrap(), "External files").contains("gltf_buffer_0.bin"));
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [BIN, ASCII, PLYB, PLYA, OBJ, GLB, GLTF] { for cut in (0..f.len()).step_by(13) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
        let mut b = GLB.to_vec();
        b[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        let _ = parse(&b);
        let mut huge = BIN.to_vec();
        huge[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!sniff(&huge));
    }
}
