//! Python data files: pickle (imported callables are listed, not run), PyTorch checkpoints and NumPy .npy.
use crate::model::*;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;

const NPY_MAGIC: &[u8] = b"\x93NUMPY";
const SCAN_LIMIT: usize = 256 << 20;
const MAX_PICKLES: usize = 8;

pub fn is_pickle(d: &[u8]) -> bool {
    d.first() == Some(&0x80) && matches!(d.get(1), Some(2..=5)) && d.iter().rev().find(|&&b| b != 0) == Some(&b'.')
}

pub fn is_npy(d: &[u8]) -> bool { d.starts_with(NPY_MAGIC) }

pub fn is_npz<'a>(names: impl Iterator<Item = &'a str>) -> bool {
    let (mut any, mut all) = (false, true);
    for n in names { if !n.ends_with('/') { any = true; all &= n.ends_with(".npy") } }
    any && all
}

pub fn is_torch_zip<'a>(mut names: impl Iterator<Item = &'a str>) -> bool {
    names.any(|n| n.ends_with("/data.pkl") && n.matches('/').count() == 1)
}

pub fn label(d: &[u8]) -> &'static str {
    if d.starts_with(b"PK") { "PyTorch checkpoint" } else if is_npy(d) { "NumPy array (.npy)" } else { "Python pickle" }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn risky(module: &str, name: &str) -> bool {
    const MODULES: [&str; 33] = ["os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "pty", "commands", "webbrowser", "importlib", "runpy", "code", "codeop", "ctypes",
        "multiprocessing", "marshal", "pickle", "_pickle", "dill", "cloudpickle", "requests", "urllib", "urllib2", "http", "ftplib", "smtplib", "telnetlib", "platform", "asyncio", "pip", "pdb", "timeit"];
    let root = module.split('.').next().unwrap_or("");
    MODULES.contains(&root)
        || (matches!(module, "builtins" | "__builtin__") && matches!(name, "eval" | "exec" | "compile" | "open" | "__import__" | "getattr" | "setattr" | "delattr" | "input" | "breakpoint" | "globals" | "locals" | "vars"))
        || (module == "types" && matches!(name, "CodeType" | "FunctionType"))
        || (module == "torch.storage" && name == "_load_from_bytes")
        || module.starts_with("torch.hub")
        || (module == "numpy.testing._private.utils" && name == "runstring")
}

#[derive(Default)]
struct Scan { protocol: Option<u8>, pickles: usize, ops: u64, calls: u64, imports: BTreeMap<String, u32>, stopped: Option<String> }

fn scan(d: &[u8]) -> Scan {
    let mut s = Scan::default();
    let d = &d[..d.len().min(SCAN_LIMIT)];
    let (mut p, mut memo, mut next_memo) = (0usize, HashMap::<u64, Option<String>>::new(), 0u64);
    let mut last: [Option<String>; 2] = [None, None];
    macro_rules! stop { ($($a:tt)*) => {{ s.stopped = Some(format!($($a)*)); return s }}; }
    macro_rules! take { ($n:expr) => {{ let n: usize = $n; match p.checked_add(n).and_then(|e| d.get(p..e)) { Some(b) => { p += n; b } None => stop!("truncated at offset {p}") } }}; }
    macro_rules! line { () => {{ let rest = &d[p..d.len().min(p + 4096)]; match rest.iter().position(|&b| b == b'\n') { Some(i) => { p += i + 1; &rest[..i] } None => stop!("unterminated line at offset {p}") } }}; }
    macro_rules! le { ($n:expr) => {{ let b = take!($n); b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64) }}; }
    macro_rules! push { ($v:expr) => {{ last = [last[1].take(), $v]; }}; }
    macro_rules! global { ($m:expr, $n:expr) => {{ let key = format!("{}.{}", $m, $n); let e = s.imports.entry(key).or_insert(0); *e = e.saturating_add(1); }}; }
    while p < d.len() {
        if s.pickles >= MAX_PICKLES { break }
        let op = d[p];
        p += 1;
        s.ops += 1;
        match op {
            0x80 => { let v = take!(1)[0]; if v > 5 { stop!("unsupported protocol {v}") } s.protocol = Some(s.protocol.map_or(v, |o| o.max(v))); }
            b'.' => { s.pickles += 1; if d.get(p) != Some(&0x80) { break } }
            b'(' | b'0' | b'1' | b'2' | b'N' | b']' | b'}' | b')' | b'l' | b'd' | b't' | b'a' | b'e' | b's' | b'u' | b'b' | 0x85..=0x87 | 0x88 | 0x89 | 0x8f | 0x90 | 0x91 | 0x97 | 0x98 | b'Q' => {
                if matches!(op, b'N' | b']' | b'}' | b')' | 0x88 | 0x89 | 0x8f) { push!(None) }
            }
            b'R' | 0x81 | 0x92 | b'o' => s.calls += 1,
            b'F' | b'I' | b'L' | b'P' => { line!(); push!(None) }
            b'S' | b'V' => { let l = line!(); push!(Some(clip(&String::from_utf8_lossy(l), 200))) }
            b'J' => { take!(4); push!(None) }
            b'K' => { take!(1); push!(None) }
            b'M' => { take!(2); push!(None) }
            b'G' => { take!(8); push!(None) }
            0x8a => { let n = take!(1)[0] as usize; take!(n); push!(None) }
            0x8b => { let n = le!(4) as usize; take!(n); push!(None) }
            b'T' | b'X' | b'B' => { let n = le!(4) as usize; let b = take!(n); push!(if op == b'X' { Some(clip(&String::from_utf8_lossy(b), 200)) } else { None }) }
            b'U' | b'C' | 0x8c => { let n = take!(1)[0] as usize; let b = take!(n); push!(if op == 0x8c { Some(clip(&String::from_utf8_lossy(b), 200)) } else { None }) }
            0x8d | 0x8e | 0x96 => { let n = le!(8) as usize; let b = take!(n); push!(if op == 0x8d { Some(clip(&String::from_utf8_lossy(b), 200)) } else { None }) }
            0x82 => { take!(1); s.calls += 1 }
            0x83 => { take!(2); s.calls += 1 }
            0x84 => { take!(4); s.calls += 1 }
            b'c' | b'i' => {
                let (m, n) = (String::from_utf8_lossy(line!()).into_owned(), String::from_utf8_lossy(line!()).into_owned());
                global!(clip(&m, 100), clip(&n, 100));
                if op == b'i' { s.calls += 1 }
                push!(None);
            }
            0x93 => {
                match (last[0].clone(), last[1].clone()) { (Some(m), Some(n)) => global!(m, n), _ => global!("?", "?") }
                push!(None);
            }
            b'g' => { let i = String::from_utf8_lossy(line!()).trim().parse::<u64>().unwrap_or(u64::MAX); push!(memo.get(&i).cloned().flatten()) }
            b'h' => { let i = take!(1)[0] as u64; push!(memo.get(&i).cloned().flatten()) }
            b'j' => { let i = le!(4); push!(memo.get(&i).cloned().flatten()) }
            b'p' => { let i = String::from_utf8_lossy(line!()).trim().parse::<u64>().unwrap_or(u64::MAX); if memo.len() < 200_000 { memo.insert(i, last[1].clone()); } }
            b'q' => { let i = take!(1)[0] as u64; if memo.len() < 200_000 { memo.insert(i, last[1].clone()); } }
            b'r' => { let i = le!(4); if memo.len() < 200_000 { memo.insert(i, last[1].clone()); } }
            0x94 => { if memo.len() < 200_000 { memo.insert(next_memo, last[1].clone()); } next_memo += 1 }
            0x95 => { take!(8); }
            other => stop!("unknown opcode 0x{other:02x} at offset {}", p - 1),
        }
    }
    s
}

fn scan_sections(s: &Scan, title: &str) -> Vec<Section> {
    let mut a = Section::new(title);
    if let Some(p) = s.protocol { a.kv("Pickle protocol", p); }
    a.kv("Pickles in stream", s.pickles).kv("Opcodes", s.ops).kv("Callable invocations", s.calls);
    if let Some(why) = &s.stopped { a.kv("Scan stopped", why); }
    let risky: Vec<String> = s.imports.keys().filter(|k| k.rsplit_once('.').is_some_and(|(m, n)| risky(m, n))).cloned().collect();
    a.kv("Risky imports (heuristic)", if risky.is_empty() { "none found".to_string() } else { format!("yes ({})", risky.len()) });
    a.list("Risky callables", risky.clone());
    a.list("Imported callables", s.imports.iter().filter(|(k, _)| !risky.contains(k)).take(200).map(|(k, n)| if *n > 1 { format!("{k} ×{n}") } else { k.clone() }).collect());
    vec![a]
}

fn pickle(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.first() != Some(&0x80) { return Err("not a binary pickle".into()) }
    Ok(scan_sections(&scan(d), "Python pickle"))
}

fn torch(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(d)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().map(String::from).collect();
    let root = names.iter().find(|n| n.ends_with("/data.pkl")).and_then(|n| n.split('/').next()).ok_or("no data.pkl in archive")?.to_string();
    let mut s = Section::new("PyTorch checkpoint");
    let mut read = |name: String, limit: u64| -> Option<Vec<u8>> {
        let mut v = Vec::new();
        z.by_name(&name).ok()?.take(limit).read_to_end(&mut v).ok()?;
        Some(v)
    };
    if let Some(v) = read(format!("{root}/version"), 64) { s.kv("Archive format version", clip(String::from_utf8_lossy(&v).trim(), 20)); }
    if let Some(v) = read(format!("{root}/byteorder"), 16) { s.kv("Byte order", clip(String::from_utf8_lossy(&v).trim(), 16)); }
    let storages = names.iter().filter(|n| n.starts_with(&format!("{root}/data/"))).count();
    s.kv("Tensor storages", storages);
    s.kv("TorchScript module", yn(names.iter().any(|n| n.starts_with(&format!("{root}/code/")) || n == &format!("{root}/constants.pkl"))));
    let pkl = read(format!("{root}/data.pkl"), SCAN_LIMIT as u64).ok_or("cannot read data.pkl")?;
    let mut out = vec![s];
    out.extend(scan_sections(&scan(&pkl), "Checkpoint pickle (data.pkl)"));
    Ok(out)
}

fn field<'a>(h: &'a str, key: &str) -> Option<&'a str> {
    let i = h.find(&format!("'{key}':"))? + key.len() + 3;
    Some(h[i..].trim_start())
}

fn npy(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "truncated .npy header".to_string();
    let (major, minor) = (*d.get(6).ok_or_else(bad)?, *d.get(7).ok_or_else(bad)?);
    let (len, start): (usize, usize) = match major { 1 => (le16(d, 8).ok_or_else(bad)? as usize, 10), 2 | 3 => (le32(d, 8).ok_or_else(bad)? as usize, 12), v => return Err(format!("unsupported .npy version {v}")) };
    let header = d.get(start..start.checked_add(len).ok_or_else(bad)?).ok_or_else(bad)?;
    let h = String::from_utf8_lossy(header);
    let mut s = Section::new("NumPy array");
    s.kv("Format version", format!("{major}.{minor}"));
    let descr = field(&h, "descr").map(|v| match v.strip_prefix('\'') { Some(r) => r.split('\'').next().unwrap_or("").to_string(), None => clip(v.split("'fortran_order'").next().unwrap_or(v).trim().trim_end_matches(','), 200) });
    if let Some(dt) = &descr { s.kv("Data type", dt); }
    if let Some(f) = field(&h, "fortran_order") { s.kv("Fortran order", yn(f.starts_with("True"))); }
    let shape: Option<Vec<u64>> = field(&h, "shape").and_then(|v| v.strip_prefix('(')).and_then(|v| v.split(')').next()).map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect());
    let elements = shape.as_ref().map(|sh| sh.iter().fold(1u128, |a, &x| a.saturating_mul(x as u128)));
    if let Some(sh) = &shape { s.kv("Shape", format!("({})", sh.iter().map(u64::to_string).collect::<Vec<_>>().join(", "))); }
    if let Some(e) = elements { s.kv("Elements", e); }
    let payload = &d[start + len..];
    let mut out = Vec::new();
    match descr.as_deref() {
        Some(t) if t.ends_with('O') => {
            s.kv("Contains pickled Python objects", "yes");
            out.extend(scan_sections(&scan(payload), "Embedded pickle"));
        }
        Some(t) => {
            let size = t.trim_start_matches(['<', '>', '|', '=']);
            let item = size.get(1..).and_then(|n| n.parse::<u128>().ok()).map(|n| if size.starts_with('U') { n * 4 } else { n });
            if let (Some(i), Some(e)) = (item, elements) {
                s.kv("Data size matches header", yn(i.saturating_mul(e) == payload.len() as u128));
            }
        }
        None => {}
    }
    out.insert(0, s);
    Ok(out)
}

fn npz(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(d)).map_err(|e| e.to_string())?;
    let mut s = Section::new("NumPy archive (.npz)");
    let (mut arrays, mut objects, mut stored) = (Vec::new(), 0, 0u64);
    for i in 0..z.len().min(500) {
        let Ok(f) = z.by_index(i) else { continue };
        let (name, size) = (clip(f.name(), 100), f.size());
        stored = stored.saturating_add(size);
        let mut head = Vec::new();
        if std::io::Read::take(f, 4096).read_to_end(&mut head).is_err() || !is_npy(&head) { continue }
        let major = head.get(6).copied().unwrap_or(0);
        let start = if major == 1 { 10 } else { 12 };
        let len = if major == 1 { le16(&head, 8).map(usize::from) } else { le32(&head, 8).map(|n| n as usize) };
        let Some(h) = len.and_then(|l| head.get(start..start + l)).map(String::from_utf8_lossy) else { continue };
        let descr = field(&h, "descr").and_then(|v| v.strip_prefix('\'')).and_then(|v| v.split('\'').next()).unwrap_or("?").to_string();
        let shape = field(&h, "shape").and_then(|v| v.strip_prefix('(')).and_then(|v| v.split(')').next()).unwrap_or("?");
        if descr.ends_with('O') { objects += 1 }
        arrays.push(format!("{}: {descr}, shape ({})", name.trim_end_matches(".npy"), clip(shape, 60)));
    }
    s.kv("Arrays", arrays.len()).kv("Uncompressed size", human_size(stored));
    if objects > 0 { s.kv("Arrays holding Python objects", format!("{objects} (loading them needs pickle, which can run code)")); }
    s.list("Contents", arrays);
    Ok(vec![s])
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.starts_with(b"PK") { if zip::ZipArchive::new(std::io::Cursor::new(d)).is_ok_and(|z| is_npz(z.file_names())) { npz(d) } else { torch(d) } } else if is_npy(d) { npy(d) } else { pickle(d) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BENIGN: &[u8] = include_bytes!("testdata/py_benign.pkl");
    const EVIL2: &[u8] = include_bytes!("testdata/py_evil_p2.pkl");
    const EVIL4: &[u8] = include_bytes!("testdata/py_evil_p4.pkl");
    const NPY: &[u8] = include_bytes!("testdata/py_array.npy");
    const NPY_OBJ: &[u8] = include_bytes!("testdata/py_object.npy");
    const TORCH: &[u8] = include_bytes!("testdata/py_checkpoint.pt");

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], title: &str, key: &str) -> &'a [String] {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::List(l))) => l, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn benign_pickle_lists_imports_without_flagging() {
        assert!(is_pickle(BENIGN));
        let s = parse(BENIGN).unwrap();
        assert_eq!((text(&s, "Python pickle", "Pickle protocol"), text(&s, "Python pickle", "Risky imports (heuristic)")), ("4", "none found"));
        assert!(list(&s, "Python pickle", "Imported callables").iter().any(|l| l == "collections.OrderedDict"));
    }

    #[test]
    fn code_execution_payload_is_flagged_in_both_encodings() {
        for (d, proto) in [(EVIL2, "2"), (EVIL4, "4")] {
            let s = parse(d).unwrap();
            assert_eq!(text(&s, "Python pickle", "Pickle protocol"), proto);
            assert!(text(&s, "Python pickle", "Risky imports (heuristic)").starts_with("yes"));
            assert!(list(&s, "Python pickle", "Risky callables").iter().any(|l| l == "posix.system"), "{:?}", list(&s, "Python pickle", "Risky callables"));
        }
    }

    #[test]
    fn torch_checkpoint_layout() {
        let z = zip::ZipArchive::new(std::io::Cursor::new(TORCH)).unwrap();
        assert!(is_torch_zip(z.file_names()));
        let s = parse(TORCH).unwrap();
        assert_eq!((text(&s, "PyTorch checkpoint", "Archive format version"), text(&s, "PyTorch checkpoint", "Tensor storages"), text(&s, "PyTorch checkpoint", "Byte order")), ("3", "2", "little"));
        assert!(list(&s, "Checkpoint pickle (data.pkl)", "Imported callables").iter().any(|l| l.starts_with("torch._utils._rebuild_tensor_v2")));
    }

    #[test]
    fn npz_lists_arrays_and_flags_object_arrays() {
        let s = parse(include_bytes!("testdata/py_arrays.npz")).unwrap();
        assert_eq!(text(&s, "NumPy archive (.npz)", "Arrays"), "3");
        let c = list(&s, "NumPy archive (.npz)", "Contents");
        assert_eq!((c[0].as_str(), c[1].as_str(), c[2].as_str()), ("weights: <f4, shape (4, 3)", "ids: <i8, shape (10,)", "flags: |b1, shape (2,)"));
        let o = parse(include_bytes!("testdata/py_objects.npz")).unwrap();
        assert!(text(&o, "NumPy archive (.npz)", "Arrays holding Python objects").starts_with("1 "));
    }

    #[test]
    fn npy_header_and_object_arrays() {
        assert!(is_npy(NPY));
        let s = parse(NPY).unwrap();
        assert_eq!((text(&s, "NumPy array", "Data type"), text(&s, "NumPy array", "Shape"), text(&s, "NumPy array", "Elements"), text(&s, "NumPy array", "Data size matches header")), ("<f4", "(3, 4)", "12", "yes"));
        assert_eq!(text(&s, "NumPy array", "Fortran order"), "no");
        let o = parse(NPY_OBJ).unwrap();
        assert_eq!(text(&o, "NumPy array", "Contains pickled"), "yes");
        assert!(text(&o, "Embedded pickle", "Risky imports (heuristic)").starts_with("yes"));
        assert_eq!(text(&parse(&NPY[..NPY.len() - 4]).unwrap(), "NumPy array", "Data size matches header"), "no");
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(!is_pickle(b"\x80\x04 not a pickle"));
        for f in [BENIGN, EVIL2, EVIL4, NPY, NPY_OBJ, TORCH] {
            for cut in [0, 2, 7, 12, 30, 60, f.len() / 2, f.len() - 1] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (2..bad.len()).step_by(5) { bad[i] ^= 0x5a; }
            let _ = parse(&bad);
        }
        let _ = parse(&[0x80, 4, 0x8d, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, b'.']);
        let _ = parse(&[0x80, 4, 0x8c, 5, b'a']);
    }
}
