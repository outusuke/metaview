//! ONNX models: the protobuf is walked directly (no schema crate) to read graph structure without touching weights.
use crate::model::*;
use std::collections::{BTreeMap, HashSet};

const MAX_ITEMS: usize = 2_000_000;

pub(super) enum Val<'a> { Varint(u64), Fixed, Bytes(&'a [u8]) }

pub(super) struct Pb<'a> { d: &'a [u8], p: usize, bad: bool }

impl<'a> Pb<'a> {
    pub(super) fn new(d: &'a [u8]) -> Self { Pb { d, p: 0, bad: false } }

    fn varint(&mut self) -> Option<u64> {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let b = *self.d.get(self.p)?;
            self.p += 1;
            if shift < 64 { v |= ((b & 0x7f) as u64) << shift }
            if b & 0x80 == 0 { return Some(v) }
            shift += 7;
            if shift > 70 { return None }
        }
    }
}

impl<'a> Iterator for Pb<'a> {
    type Item = (u32, Val<'a>);
    fn next(&mut self) -> Option<Self::Item> {
        if self.p >= self.d.len() || self.bad { return None }
        let Some(tag) = self.varint() else { self.bad = true; return None };
        let field = (tag >> 3) as u32;
        let v = match tag & 7 {
            0 => self.varint().map(Val::Varint),
            1 => self.p.checked_add(8).filter(|&e| e <= self.d.len()).map(|e| { self.p = e; Val::Fixed }),
            2 => self.varint().and_then(|n| usize::try_from(n).ok()).and_then(|n| self.p.checked_add(n)).filter(|&e| e <= self.d.len()).map(|e| { let b = &self.d[self.p..e]; self.p = e; Val::Bytes(b) }),
            5 => self.p.checked_add(4).filter(|&e| e <= self.d.len()).map(|e| { self.p = e; Val::Fixed }),
            _ => None,
        };
        if v.is_none() || field == 0 { self.bad = true }
        v.filter(|_| field != 0).map(|v| (field, v))
    }
}

fn walk_ok(d: &[u8]) -> bool {
    let mut it = Pb::new(d);
    for _ in it.by_ref().take(MAX_ITEMS) {}
    !it.bad
}

pub fn sniff(d: &[u8]) -> bool {
    if d.first() != Some(&0x08) { return false }
    let mut it = Pb::new(d);
    let (mut ir, mut graph, mut n) = (0u64, false, 0);
    for (f, v) in it.by_ref() {
        n += 1;
        match (f, v) {
            (1, Val::Varint(v)) => ir = v,
            (7, Val::Bytes(b)) => graph = walk_ok(b) && b.first().is_some_and(|&t| matches!(t, 0x0a | 0x12 | 0x2a | 0x5a | 0x62)),
            (2..=6 | 8 | 14, _) => {}
            (f, _) if f > 25 => return false,
            _ => {}
        }
        if n > 100_000 { break }
    }
    !it.bad && (1..=12).contains(&ir) && graph
}

fn text(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect() }

fn dtype(n: u64) -> String {
    match n {
        1 => "float32", 2 => "uint8", 3 => "int8", 4 => "uint16", 5 => "int16", 6 => "int32", 7 => "int64", 8 => "string", 9 => "bool", 10 => "float16", 11 => "float64", 12 => "uint32",
        13 => "uint64", 14 => "complex64", 15 => "complex128", 16 => "bfloat16", 17 => "float8e4m3fn", 18 => "float8e4m3fnuz", 19 => "float8e5m2", 20 => "float8e5m2fnuz", 21 => "uint4", 22 => "int4", 0 => "undefined",
        n => return format!("type {n}"),
    }.to_string()
}

fn value_info(b: &[u8]) -> (String, String) {
    let (mut name, mut desc) = (String::new(), "?".to_string());
    for (f, v) in Pb::new(b) {
        match (f, v) {
            (1, Val::Bytes(n)) => name = text(n),
            (2, Val::Bytes(t)) => {
                for (tf, tv) in Pb::new(t) {
                    let (1, Val::Bytes(tt)) = (tf, tv) else { continue };
                    let (mut elem, mut shape): (u64, Option<Vec<String>>) = (0, None);
                    for (sf, sv) in Pb::new(tt) {
                        match (sf, sv) {
                            (1, Val::Varint(e)) => elem = e,
                            (2, Val::Bytes(sh)) => {
                                shape = Some(Pb::new(sh).filter_map(|(f, v)| match (f, v) { (1, Val::Bytes(dim)) => Some(Pb::new(dim).find_map(|(df, dv)| match (df, dv) {
                                    (1, Val::Varint(n)) => Some(n.to_string()), (2, Val::Bytes(s)) => Some(text(s)), _ => None }).unwrap_or_else(|| "?".into())), _ => None }).take(16).collect());
                            }
                            _ => {}
                        }
                    }
                    desc = format!("{}{}", dtype(elem), shape.map(|s| format!(" [{}]", s.join(", "))).unwrap_or_default());
                }
            }
            _ => {}
        }
    }
    (name, desc)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let (mut ir, mut producer, mut pver, mut domain, mut mver, mut doc) = (None, None, None, None, None, None);
    let (mut graph, mut opsets, mut props): (Option<&[u8]>, Vec<String>, Vec<String>) = (None, vec![], vec![]);
    for (f, v) in Pb::new(d).take(MAX_ITEMS) {
        match (f, v) {
            (1, Val::Varint(v)) => ir = Some(v),
            (2, Val::Bytes(b)) => producer = Some(text(b)),
            (3, Val::Bytes(b)) => pver = Some(text(b)),
            (4, Val::Bytes(b)) => domain = Some(text(b)),
            (5, Val::Varint(v)) => mver = Some(v),
            (6, Val::Bytes(b)) => doc = Some(text(b)),
            (7, Val::Bytes(b)) => graph = Some(b),
            (8, Val::Bytes(b)) => {
                let (mut dom, mut ver) = (String::new(), 0);
                for (f, v) in Pb::new(b) { match (f, v) { (1, Val::Bytes(s)) => dom = text(s), (2, Val::Varint(n)) => ver = n, _ => {} } }
                opsets.push(format!("{} v{ver}", if dom.is_empty() { "ai.onnx".to_string() } else { dom }));
            }
            (14, Val::Bytes(b)) => {
                let (mut k, mut v) = (String::new(), String::new());
                for (f, val) in Pb::new(b) { match (f, val) { (1, Val::Bytes(s)) => k = text(s), (2, Val::Bytes(s)) => v = text(s), _ => {} } }
                if props.len() < 100 { props.push(format!("{k}: {v}")) }
            }
            _ => {}
        }
    }
    let graph = graph.ok_or("model has no graph")?;
    let mut s = Section::new("ONNX model");
    if let Some(v) = ir { s.kv("IR version", v); }
    if let Some(v) = producer.filter(|v| !v.is_empty()) { s.kv("Producer", format!("{v} {}", pver.unwrap_or_default()).trim().to_string()); }
    if let Some(v) = domain.filter(|v| !v.is_empty()) { s.kv("Domain", v); }
    if let Some(v) = mver.filter(|&v| v > 0) { s.kv("Model version", v); }
    if let Some(v) = doc.filter(|v| !v.is_empty()) { s.kv("Description", v); }
    s.list("Operator sets", opsets);
    s.list("Metadata", props);

    let (mut name, mut gdoc, mut nodes, mut ops, mut custom) = (String::new(), String::new(), 0u64, BTreeMap::<String, u64>::new(), BTreeMap::<String, u64>::new());
    let (mut inputs, mut outputs, mut init_names) = (Vec::<(String, String)>::new(), Vec::<(String, String)>::new(), HashSet::<String>::new());
    let (mut inits, mut params, mut kinds, mut external) = (0u64, 0u128, BTreeMap::<String, u128>::new(), 0u64);
    for (f, v) in Pb::new(graph).take(MAX_ITEMS) {
        match (f, v) {
            (1, Val::Bytes(n)) => {
                nodes += 1;
                let (mut op, mut dom) = (String::new(), String::new());
                for (nf, nv) in Pb::new(n) { match (nf, nv) { (4, Val::Bytes(b)) => op = text(b), (7, Val::Bytes(b)) => dom = text(b), _ => {} } }
                if !dom.is_empty() && dom != "ai.onnx" { *custom.entry(format!("{dom}::{op}")).or_insert(0) += 1 }
                if ops.len() < 500 || ops.contains_key(&op) { *ops.entry(op).or_insert(0) += 1 }
            }
            (2, Val::Bytes(b)) => name = text(b),
            (10, Val::Bytes(b)) => gdoc = text(b),
            (5, Val::Bytes(t)) => {
                inits += 1;
                let (mut count, mut ty, mut tname, mut ext) = (1u128, 0u64, String::new(), false);
                for (tf, tv) in Pb::new(t) {
                    match (tf, tv) {
                        (1, Val::Varint(n)) => count = count.saturating_mul(n as u128),
                        (1, Val::Bytes(packed)) => { let mut r = Pb::new(packed); while r.p < packed.len() { match r.varint() { Some(n) => count = count.saturating_mul(n as u128), None => break } } }
                        (2, Val::Varint(n)) => ty = n,
                        (8, Val::Bytes(b)) => tname = text(b),
                        (14, Val::Varint(1)) => ext = true,
                        _ => {}
                    }
                }
                params = params.saturating_add(count);
                let e = kinds.entry(dtype(ty)).or_insert(0);
                *e = e.saturating_add(count);
                if ext { external += 1 }
                if init_names.len() < MAX_ITEMS { init_names.insert(tname); }
            }
            (11, Val::Bytes(b)) => inputs.push(value_info(b)),
            (12, Val::Bytes(b)) => outputs.push(value_info(b)),
            _ => {}
        }
    }
    let mut g = Section::new("Graph");
    if !name.is_empty() { g.kv("Name", name); }
    if !gdoc.is_empty() { g.kv("Description", gdoc); }
    g.kv("Nodes", nodes).kv("Initializers (weights)", inits).kv("Parameters", count(params));
    if external > 0 { g.kv("Weights stored in external files", external); }
    let mut top: Vec<_> = ops.iter().collect();
    top.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    g.list("Operators", top.into_iter().take(20).map(|(k, v)| format!("{k}: {v}")).collect());
    g.list("Custom-domain operators", custom.iter().map(|(k, v)| format!("{k}: {v}")).take(50).collect());
    g.list("Weight types", kinds.iter().map(|(k, v)| format!("{k}: {} parameters", count(*v))).collect());
    let fmt = |v: Vec<(String, String)>, skip: &HashSet<String>| v.into_iter().filter(|(n, _)| !skip.contains(n)).take(50).map(|(n, d)| format!("{n}: {d}")).collect::<Vec<_>>();
    g.list("Inputs", fmt(inputs, &init_names));
    g.list("Outputs", fmt(outputs, &HashSet::new()));
    Ok(vec![s, g])
}

fn count(n: u128) -> String {
    match n { 0..=999 => n.to_string(), 1_000..=999_999 => format!("{:.1} K", n as f64 / 1e3), 1_000_000..=999_999_999 => format!("{:.1} M", n as f64 / 1e6), _ => format!("{:.2} B", n as f64 / 1e9) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &[u8] = include_bytes!("testdata/model_tiny.onnx");

    fn text(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{title}/{key}: {o:?}") }
    }
    fn list(s: &[Section], title: &str, key: &str) -> Vec<String> {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::List(l))) => l.clone(), o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn model_graph_and_metadata() {
        assert!(sniff(M));
        let s = parse(M).unwrap();
        assert_eq!((text(&s, "ONNX model", "IR version").as_str(), text(&s, "ONNX model", "Producer").as_str(), text(&s, "ONNX model", "Description").as_str()), ("8", "metaview-test 1.2", "A tiny model"));
        assert_eq!(list(&s, "ONNX model", "Operator sets"), ["ai.onnx v17", "com.example v1"]);
        assert_eq!(list(&s, "ONNX model", "Metadata"), ["author: Ada L"]);
        assert_eq!((text(&s, "Graph", "Name").as_str(), text(&s, "Graph", "Nodes").as_str(), text(&s, "Graph", "Initializers").as_str(), text(&s, "Graph", "Parameters").as_str()), ("tiny_mlp", "4", "2", "36"));
        assert!(list(&s, "Graph", "Operators").contains(&"Relu: 2".to_string()));
        assert_eq!(list(&s, "Graph", "Custom-domain"), ["com.example::Fancy: 1"]);
        assert_eq!(list(&s, "Graph", "Inputs"), ["X: float32 [batch, 8]"]);
        assert_eq!(list(&s, "Graph", "Outputs"), ["Y: float32 [batch, 4]"]);
    }

    #[test]
    fn other_protobuf_is_not_onnx() {
        assert!(!sniff(&[0x08, 0x01, 0x12, 0x03, b'a', b'b', b'c']));
        assert!(!sniff(b"\x08\x08\x3a\xff\xff\xff\xff\x0f"));
        assert!(!sniff(&[0x08; 64]));
    }

    #[test]
    fn damaged_input_never_panics() {
        for cut in (0..M.len()).step_by(7) { let _ = parse(&M[..cut]); let _ = sniff(&M[..cut]); }
        let mut bad = M.to_vec();
        for i in (2..bad.len()).step_by(5) { bad[i] ^= 0xa5; }
        let _ = parse(&bad);
        let _ = sniff(&bad);
    }
}
