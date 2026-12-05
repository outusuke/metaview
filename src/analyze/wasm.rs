//! WebAssembly modules via wasmparser: validity, imports / exports, memory, toolchain producers.
use crate::model::*;
use std::collections::BTreeMap;
use wasmparser::{ExternalKind, KnownCustom, Parser, Payload, TypeRef, Validator};

pub fn sniff(d: &[u8]) -> bool { d.starts_with(b"\0asm") && d.len() >= 8 }

fn kind(k: ExternalKind) -> &'static str {
    match k { ExternalKind::Func => "function", ExternalKind::Table => "table", ExternalKind::Memory => "memory", ExternalKind::Global => "global", ExternalKind::Tag => "tag" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("WebAssembly");
    let mut imports: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut exports = Vec::new();
    let (mut funcs, mut globals, mut data, mut start) = (0u32, 0u32, 0u32, None);
    let mut memories = Vec::new();
    let mut customs = Vec::new();
    let mut producers = Vec::new();
    let mut module_name = None;
    let mut component = false;
    for p in Parser::new(0).parse_all(d) {
        match p.map_err(|e| e.to_string())? {
            Payload::Version { encoding, num, .. } => { component = matches!(encoding, wasmparser::Encoding::Component); s.kv("Version", num); }
            Payload::ImportSection(r) => for i in r.into_iter().flatten() {
                let k = match i.ty { TypeRef::Func(_) => "function", TypeRef::Table(_) => "table", TypeRef::Memory(_) => "memory", TypeRef::Global(_) => "global", TypeRef::Tag(_) => "tag" };
                imports.entry(i.module.to_string()).or_default().push(format!("{} ({k})", i.name));
            },
            Payload::FunctionSection(r) => funcs = r.count(),
            Payload::GlobalSection(r) => globals = r.count(),
            Payload::DataSection(r) => data = r.count(),
            Payload::StartSection { func, .. } => start = Some(func),
            Payload::MemorySection(r) => for m in r.into_iter().flatten() {
                memories.push(format!("{} pages min{}{}{}", m.initial, m.maximum.map(|x| format!(", max {x}")).unwrap_or_default(), if m.shared { ", shared" } else { "" }, if m.memory64 { ", 64-bit" } else { "" }));
            },
            Payload::ExportSection(r) => for e in r.into_iter().flatten() { exports.push(format!("{} ({})", e.name, kind(e.kind))) },
            Payload::CustomSection(c) => {
                customs.push(c.name().to_string());
                match c.as_known() {
                    KnownCustom::Name(names) => for n in names.into_iter().flatten() { if let wasmparser::Name::Module { name, .. } = n { module_name = Some(name.to_string()) } },
                    KnownCustom::Producers(r) => for f in r.into_iter().flatten() {
                        for v in f.values.into_iter().flatten() { producers.push(format!("{}: {} {}", f.name, v.name, v.version)) }
                    },
                    _ => {}
                }
            }
            _ => {}
        }
    }
    s.kv("Kind", if component { "component" } else { "core module" });
    s.kv("Valid", match Validator::new().validate_all(d) { Ok(_) => "yes".to_string(), Err(e) => format!("no ({e})") });
    if let Some(n) = module_name { s.kv("Module name", n.chars().take(200).collect::<String>()); }
    s.kv("Defined functions", funcs);
    s.kv("Globals", globals);
    s.kv("Data segments", data);
    if let Some(f) = start { s.kv("Start function", f); }
    s.list("Memories", memories);
    s.list("Producers", producers);
    s.list("Custom sections", customs);
    let wasi = imports.keys().any(|m| m.starts_with("wasi"));
    s.kv("Uses WASI", yn(wasi));
    let mut i = Section::new("Imports");
    for (m, v) in imports { i.list(&m, v.into_iter().take(100).collect()); }
    let mut e = Section::new("Exports");
    e.list("Exports", exports.into_iter().take(200).collect());
    Ok(vec![s, i, e])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(s: &'a [Section], key: &str) -> &'a str {
        match s[0].rows.iter().find(|(k, _)| k == key) { Some((_, Value::Text(t))) => t, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn module_metadata() {
        let d = include_bytes!("testdata/mod_test.wasm");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert_eq!((text(&s, "Valid"), text(&s, "Kind"), text(&s, "Module name"), text(&s, "Defined functions")), ("yes", "core module", "demo", "1"));
        assert_eq!(text(&s, "Uses WASI"), "no");
        assert!(matches!(s[0].rows.iter().find(|(k, _)| k.starts_with("Producers")), Some((_, Value::List(l))) if l.iter().any(|x| x.contains("rustc 1.80.0"))));
        assert!(matches!(s[2].rows.first(), Some((_, Value::List(l))) if l.iter().any(|x| x == "add (function)")));
    }

    #[test]
    fn truncated_module_is_an_error_not_a_panic() {
        let d = include_bytes!("testdata/mod_test.wasm");
        for cut in [8, 12, 30, d.len() - 3] { let _ = parse(&d[..cut]); }
    }
}
