//! Jupyter notebooks (.ipynb): kernel, cell counts, stored outputs (a common way for data to leak) and imported modules.
use crate::model::*;
use serde_json::Value as J;
use std::collections::BTreeSet;

const MAX_PARSE: usize = 128 << 20;

pub fn sniff(d: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&d[..d.len().min(64)]);
    let tail = String::from_utf8_lossy(&d[d.len().saturating_sub(2048)..]);
    head.trim_start().starts_with('{') && tail.contains("\"nbformat\"") && tail.trim_end().ends_with('}') && String::from_utf8_lossy(&d[..d.len().min(4096)]).contains("\"cells\"")
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn source(c: &J) -> String {
    match &c["source"] { J::String(s) => s.clone(), J::Array(a) => a.iter().filter_map(J::as_str).collect(), _ => String::new() }
}

fn modules(code: &str, into: &mut BTreeSet<String>) {
    for l in code.lines() {
        let l = l.trim_start();
        let name = l.strip_prefix("import ").map(|r| r.split(',').map(|x| x.trim().split(" as ").next().unwrap_or("")).collect::<Vec<_>>())
            .or_else(|| l.strip_prefix("from ").and_then(|r| r.split_once(" import ")).map(|(m, _)| vec![m.trim()]));
        for n in name.into_iter().flatten() {
            let top = n.split('.').next().unwrap_or("");
            if !top.is_empty() && top.chars().all(|c| c.is_alphanumeric() || c == '_') && into.len() < 100 { into.insert(top.to_string()); }
        }
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.len() > MAX_PARSE { return Err("notebook is too large to read".into()) }
    let j: J = serde_json::from_slice(d).map_err(|e| format!("not valid notebook JSON: {e}"))?;
    let cells = j["cells"].as_array().ok_or("no cells array (nbformat 3 notebooks are not supported)")?;
    let mut s = Section::new("Notebook");
    s.kv("Format", format!("nbformat {}.{}", j["nbformat"], j["nbformat_minor"]));
    let m = &j["metadata"];
    if let Some(n) = m["kernelspec"]["display_name"].as_str().or_else(|| m["kernelspec"]["name"].as_str()) { s.kv("Kernel", clip(n, 100)); }
    if let Some(n) = m["language_info"]["name"].as_str().or_else(|| m["kernelspec"]["language"].as_str()) {
        s.kv("Language", format!("{}{}", clip(n, 40), m["language_info"]["version"].as_str().map(|v| format!(" {}", clip(v, 20))).unwrap_or_default()));
    }
    if let Some(a) = m["authors"].as_array() { s.list("Authors", a.iter().filter_map(|x| x["name"].as_str()).map(|x| clip(x, 100)).take(20).collect()); }
    if let Some(t) = m["title"].as_str() { s.kv("Title", clip(t, 200)); }
    if let Some(t) = cells.iter().filter(|c| c["cell_type"] == "markdown").map(source).find_map(|t| t.lines().find(|l| l.starts_with('#')).map(|l| clip(l.trim_start_matches('#').trim(), 200))) { s.kv("First heading", t); }
    s.kv("File size", human_size(d.len() as u64));

    let (mut code, mut md, mut raw, mut ran, mut with_out, mut images, mut errors, mut magics) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut mods = BTreeSet::new();
    for c in cells.iter().take(100_000) {
        match c["cell_type"].as_str() {
            Some("code") => {
                code += 1;
                if !c["execution_count"].is_null() { ran += 1 }
                let src = source(c);
                magics += src.lines().filter(|l| { let l = l.trim_start(); l.starts_with('!') || l.starts_with("%pip") || l.starts_with("%conda") }).count() as u64;
                modules(&src, &mut mods);
                if let Some(o) = c["outputs"].as_array().filter(|o| !o.is_empty()) {
                    with_out += 1;
                    for out in o {
                        if out["output_type"] == "error" { errors += 1 }
                        if out["data"].as_object().is_some_and(|d| d.keys().any(|k| k.starts_with("image/"))) { images += 1 }
                    }
                }
            }
            Some("markdown") => md += 1,
            Some("raw") => raw += 1,
            _ => {}
        }
    }
    let mut c = Section::new("Cells");
    c.kv("Code", code).kv("Markdown", md).kv("Raw", raw);
    c.kv("Code cells that were run", ran);
    c.kv("Code cells with saved output", with_out);
    c.kv("Saved images", images);
    c.kv("Saved error tracebacks", errors);
    c.kv("Shell and pip magics", magics);
    let mut out = vec![s, c];
    let mut r = Section::new("Content");
    r.list("Imported modules", mods.into_iter().collect());
    if m["widgets"].is_object() { r.kv("Widget state stored", "yes"); }
    if m["colab"].is_object() { r.kv("Created in", "Google Colab"); }
    if !r.is_empty() { out.push(r) }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NB: &[u8] = include_bytes!("testdata/notebook_test.ipynb");

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn kernel_cells_outputs_and_imports() {
        assert!(sniff(NB));
        let s = parse(NB).unwrap();
        assert_eq!((text(&s, "Notebook", "Format"), text(&s, "Notebook", "Kernel"), text(&s, "Notebook", "Language")), ("nbformat 4.5", "Python 3 (ipykernel)", "python 3.12.1"));
        assert_eq!(text(&s, "Notebook", "First heading"), "Analysis of things");
        let c = |k| text(&s, "Cells", k);
        assert_eq!((c("Code"), c("Markdown"), c("Raw"), c("Code cells that were run"), c("Code cells with saved output")), ("3", "1", "1", "2", "2"));
        assert_eq!((c("Saved images"), c("Saved error tracebacks"), c("Shell and pip magics")), ("1", "1", "1"));
        assert!(matches!(s[2].rows.iter().find(|(k, _)| k.starts_with("Imported modules")), Some((_, Value::List(l))) if l == &["matplotlib", "numpy", "os", "pandas"]));
    }

    #[test]
    fn plain_json_is_not_a_notebook() {
        assert!(!sniff(b"{\"cells\": [], \"other\": 1}"));
        assert!(parse(b"{\"nbformat\": 3, \"worksheets\": []}").is_err());
    }

    #[test]
    fn damaged_input_never_panics() {
        for cut in (0..NB.len()).step_by(11) { let _ = parse(&NB[..cut]); }
        let mut bad = NB.to_vec();
        for i in (5..bad.len()).step_by(13) { bad[i] = b'}'; }
        let _ = parse(&bad);
    }
}
