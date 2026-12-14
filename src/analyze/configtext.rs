//! Markdown, YAML, TOML and INI files. Markdown gets its structure and front matter; configuration files get key and section names only, never values.
use crate::model::*;
use std::collections::BTreeSet;

#[derive(PartialEq, Clone, Copy)]
enum F { Md, Yaml, Toml, Ini }

fn bom(d: &[u8]) -> &[u8] { d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d) }

fn head(d: &[u8]) -> Option<&str> {
    let h = &bom(d)[..bom(d).len().min(1 << 20)];
    match std::str::from_utf8(h) { Ok(s) => Some(s), Err(e) if e.error_len().is_none() => std::str::from_utf8(&h[..e.valid_up_to()]).ok(), _ => None }
}

fn front(t: &str) -> Option<(&str, &str)> {
    let r = t.strip_prefix("---\r\n").or_else(|| t.strip_prefix("---\n"))?;
    let e = r.find("\n---")?;
    let after = &r[e + 4..];
    (after.is_empty() || after.starts_with('\n') || after.starts_with("\r\n")).then(|| (&r[..e], after.trim_start_matches(['\r', '\n'])))
}

fn keyline(l: &str) -> bool { let k = l.split(':').next().unwrap_or(""); l.contains(':') && !k.is_empty() && k.chars().all(|c| c.is_alphanumeric() || "_-. \"".contains(c)) && !k.starts_with(' ') }

fn kind(d: &[u8]) -> Option<F> {
    let t = head(d)?;
    if t.contains('\0') || t.trim().is_empty() { return None }
    if let Some((fm, body)) = front(t) {
        if serde_yaml::from_str::<serde_yaml::Value>(fm).is_ok_and(|v| v.is_mapping()) && !body.trim().is_empty() && !body.lines().next().is_some_and(keyline) { return Some(F::Md) }
    }
    let first = t.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    if first.starts_with("# ") && (t.contains("\n## ") || t.contains("](") || t.contains("\n```") || t.contains("\n- ") || t.contains("\n* ")) && !t.starts_with("#!") { return Some(F::Md) }
    let lines: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';')).collect();
    if lines.len() < 3 { return None }
    if let Ok(tb) = toml::from_str::<toml::Table>(t) { if tb.len() >= 2 && lines.iter().any(|l| l.contains(" = ") || l.starts_with('[')) { return Some(F::Toml) } }
    let sect = lines.iter().filter(|l| l.starts_with('[') && l.ends_with(']')).count();
    let kv = lines.iter().filter(|l| !l.starts_with('[') && (l.contains('=') || l.contains(": "))).count();
    if sect >= 1 && kv >= 2 && (sect + kv) * 10 >= lines.len() * 8 && t.len() < 1 << 20 { return Some(F::Ini) }
    if t.len() < 1 << 20 && (t.starts_with("---") || t.starts_with("%YAML") || t.lines().any(|l| l.starts_with("  ") && l.trim_start().starts_with("- ") || l.trim_end().ends_with(':'))) && lines.iter().filter(|l| keyline(l) || l.starts_with("- ") || l.starts_with("  ")).count() * 10 >= lines.len() * 9 {
        if let Ok(serde_yaml::Value::Mapping(m)) = serde_yaml::from_str::<serde_yaml::Value>(t) { if m.len() >= 3 { return Some(F::Yaml) } }
    }
    None
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { match kind(d) { Some(F::Md) => "Markdown document", Some(F::Yaml) => "YAML file", Some(F::Toml) => "TOML file", _ => "INI configuration" } }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_string() }

fn yty(v: &serde_yaml::Value) -> &'static str { use serde_yaml::Value::*; match v { Null => "null", Bool(_) => "bool", Number(_) => "number", String(_) => "string", Sequence(_) => "list", Mapping(_) => "map", _ => "other" } }

fn markdown(t: &str, s: &mut Section) {
    let (fm, body) = match front(t) { Some((f, b)) => (Some(f), b), None => (None, t) };
    if let Some(Ok(serde_yaml::Value::Mapping(m))) = fm.map(serde_yaml::from_str::<serde_yaml::Value>) {
        let mut names = vec![];
        for (k, v) in &m {
            let k = k.as_str().unwrap_or("?").to_string();
            let shown = ["title", "date", "author", "tags", "categories", "description", "lang", "draft"].contains(&k.as_str());
            match (shown, v) {
                (true, serde_yaml::Value::String(x)) => { s.kv(&format!("Front matter {k}"), clip(x, 200)); }
                (true, serde_yaml::Value::Sequence(l)) => { s.kv(&format!("Front matter {k}"), l.iter().filter_map(|x| x.as_str()).map(|x| clip(x, 40)).take(20).collect::<Vec<_>>().join(", ")); }
                (true, serde_yaml::Value::Bool(b)) => { s.kv(&format!("Front matter {k}"), yn(*b)); }
                (true, serde_yaml::Value::Number(n)) => { s.kv(&format!("Front matter {k}"), n.to_string()); }
                _ => names.push(clip(&k, 40)),
            }
        }
        s.list("Other front matter keys", cap(names, 30));
    }
    let (mut heads, mut words, mut fence, mut langs, mut links, mut imgs, mut tasks, mut done, mut tables, mut title) = ([0u32; 6], 0u64, false, BTreeSet::new(), 0u64, 0u64, 0u64, 0u64, 0u64, None);
    let mut blocks = 0u64;
    for l in body.lines() {
        let tl = l.trim_start();
        if tl.starts_with("```") || tl.starts_with("~~~") { if !fence { blocks += 1; let lang = clip(tl.trim_start_matches(['`', '~']), 20); if !lang.is_empty() { langs.insert(lang); } } fence = !fence; continue }
        if fence { continue }
        words += l.split_whitespace().count() as u64;
        let n = tl.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&n) && tl[n..].starts_with(' ') { heads[n - 1] += 1; if n == 1 && title.is_none() { title = Some(clip(&tl[n..], 120)); } }
        if tl.starts_with("- [x]") || tl.starts_with("- [X]") || tl.starts_with("* [x]") { tasks += 1; done += 1 } else if tl.starts_with("- [ ]") || tl.starts_with("* [ ]") { tasks += 1 }
        if tl.starts_with('|') && tl.contains("---") { tables += 1 }
        let b = l.as_bytes();
        for i in 0..b.len().saturating_sub(1) { if b[i] == b']' && b[i + 1] == b'(' { let st = l[..i].rfind('[').unwrap_or(0); if st > 0 && b[st - 1] == b'!' { imgs += 1 } else { links += 1 } } }
    }
    if let Some(t) = title { s.kv("First heading", t); }
    s.kv("Headings", format!("{} (H1 {}, H2 {}, H3 {}, deeper {})", heads.iter().sum::<u32>(), heads[0], heads[1], heads[2], heads[3] + heads[4] + heads[5]));
    s.kv("Words", words).kv("Reading time", format!("{} min", (words as f64 / 200.0).ceil() as u64)).kv("Links", links).kv("Images", imgs).kv("Tables", tables).kv("Code blocks", blocks);
    if tasks > 0 { s.kv("Task items", format!("{done} of {tasks} done")); }
    s.list("Code languages", langs.into_iter().collect());
}

fn yaml(t: &str, s: &mut Section) {
    let docs = t.lines().filter(|l| l.trim_end() == "---").count().max(1);
    s.kv("Documents", docs);
    if let Ok(serde_yaml::Value::Mapping(m)) = serde_yaml::from_str::<serde_yaml::Value>(t) {
        s.kv("Top-level keys", m.len());
        s.list("Keys", cap(m.iter().map(|(k, v)| format!("{}: {}", clip(k.as_str().unwrap_or("?"), 60), yty(v))).collect(), 30));
    }
}

fn toml_doc(t: &str, s: &mut Section) {
    let Ok(tb) = toml::from_str::<toml::Table>(t) else { return };
    let ty = |v: &toml::Value| match v { toml::Value::Table(_) => "table", toml::Value::Array(a) if a.iter().all(|x| x.is_table()) && !a.is_empty() => "array of tables", toml::Value::Array(_) => "array", toml::Value::String(_) => "string", toml::Value::Boolean(_) => "bool", toml::Value::Datetime(_) => "datetime", _ => "number" };
    s.kv("Top-level keys", tb.len());
    s.list("Keys", cap(tb.iter().map(|(k, v)| format!("{}: {}", clip(k, 60), ty(v))).collect(), 30));
}

fn ini(t: &str, s: &mut Section) {
    let (mut secs, mut cur) = (Vec::<(String, Vec<String>)>::new(), None::<usize>);
    let mut global = vec![];
    for l in t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';')) {
        if l.starts_with('[') && l.ends_with(']') { secs.push((clip(&l[1..l.len() - 1], 60), vec![])); cur = Some(secs.len() - 1) }
        else if let Some((k, _)) = l.split_once('=').or_else(|| l.split_once(':')) { let k = clip(k, 60); match cur { Some(i) => secs[i].1.push(k), None => global.push(k) } }
    }
    s.kv("Sections", secs.len());
    if !global.is_empty() { s.list("Keys outside sections", cap(global, 20)); }
    for (n, k) in secs.into_iter().take(30) { s.list(&format!("[{n}] keys"), cap(k, 30)); }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let k = kind(d).ok_or("not a recognised text file")?;
    let t = head(d).ok_or("not UTF-8")?;
    let mut s = Section::new(label(d));
    match k { F::Md => markdown(t, &mut s), F::Yaml => yaml(t, &mut s), F::Toml => toml_doc(t, &mut s), F::Ini => ini(t, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const MD: &[u8] = include_bytes!("testdata/cfg_post.md");
    const Y: &[u8] = include_bytes!("testdata/cfg_app.yaml");
    const T: &[u8] = include_bytes!("testdata/cfg_site.toml");
    const I: &[u8] = include_bytes!("testdata/cfg_app.ini");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn markdown_structure() {
        assert_eq!(label(MD), "Markdown document");
        assert_eq!((kv(MD, "Front matter title").as_str(), kv(MD, "Front matter tags").as_str(), kv(MD, "Front matter draft").as_str(), kv(MD, "Other front matter keys").as_str()), ("Hello Notes", "rust, notes", "no", "slug"));
        assert_eq!((kv(MD, "First heading").as_str(), kv(MD, "Headings").as_str(), kv(MD, "Words").as_str(), kv(MD, "Links").as_str(), kv(MD, "Images").as_str()), ("Hello Notes", "3 (H1 1, H2 1, H3 1, deeper 0)", "48", "2", "1"));
        assert_eq!((kv(MD, "Code blocks").as_str(), kv(MD, "Code languages").as_str(), kv(MD, "Task items").as_str(), kv(MD, "Tables").as_str()), ("2", "bash", "1 of 3 done", "1"));
    }

    #[test]
    fn config_files_show_names_only() {
        assert_eq!((kv(Y, "Top-level keys").as_str(), kv(Y, "Keys").as_str()), ("5", "name: string | replicas: number | features: list | db: map | limits: map"));
        assert_eq!((label(T), kv(T, "Keys").as_str()), ("TOML file", "base: string | debug: bool | plugins: array of tables | server: table | title: string"));
        assert_eq!((label(I), kv(I, "Sections").as_str(), kv(I, "[database] keys").as_str()), ("INI configuration", "2", "host | password | port"));
        for f in [Y, T, I] { assert!(!format!("{:?}", parse(f).unwrap()).contains("s3cretvalue")); }
    }

    #[test]
    fn prose_scripts_and_damage() {
        for t in [&b"Just some notes\nabout nothing: really\nthat is it\n"[..], b"# comment only\nexport A=1\nexport B=2\n", b"Subject: hi\nFrom: a\nTo: b\n", b"key=value\n", b"---\nonly: one\n"] { assert!(!sniff(t), "{}", String::from_utf8_lossy(t)); }
        for f in [MD, Y, T, I] { assert!(sniff(f)); for c in 0..f.len() { if sniff(&f[..c]) { let _ = parse(&f[..c]); } } }
    }
}
