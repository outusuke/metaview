//! Project manifests: package.json, Cargo.toml, pyproject.toml and go.mod, with attention to supply-chain details (install scripts, git/URL/path dependencies).
use crate::model::*;
use serde_json::Value as J;
use toml::Table;

const MAX_SIZE: usize = 4 << 20;

#[derive(PartialEq, Clone, Copy, Debug)]
enum Fmt { Npm, Cargo, Python, Go }

fn parse_toml(t: &str) -> Option<Table> { t.parse::<Table>().ok() }

fn kind(d: &[u8]) -> Option<Fmt> {
    if d.len() > MAX_SIZE || d.is_empty() { return None }
    let t = std::str::from_utf8(d).ok()?;
    let head = t.trim_start();
    if head.starts_with('{') {
        let j: J = serde_json::from_str(t).ok()?;
        let o = j.as_object()?;
        let has = |k: &str| o.contains_key(k);
        let named = o.get("name").is_some_and(J::is_string);
        return (named && !has("require") && !has("cells") && ["version", "dependencies", "devDependencies", "scripts", "main", "bin", "exports"].iter().any(|k| has(k))).then_some(Fmt::Npm);
    }
    if head.starts_with("module ") || t.lines().find(|l| !l.trim().is_empty() && !l.trim_start().starts_with("//")).is_some_and(|l| l.starts_with("module ")) {
        return (t.lines().any(|l| l.starts_with("go ")) || t.contains("require")).then_some(Fmt::Go);
    }
    let marks = ["[package]", "[workspace]", "[project]", "[build-system]", "[tool.poetry]"];
    if !marks.iter().any(|m| t.contains(m)) { return None }
    let tab = parse_toml(t)?;
    if tab.contains_key("project") || tab.contains_key("build-system") || tab.get("tool").and_then(|x| x.get("poetry")).is_some() { return Some(Fmt::Python) }
    (tab.get("package").is_some_and(|p| p.get("name").is_some()) || tab.contains_key("workspace")).then_some(Fmt::Cargo)
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match kind(d) { Some(Fmt::Npm) => "npm package manifest (package.json)", Some(Fmt::Cargo) => "Cargo manifest (Cargo.toml)", Some(Fmt::Python) => "Python project (pyproject.toml)", _ => "Go module (go.mod)" }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let t = std::str::from_utf8(d).map_err(|_| "not valid UTF-8")?;
    match kind(d).ok_or("not a recognised manifest")? {
        Fmt::Npm => npm(&serde_json::from_str(t).map_err(|e| e.to_string())?),
        Fmt::Cargo => cargo(&parse_toml(t).ok_or("invalid TOML")?),
        Fmt::Python => python(&parse_toml(t).ok_or("invalid TOML")?),
        Fmt::Go => Ok(go(t)),
    }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

fn person(v: &J) -> Option<String> {
    match v { J::String(s) if !s.is_empty() => Some(clip(s, 150)), J::Object(o) => o.get("name").and_then(J::as_str).map(|s| clip(s, 150)), _ => None }
}

fn odd_npm_spec(v: &str) -> Option<&'static str> {
    let v = v.trim();
    if v.starts_with("git") || v.starts_with("github:") || v.starts_with("gitlab:") || v.starts_with("bitbucket:") { Some("git repository") }
    else if v.starts_with("http://") || v.starts_with("https://") { Some("URL tarball") }
    else if v.starts_with("file:") || v.starts_with("link:") || v.starts_with("../") || v.starts_with("./") { Some("local path") }
    else if matches!(v, "*" | "" | "latest" | "x") { Some("any version") }
    else if v.split('/').count() == 2 && !v.starts_with('@') && !v.contains(' ') && !v.starts_with('^') && !v.starts_with('~') && v.chars().next().is_some_and(char::is_alphabetic) { Some("GitHub shorthand") }
    else { None }
}

fn npm(j: &J) -> Result<Vec<Section>, String> {
    let s_of = |k: &str| j[k].as_str().map(|s| clip(s, 200));
    let mut s = Section::new("npm package");
    for (label, key) in [("Name", "name"), ("Version", "version"), ("Description", "description"), ("License", "license"), ("Main", "main"), ("Module type", "type")] { if let Some(v) = s_of(key) { s.kv(label, v); } }
    if j["private"].as_bool() == Some(true) { s.kv("Private", "yes (not publishable)"); }
    if let Some(a) = person(&j["author"]) { s.kv("Author", a); }
    if let Some(r) = j["repository"].as_str().or_else(|| j["repository"]["url"].as_str()) { s.kv("Repository", clip(r, 200)); }
    if let Some(e) = j["engines"].as_object() { s.list("Engines", e.iter().map(|(k, v)| format!("{k} {}", clip(v.as_str().unwrap_or(""), 60))).collect()); }
    let bins: Vec<String> = match &j["bin"] { J::Object(o) => o.keys().map(|k| clip(k, 80)).collect(), J::String(_) => vec![s_of("name").unwrap_or_default()], _ => Vec::new() };
    s.list("Executables", bins);
    if let Some(w) = j["workspaces"].as_array().or_else(|| j["workspaces"]["packages"].as_array()) { s.list("Workspaces", w.iter().filter_map(J::as_str).map(|x| clip(x, 100)).collect()); }

    let mut notes = Vec::new();
    let mut deps = Section::new("Dependencies");
    let mut total = 0;
    for (label, key) in [("Runtime", "dependencies"), ("Development", "devDependencies"), ("Peer", "peerDependencies"), ("Optional", "optionalDependencies")] {
        let Some(o) = j[key].as_object() else { continue };
        total += o.len();
        deps.kv(label, o.len());
        for (name, v) in o.iter().take(2000) {
            if let Some(why) = v.as_str().and_then(odd_npm_spec) { if key != "peerDependencies" { notes.push(format!("{} \"{}\" ({key}) uses {why}: {}", clip(name, 80), clip(v.as_str().unwrap_or(""), 100), if why == "any version" { "installs whatever is newest" } else { "not resolved from the registry by version" })) } }
        }
    }
    let mut out = vec![s];
    if total > 0 { out.push(deps); }

    if let Some(sc) = j["scripts"].as_object() {
        let mut p = Section::new("Scripts");
        p.list("Defined", sc.keys().map(|k| clip(k, 80)).collect());
        for hook in ["preinstall", "install", "postinstall", "prepare", "prepublish"] {
            if let Some(c) = sc.get(hook).and_then(J::as_str) { notes.insert(0, format!("Runs automatically on install: {hook} = \"{}\"", clip(c, 150))) }
        }
        out.push(p);
    }
    if !notes.is_empty() { let mut n = Section::new("Notes"); n.list("Observations", notes); out.push(n); }
    Ok(out)
}

fn cargo_deps(t: Option<&toml::Value>, label: &str, notes: &mut Vec<String>) -> usize {
    let Some(t) = t.and_then(|v| v.as_table()) else { return 0 };
    for (name, v) in t.iter().take(2000) {
        let name = clip(name, 80);
        match v {
            toml::Value::String(s) if s.trim() == "*" => notes.push(format!("{name} ({label}) accepts any version (\"*\")")),
            toml::Value::Table(d) => {
                if let Some(g) = d.get("git").and_then(|g| g.as_str()) { notes.push(format!("{name} ({label}) comes from git: {}", clip(g, 150))) }
                else if let Some(p) = d.get("path").and_then(|p| p.as_str()) { notes.push(format!("{name} ({label}) is a local path: {}", clip(p, 100))) }
                else if d.get("version").and_then(|x| x.as_str()).is_some_and(|x| x.trim() == "*") { notes.push(format!("{name} ({label}) accepts any version (\"*\")")) }
            }
            _ => {}
        }
    }
    t.len()
}

fn cargo(t: &Table) -> Result<Vec<Section>, String> {
    let mut out = Vec::new();
    let str_of = |tb: &Table, k: &str| -> Option<String> { match tb.get(k)? { toml::Value::String(s) => Some(clip(s, 200)), toml::Value::Table(x) if x.get("workspace").is_some() => Some("inherited from the workspace".into()), _ => None } };
    if let Some(p) = t.get("package").and_then(|p| p.as_table()) {
        let mut s = Section::new("Cargo package");
        for (label, key) in [("Name", "name"), ("Version", "version"), ("Edition", "edition"), ("Minimum Rust version", "rust-version"), ("License", "license"), ("Description", "description"), ("Repository", "repository"), ("Native library", "links")] { if let Some(v) = str_of(p, key) { s.kv(label, v); } }
        match p.get("build") { Some(toml::Value::String(b)) => { s.kv("Build script", clip(b, 100)); } Some(toml::Value::Boolean(false)) => {} _ => {} }
        if p.get("publish").and_then(|v| v.as_bool()) == Some(false) { s.kv("Publishing", "disabled"); }
        out.push(s);
    }
    if let Some(w) = t.get("workspace").and_then(|w| w.as_table()) {
        let mut s = Section::new("Cargo workspace");
        let names = |k: &str| w.get(k).and_then(|m| m.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).map(|x| clip(x, 100)).collect::<Vec<_>>()).unwrap_or_default();
        s.list("Members", names("members")).list("Excluded", names("exclude"));
        if let Some(r) = str_of(w, "resolver") { s.kv("Resolver", r); }
        out.push(s);
    }

    let mut notes = Vec::new();
    let mut deps = Section::new("Dependencies");
    for (label, key) in [("Normal", "dependencies"), ("Development", "dev-dependencies"), ("Build", "build-dependencies")] {
        let n = cargo_deps(t.get(key), label, &mut notes);
        if n > 0 { deps.kv(label, n); }
    }
    if let Some(tg) = t.get("target").and_then(|x| x.as_table()) {
        let mut n = 0;
        for (cfg, v) in tg.iter().take(100) { for k in ["dependencies", "dev-dependencies", "build-dependencies"] { n += cargo_deps(v.get(k), &format!("target {}", clip(cfg, 60)), &mut notes); } }
        if n > 0 { deps.kv("Platform-specific", n); }
    }
    if let Some(w) = t.get("workspace").and_then(|w| w.get("dependencies")) { let n = cargo_deps(Some(w), "workspace", &mut notes); if n > 0 { deps.kv("Workspace-wide", n); } }
    if !deps.is_empty() { out.push(deps); }

    if let Some(f) = t.get("features").and_then(|f| f.as_table()) {
        let mut s = Section::new("Features");
        s.list("Defined", f.keys().filter(|k| *k != "default").map(|k| clip(k, 80)).collect());
        if let Some(d) = f.get("default").and_then(|d| d.as_array()) { s.list("Enabled by default", d.iter().filter_map(|x| x.as_str()).map(|x| clip(x, 80)).collect()); }
        out.push(s);
    }
    let mut targets = Vec::new();
    if t.get("lib").is_some() { targets.push("library".to_string()) }
    for b in t.get("bin").and_then(|b| b.as_array()).into_iter().flatten().take(100) { targets.push(format!("binary {}", clip(b.get("name").and_then(|n| n.as_str()).unwrap_or("?"), 80))); }
    if !targets.is_empty() { let mut s = Section::new("Targets"); s.list("Declared", targets); out.push(s); }
    if !notes.is_empty() { let mut n = Section::new("Notes"); n.list("Observations", notes); out.push(n); }
    if out.is_empty() { return Err("no package or workspace table".into()) }
    Ok(out)
}

fn pep508_name(s: &str) -> String { clip(s.split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_' || c == '.')).next().unwrap_or(""), 80) }

fn python(t: &Table) -> Result<Vec<Section>, String> {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let poetry = t.get("tool").and_then(|x| x.get("poetry")).and_then(|p| p.as_table());
    if let Some(p) = t.get("project").and_then(|p| p.as_table()) {
        let mut s = Section::new("Python project");
        let sv = |k: &str| p.get(k).and_then(|v| v.as_str()).map(|x| clip(x, 200));
        for (label, key) in [("Name", "name"), ("Version", "version"), ("Description", "description"), ("Python", "requires-python")] { if let Some(v) = sv(key) { s.kv(label, v); } }
        if let Some(d) = p.get("dynamic").and_then(|d| d.as_array()) { s.kv("Dynamic fields", d.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")); }
        let lic = p.get("license").and_then(|l| l.as_str().map(str::to_string).or_else(|| l.get("text").and_then(|x| x.as_str()).map(str::to_string)).or_else(|| l.get("file").and_then(|x| x.as_str()).map(|f| format!("see {f}"))));
        if let Some(l) = lic { s.kv("License", clip(&l, 100)); }
        let authors: Vec<String> = p.get("authors").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.get("name").and_then(|n| n.as_str())).map(|x| clip(x, 100)).collect()).unwrap_or_default();
        s.list("Authors", authors);
        let deps: Vec<&str> = p.get("dependencies").and_then(|d| d.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        s.kv("Dependencies", deps.len());
        for d in &deps { if d.contains(" @ ") { notes.push(format!("{} is installed from a direct URL: {}", pep508_name(d), clip(d.split(" @ ").nth(1).unwrap_or(""), 120))) } }
        s.list("Required packages", deps.iter().take(200).map(|d| clip(d, 120)).collect());
        if let Some(o) = p.get("optional-dependencies").and_then(|o| o.as_table()) { s.list("Optional groups", o.iter().map(|(k, v)| format!("{}: {} package(s)", clip(k, 60), v.as_array().map_or(0, Vec::len))).collect()); }
        if let Some(sc) = p.get("scripts").and_then(|o| o.as_table()) { s.list("Command-line scripts", sc.iter().map(|(k, v)| format!("{} = {}", clip(k, 60), clip(v.as_str().unwrap_or(""), 100))).collect()); }
        out.push(s);
    } else if let Some(p) = poetry {
        let mut s = Section::new("Python project (Poetry)");
        for key in ["name", "version", "description", "license"] { if let Some(v) = p.get(key).and_then(|v| v.as_str()) { s.kv(match key { "name" => "Name", "version" => "Version", "description" => "Description", _ => "License" }, clip(v, 200)); } }
        if let Some(d) = p.get("dependencies").and_then(|d| d.as_table()) { s.kv("Dependencies", d.keys().filter(|k| *k != "python").count()); }
        out.push(s);
    }
    if let Some(b) = t.get("build-system").and_then(|b| b.as_table()) {
        let mut s = Section::new("Build system");
        if let Some(be) = b.get("build-backend").and_then(|x| x.as_str()) { s.kv("Backend", clip(be, 100)); }
        s.list("Requires", b.get("requires").and_then(|r| r.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).map(|x| clip(x, 100)).collect()).unwrap_or_default());
        out.push(s);
    }
    if let Some(tool) = t.get("tool").and_then(|x| x.as_table()) { let mut s = Section::new("Tools configured"); s.list("Sections", tool.keys().map(|k| clip(k, 60)).collect()); out.push(s); }
    if !notes.is_empty() { let mut n = Section::new("Notes"); n.list("Observations", notes); out.push(n); }
    if out.is_empty() { return Err("no project metadata".into()) }
    Ok(out)
}

fn go(t: &str) -> Vec<Section> {
    let mut s = Section::new("Go module");
    let (mut reqs, mut indirect, mut replaces, mut excludes, mut block) = (Vec::new(), 0, Vec::new(), 0, String::new());
    let mut notes = Vec::new();
    for raw in t.lines().take(100_000) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") { continue }
        if line == ")" { block.clear(); continue }
        if let Some(b) = line.strip_suffix('(') { block = b.trim().to_string(); continue }
        let (kw, rest) = if block.is_empty() { line.split_once(char::is_whitespace).unwrap_or((line, "")) } else { (block.as_str(), line) };
        let rest = rest.trim();
        match kw {
            "module" => { s.kv("Module", clip(rest.trim_matches('"'), 200)); }
            "go" => { s.kv("Go version", clip(rest, 30)); }
            "toolchain" => { s.kv("Toolchain", clip(rest, 40)); }
            "require" => { if rest.contains("// indirect") { indirect += 1 } reqs.push(clip(rest.split("//").next().unwrap_or("").trim(), 150)) }
            "replace" => {
                if let Some((from, to)) = rest.split_once("=>") {
                    let to = to.trim();
                    if to.starts_with('.') || to.starts_with('/') { notes.push(format!("{} is replaced by the local path {} and will not build elsewhere without it", clip(from.trim(), 100), clip(to, 100))) }
                    replaces.push(format!("{} => {}", clip(from.trim(), 100), clip(to, 100)));
                }
            }
            "exclude" => excludes += 1,
            _ => {}
        }
    }
    s.kv("Requirements", reqs.len()).kv("Indirect", indirect).kv("Excluded versions", excludes);
    s.list("Required modules", reqs.into_iter().take(500).collect()).list("Replacements", replaces);
    let mut out = vec![s];
    if !notes.is_empty() { let mut n = Section::new("Notes"); n.list("Observations", notes); out.push(n); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPM: &[u8] = include_bytes!("testdata/proj_package.json");
    const CRATE: &[u8] = include_bytes!("testdata/proj_crate.toml");
    const UV: &[u8] = include_bytes!("testdata/proj_uv.toml");
    const POETRY: &[u8] = include_bytes!("testdata/proj_poetry.toml");
    const GO: &[u8] = include_bytes!("testdata/proj_go.mod");
    const SELF: &[u8] = include_bytes!("testdata/proj_self.toml");

    fn find<'a>(s: &'a [Section], title: &str, key: &str) -> &'a Value {
        s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v).unwrap_or_else(|| panic!("{title}/{key}"))
    }
    fn text<'a>(s: &'a [Section], t: &str, k: &str) -> &'a str { match find(s, t, k) { Value::Text(x) => x, v => panic!("{v:?}") } }
    fn list<'a>(s: &'a [Section], t: &str, k: &str) -> &'a [String] { match find(s, t, k) { Value::List(x) => x, v => panic!("{v:?}") } }

    #[test]
    fn detects_each_manifest_type() {
        assert_eq!(kind(NPM), Some(Fmt::Npm));
        assert_eq!((kind(CRATE), kind(SELF)), (Some(Fmt::Cargo), Some(Fmt::Cargo)));
        assert_eq!((kind(UV), kind(POETRY)), (Some(Fmt::Python), Some(Fmt::Python)));
        assert_eq!(kind(GO), Some(Fmt::Go));
        assert!(kind(b"{\"name\": \"x\"}").is_none() && kind(b"[section]\nkey = 1\n").is_none() && kind(b"plain text").is_none());
        assert!(kind(b"{\"name\":\"a/b\",\"require\":{},\"version\":\"1\"}").is_none());
    }

    #[test]
    fn npm_install_hook_and_unusual_dependencies() {
        let s = parse(NPM).unwrap();
        assert_eq!((text(&s, "npm package", "Name"), text(&s, "npm package", "Version"), text(&s, "npm package", "Module type")), ("webapp-example", "2.1.0", "module"));
        assert_eq!((text(&s, "Dependencies", "Runtime"), text(&s, "Dependencies", "Development"), text(&s, "Dependencies", "Peer")), ("4", "1", "1"));
        let n = list(&s, "Notes", "Observations");
        assert_eq!(n[0], "Runs automatically on install: postinstall = \"node setup.js\"");
        assert!(n.iter().any(|x| x.starts_with("leftpad \"github:someone/leftpad#main\"") && x.contains("git repository")));
        assert!(n.iter().any(|x| x.starts_with("tool ") && x.contains("URL tarball")));
        assert!(n.iter().any(|x| x.starts_with("star ") && x.contains("any version")));
        assert!(!n.iter().any(|x| x.starts_with("express") || x.starts_with("react")));
    }

    #[test]
    fn cargo_manifest_with_git_path_and_wildcard_dependencies() {
        let s = parse(CRATE).unwrap();
        assert_eq!((text(&s, "Cargo package", "Name"), text(&s, "Cargo package", "Edition"), text(&s, "Cargo package", "Minimum Rust version"), text(&s, "Cargo package", "Build script")), ("crate_demo", "2021", "1.75", "build.rs"));
        assert_eq!((text(&s, "Dependencies", "Normal"), text(&s, "Dependencies", "Development"), text(&s, "Dependencies", "Build"), text(&s, "Dependencies", "Platform-specific")), ("5", "1", "1", "1"));
        let n = list(&s, "Notes", "Observations");
        assert!(n.contains(&"fork (Normal) comes from git: https://example.org/fork.git".to_string()) && n.contains(&"local (Normal) is a local path: ../local".to_string()) && n.contains(&"wild (Normal) accepts any version (\"*\")".to_string()), "{n:?}");
        assert_eq!(list(&s, "Features", "Defined"), ["extra", "fast"]);
        assert_eq!(list(&s, "Features", "Enabled by default"), ["fast"]);
    }

    #[test]
    fn this_projects_own_manifest() {
        let s = parse(SELF).unwrap();
        assert_eq!(text(&s, "Cargo package", "Name"), "metaview");
        assert!(s.iter().all(|x| x.title != "Notes"));
    }

    #[test]
    fn python_projects_pep621_and_poetry_style() {
        let u = parse(UV).unwrap();
        assert_eq!((text(&u, "Python project", "Name"), text(&u, "Python project", "Python"), text(&u, "Python project", "Dependencies")), ("demo-lib", ">=3.13", "2"));
        assert_eq!(text(&u, "Build system", "Backend"), "uv_build");
        let p = parse(POETRY).unwrap();
        assert_eq!((text(&p, "Python project", "Name"), text(&p, "Build system", "Backend")), ("poetdemo", "poetry.core.masonry.api"));
    }

    #[test]
    fn go_module_with_local_replacement() {
        let s = parse(GO).unwrap();
        assert_eq!((text(&s, "Go module", "Module"), text(&s, "Go module", "Go version"), text(&s, "Go module", "Requirements")), ("example.com/m", "1.22", "2"));
        assert_eq!(list(&s, "Go module", "Replacements"), ["github.com/pkg/errors => ../errors"]);
        assert!(list(&s, "Notes", "Observations")[0].contains("local path ../errors"));
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [NPM, CRATE, UV, GO] {
            for cut in (0..f.len()).step_by(17) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); }
        }
        let _ = parse(b"module \n\nreplace (\n a => \n");
    }
}
