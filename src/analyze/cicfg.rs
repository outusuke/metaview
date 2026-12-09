//! GitHub Actions workflows and Docker Compose files (YAML). Secret values are never shown; risky patterns are listed by name.
use crate::model::*;
use serde_json::Value as J;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fmt { Workflow, Compose }

const SECRET_WORDS: [&str; 6] = ["password", "secret", "token", "api_key", "apikey", "private_key"];

fn load(d: &[u8]) -> Option<(Fmt, J)> {
    if d.len() > 4 << 20 || d.contains(&0) { return None }
    let t = std::str::from_utf8(d).ok()?;
    if !(t.contains("jobs:") || t.contains("services:")) { return None }
    let v: J = serde_yaml::from_str(t).ok()?;
    if v["jobs"].is_object() && (v.get("on").is_some() || v.get("true").is_some()) && v["jobs"].as_object()?.values().all(|j| j.get("steps").is_some() || j.get("uses").is_some()) { return Some((Fmt::Workflow, v)) }
    (v["services"].is_object() && v["services"].as_object()?.values().all(|s| s.is_object() && (s.get("image").is_some() || s.get("build").is_some()))).then_some((Fmt::Compose, v))
}

pub fn sniff(d: &[u8]) -> bool { load(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { if load(d).is_some_and(|(f, _)| f == Fmt::Workflow) { "GitHub Actions workflow" } else { "Docker Compose file" } }

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(100).collect() }

fn secret_name(k: &str) -> bool { let k = k.to_ascii_lowercase(); SECRET_WORDS.iter().any(|w| k.contains(w)) }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    match load(d).ok_or("not a workflow or compose file")? { (Fmt::Workflow, v) => Ok(workflow(&v)), (Fmt::Compose, v) => Ok(compose(&v)) }
}

fn finish(s: Section, mut notes: Vec<String>) -> Vec<Section> {
    let mut out = vec![s];
    if !notes.is_empty() { notes.push("Secret values are not shown here".into()); let mut f = Section::new("Findings"); f.list("Notes", notes); out.push(f); }
    out
}

fn workflow(v: &J) -> Vec<Section> {
    let mut s = Section::new("GitHub Actions workflow");
    if let Some(n) = v["name"].as_str() { s.kv("Name", clip(n)); }
    let on = v.get("on").or_else(|| v.get("true")).unwrap_or(&J::Null);
    let triggers: Vec<String> = match on { J::String(x) => vec![clip(x)], J::Array(a) => a.iter().filter_map(|x| x.as_str().map(clip)).collect(), J::Object(o) => o.keys().map(|k| clip(k)).collect(), _ => vec![] };
    s.list("Triggers", triggers.clone());
    let jobs = v["jobs"].as_object().cloned().unwrap_or_default();
    s.kv("Jobs", jobs.len());
    let (mut uses, mut secrets, mut notes) = (Vec::new(), Vec::<String>::new(), Vec::new());
    let mut runners = Vec::new();
    for (name, j) in jobs.iter().take(200) {
        let r = match &j["runs-on"] { J::String(x) => clip(x), J::Array(a) => a.iter().filter_map(J::as_str).collect::<Vec<_>>().join("+"), _ => String::new() };
        if !r.is_empty() { runners.push(format!("{}: {r}", clip(name))); }
        if r.contains("self-hosted") { notes.push(format!("Job {} runs on a self-hosted runner", clip(name))) }
        for step in j["steps"].as_array().into_iter().flatten().take(500) {
            if let Some(u) = step["uses"].as_str() {
                uses.push(clip(u));
                let (action, rf) = u.split_once('@').unwrap_or((u, ""));
                let pinned = rf.len() == 40 && rf.bytes().all(|b| b.is_ascii_hexdigit());
                if !u.starts_with("./") && !u.starts_with("docker://") && !pinned { notes.push(format!("{} is not pinned to a commit SHA ({})", clip(action), if rf.is_empty() { "no ref".into() } else { clip(rf) })) }
            }
            if let Some(cmd) = step["run"].as_str() { if cmd.contains("${{ github.event.") || cmd.contains("${{ github.head_ref") { notes.push(format!("Job {} puts untrusted event data directly into a shell command (script injection risk)", clip(name))) } }
        }
    }
    s.list("Runners", runners);
    uses.sort(); uses.dedup();
    s.list("Actions used", uses);
    let text = serde_json::to_string(v).unwrap_or_default();
    let mut rest = text.as_str();
    while let Some(i) = rest.find("secrets.") { let after = &rest[i + 8..]; let end = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len()); let n = after[..end].to_string(); if !n.is_empty() && !secrets.contains(&n) && secrets.len() < 50 { secrets.push(n) } rest = &after[end..]; }
    s.list("Secrets referenced", secrets);
    if triggers.iter().any(|t| t == "pull_request_target") { notes.push("Uses pull_request_target, which runs with repository secrets on code from forks".into()) }
    if v["permissions"].as_str() == Some("write-all") { notes.push("Grants write-all permissions to the workflow token".into()) }
    finish(s, notes)
}

fn compose(v: &J) -> Vec<Section> {
    let svc = v["services"].as_object().cloned().unwrap_or_default();
    let mut s = Section::new("Docker Compose");
    if let Some(n) = v["name"].as_str() { s.kv("Project", clip(n)); }
    s.kv("Services", svc.len());
    let (mut lines, mut notes) = (Vec::new(), Vec::new());
    for (name, c) in svc.iter().take(200) {
        let n = clip(name);
        let img = c["image"].as_str().map(clip).unwrap_or_else(|| format!("build {}", clip(c["build"].as_str().or(c["build"]["context"].as_str()).unwrap_or("?"))));
        lines.push(format!("{n}: {img}"));
        if let Some(i) = c["image"].as_str() { let tag = i.rsplit('/').next().unwrap_or(i); if !i.contains('@') && (!tag.contains(':') || tag.ends_with(":latest")) { notes.push(format!("Service {n} uses a floating image tag ({})", clip(i))) } }
        if c["privileged"] == true { notes.push(format!("Service {n} runs privileged")) }
        if c["network_mode"] == "host" { notes.push(format!("Service {n} uses the host network")) }
        for vol in c["volumes"].as_array().into_iter().flatten() { if let Some(x) = vol.as_str() { if x.starts_with("/var/run/docker.sock") || x.starts_with("/:") || x.starts_with("/etc") { notes.push(format!("Service {n} mounts host path {}", clip(x.split(':').next().unwrap_or(x)))) } } }
        for p in c["ports"].as_array().into_iter().flatten() { if let Some(x) = p.as_str().or(None) { if x.matches(':').count() == 1 { notes.push(format!("Service {n} publishes port {} on all interfaces", clip(x))) } } }
        let env: Vec<String> = match &c["environment"] { J::Object(o) => o.iter().filter(|(_, v)| v.as_str().is_some_and(|s| !s.is_empty() && !s.starts_with("${"))).map(|(k, _)| k.clone()).collect(), J::Array(a) => a.iter().filter_map(J::as_str).filter(|e| e.split_once('=').is_some_and(|(_, v)| !v.is_empty() && !v.starts_with("${"))).map(|e| e.split('=').next().unwrap_or("").to_string()).collect(), _ => vec![] };
        let bad: Vec<String> = env.into_iter().filter(|k| secret_name(k)).map(|k| clip(&k)).collect();
        if !bad.is_empty() { notes.push(format!("Service {n} hardcodes secret-looking variables: {}", bad.join(", "))) }
    }
    s.list("Service list", lines);
    s.list("Named volumes", v["volumes"].as_object().map(|o| o.keys().map(|k| clip(k)).collect()).unwrap_or_default());
    finish(s, notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WF: &[u8] = include_bytes!("testdata/ci_test.workflow.yml");
    const DC: &[u8] = include_bytes!("testdata/ci_test.compose.yml");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn workflow_pinning_injection_and_secrets() {
        assert!(sniff(WF) && label(WF) == "GitHub Actions workflow");
        let s = parse(WF).unwrap();
        let t = "GitHub Actions workflow";
        assert_eq!((kv(&s, t, "Name").as_str(), kv(&s, t, "Triggers").as_str(), kv(&s, t, "Jobs").as_str()), ("CI", "pull_request_target | push", "2"));
        assert_eq!(kv(&s, t, "Runners"), "build: ubuntu-latest | release: self-hosted+linux");
        assert_eq!(kv(&s, t, "Secrets referenced"), "REGISTRY_TOKEN | NPM_TOKEN");
        let f = kv(&s, "Findings", "Notes");
        for w in ["actions/checkout is not pinned to a commit SHA (v4)", "some-org/deploy-action is not pinned to a commit SHA (main)", "script injection", "pull_request_target", "write-all", "self-hosted runner"] { assert!(f.contains(w), "{w}: {f}"); }
        assert!(!f.contains("setup-node") && !f.contains("docker://") && !f.contains("local"));
    }

    #[test]
    fn compose_risks_without_secret_values() {
        assert!(sniff(DC) && label(DC) == "Docker Compose file");
        let s = parse(DC).unwrap();
        let t = "Docker Compose";
        assert_eq!((kv(&s, t, "Project").as_str(), kv(&s, t, "Services").as_str(), kv(&s, t, "Service list").as_str(), kv(&s, t, "Named volumes").as_str()), ("shop", "3", "api: build ./api | db: postgres:16 | web: nginx:latest", "data"));
        let f = kv(&s, "Findings", "Notes");
        for w in ["web uses a floating image tag", "web runs privileged", "db uses the host network", "mounts host path /var/run/docker.sock", "web publishes port 80:80 on all interfaces", "web hardcodes secret-looking variables: DB_PASSWORD", "db hardcodes secret-looking variables: POSTGRES_PASSWORD"] { assert!(f.contains(w), "{w}: {f}"); }
        assert!(!f.contains("127.0.0.1") && !format!("{s:?}").contains("hunter2compose") && !format!("{s:?}").contains("s3cretpg"));
    }

    #[test]
    fn lookalikes_and_damage() {
        assert!(!sniff(b"jobs: 5\n") && !sniff(b"services:\n  a: 1\n") && !sniff(b"name: x\n"));
        for f in [WF, DC] { for cut in (0..f.len()).step_by(11) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
    }
}
