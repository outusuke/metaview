//! Kubernetes kubeconfig files and resource manifests (YAML). Credentials and secret data are reported by name only.
use crate::model::*;
use serde_json::Value as J;
use std::collections::BTreeMap;

const MAX_DOCS: usize = 2000;

fn docs(d: &[u8]) -> Option<Vec<J>> {
    if d.len() > 16 << 20 || d.contains(&0) { return None }
    let t = std::str::from_utf8(d).ok()?;
    if !t.contains("apiVersion") || !t.contains("kind") { return None }
    let mut out = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(t) {
        let v: J = serde::Deserialize::deserialize(doc).ok()?;
        if v.is_null() { continue }
        if !(v["apiVersion"].is_string() && v["kind"].is_string()) { return None }
        out.push(v);
        if out.len() >= MAX_DOCS { break }
    }
    (!out.is_empty()).then_some(out)
}

pub fn sniff(d: &[u8]) -> bool { docs(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { if docs(d).is_some_and(|v| v.len() == 1 && v[0]["kind"] == "Config") { "Kubernetes kubeconfig" } else { "Kubernetes manifest" } }

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(100).collect() }

fn st<'a>(v: &'a J, k: &str) -> &'a str { v[k].as_str().unwrap_or("") }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let ds = docs(d).ok_or("not a Kubernetes YAML file")?;
    if ds.len() == 1 && ds[0]["kind"] == "Config" { Ok(kubeconfig(&ds[0])) } else { Ok(manifest(&ds)) }
}

fn named<'a>(v: &'a J, k: &str) -> Vec<&'a J> { v[k].as_array().map(|a| a.iter().take(500).collect()).unwrap_or_default() }

fn kubeconfig(c: &J) -> Vec<Section> {
    let mut s = Section::new("kubeconfig");
    s.kv("Current context", clip(st(c, "current-context")));
    let clusters = named(c, "clusters");
    s.list("Clusters", clusters.iter().map(|x| format!("{}: {}", clip(st(x, "name")), clip(st(&x["cluster"], "server")))).collect());
    s.list("Contexts", named(c, "contexts").iter().map(|x| format!("{}: cluster {}, user {}{}", clip(st(x, "name")), clip(st(&x["context"], "cluster")), clip(st(&x["context"], "user")), x["context"]["namespace"].as_str().map(|n| format!(", namespace {}", clip(n))).unwrap_or_default())).collect());
    let mut notes = Vec::new();
    let users = named(c, "users");
    let mut how = Vec::new();
    for u in &users {
        let (n, u) = (clip(st(u, "name")), &u["user"]);
        let m = if u.get("client-key-data").is_some() || u.get("client-key").is_some() { "client certificate" } else if u.get("token").is_some() || u.get("tokenFile").is_some() { "bearer token" } else if u.get("exec").is_some() { "exec plugin" } else if u.get("auth-provider").is_some() { "auth provider" } else if u.get("username").is_some() { "basic auth" } else { "none" };
        how.push(format!("{n}: {m}"));
        if u.get("client-key-data").is_some() { notes.push(format!("User {n} has an embedded client private key")) }
        if u.get("token").is_some() { notes.push(format!("User {n} has a static bearer token stored in the file")) }
        if u.get("password").is_some() { notes.push(format!("User {n} has a password stored in the file")) }
        if let Some(cmd) = u["exec"]["command"].as_str() { notes.push(format!("User {n} runs external command {:?} to obtain credentials", clip(cmd))) }
    }
    s.list("Users", how);
    for x in &clusters { if x["cluster"]["insecure-skip-tls-verify"] == true { notes.push(format!("Cluster {} skips TLS verification", clip(st(x, "name")))) } }
    let mut out = vec![s];
    if !notes.is_empty() { notes.push("Values are not shown here; the file grants cluster access to whoever holds it".into()); let mut f = Section::new("Sensitive data"); f.list("Findings", notes); out.push(f); }
    out
}

fn pod_spec(v: &J) -> Option<&J> {
    match st(v, "kind") { "Pod" => Some(&v["spec"]), "CronJob" => Some(&v["spec"]["jobTemplate"]["spec"]["template"]["spec"]), "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "ReplicaSet" => Some(&v["spec"]["template"]["spec"]), _ => None }
}

fn manifest(ds: &[J]) -> Vec<Section> {
    let mut s = Section::new("Kubernetes manifest");
    s.kv("Documents", ds.len());
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for v in ds { *kinds.entry(clip(st(v, "kind"))).or_default() += 1; }
    s.list("Kinds", kinds.into_iter().map(|(k, n)| format!("{k}: {n}")).collect());
    let mut ns: Vec<String> = ds.iter().filter_map(|v| v["metadata"]["namespace"].as_str().map(clip)).collect();
    ns.sort(); ns.dedup();
    s.list("Namespaces", ns);
    let (mut images, mut notes) = (Vec::new(), Vec::new());
    for v in ds {
        let who = format!("{}/{}", clip(st(v, "kind")), clip(st(&v["metadata"], "name")));
        if st(v, "kind") == "Secret" {
            let keys: Vec<String> = ["data", "stringData"].iter().filter_map(|k| v[*k].as_object()).flat_map(|o| o.keys().map(|k| clip(k))).collect();
            notes.push(format!("{who} holds {} secret value(s): {}", keys.len(), keys.join(", ")));
            if v["stringData"].is_object() { notes.push(format!("{who} stores values as plain-text stringData")) }
        }
        if st(v, "kind") == "Service" && matches!(st(&v["spec"], "type"), "LoadBalancer" | "NodePort") { notes.push(format!("{who} is exposed outside the cluster ({})", st(&v["spec"], "type"))) }
        let Some(p) = pod_spec(v) else { continue };
        if p["hostNetwork"] == true { notes.push(format!("{who} uses the host network")) }
        if p["hostPID"] == true { notes.push(format!("{who} shares the host PID namespace")) }
        for vol in p["volumes"].as_array().into_iter().flatten() { if let Some(h) = vol["hostPath"]["path"].as_str() { notes.push(format!("{who} mounts host path {}", clip(h))) } }
        for c in p["containers"].as_array().into_iter().chain(p["initContainers"].as_array()).flatten().take(100) {
            let img = clip(st(c, "image"));
            if !img.is_empty() { if !images.contains(&img) { images.push(img.clone()); } let tag = img.rsplit('/').next().unwrap_or(&img); if !tag.contains('@') && (!tag.contains(':') || tag.ends_with(":latest")) { notes.push(format!("{who} container {} uses a floating image tag ({img})", clip(st(c, "name")))) } }
            if c["securityContext"]["privileged"] == true { notes.push(format!("{who} container {} runs privileged", clip(st(c, "name")))) }
        }
    }
    s.list("Container images", images);
    let mut out = vec![s];
    if !notes.is_empty() { notes.push("Secret values are not shown here".into()); let mut f = Section::new("Findings"); f.list("Notes", notes); out.push(f); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &[u8] = include_bytes!("testdata/k8s_test.kubeconfig");
    const MAN: &[u8] = include_bytes!("testdata/k8s_test.yaml");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn kubeconfig_credentials_by_name_only() {
        assert!(sniff(CFG) && label(CFG) == "Kubernetes kubeconfig");
        let s = parse(CFG).unwrap();
        assert_eq!(kv(&s, "kubeconfig", "Current context"), "prod-admin");
        assert_eq!(kv(&s, "kubeconfig", "Clusters"), "prod: https://k8s.example.test:6443 | dev: https://127.0.0.1:6443");
        assert_eq!(kv(&s, "kubeconfig", "Contexts"), "prod-admin: cluster prod, user admin, namespace payments | dev-ctx: cluster dev, user dev-user");
        assert_eq!(kv(&s, "kubeconfig", "Users"), "admin: client certificate | dev-user: bearer token | cloud: exec plugin");
        let f = kv(&s, "Sensitive data", "Findings");
        for w in ["User admin has an embedded client private key", "User dev-user has a static bearer token", "external command \"aws\"", "Cluster dev skips TLS verification"] { assert!(f.contains(w), "{w}: {f}"); }
        let all = format!("{s:?}");
        for secret in ["S0VZREFUQQ", "secrettokenvalue"] { assert!(!all.contains(secret), "{secret} leaked"); }
    }

    #[test]
    fn manifest_inventory_and_risks() {
        assert!(sniff(MAN) && label(MAN) == "Kubernetes manifest");
        let s = parse(MAN).unwrap();
        assert_eq!((kv(&s, "Kubernetes manifest", "Documents").as_str(), kv(&s, "Kubernetes manifest", "Kinds").as_str(), kv(&s, "Kubernetes manifest", "Namespaces").as_str()), ("4", "Deployment: 1 | Namespace: 1 | Secret: 1 | Service: 1", "shop"));
        assert_eq!(kv(&s, "Kubernetes manifest", "Container images"), "nginx:latest | registry.example.test/side:1.2");
        let f = kv(&s, "Findings", "Notes");
        for w in ["Deployment/web uses the host network", "mounts host path /var/run/docker.sock", "container app runs privileged", "floating image tag (nginx:latest)", "Secret/db holds 2 secret value(s): user, password".replace("user, password", "user, password").as_str(), "plain-text stringData", "exposed outside the cluster (LoadBalancer)"] { assert!(f.contains(w), "{w}: {f}"); }
        assert!(!f.contains("side:1.2") && !format!("{s:?}").contains("hunter2k8s"));
    }

    #[test]
    fn non_kubernetes_yaml_and_damage() {
        assert!(!sniff(b"name: x\nversion: 1\n") && !sniff(b"apiVersion: v1\nkind: 5\n") && !sniff(b"a: [unclosed\napiVersion kind"));
        for f in [CFG, MAN] { for cut in (0..f.len()).step_by(13) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
    }
}
