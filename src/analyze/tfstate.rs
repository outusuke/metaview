//! Terraform / OpenTofu state files (.tfstate). Resource inventory and secret exposure; attribute values are never shown.
use crate::model::*;
use serde_json::Value as J;
use std::collections::BTreeMap;

const SECRET_ATTRS: [&str; 8] = ["password", "secret", "private_key", "token", "access_key", "client_secret", "connection_string", "api_key"];

fn load(d: &[u8]) -> Option<J> {
    if d.len() > 256 << 20 || !d.trim_ascii_start().starts_with(b"{") { return None }
    let t = std::str::from_utf8(d).ok()?;
    if !t.contains("\"terraform_version\"") || !t.contains("\"resources\"") { return None }
    let j: J = serde_json::from_str(t).ok()?;
    (j["resources"].is_array() && j["terraform_version"].is_string()).then_some(j)
}

pub fn sniff(d: &[u8]) -> bool { load(d).is_some() }

pub fn label() -> &'static str { "Terraform state" }

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(100).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let j = load(d).ok_or("not a Terraform state file")?;
    let res: Vec<&J> = j["resources"].as_array().map(|a| a.iter().take(200_000).collect()).unwrap_or_default();
    let mut s = Section::new("Terraform state");
    s.kv("Terraform version", clip(j["terraform_version"].as_str().unwrap_or("?"))).kv("State format", j["version"].as_i64().unwrap_or(0)).kv("Serial", j["serial"].as_i64().unwrap_or(0));
    if let Some(l) = j["lineage"].as_str() { s.kv("Lineage", clip(l)); }
    let (mut managed, mut data, mut instances) = (0usize, 0usize, 0usize);
    let (mut types, mut providers): (BTreeMap<String, usize>, BTreeMap<String, usize>) = (BTreeMap::new(), BTreeMap::new());
    let (mut exposed, mut flagged) = (Vec::new(), 0usize);
    for r in &res {
        let n = r["instances"].as_array().map_or(0, Vec::len);
        if r["mode"] == "data" { data += 1 } else { managed += 1; instances += n; *types.entry(clip(r["type"].as_str().unwrap_or("?"))).or_default() += n.max(1); }
        if let Some(p) = r["provider"].as_str() { *providers.entry(clip(p.trim_start_matches("provider[\"").trim_end_matches("\"]").trim_start_matches("registry.terraform.io/"))).or_default() += 1; }
        for i in r["instances"].as_array().into_iter().flatten().take(1000) {
            if i["sensitive_attributes"].as_array().is_some_and(|a| !a.is_empty()) { flagged += 1; }
            if let Some(o) = i["attributes"].as_object() {
                for (k, v) in o { if v.as_str().is_some_and(|x| !x.is_empty()) && SECRET_ATTRS.iter().any(|w| k.to_ascii_lowercase().contains(w)) && exposed.len() < 50 { exposed.push(format!("{}.{} ({})", clip(r["type"].as_str().unwrap_or("?")), clip(r["name"].as_str().unwrap_or("?")), clip(k))); } }
            }
        }
    }
    s.kv("Managed resources", managed).kv("Instances", instances).kv("Data sources", data);
    let mut by: Vec<_> = types.into_iter().collect();
    by.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    s.list("Resource types", by.into_iter().take(50).map(|(k, n)| format!("{k}: {n}")).collect());
    s.list("Providers", providers.into_iter().map(|(k, n)| format!("{k}: {n}")).collect());
    let outs: Vec<String> = j["outputs"].as_object().into_iter().flatten().take(100).map(|(k, v)| format!("{}{}", clip(k), if v["sensitive"] == true { " (sensitive)" } else { "" })).collect();
    s.list("Outputs", outs.clone());
    let mut notes = Vec::new();
    if !exposed.is_empty() { notes.push(format!("Secret attributes stored in plain text: {}", exposed.join(", "))); }
    if flagged > 0 { notes.push(format!("{flagged} instance(s) mark attributes as sensitive, but state files still store those values unencrypted")); }
    if outs.iter().any(|o| o.ends_with("(sensitive)")) { notes.push("Sensitive outputs are stored in the state in plain text".into()); }
    if !notes.is_empty() { notes.push("Values are not shown here; treat the file as a secret and do not commit it".into()); }
    let mut out = vec![s];
    if !notes.is_empty() { let mut f = Section::new("Sensitive data"); f.list("Findings", notes); out.push(f); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TF: &[u8] = include_bytes!("testdata/iac_test.tfstate");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn inventory_and_secret_exposure() {
        assert!(sniff(TF) && !sniff(b"{\"resources\": []}") && !sniff(b"{\"terraform_version\":\"1\"}"));
        let s = parse(TF).unwrap();
        let t = "Terraform state";
        assert_eq!((kv(&s, t, "Terraform version").as_str(), kv(&s, t, "Serial").as_str(), kv(&s, t, "Managed resources").as_str(), kv(&s, t, "Instances").as_str(), kv(&s, t, "Data sources").as_str()), ("1.9.8", "17", "4", "5", "1"));
        assert_eq!(kv(&s, t, "Resource types"), "aws_instance: 2 | aws_db_instance: 1 | aws_s3_bucket: 1 | tls_private_key: 1");
        assert_eq!(kv(&s, t, "Providers"), "hashicorp/aws: 4 | hashicorp/tls: 1");
        assert_eq!(kv(&s, t, "Outputs"), "bucket | db_password (sensitive)");
        let f = kv(&s, "Sensitive data", "Findings");
        assert!(f.contains("aws_db_instance.main (password)") && f.contains("tls_private_key.k (private_key_pem)") && f.contains("1 instance(s)"), "{f}");
        let all = format!("{s:?}");
        for secret in ["hunter2-db", "MIIE", "203.0.113.9"] { assert!(!all.contains(secret), "{secret} leaked"); }
    }

    #[test]
    fn damage_never_panics() {
        for cut in (0..TF.len()).step_by(17) { let _ = sniff(&TF[..cut]); let _ = parse(&TF[..cut]); }
        assert!(parse(br#"{"terraform_version":"1","resources":[1,null,{"instances":5}]}"#).is_ok());
    }
}
