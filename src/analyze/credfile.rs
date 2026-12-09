//! Credential-bearing config files (.env, .netrc, .git-credentials, .npmrc). Only names and hosts are reported; values are never shown.
use crate::model::*;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fmt { Env, Netrc, GitCred, Npmrc }

const SECRET_WORDS: [&str; 9] = ["secret", "password", "passwd", "token", "apikey", "api_key", "private", "credential", "access_key"];

fn text(d: &[u8]) -> Option<&str> { if d.len() > 1 << 20 || d.contains(&0) { None } else { std::str::from_utf8(d).ok() } }

fn lines(t: &str) -> impl Iterator<Item = &str> { t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) }

fn secret_name(k: &str) -> bool { let k = k.to_ascii_lowercase(); SECRET_WORDS.iter().any(|w| k.contains(w)) }

fn env_key(l: &str) -> Option<(&str, &str)> {
    let l = l.strip_prefix("export ").unwrap_or(l);
    let (k, v) = l.split_once('=')?;
    (!k.is_empty() && k.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') && !k.as_bytes()[0].is_ascii_digit()).then_some((k, v))
}

fn which(d: &[u8]) -> Option<Fmt> {
    let t = text(d)?;
    let ls: Vec<&str> = lines(t).collect();
    if ls.is_empty() { return None }
    if ls.iter().all(|l| l.starts_with("http") && l.contains("://") && l.contains('@') && l.split("://").nth(1).is_some_and(|r| r.split('@').next().is_some_and(|u| u.contains(':')))) { return Some(Fmt::GitCred) }
    let toks: Vec<&str> = t.split_whitespace().collect();
    if matches!(toks.first(), Some(&("machine" | "default"))) && toks.contains(&"password") { return Some(Fmt::Netrc) }
    if ls.iter().any(|l| l.contains(":_authToken=") || l.contains(":_auth=") || l.contains(":_password=")) && ls.iter().all(|l| l.contains('=')) { return Some(Fmt::Npmrc) }
    (ls.len() >= 2 && ls.iter().all(|l| env_key(l).is_some()) && ls.iter().any(|l| env_key(l).is_some_and(|(k, _)| secret_name(k)))).then_some(Fmt::Env)
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) { Some(Fmt::Env) => "Environment file (.env)", Some(Fmt::Netrc) => "netrc credentials", Some(Fmt::GitCred) => "Git credential store", _ => "npm config with auth token" }
}

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(100).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let t = text(d).ok_or("not a text file")?;
    let fmt = which(d).ok_or("not a credential file")?;
    let mut s = Section::new("Credential file");
    let mut notes = Vec::new();
    match fmt {
        Fmt::Env => {
            let vars: Vec<(&str, &str)> = lines(t).filter_map(env_key).collect();
            s.kv("Variables", vars.len());
            s.list("Secret-looking variables", vars.iter().filter(|(k, _)| secret_name(k)).map(|(k, _)| clip(k)).collect());
            let embedded: Vec<String> = vars.iter().filter(|(_, v)| v.split("://").nth(1).is_some_and(|r| r.split('@').next().is_some_and(|u| r.contains('@') && u.contains(':')))).map(|(k, _)| clip(k)).collect();
            if !embedded.is_empty() { notes.push(format!("Passwords embedded in connection URLs: {}", embedded.join(", "))); }
            let known: Vec<&str> = vars.iter().filter(|(_, v)| v.trim_matches('"').starts_with("AKIA") || v.starts_with("sk_live_") || v.starts_with("ghp_")).map(|(k, _)| *k).collect();
            if !known.is_empty() { notes.push(format!("Values with well-known live key prefixes: {}", known.join(", "))); }
        }
        Fmt::Netrc => {
            let toks: Vec<&str> = t.split_whitespace().collect();
            let mut hosts = Vec::new();
            let mut pw = 0;
            for (i, w) in toks.iter().enumerate() { match *w { "machine" => if let Some(h) = toks.get(i + 1) { hosts.push(clip(h)) }, "default" => hosts.push("(default)".into()), "password" => pw += 1, _ => {} } }
            s.kv("Entries", hosts.len()).kv("Passwords stored", pw);
            s.list("Hosts", hosts);
        }
        Fmt::GitCred => {
            let hosts: Vec<String> = lines(t).filter_map(|l| l.split("://").nth(1)?.split('@').nth(1).map(|h| clip(h.split('/').next().unwrap_or(h)))).collect();
            s.kv("Entries", hosts.len());
            s.list("Hosts", hosts);
        }
        Fmt::Npmrc => {
            let reg: Vec<String> = lines(t).filter(|l| l.contains(":_auth")).filter_map(|l| l.split(':').next().map(|r| clip(r.trim_start_matches("//")))).collect();
            s.kv("Auth entries", reg.len());
            s.list("Registries with credentials", reg);
        }
    }
    notes.push("Values are not shown here, but they are stored in plain text in the file".into());
    let mut f = Section::new("Sensitive data");
    f.list("Findings", notes);
    Ok(vec![s, f])
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &[u8] = include_bytes!("testdata/cred_test.env");
    const NETRC: &[u8] = include_bytes!("testdata/cred_test.netrc");
    const GIT: &[u8] = include_bytes!("testdata/cred_test.gitcred");
    const NPM: &[u8] = include_bytes!("testdata/cred_test.npmrc");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn each_format_is_recognised_and_values_stay_hidden() {
        for (f, l) in [(ENV, "Environment file (.env)"), (NETRC, "netrc credentials"), (GIT, "Git credential store"), (NPM, "npm config with auth token")] { assert!(sniff(f) && label(f) == l, "{l}"); }
        let e = parse(ENV).unwrap();
        assert_eq!(kv(&e, "Credential file", "Variables"), "6");
        assert_eq!(kv(&e, "Credential file", "Secret-looking variables"), "STRIPE_SECRET_KEY | AWS_ACCESS_KEY_ID | AWS_SECRET_ACCESS_KEY");
        let f = kv(&e, "Sensitive data", "Findings");
        assert!(f.contains("DATABASE_URL") && f.contains("STRIPE_SECRET_KEY, AWS_ACCESS_KEY_ID"), "{f}");
        let n = parse(NETRC).unwrap();
        assert_eq!((kv(&n, "Credential file", "Entries").as_str(), kv(&n, "Credential file", "Passwords stored").as_str(), kv(&n, "Credential file", "Hosts").as_str()), ("3", "3", "api.example.test | git.example.test | (default)"));
        assert_eq!(kv(&parse(GIT).unwrap(), "Credential file", "Hosts"), "github.com | example.test");
        assert_eq!(kv(&parse(NPM).unwrap(), "Credential file", "Registries with credentials"), "registry.npmjs.org/");
        for (f, secrets) in [(ENV, ["s3cretpw", "sk_live_abc", "wJalr"].as_slice()), (NETRC, &["hunter2secret", "lovelace99"]), (GIT, &["ghp_tokenvalue123"]), (NPM, &["npm_abcdef"])] {
            let all = format!("{:?}", parse(f).unwrap());
            for s in secrets { assert!(!all.contains(s), "{s} leaked"); }
        }
    }

    #[test]
    fn ordinary_files_are_not_matched() {
        assert!(!sniff(b"PORT=8080\nHOST=localhost\n") && !sniff(b"just some notes\nwith words\n") && !sniff(b"machine learning notes\n"));
        for f in [ENV, NETRC, GIT, NPM] { for cut in 0..f.len() { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
    }
}
