//! VPN client configs: WireGuard (.conf) and OpenVPN (.ovpn). Key material is reported by presence only.
use crate::model::*;

fn text(d: &[u8]) -> Option<&str> { if d.len() > 4 << 20 || d.contains(&0) { None } else { std::str::from_utf8(d).ok() } }

fn is_wg(t: &str) -> bool { t.contains("[Interface]") && t.lines().any(|l| l.trim_start().to_ascii_lowercase().starts_with("privatekey")) }

fn is_ovpn(t: &str) -> bool {
    let w = |k: &str| t.lines().any(|l| l.split_whitespace().next() == Some(k));
    w("remote") && (w("dev") || w("client") || w("proto")) && !t.starts_with('{')
}

pub fn sniff(d: &[u8]) -> bool { text(d).is_some_and(|t| is_wg(t) || is_ovpn(t)) }

pub fn label(d: &[u8]) -> &'static str { if text(d).is_some_and(is_wg) { "WireGuard configuration" } else { "OpenVPN configuration" } }

fn clip(s: &str) -> String { s.chars().filter(|c| !c.is_control()).take(120).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let t = text(d).ok_or("not a text VPN config")?;
    if is_wg(t) { Ok(wireguard(t)) } else if is_ovpn(t) { Ok(openvpn(t)) } else { Err("not a VPN config".into()) }
}

fn wireguard(t: &str) -> Vec<Section> {
    let (mut iface, mut peers): (Vec<(String, String)>, Vec<Vec<(String, String)>>) = (Vec::new(), Vec::new());
    let mut in_peer = false;
    for l in t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if l.eq_ignore_ascii_case("[interface]") { in_peer = false } else if l.eq_ignore_ascii_case("[peer]") { in_peer = true; if peers.len() < 1000 { peers.push(Vec::new()); } }
        else if let Some((k, v)) = l.split_once('=') {
            let kv = (k.trim().to_ascii_lowercase(), v.trim().to_string());
            if in_peer { if let Some(p) = peers.last_mut() { p.push(kv) } } else { iface.push(kv) }
        }
    }
    let get = |v: &[(String, String)], k: &str| v.iter().find(|(a, _)| a == k).map(|(_, b)| clip(b));
    let mut s = Section::new("WireGuard interface");
    for (k, name) in [("address", "Address"), ("listenport", "Listen port"), ("dns", "DNS"), ("mtu", "MTU")] { if let Some(v) = get(&iface, k) { s.kv(name, v); } }
    s.kv("Private key present", yn(get(&iface, "privatekey").is_some())).kv("Peers", peers.len());
    let hooks: Vec<String> = ["preup", "postup", "predown", "postdown"].iter().filter(|k| get(&iface, k).is_some()).map(|k| k.to_string()).collect();
    s.list("Shell hooks", hooks);
    let mut out = vec![s];
    for (i, p) in peers.iter().enumerate().take(50) {
        let mut ps = Section::new(&format!("Peer {}", i + 1));
        if let Some(e) = get(p, "endpoint") { ps.kv("Endpoint", e); }
        let allowed = get(p, "allowedips").unwrap_or_default();
        ps.kv("Allowed IPs", &allowed);
        if allowed.split(',').any(|x| matches!(x.trim(), "0.0.0.0/0" | "::/0")) { ps.kv("Routes", "all traffic goes through this peer (full tunnel)"); }
        if let Some(k) = get(p, "persistentkeepalive") { ps.kv("Keepalive (s)", k); }
        ps.kv("Preshared key present", yn(get(p, "presharedkey").is_some()));
        out.push(ps);
    }
    let mut n = Section::new("Sensitive data");
    n.list("Findings", vec!["The file holds the interface private key; anyone with it can impersonate this device".into()]);
    out.push(n);
    out
}

fn openvpn(t: &str) -> Vec<Section> {
    let (mut remotes, mut blocks, mut open, mut opts) = (Vec::new(), Vec::new(), None::<String>, Vec::<(String, String)>::new());
    for l in t.lines().map(str::trim) {
        if let Some(b) = &open { if l == format!("</{b}>") { open = None } continue }
        if let Some(b) = l.strip_prefix('<').and_then(|r| r.strip_suffix('>')).filter(|b| !b.starts_with('/')) { blocks.push(b.to_string()); open = Some(b.to_string()); continue }
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') { continue }
        let (k, v) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
        if k == "remote" && remotes.len() < 50 { remotes.push(clip(v)) } else { opts.push((k.to_string(), v.trim().to_string())) }
    }
    let get = |k: &str| opts.iter().find(|(a, _)| a == k).map(|(_, v)| clip(v));
    let has = |k: &str| opts.iter().any(|(a, _)| a == k);
    let mut s = Section::new("OpenVPN profile");
    s.list("Servers", remotes);
    for (k, name) in [("proto", "Protocol"), ("dev", "Device"), ("cipher", "Cipher"), ("data-ciphers", "Data ciphers"), ("auth", "HMAC digest")] { if let Some(v) = get(k) { s.kv(name, v); } }
    s.kv("Client mode", yn(has("client"))).kv("Redirects default gateway", yn(has("redirect-gateway")));
    s.list("Inline blocks", blocks.clone());
    let mut notes = Vec::new();
    if blocks.iter().any(|b| b == "key") { notes.push("Contains an inline client private key".to_string()) }
    if let Some(f) = get("auth-user-pass").filter(|f| !f.is_empty()) { notes.push(format!("Reads username and password from file {f:?}")) }
    if has("script-security") && opts.iter().any(|(k, _)| matches!(k.as_str(), "up" | "down" | "route-up" | "tls-verify" | "client-connect")) { notes.push("Runs external scripts on connect (script-security with up/down hooks)".into()) }
    if has("comp-lzo") || get("compress").is_some() { notes.push("Compression is enabled (VORACLE risk)".into()) }
    if get("cipher").is_some_and(|c| c.to_ascii_uppercase().contains("-CBC")) { notes.push("Legacy CBC cipher".into()) }
    if get("auth").is_some_and(|a| a.eq_ignore_ascii_case("SHA1") || a.eq_ignore_ascii_case("MD5")) { notes.push("Weak HMAC digest".into()) }
    if !(has("tls-auth") || has("tls-crypt") || has("tls-crypt-v2") || blocks.iter().any(|b| b.starts_with("tls-"))) { notes.push("No tls-auth or tls-crypt".into()) }
    let mut out = vec![s];
    if !notes.is_empty() { let mut n = Section::new("Findings"); n.list("Notes", notes); out.push(n); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG: &[u8] = include_bytes!("testdata/vpn_test.conf");
    const OV: &[u8] = include_bytes!("testdata/vpn_test.ovpn");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn wireguard_without_leaking_keys() {
        assert!(sniff(WG) && label(WG) == "WireGuard configuration");
        let s = parse(WG).unwrap();
        assert_eq!((kv(&s, "WireGuard interface", "Peers").as_str(), kv(&s, "WireGuard interface", "Listen port").as_str(), kv(&s, "WireGuard interface", "Shell hooks").as_str()), ("2", "51820", "postup"));
        assert_eq!(kv(&s, "Peer 1", "Endpoint"), "vpn.example.test:51820");
        assert!(kv(&s, "Peer 1", "Routes").contains("full tunnel") && kv(&s, "Peer 1", "Preshared key present") == "yes" && kv(&s, "Peer 2", "Preshared key present") == "no");
        let all = format!("{s:?}");
        for l in std::str::from_utf8(WG).unwrap().lines().filter(|l| l.contains("Key =")) { assert!(!all.contains(l.split('=').nth(1).unwrap().trim()), "key leaked"); }
    }

    #[test]
    fn openvpn_findings() {
        assert!(sniff(OV) && label(OV) == "OpenVPN configuration");
        let s = parse(OV).unwrap();
        assert_eq!(kv(&s, "OpenVPN profile", "Servers"), "vpn1.example.test 1194 | vpn2.example.test 443 tcp");
        assert_eq!(kv(&s, "OpenVPN profile", "Inline blocks"), "ca | key | tls-crypt");
        let f = kv(&s, "Findings", "Notes");
        for want in ["inline client private key", "creds.txt", "external scripts", "VORACLE", "Legacy CBC", "Weak HMAC"] { assert!(f.contains(want), "{want}: {f}"); }
        assert!(!f.contains("No tls-auth"));
        assert!(!format!("{s:?}").contains("MIIE"));
    }

    #[test]
    fn lookalikes_and_damage() {
        assert!(!sniff(b"remote control\nplain notes\n") && !sniff(b"[Interface]\nname=eth0\n"));
        for f in [WG, OV] { for cut in (0..f.len()).step_by(11) { let _ = sniff(&f[..cut]); let _ = parse(&f[..cut]); } }
    }
}
