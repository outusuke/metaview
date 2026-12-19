//! Apple configuration profiles (.mobileconfig): payload types and flags. Passwords, certificates and other payload values are never shown.
use super::plist::{self, Pv};
use crate::model::*;
use std::collections::BTreeMap;

pub fn sniff(d: &[u8]) -> bool {
    d.len() < (8 << 20) && d.starts_with(b"<?xml") && {
        let h = &d[..d.len().min(4096)];
        h.windows(6).any(|w| w == b"<plist") && d.windows(14).any(|w| w == b"PayloadContent") && d.windows(11).any(|w| w == b"PayloadType") && plist::parse(d).ok().is_some_and(|p| is_profile(&p))
    }
}

pub fn label() -> &'static str { "Apple configuration profile (.mobileconfig)" }

pub fn is_profile(p: &Pv) -> bool { p.get("PayloadType").is_some() && p.get("PayloadContent").is_some() }

fn friendly(t: &str) -> String {
    match t {
        "com.apple.wifi.managed" => "Wi-Fi", "com.apple.vpn.managed" => "VPN", "com.apple.vpn.managed.applayer" => "Per-app VPN", "com.apple.security.root" => "Root certificate",
        "com.apple.security.pem" | "com.apple.security.pkcs1" => "Certificate", "com.apple.security.pkcs12" => "Identity certificate (with private key)", "com.apple.security.scep" => "SCEP enrolment",
        "com.apple.mail.managed" => "Mail account", "com.apple.eas.account" => "Exchange account", "com.apple.webClip.managed" => "Web clip", "com.apple.applicationaccess" => "Restrictions",
        "com.apple.dnsSettings.managed" => "DNS settings", "com.apple.proxy.http.global" => "Global HTTP proxy", "com.apple.ManagedClient.preferences" => "Managed preferences",
        "com.apple.SystemConfiguration" | "com.apple.system.logging" => "System settings", "com.apple.TCC.configuration-profile-policy" => "Privacy permissions (PPPC)",
        "com.apple.security.firewall" => "Firewall", "com.apple.systempolicy.control" => "Gatekeeper", "com.apple.MCX.FileVault2" => "FileVault", "com.apple.notificationsettings" => "Notification settings",
        "com.apple.screensaver" => "Screen saver", "com.apple.caldav.account" => "CalDAV account", "com.apple.carddav.account" => "CardDAV account", "com.apple.ldap.account" => "LDAP account",
        "com.apple.airplay" => "AirPlay", "com.apple.homescreenlayout" => "Home screen layout", "com.apple.font" => "Font", "com.apple.extensiblesso" => "Single sign-on extension",
        "com.apple.system-extension-policy" => "System extension policy", "com.apple.servicemanagement" => "Login items", "com.apple.dock" => "Dock",
        _ => return t.chars().filter(|c| !c.is_control()).take(80).collect(),
    }.to_string()
}

pub fn summarize(p: &Pv) -> Vec<Section> {
    let mut s = Section::new("Configuration profile");
    for (k, label) in [("PayloadDisplayName", "Name"), ("PayloadOrganization", "Organization"), ("PayloadIdentifier", "Identifier"), ("PayloadUUID", "UUID"), ("PayloadDescription", "Description"), ("PayloadScope", "Scope"), ("PayloadExpirationDate", "Expires"), ("RemovalDate", "Removal date"), ("DurationUntilRemoval", "Removed after (s)")] {
        if let Some(v) = p.get(k) { let t: String = v.text().chars().filter(|c| !c.is_control()).take(200).collect(); if !t.is_empty() { s.kv(label, t); } }
    }
    if let Some(v) = p.get("PayloadVersion") { s.kv("Profile version", v.text()); }
    if let Some(Pv::Bool(b)) = p.get("PayloadRemovalDisallowed") { s.kv("Removal disallowed", yn(*b)); }
    if let Some(Pv::Bool(b)) = p.get("HasRemovalPasscode") { s.kv("Removal passcode", yn(*b)); }
    let payloads = p.get("PayloadContent").map(Pv::arr).unwrap_or(&[]);
    s.kv("Payloads", payloads.len());
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let (mut root_ca, mut secrets) = (false, false);
    for pl in payloads.iter().take(2000) {
        let ty = pl.get("PayloadType").map(Pv::text).unwrap_or_default();
        if ty == "com.apple.security.root" { root_ca = true }
        if ty == "com.apple.security.pkcs12" || pl.get("Password").is_some() || pl.get("SharedSecret").is_some() || pl.get("AuthPassword").is_some() || pl.get("EAPClientConfiguration").and_then(|e| e.get("UserPassword")).is_some() { secrets = true }
        *counts.entry(friendly(&ty)).or_default() += 1;
    }
    s.kv("Installs a root certificate", yn(root_ca)).kv("Contains embedded secrets", if secrets { "yes (values not shown)" } else { "no" });
    let mut out = vec![s];
    if !counts.is_empty() {
        let mut l = Section::new("Payload types");
        l.list("Payload types", counts.into_iter().map(|(k, n)| if n > 1 { format!("{k} x{n}") } else { k }).collect());
        out.push(l);
    }
    out
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let p = plist::parse(d)?;
    if !is_profile(&p) { return Err("not a configuration profile".into()) }
    Ok(summarize(&p))
}

#[cfg(test)]
mod tests {
    use super::*;
    const PLAIN: &[u8] = include_bytes!("testdata/mdm_setup.mobileconfig");
    const SIGNED: &[u8] = include_bytes!("testdata/mdm_setup_signed.mobileconfig");

    fn kv(s: &[Section], key: &str) -> String {
        match s.iter().flat_map(|s| s.rows.iter()).find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            None => panic!("{key}"),
        }
    }

    #[test]
    fn plain_and_signed_profiles_agree() {
        assert!(sniff(PLAIN) && !sniff(SIGNED));
        let a = parse(PLAIN).unwrap();
        let b = crate::analyze::bundles::profile(SIGNED).unwrap();
        for s in [&a, &b] {
            assert_eq!((kv(s, "Name").as_str(), kv(s, "Organization").as_str(), kv(s, "Payloads").as_str(), kv(s, "Installs a root certificate").as_str()), ("Example Device Setup", "Example Org", "3", "yes"));
            assert_eq!(kv(s, "Payload types"), "Restrictions | Root certificate | Wi-Fi");
        }
        assert_eq!(crate::analyze::bundles::profile_label(SIGNED), "Apple configuration profile (signed)");
    }

    #[test]
    fn secrets_and_network_names_are_not_shown() {
        let dump = format!("{:?}", parse(PLAIN).unwrap().iter().map(|s| s.rows.clone()).collect::<Vec<_>>());
        assert!(!dump.contains("hunter2") && !dump.contains("ExampleNet"));
        assert_eq!(kv(&parse(PLAIN).unwrap(), "Contains embedded secrets"), "yes (values not shown)");
    }

    #[test]
    fn damaged_profiles_do_not_panic() {
        for n in (0..PLAIN.len()).step_by(53) { let _ = sniff(&PLAIN[..n]); let _ = parse(&PLAIN[..n]); }
    }
}
