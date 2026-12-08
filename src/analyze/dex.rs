//! Android DEX files: header integrity, classes, and calls and strings that matter when judging an app.
use crate::model::*;
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;

const MAX_ITEMS: usize = 1_000_000;

fn adler32(d: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in d.chunks(5552) {
        for &x in chunk { a += u32::from(x); b += a; }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

struct Dex<'a> { d: &'a [u8] }

impl Dex<'_> {
    fn u32(&self, o: usize) -> Option<u32> { le32(self.d, o) }
    fn u16(&self, o: usize) -> Option<u16> { le16(self.d, o) }
    fn table(&self, hdr: usize, entry: usize) -> Option<(usize, usize)> {
        let n = self.u32(hdr)? as usize;
        let off = self.u32(hdr + 4)? as usize;
        (n <= MAX_ITEMS && off.checked_add(n.checked_mul(entry)?)? <= self.d.len()).then_some((n, off))
    }
    fn string(&self, strings: (usize, usize), i: usize) -> Option<String> {
        if i >= strings.0 { return None }
        let mut p = self.u32(strings.1 + i * 4)? as usize;
        loop { let b = *self.d.get(p)?; p += 1; if b & 0x80 == 0 { break } }
        let end = p + self.d.get(p..)?.iter().take(65_536).position(|b| *b == 0)?;
        Some(String::from_utf8_lossy(&self.d[p..end]).into_owned())
    }
}

fn readable(desc: &str) -> String { desc.trim_start_matches('[').trim_start_matches('L').trim_end_matches(';').replace('/', ".") }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.len() < 0x70 || !d.starts_with(b"dex\n") { return Err("not a DEX file".into()) }
    let x = Dex { d };
    let mut s = Section::new("Dalvik DEX");
    s.kv("Version", clip(&String::from_utf8_lossy(&d[4..7]), 3));
    let size = x.u32(32).unwrap_or(0) as usize;
    s.kv("Size matches header", yn(size == d.len()));
    s.kv("Byte order", if x.u32(40) == Some(0x1234_5678) { "little-endian" } else { "unexpected (not a standard DEX)" });
    let sum = x.u32(8).unwrap_or(0);
    s.kv("Adler-32 checksum", if size == d.len() { if adler32(&d[12..]) == sum { "valid" } else { "does not match (file modified after it was built)" } } else { "not checked" });
    if size == d.len() { s.kv("SHA-1 signature", if Sha1::digest(&d[32..])[..] == d[12..32] { format!("valid ({})", hex(&d[12..32])) } else { "does not match".to_string() }); }

    let strings = x.table(56, 4).ok_or("string table is out of range")?;
    let types = x.table(64, 4).ok_or("type table is out of range")?;
    let protos = x.table(72, 12);
    let fields = x.table(80, 8);
    let methods = x.table(88, 8).ok_or("method table is out of range")?;
    let classes = x.table(96, 32).ok_or("class table is out of range")?;
    s.kv("Strings", strings.0).kv("Types", types.0).kv("Prototypes", protos.map_or(0, |p| p.0)).kv("Fields", fields.map_or(0, |p| p.0)).kv("Methods", methods.0).kv("Classes", classes.0);
    s.kv("Method-limit usage", format!("{:.1}% of 65536", methods.0 as f64 * 100.0 / 65536.0));

    let type_name = |i: usize| -> Option<String> { if i >= types.0 { return None } x.string(strings, x.u32(types.1 + i * 4)? as usize) };
    let mut names = Vec::new();
    for i in 0..classes.0.min(200_000) {
        let o = classes.1 + i * 32;
        let (Some(c), Some(flags)) = (x.u32(o), x.u32(o + 4)) else { break };
        if let Some(n) = type_name(c as usize) { names.push((readable(&n), flags)) }
    }
    let mut pk: BTreeMap<String, usize> = BTreeMap::new();
    for (n, _) in &names { *pk.entry(n.rsplit_once('.').map_or(String::new(), |x| x.0.split('.').take(3).collect::<Vec<_>>().join("."))).or_default() += 1 }
    let mut pkv: Vec<_> = pk.into_iter().collect();
    pkv.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    s.list("Packages", pkv.into_iter().take(30).map(|(k, n)| format!("{}: {n} class(es)", if k.is_empty() { "(default package)".to_string() } else { k })).collect());
    s.list("Class list", names.iter().take(200).map(|(n, f)| format!("{}{}{}", clip(n, 150), if f & 0x200 != 0 { " (interface)" } else { "" }, if f & 0x4000 != 0 { " (enum)" } else { "" })).collect());

    let mut notes = Vec::new();
    let short = names.iter().filter(|(n, _)| n.rsplit('.').next().is_some_and(|b| b.chars().count() <= 2)).count();
    if names.len() >= 10 && short * 2 > names.len() { notes.push(format!("{short} of {} class names are one or two characters long, which usually means the code was minified or obfuscated", names.len())); }

    let mut uses: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for i in 0..methods.0 {
        let o = methods.1 + i * 8;
        let (Some(c), Some(n)) = (x.u16(o), x.u32(o + 4)) else { break };
        let (Some(cl), Some(name)) = (type_name(usize::from(c)), x.string(strings, n as usize)) else { continue };
        let label = match (cl.as_str(), name.as_str()) {
            ("Ldalvik/system/DexClassLoader;" | "Ldalvik/system/PathClassLoader;" | "Ldalvik/system/InMemoryDexClassLoader;", _) => "Loads code at run time",
            ("Ljava/lang/Runtime;", "exec") | ("Ljava/lang/ProcessBuilder;", "start") => "Starts external processes",
            ("Ljava/lang/Class;", "forName" | "getDeclaredMethod" | "getMethod") | ("Ljava/lang/reflect/Method;", "invoke") => "Uses reflection",
            ("Landroid/telephony/SmsManager;", "sendTextMessage" | "sendMultipartTextMessage" | "sendDataMessage") => "Sends SMS messages",
            ("Landroid/telephony/TelephonyManager;", "getDeviceId" | "getImei" | "getSubscriberId" | "getLine1Number" | "getSimSerialNumber") => "Reads phone identifiers",
            ("Landroid/webkit/WebView;", "addJavascriptInterface") => "Exposes Java objects to web content",
            ("Ljava/lang/System;", "loadLibrary" | "load") => "Loads native libraries",
            ("Landroid/app/admin/DevicePolicyManager;", _) => "Uses device administration",
            _ => continue,
        };
        let e = uses.entry(label).or_default();
        if e.len() < 5 { e.push(format!("{}.{}", readable(&cl).rsplit('.').next().unwrap_or(""), name)) }
    }
    s.list("Notable API references", uses.into_iter().map(|(k, v)| format!("{k}: {}", v.join(", "))).collect());

    let urls: Vec<String> = (0..strings.0.min(MAX_ITEMS)).filter_map(|i| x.string(strings, i)).filter(|t| ["http://", "https://", "ftp://", "ws://", "wss://"].iter().any(|p| t.starts_with(p))).take(40).map(|t| clip(&t, 200)).collect();
    s.list("URLs in strings", urls);
    s.list("Notes", notes);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEX: &[u8] = include_bytes!("testdata/dex_test.dex");

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], prefix: &str) -> &'a [String] {
        match s[0].rows.iter().find(|(key, _)| key.starts_with(prefix)) { Some((_, Value::List(l))) => l, o => panic!("{prefix}: {o:?}") }
    }

    #[test]
    fn header_counts_and_integrity() {
        let s = parse(DEX).unwrap();
        assert_eq!((row(&s, "Version"), row(&s, "Size matches header"), row(&s, "Adler-32 checksum")), ("035", "yes", "valid"));
        assert!(row(&s, "SHA-1 signature").starts_with("valid ("));
        assert_eq!((row(&s, "Strings"), row(&s, "Types"), row(&s, "Methods"), row(&s, "Classes")), ("30", "14", "7", "3"));
    }

    #[test]
    fn modified_file_is_reported() {
        assert!(row(&parse(include_bytes!("testdata/dex_badsum.dex")).unwrap(), "Adler-32 checksum").starts_with("does not match"));
        let mut cut = DEX.to_vec();
        cut.truncate(DEX.len() - 4);
        assert_eq!(row(&parse(&cut).unwrap(), "Size matches header"), "no");
    }

    #[test]
    fn classes_and_packages() {
        let s = parse(DEX).unwrap();
        assert_eq!(list(&s, "Class list"), ["com.example.app.MainActivity", "com.example.app.Util", "com.example.net.Client"]);
        assert_eq!(list(&s, "Packages"), ["com.example.app: 2 class(es)", "com.example.net: 1 class(es)"]);
    }

    #[test]
    fn suspicious_calls_and_urls() {
        let s = parse(DEX).unwrap();
        assert_eq!(list(&s, "Notable API references"), [
            "Loads code at run time: DexClassLoader.<init>", "Sends SMS messages: SmsManager.sendTextMessage",
            "Starts external processes: Runtime.exec", "Uses reflection: Class.forName",
        ]);
        assert_eq!(list(&s, "URLs in strings"), ["http://192.0.2.10:8080/x", "https://c2.example.org/gate"]);
    }

    #[test]
    fn newer_version_and_damage() {
        assert_eq!(row(&parse(include_bytes!("testdata/dex_v039.dex")).unwrap(), "Version"), "039");
        for cut in (0..DEX.len()).step_by(7) { let _ = parse(&DEX[..cut]); }
        let mut bad = DEX.to_vec();
        for i in (32..bad.len()).step_by(5) { bad[i] ^= 0x4b; }
        let _ = parse(&bad);
    }
}
