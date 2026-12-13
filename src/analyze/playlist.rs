//! Playlists: M3U and M3U8, PLS, XSPF and HLS streaming manifests. Only counts, titles and stream properties are shown; file paths and key URIs are not.
use crate::model::*;

#[derive(PartialEq, Clone, Copy)]
enum F { M3u, Hls, Pls, Xspf }

fn text(d: &[u8]) -> &str { std::str::from_utf8(&d[..d.len().min(8 << 20)]).unwrap_or_else(|e| std::str::from_utf8(&d[..e.valid_up_to()]).unwrap_or("")) }

fn kind(d: &[u8]) -> Option<F> {
    let h = String::from_utf8_lossy(&d[..d.len().min(4096)]);
    let h = h.trim_start_matches('\u{feff}').trim_start();
    if h.starts_with("#EXTM3U") { return Some(if h.contains("#EXT-X-") { F::Hls } else { F::M3u }) }
    if h.as_bytes().get(..10).is_some_and(|b| b.eq_ignore_ascii_case(b"[playlist]")) { return Some(F::Pls) }
    (h.starts_with("<?xml") || h.starts_with("<playlist")).then_some(()).and_then(|_| (h.contains("<playlist") && h.contains("xspf.org")).then_some(F::Xspf))
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match kind(d) { Some(F::Hls) => "HLS streaming playlist", Some(F::Pls) => "PLS playlist", Some(F::Xspf) => "XSPF playlist", _ => "M3U playlist" }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }

fn secs(s: f64) -> String { format!("{}:{:05.2}", (s / 60.0) as u64, s % 60.0) }

fn location(l: &str) -> &'static str { if l.contains("://") { "remote" } else { "local" } }

fn attrs(l: &str) -> Vec<(String, String)> {
    let (mut out, mut k, mut v, mut inq, mut key) = (vec![], String::new(), String::new(), false, true);
    for c in l.chars() {
        match (c, inq, key) {
            ('"', _, _) => inq = !inq,
            ('=', false, true) => key = false,
            (',', false, _) => { if !k.is_empty() { out.push((std::mem::take(&mut k), std::mem::take(&mut v))); } key = true }
            (_, _, true) => k.push(c),
            (_, _, false) => v.push(c),
        }
    }
    if !k.is_empty() { out.push((k, v)); }
    out
}

fn m3u(t: &str, s: &mut Section) {
    let (mut n, mut dur, mut titles, mut remote, mut name, mut pending) = (0u64, 0f64, vec![], 0u64, None, None::<String>);
    for l in t.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(r) = l.strip_prefix("#EXTINF:") {
            let (d, ti) = r.split_once(',').unwrap_or((r, ""));
            dur += d.split_whitespace().next().and_then(|x| x.parse::<f64>().ok()).filter(|x| *x > 0.0).unwrap_or(0.0);
            pending = Some(clip(ti, 80));
        } else if let Some(r) = l.strip_prefix("#PLAYLIST:") { name = Some(clip(r, 80)) } else if !l.starts_with('#') {
            n += 1; if location(l) == "remote" { remote += 1 }
            if let Some(t) = pending.take().filter(|t| !t.is_empty()) { if titles.len() < 10 { titles.push(t); } }
        }
    }
    if let Some(nm) = name { s.kv("Name", nm); }
    s.kv("Entries", n).kv("Local / remote", format!("{} / {remote}", n - remote));
    if dur > 0.0 { s.kv("Total duration (from EXTINF)", secs(dur)); }
    s.list("First titles", titles);
}

fn pls(t: &str, s: &mut Section) {
    let (mut n, mut remote, mut dur, mut titles) = (0u64, 0u64, 0f64, vec![]);
    for l in t.lines().map(str::trim) {
        let Some((k, v)) = l.split_once('=') else { continue };
        let k = k.to_ascii_lowercase();
        if k.starts_with("file") && k[4..].bytes().all(|b| b.is_ascii_digit()) { n += 1; if location(v) == "remote" { remote += 1 } }
        else if k.starts_with("length") { dur += v.trim().parse::<f64>().ok().filter(|x| *x > 0.0).unwrap_or(0.0) }
        else if k.starts_with("title") && titles.len() < 10 && !v.is_empty() { titles.push(clip(v, 80)) }
        else if k == "version" { s.kv("Version", clip(v, 10)); }
    }
    s.kv("Entries", n).kv("Local / remote", format!("{} / {remote}", n - remote));
    if dur > 0.0 { s.kv("Total duration", secs(dur)); }
    s.list("First titles", titles);
}

fn xspf(t: &str, s: &mut Section) {
    let Ok(doc) = roxmltree::Document::parse_with_options(t, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() }) else { return };
    let r = doc.root_element();
    if let Some(ti) = r.children().find(|n| n.has_tag_name("title")).and_then(|n| n.text()) { s.kv("Name", clip(ti, 80)); }
    let tracks: Vec<_> = doc.descendants().filter(|n| n.has_tag_name("track")).collect();
    let dur: f64 = tracks.iter().filter_map(|t| t.children().find(|c| c.has_tag_name("duration")).and_then(|c| c.text()).and_then(|x| x.trim().parse::<f64>().ok())).sum::<f64>() / 1000.0;
    s.kv("Entries", tracks.len());
    if dur > 0.0 { s.kv("Total duration", secs(dur)); }
    s.list("First titles", tracks.iter().filter_map(|t| t.children().find(|c| c.has_tag_name("title")).and_then(|c| c.text()).map(|x| clip(x, 80))).take(10).collect());
}

fn hls(t: &str, s: &mut Section) {
    let (mut variants, mut rend, mut segs, mut dur, mut next) = (vec![], vec![], 0u64, 0f64, false);
    let mut end = false;
    let mut enc = None;
    for l in t.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(r) = l.strip_prefix("#EXT-X-VERSION:") { s.kv("Protocol version", clip(r, 6)); }
        else if let Some(r) = l.strip_prefix("#EXT-X-TARGETDURATION:") { s.kv("Target segment duration", format!("{} s", clip(r, 6))); }
        else if let Some(r) = l.strip_prefix("#EXT-X-PLAYLIST-TYPE:") { s.kv("Playlist type", clip(r, 10)); }
        else if let Some(r) = l.strip_prefix("#EXT-X-MEDIA-SEQUENCE:") { s.kv("First media sequence", clip(r, 12)); }
        else if l.starts_with("#EXT-X-ENDLIST") { end = true }
        else if let Some(r) = l.strip_prefix("#EXT-X-KEY:") { enc = attrs(r).into_iter().find(|(k, _)| k == "METHOD").map(|x| x.1) }
        else if let Some(r) = l.strip_prefix("#EXT-X-STREAM-INF:") {
            let a = attrs(r); let g = |k: &str| a.iter().find(|x| x.0 == k).map(|x| clip(&x.1, 60));
            variants.push(format!("{} kbit/s{}{}", g("BANDWIDTH").and_then(|b| b.parse::<u64>().ok()).unwrap_or(0) / 1000, g("RESOLUTION").map(|r| format!(", {r}")).unwrap_or_default(), g("CODECS").map(|c| format!(", {c}")).unwrap_or_default()));
            next = true;
        } else if let Some(r) = l.strip_prefix("#EXT-X-MEDIA:") {
            let a = attrs(r); let g = |k: &str| a.iter().find(|x| x.0 == k).map(|x| clip(&x.1, 40)).unwrap_or_default();
            rend.push(format!("{}: {} ({})", g("TYPE"), g("NAME"), g("LANGUAGE")));
        } else if let Some(r) = l.strip_prefix("#EXTINF:") { dur += r.split(',').next().and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0); segs += 1 }
    }
    let _ = next;
    if !variants.is_empty() { s.kv("Kind", "master playlist").kv("Variants", variants.len()); s.list("Variant streams", variants); s.list("Renditions", cap(rend, 20)); }
    else { s.kv("Kind", "media playlist").kv("Segments", segs).kv("Total duration", secs(dur)).kv("Ended (VOD)", yn(end)); }
    if let Some(e) = enc { s.kv("Encryption method", clip(&e, 20)); }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let k = kind(d).ok_or("not a playlist")?;
    let mut s = Section::new(label(d));
    let t = text(d);
    match k { F::M3u => m3u(t, &mut s), F::Hls => hls(t, &mut s), F::Pls => pls(t, &mut s), F::Xspf => xspf(t, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn m3u_and_pls() {
        let m = include_bytes!("testdata/pl_music.m3u");
        assert_eq!((kv(m, "Name").as_str(), kv(m, "Entries").as_str(), kv(m, "Local / remote").as_str(), kv(m, "Total duration (from EXTINF)").as_str()), ("Road Trip", "3", "2 / 1", "6:35.00"));
        assert_eq!(kv(m, "First titles"), "Artist One - First Song | Artist Two - Second Song | Radio Stream");
        assert!(!format!("{:?}", parse(m).unwrap()).contains("/home/user"));
        let p = include_bytes!("testdata/pl_set.pls");
        assert_eq!((kv(p, "Entries").as_str(), kv(p, "Local / remote").as_str(), kv(p, "Total duration").as_str(), kv(p, "First titles").as_str()), ("3", "2 / 1", "2:30.00", "One | Two | Three"));
    }

    #[test]
    fn hls_playlists() {
        let ma = include_bytes!("testdata/pl_master.m3u8");
        assert_eq!(label(ma), "HLS streaming playlist");
        assert_eq!((kv(ma, "Kind").as_str(), kv(ma, "Variants").as_str(), kv(ma, "Variant streams").as_str()), ("master playlist", "2", "800 kbit/s, 640x360, avc1.4d401e,mp4a.40.2 | 2400 kbit/s, 1280x720, avc1.64001f,mp4a.40.2"));
        assert_eq!(kv(ma, "Renditions"), "AUDIO: English (en) | SUBTITLES: Portuguese (pt)");
        let me = include_bytes!("testdata/pl_media.m3u8");
        assert_eq!((kv(me, "Segments").as_str(), kv(me, "Total duration").as_str(), kv(me, "Ended (VOD)").as_str(), kv(me, "Encryption method").as_str(), kv(me, "Target segment duration").as_str()), ("3", "0:22.52", "yes", "AES-128", "10 s"));
        assert!(!format!("{:?}", parse(me).unwrap()).contains("secret.key"));
    }

    #[test]
    fn xspf_and_non_playlists() {
        let x = br#"<?xml version="1.0"?><playlist version="1" xmlns="http://xspf.org/ns/0/"><title>Mix</title><trackList><track><title>A</title><duration>60000</duration></track><track><title>B</title></track></trackList></playlist>"#;
        assert_eq!((kv(x, "Name").as_str(), kv(x, "Entries").as_str(), kv(x, "Total duration").as_str()), ("Mix", "2", "1:00.00"));
        assert!(!sniff(b"<?xml version=\"1.0\"?><feed/>") && !sniff(b"hello") && !sniff(b""));
        for t in [&x[..40], b"#EXTM3U\n#EXTINF:abc", b"[playlist]\nFile1"] { let _ = parse(t); }
    }
}
