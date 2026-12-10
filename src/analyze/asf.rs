//! ASF / Windows Media (.wmv, .wma, .asf): duration, bitrate, streams, codecs, tags and DRM flag.
use crate::model::*;

const HEADER: &str = "75B22630-668E-11CF-A6D9-00AA0062CE6C";

fn guid(s: &str) -> [u8; 16] {
    let h: Vec<u8> = s.replace('-', "").as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect();
    let mut g = [0u8; 16];
    for (i, b) in [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15].iter().enumerate() { g[i] = h[*b]; }
    g
}

pub fn sniff(d: &[u8]) -> bool { d.len() >= 30 && d[..16] == guid(HEADER) }

pub fn label(d: &[u8]) -> &'static str {
    let has_video = parse(d).ok().is_some_and(|s| s[0].rows.iter().any(|(_, v)| matches!(v, Value::List(l) if l.iter().any(|x| x.contains("video")))));
    if has_video { "Windows Media video (ASF)" } else { "Windows Media audio (ASF)" }
}

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u).chars().filter(|c| !c.is_control()).take(200).collect()
}

fn acodec(tag: u16) -> String {
    match tag { 0x55 => "MP3".into(), 0x160 => "WMA v1".into(), 0x161 => "WMA v2".into(), 0x162 => "WMA Pro".into(), 0x163 => "WMA Lossless".into(), 1 => "PCM".into(), t => format!("0x{t:04X}") }
}

fn ft(t: u64) -> Option<String> {
    let s = (t / 10_000_000) as i64 - 11_644_473_600;
    (1..=4_102_444_800).contains(&s).then(|| fmt_unix(s))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not an ASF file".into()) }
    let (fileprops, stream, content, ext, codecs) = (guid("8CABDCA1-A947-11CF-8EE4-00C00C205365"), guid("B7DC0791-A9B7-11CF-8EE6-00C00C205365"), guid("75B22633-668E-11CF-A6D9-00AA0062CE6C"), guid("D2D0A440-E307-11D2-97F0-00A0C95EA850"), guid("86D15240-311D-11D0-A3A4-00A0C90348F6"));
    let (video, audio) = (guid("BC19EFC0-5B4D-11CF-A8FD-00805F5C442B"), guid("F8699E40-5B4D-11CF-A8FD-00805F5C442B"));
    let (drm1, drm2) = (guid("2211B3FB-BD23-11D2-B4B7-00A0C955FC6E"), guid("298AE614-2622-4C17-B935-DAE07EE9289C"));
    let mut s = Section::new("Windows Media");
    let (mut streams, mut tags, mut cl, mut drm) = (Vec::new(), Vec::new(), Vec::new(), false);
    let count = le32(d, 24).unwrap_or(0).min(10_000);
    let mut p = 30usize;
    for _ in 0..count {
        let (Some(g), Some(sz)) = (d.get(p..p + 16), le64(d, p + 16)) else { break };
        if sz < 24 { break }
        let b = &d[(p + 24).min(d.len())..p.saturating_add(sz as usize).min(d.len())];
        if g == fileprops && b.len() >= 80 {
            let (play, preroll) = (le64(b, 40).unwrap_or(0), le64(b, 56).unwrap_or(0));
            if play / 10_000 > preroll { s.kv("Duration (play time minus preroll)", format!("{:.2} s", (play as f64 / 1e7) - preroll as f64 / 1e3)); }
            if let Some(t) = le64(b, 24).and_then(ft) { s.kv("Created", t); }
            if let Some(br) = le32(b, 76) { s.kv("Maximum bitrate", format!("{} kbit/s", br / 1000)); }
            if le32(b, 64).unwrap_or(0) & 1 != 0 { s.kv("Broadcast", "yes (live stream)"); }
        } else if g == stream && b.len() >= 54 {
            let num = le16(b, 48).unwrap_or(0) & 0x7f;
            let data = &b[54..];
            if b[..16] == video && data.len() >= 11 + 20 {
                streams.push(format!("#{num} video, {} x {}, {}", le32(data, 0).unwrap_or(0), le32(data, 4).unwrap_or(0), String::from_utf8_lossy(&data[11 + 16..11 + 20]).chars().filter(|c| c.is_ascii_graphic()).collect::<String>()));
            } else if b[..16] == audio && data.len() >= 16 {
                streams.push(format!("#{num} audio, {}, {} Hz, {} ch, {} kbit/s", acodec(le16(data, 0).unwrap_or(0)), le32(data, 4).unwrap_or(0), le16(data, 2).unwrap_or(0), le32(data, 8).unwrap_or(0) as u64 * 8 / 1000));
            } else { streams.push(format!("#{num} other")); }
        } else if g == content && b.len() >= 10 {
            let mut o = 10usize;
            for (i, name) in ["Title", "Author", "Copyright", "Description", "Rating"].iter().enumerate() {
                let n = le16(b, i * 2).unwrap_or(0) as usize;
                if let Some(v) = b.get(o..o.saturating_add(n)) { let t = utf16(v); if !t.is_empty() { tags.push(format!("{name}: {t}")); } }
                o = o.saturating_add(n);
            }
        } else if g == ext && b.len() >= 2 {
            let (mut o, n) = (2usize, le16(b, 0).unwrap_or(0));
            for _ in 0..n.min(500) {
                let Some(nl) = le16(b, o).map(|x| x as usize) else { break };
                let Some(name) = b.get(o + 2..o + 2 + nl) else { break };
                o += 2 + nl;
                let (Some(ty), Some(vl)) = (le16(b, o), le16(b, o + 2)) else { break };
                let v = b.get(o + 4..o + 4 + vl as usize).unwrap_or(&[]);
                o += 4 + vl as usize;
                let val = match ty { 0 => utf16(v), 2 | 3 => le32(v, 0).unwrap_or(0).to_string(), 4 => le64(v, 0).unwrap_or(0).to_string(), 5 => le16(v, 0).unwrap_or(0).to_string(), _ => continue };
                tags.push(format!("{}: {}", utf16(name), val));
            }
        } else if g == codecs && b.len() >= 20 {
            let (mut o, n) = (20usize, le32(b, 16).unwrap_or(0));
            for _ in 0..n.min(50) {
                let Some(nl) = le16(b, o + 2).map(|x| x as usize * 2) else { break };
                let name = b.get(o + 4..o + 4 + nl).map(utf16).unwrap_or_default();
                let Some(dl) = le16(b, o + 4 + nl).map(|x| x as usize * 2) else { break };
                let il = le16(b, o + 6 + nl + dl).map(|x| x as usize).unwrap_or(0);
                cl.push(name);
                o += 8 + nl + dl + il;
            }
        } else if g == drm1 || g == drm2 { drm = true; }
        p = p.saturating_add(sz as usize);
    }
    s.list("Streams", streams);
    s.list("Codecs", cl.into_iter().filter(|c| !c.is_empty()).collect());
    s.list("Tags", cap(tags, 30));
    if drm { s.kv("Protection", "DRM-protected (content encryption object present)"); }
    if s.is_empty() { return Err("no ASF header found".into()) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const W: &[u8] = include_bytes!("testdata/clip_wm.wmv");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_ffprobe() {
        assert!(sniff(W) && !sniff(&W[1..]) && label(W).contains("video"));
        let s = parse(W).unwrap();
        let st = kv(&s, "Streams");
        assert!(st.contains("video, 128 x 96, MP43"), "{st}");
        assert!(st.contains("audio, WMA v2, 22050 Hz, 1 ch, 32 kbit/s"), "{st}");
        assert_eq!(kv(&s, "Duration"), "1.05 s");
        assert!(kv(&s, "Tags").contains("WM/EncodingSettings"));
    }

    #[test]
    fn damage_is_safe() {
        for c in (0..W.len()).step_by(11) { let _ = parse(&W[..c]); }
        let mut m = W.to_vec();
        for i in (24..600).step_by(3) { m[i] = 0xff; }
        let _ = parse(&m);
    }
}
