//! Ogg video (.ogv: Theora, VP8 and others): picture size, frame rate, audio tracks, duration and tags.
use crate::model::*;
use std::collections::BTreeMap;

fn bos_packets(d: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let (mut p, mut v) = (0usize, Vec::new());
    while d.get(p..p + 4) == Some(b"OggS") && v.len() < 16 {
        let (Some(&flags), Some(&n)) = (d.get(p + 5), d.get(p + 26)) else { break };
        let Some(tab) = d.get(p + 27..p + 27 + n as usize) else { break };
        let len: usize = tab.iter().map(|&x| x as usize).sum();
        if flags & 2 == 0 { break }
        let body = p + 27 + n as usize;
        v.push((le32(d, p + 14).unwrap_or(0), d.get(body..body + len).unwrap_or(&[]).to_vec()));
        p = body + len;
    }
    v
}

pub fn sniff(d: &[u8]) -> bool { bos_packets(d).iter().any(|(_, b)| b.starts_with(b"\x80theora") || b.starts_with(b"OVP80") || b.starts_with(b"\x01video\0\0\0") || b.starts_with(b"\x80kate")) }

pub fn label(_: &[u8]) -> &'static str { "Ogg video" }

#[derive(Default)]
struct Track { codec: String, detail: String, rate: f64, shift: u32, skip: u64, last: u64 }

fn be24(b: &[u8], o: usize) -> u32 { (b[o] as u32) << 16 | (b[o + 1] as u32) << 8 | b[o + 2] as u32 }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not an Ogg video file".into()) }
    let mut tracks: BTreeMap<u32, Track> = BTreeMap::new();
    for (serial, b) in bos_packets(d) {
        let mut t = Track::default();
        if b.starts_with(b"\x80theora") && b.len() >= 42 {
            let (n, dn) = (be32(&b, 22).unwrap_or(0), be32(&b, 26).unwrap_or(1));
            t.rate = if dn > 0 { n as f64 / dn as f64 } else { 0.0 };
            t.shift = ((be16(&b, 40).unwrap_or(0) >> 5) & 0x1f) as u32;
            t.codec = "Theora video".into();
            t.detail = format!("{} x {}, {:.3} fps, version {}.{}.{}", be24(&b, 14), be24(&b, 17), t.rate, b[7], b[8], b[9]);
        } else if b.starts_with(b"\x01vorbis") && b.len() >= 16 {
            t.rate = le32(&b, 12).unwrap_or(0) as f64;
            t.codec = "Vorbis audio".into();
            t.detail = format!("{} Hz, {} ch, nominal {} kbit/s", t.rate, b[11], le32(&b, 20).unwrap_or(0) / 1000);
        } else if b.starts_with(b"OpusHead") && b.len() >= 19 {
            t.rate = 48000.0;
            t.skip = le16(&b, 10).unwrap_or(0) as u64;
            t.codec = "Opus audio".into();
            t.detail = format!("{} ch, input rate {} Hz", b[9], le32(&b, 12).unwrap_or(0));
        } else if b.starts_with(b"Speex   ") && b.len() >= 44 {
            t.rate = le32(&b, 36).unwrap_or(0) as f64;
            t.codec = "Speex audio".into();
            t.detail = format!("{} Hz, {} ch", t.rate, le32(&b, 48).unwrap_or(0));
        } else if b.starts_with(b"\x7fFLAC") { t.codec = "FLAC audio".into(); }
        else if b.starts_with(b"OVP80") { t.codec = "VP8 video".into(); }
        else if b.starts_with(b"fishead") { t.codec = "Skeleton (index)".into(); }
        else if b.starts_with(b"\x80kate") { t.codec = "Kate (subtitles)".into(); }
        else if b.starts_with(b"\x01video\0\0\0") { t.codec = "OggUVS video".into(); }
        else { t.codec = "unknown".into(); }
        tracks.insert(serial, t);
    }
    let (mut p, mut pages, mut tags) = (0usize, 0u32, Vec::<String>::new());
    while d.get(p..p + 4) == Some(b"OggS") && pages < 2_000_000 {
        let Some(&n) = d.get(p + 26) else { break };
        let Some(tab) = d.get(p + 27..p + 27 + n as usize) else { break };
        let len: usize = tab.iter().map(|&x| x as usize).sum();
        let body = p + 27 + n as usize;
        let (serial, g) = (le32(d, p + 14).unwrap_or(0), le64(d, p + 6).unwrap_or(u64::MAX));
        if let Some(t) = tracks.get_mut(&serial) { if g != u64::MAX { t.last = t.last.max(g); } }
        let payload = d.get(body..(body + len).min(d.len())).unwrap_or(&[]);
        if d[p + 5] & 1 == 0 && tags.is_empty() {
            let c = if payload.starts_with(b"\x03vorbis") { Some(7) } else if payload.starts_with(b"\x81theora") { Some(7) } else if payload.starts_with(b"OpusTags") { Some(8) } else { None };
            if let Some(o) = c { tags = vorbis_comments(&payload[o..]); }
        }
        pages += 1;
        p = body + len;
    }
    let mut s = Section::new("Ogg video");
    let mut lines = Vec::new();
    let mut dur = 0f64;
    for t in tracks.values() {
        let secs = match (t.codec.as_str(), t.rate) {
            ("Theora video", r) if r > 0.0 && t.last > 0 => ((t.last >> t.shift) + (t.last & ((1 << t.shift) - 1))) as f64 / r,
            (_, r) if r > 0.0 && t.last > t.skip => (t.last - t.skip) as f64 / r,
            _ => 0.0,
        };
        dur = dur.max(secs);
        lines.push(if t.detail.is_empty() { t.codec.clone() } else { format!("{}: {}", t.codec, t.detail) });
    }
    if dur > 0.0 { s.kv("Duration", format!("{dur:.2} s")); }
    s.list("Tracks", lines);
    s.list("Tags", cap(tags, 30));
    s.kv("Pages", pages);
    Ok(vec![s])
}

fn vorbis_comments(b: &[u8]) -> Vec<String> {
    let mut v = Vec::new();
    let Some(vl) = le32(b, 0).map(|x| x as usize) else { return v };
    if let Some(vendor) = b.get(4..4 + vl.min(200)) { v.push(format!("vendor: {}", String::from_utf8_lossy(vendor).chars().filter(|c| !c.is_control()).collect::<String>())); }
    let (mut o, n) = (4 + vl, le32(b, 4 + vl).unwrap_or(0));
    o += 4;
    for _ in 0..n.min(100) {
        let Some(l) = le32(b, o).map(|x| x as usize) else { break };
        let Some(c) = b.get(o + 4..o + 4 + l.min(400)) else { break };
        v.push(String::from_utf8_lossy(c).chars().filter(|c| !c.is_control()).collect::<String>().replacen('=', ": ", 1));
        o += 4 + l;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    const O: &[u8] = include_bytes!("testdata/clip_theora.ogv");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_ffprobe() {
        assert!(sniff(O) && !sniff(b"OggS\0\x02") && label(O) == "Ogg video");
        assert_eq!(kv(O, "Duration"), "1.00 s");
        let t = kv(O, "Tracks");
        assert!(t.contains("Theora video: 128 x 96, 25.000 fps"), "{t}");
        assert!(t.contains("Vorbis audio: 44100 Hz, 1 ch"), "{t}");
        let g = kv(O, "Tags");
        assert!(g.contains("title: Clip title") && g.contains("artist: Someone") || g.contains("TITLE: Clip title"), "{g}");
    }

    #[test]
    fn damage_is_safe() {
        for c in (0..O.len()).step_by(61) { let _ = parse(&O[..c]); let _ = sniff(&O[..c]); }
        let mut m = O.to_vec();
        for i in (27..2000).step_by(9) { m[i] = 0xff; }
        let _ = parse(&m);
    }
}
