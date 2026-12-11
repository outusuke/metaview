//! MPEG program streams (.mpg, .mpeg, .vob): MPEG-1 or MPEG-2, video size and frame rate, audio, and the time span of the stream.
use crate::model::*;
use std::collections::BTreeMap;

const SCAN: usize = 4 << 20;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 14 && d.starts_with(&[0, 0, 1, 0xba]) && (d[4] & 0xc0 == 0x40 || d[4] & 0xf0 == 0x20) }

pub fn label(d: &[u8]) -> &'static str { if d.get(4).is_some_and(|b| b & 0xc0 == 0x40) { "MPEG-2 program stream" } else { "MPEG-1 system stream" } }

fn pts(d: &[u8], p: usize) -> Option<u64> {
    let q = if d.get(p + 6)? & 0xc0 == 0x80 {
        if d.get(p + 7)? & 0x80 == 0 { return None }
        p + 9
    } else {
        let mut q = p + 6;
        while *d.get(q)? == 0xff { q += 1 }
        if d.get(q)? & 0xc0 == 0x40 { q += 2 }
        if d.get(q)? & 0xf0 != 0x20 && d.get(q)? & 0xf0 != 0x30 { return None }
        q
    };
    let b: Vec<u64> = d.get(q..q + 5)?.iter().map(|&x| x as u64).collect();
    Some(((b[0] >> 1) & 7) << 30 | b[1] << 22 | ((b[2] >> 1) & 0x7f) << 15 | b[3] << 7 | b[4] >> 1)
}

fn payload_start(d: &[u8], p: usize) -> Option<usize> {
    let b = *d.get(p + 6)?;
    if b & 0xc0 == 0x80 { return Some(p + 9 + *d.get(p + 8)? as usize) }
    let mut q = p + 6;
    while *d.get(q)? == 0xff { q += 1 }
    if d.get(q)? & 0xc0 == 0x40 { q += 2 }
    Some(match d.get(q)? & 0xf0 { 0x20 => q + 5, 0x30 => q + 10, _ => q + 1 })
}

fn mpeg_audio(h: &[u8]) -> Option<String> {
    if h.len() < 4 || h[0] != 0xff || h[1] & 0xe0 != 0xe0 { return None }
    let (ver, layer) = ((h[1] >> 3) & 3, (h[1] >> 1) & 3);
    if ver == 1 || layer == 0 { return None }
    let (bi, si) = ((h[2] >> 4) as usize, ((h[2] >> 2) & 3) as usize);
    if bi == 0 || bi == 15 || si == 3 { return None }
    let v1 = ver == 3;
    let kbps = match (v1, layer) {
        (true, 3) => [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
        (true, 2) => [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
        (true, _) => [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
        (false, 3) => [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
        (false, _) => [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    }[bi];
    let rate = [[11025, 12000, 8000], [0, 0, 0], [22050, 24000, 16000], [44100, 48000, 32000]][ver as usize][si];
    Some(format!("MPEG audio layer {}, {} Hz, {}, {} kbit/s", 4 - layer, rate, if h[3] >> 6 == 3 { "mono" } else { "stereo" }, kbps))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not an MPEG program stream".into()) }
    let head = &d[..d.len().min(SCAN)];
    let mut s = Section::new("MPEG program stream");
    let v2 = d[4] & 0xc0 == 0x40;
    s.kv("System layer", if v2 { "MPEG-2 program stream" } else { "MPEG-1 system stream" });
    let (mut ids, mut video, mut audio, mut seq2): (BTreeMap<u8, usize>, Option<String>, Vec<(u8, String)>, bool) = Default::default();
    let mut i = 0;
    while i + 4 <= head.len() {
        if head[i] == 0 && head[i + 1] == 0 && head[i + 2] == 1 {
            let id = head[i + 3];
            match id {
                0xb3 if video.is_none() => if let Some(h) = head.get(i + 4..i + 11) {
                    let (w, ht) = ((h[0] as u32) << 4 | (h[1] >> 4) as u32, ((h[1] & 15) as u32) << 8 | h[2] as u32);
                    let fps = ["?", "23.976", "24", "25", "29.97", "30", "50", "59.94", "60"].get((h[3] & 15) as usize).copied().unwrap_or("?");
                    let br = (h[4] as u32) << 10 | (h[5] as u32) << 2 | (h[6] >> 6) as u32;
                    video = Some(format!("{w} x {ht}, {fps} fps{}", if br == 0x3ffff { String::new() } else { format!(", {} kbit/s nominal", br as u64 * 400 / 1000) }));
                },
                0xb5 if head.get(i + 4).is_some_and(|b| b >> 4 == 1) => seq2 = true,
                0xc0..=0xef | 0xbd | 0xbf => {
                    *ids.entry(id).or_default() += 1;
                    if (0xc0..=0xdf).contains(&id) && !audio.iter().any(|(a, _)| *a == id) {
                        if let Some(a) = payload_start(head, i).and_then(|s| head.get(s..s + 4)).and_then(mpeg_audio) { audio.push((id, a)); }
                    }
                }
                _ => {}
            }
            i += 4;
        } else { i += 1 }
    }
    if let Some(v) = video { s.kv("Video", format!("{} ({})", v, if seq2 { "MPEG-2" } else { "MPEG-1" })); }
    s.list("Audio streams", audio.into_iter().map(|(id, a)| format!("0x{id:02X}: {a}")).collect());
    let mut kinds = Vec::new();
    for (id, n) in &ids {
        kinds.push(format!("0x{id:02X} {} ({n} packets in first {})", match id { 0xe0..=0xef => "video", 0xc0..=0xdf => "MPEG audio", 0xbd => "private (AC-3, DTS, LPCM or subtitles)", _ => "navigation (DVD)" }, human_size(head.len() as u64)));
    }
    s.list("Elementary streams", kinds);
    if ids.contains_key(&0xbf) { s.kv("DVD navigation packs", "yes (VOB)"); }
    let is_pes = |id: u8| matches!(id, 0xc0..=0xdf | 0xe0..=0xef);
    let first = (0..head.len().saturating_sub(4)).filter(|&i| head[i..i + 3] == [0, 0, 1] && is_pes(head[i + 3])).filter_map(|i| pts(head, i)).take(8).min();
    let tail_from = d.len().saturating_sub(1 << 20);
    let tail = &d[tail_from..];
    let last = (0..tail.len().saturating_sub(4)).rev().filter(|&i| tail[i..i + 3] == [0, 0, 1] && is_pes(tail[i + 3])).filter_map(|i| pts(tail, i)).take(8).max();
    if let Some(a) = first { s.kv("First timestamp (PTS)", format!("{:.2} s", a as f64 / 90_000.0)); }
    if let (Some(a), Some(b)) = (first, last) { if b >= a { s.kv("Duration (PTS span)", format!("{:.2} s", (b - a) as f64 / 90_000.0)); } }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const M1: &[u8] = include_bytes!("testdata/clip_mpeg1.mpg");
    const M2: &[u8] = include_bytes!("testdata/clip_mpeg2.vob");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn mpeg1_and_mpeg2_match_ffprobe() {
        assert!(sniff(M1) && sniff(M2) && label(M1).contains("MPEG-1") && label(M2).contains("MPEG-2"));
        assert_eq!(kv(M1, "Video"), "128 x 96, 25 fps (MPEG-1)");
        assert_eq!(kv(M1, "Audio streams"), "0xC0: MPEG audio layer 2, 44100 Hz, mono, 64 kbit/s");
        assert_eq!(kv(M2, "Video"), "128 x 96, 25 fps (MPEG-2)");
        assert_eq!(kv(M2, "Audio streams"), "0xC0: MPEG audio layer 2, 48000 Hz, mono, 64 kbit/s");
        assert_eq!((kv(M1, "First timestamp (PTS)").as_str(), kv(M2, "First timestamp (PTS)").as_str()), ("0.53 s", "0.53 s"));
        assert_eq!((kv(M1, "Duration (PTS span)").as_str(), kv(M2, "Duration (PTS span)").as_str()), ("0.78 s", "0.93 s"));
    }

    #[test]
    fn rejects_other_data_and_survives_damage() {
        assert!(!sniff(&[0, 0, 1, 0xba, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0]) && !sniff(b"\0\0\x01\xb3 not a stream"));
        for f in [M1, M2] { for c in (0..f.len().min(6000)).step_by(3) { let _ = parse(&f[..c]); } }
        let mut m = M2.to_vec();
        for i in (14..800).step_by(7) { m[i] = 0xff; }
        let _ = parse(&m);
    }
}
