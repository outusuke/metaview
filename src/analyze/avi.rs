//! AVI (RIFF) movies: frame size and rate, duration and the video and audio codecs, read from the header lists.
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool { d.len() >= 12 && &d[..4] == b"RIFF" && matches!(&d[8..12], b"AVI " | b"AVIX") }

pub fn label(_: &[u8]) -> &'static str { "AVI video" }

fn vcodec(f: &[u8]) -> String {
    let t = String::from_utf8_lossy(f).trim_end().to_string();
    let n = match t.to_ascii_uppercase().as_str() {
        "FMP4" | "MP4V" | "XVID" | "DIVX" | "DX50" | "DIV4" | "MP4S" => "MPEG-4 Part 2",
        "MP42" | "MP43" | "DIV3" | "DIV2" | "MPG4" => "MS MPEG-4",
        "H264" | "X264" | "AVC1" => "H.264",
        "MJPG" => "Motion JPEG",
        "WMV1" | "WMV2" | "WMV3" => "Windows Media Video",
        "HFYU" => "HuffYUV",
        "I420" | "YV12" | "YUY2" | "UYVY" | "DIB" => "uncompressed",
        _ => "",
    };
    if n.is_empty() { t } else { format!("{t} ({n})") }
}

fn acodec(tag: u16) -> String {
    let n = match tag {
        1 => "PCM", 2 => "MS ADPCM", 3 => "IEEE float", 6 => "A-law", 7 => "mu-law", 0x11 => "IMA ADPCM", 0x50 => "MP2", 0x55 => "MP3",
        0xff | 0x1610 => "AAC", 0x160 => "WMA v1", 0x161 => "WMA v2", 0x162 => "WMA Pro", 0x2000 => "AC-3", 0x2001 => "DTS", 0xfffe => "extensible",
        _ => return format!("0x{tag:04X}"),
    };
    format!("{n} (0x{tag:04X})")
}

#[derive(Default)]
struct Stream { kind: [u8; 4], handler: [u8; 4], scale: u32, rate: u32, length: u32, line: String, name: String }

fn walk(d: &[u8], depth: u8, strs: &mut Vec<Stream>, main: &mut Option<Vec<u8>>, info: &mut Vec<String>, odml: &mut bool) {
    let mut p = 0;
    while p + 8 <= d.len() {
        let id = &d[p..p + 4];
        let n = le32(d, p + 4).unwrap_or(0) as usize;
        let body = &d[p + 8..(p + 8).saturating_add(n).min(d.len())];
        match id {
            b"LIST" if body.len() >= 4 && depth < 4 => match &body[..4] {
                b"hdrl" | b"strl" | b"INFO" | b"odml" => {
                    if &body[..4] == b"strl" { strs.push(Stream::default()); }
                    if &body[..4] == b"odml" { *odml = true; }
                    walk(&body[4..], depth + 1, strs, main, info, odml)
                }
                _ => {}
            },
            b"avih" => *main = Some(body.to_vec()),
            b"strh" if body.len() >= 36 => if let Some(s) = strs.last_mut() {
                s.kind = body[..4].try_into().unwrap();
                s.handler = body[4..8].try_into().unwrap();
                (s.scale, s.rate, s.length) = (le32(body, 20).unwrap_or(0), le32(body, 24).unwrap_or(0), le32(body, 32).unwrap_or(0));
            },
            b"strf" => if let Some(s) = strs.last_mut() {
                s.line = if &s.kind == b"vids" && body.len() >= 20 { format!("{} bit, {}", le16(body, 14).unwrap_or(0), vcodec(&body[16..20])) }
                    else if &s.kind == b"auds" && body.len() >= 16 { format!("{}, {} Hz, {} ch, {} kbit/s", acodec(le16(body, 0).unwrap_or(0)), le32(body, 4).unwrap_or(0), le16(body, 2).unwrap_or(0), le32(body, 8).unwrap_or(0) as u64 * 8 / 1000) }
                    else { String::new() };
            },
            b"strn" => if let Some(s) = strs.last_mut() { s.name = String::from_utf8_lossy(body).trim_end_matches('\0').chars().filter(|c| !c.is_control()).take(80).collect() },
            [b'I', _, _, _] if depth > 0 && body.len() < 400 => info.push(format!("{}: {}", String::from_utf8_lossy(id), String::from_utf8_lossy(body).trim_end_matches('\0').chars().filter(|c| !c.is_control()).collect::<String>())),
            _ => {}
        }
        p = (p + 8).saturating_add(n).saturating_add(n & 1);
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not an AVI file".into()) }
    let (mut strs, mut main, mut info, mut odml) = (Vec::new(), None, Vec::new(), false);
    walk(&d[12..], 0, &mut strs, &mut main, &mut info, &mut odml);
    let mut s = Section::new("AVI");
    if let Some(m) = &main {
        let (us, frames) = (le32(m, 0).unwrap_or(0), le32(m, 16).unwrap_or(0));
        s.kv("Frame size", format!("{} x {}", le32(m, 32).unwrap_or(0), le32(m, 36).unwrap_or(0)));
        if us > 0 { s.kv("Frame rate", format!("{:.3} fps", 1e6 / us as f64)).kv("Frames", frames).kv("Duration", format!("{:.2} s", frames as f64 * us as f64 / 1e6)); }
        s.kv("Index (idx1)", yn(m.len() >= 16 && le32(m, 12).unwrap_or(0) & 0x10 != 0));
    }
    if odml { s.kv("OpenDML", "yes (files over 1 GB are split into RIFF AVIX parts)"); }
    let rows: Vec<String> = strs.iter().enumerate().filter(|(_, t)| &t.kind == b"vids" || &t.kind == b"auds").map(|(i, t)| {
        let k = if &t.kind == b"vids" { format!("video, {:.3} fps, {} frames", if t.scale > 0 { t.rate as f64 / t.scale as f64 } else { 0.0 }, t.length) } else { "audio".into() };
        format!("#{i} {k}: {}{}", t.line, if t.name.is_empty() { String::new() } else { format!("  \"{}\"", t.name) })
    }).collect();
    s.list("Streams", rows);
    s.list("Metadata", cap(info, 20));
    if s.is_empty() { return Err("no AVI header found".into()) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &[u8] = include_bytes!("testdata/clip_mpeg4.avi");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_ffprobe() {
        assert!(sniff(A) && !sniff(b"RIFF\0\0\0\0WAVE"));
        let s = parse(A).unwrap();
        assert_eq!((kv(&s, "Frame size").as_str(), kv(&s, "Frame rate").as_str(), kv(&s, "Frames").as_str(), kv(&s, "Duration").as_str()), ("128 x 96", "10.000 fps", "11", "1.10 s"));
        let st = kv(&s, "Streams");
        assert!(st.contains("#0 video, 10.000 fps, 11 frames: 24 bit, FMP4 (MPEG-4 Part 2)"), "{st}");
        assert!(st.contains("#1 audio: MP3 (0x0055), 22050 Hz, 1 ch, 32 kbit/s"), "{st}");
        assert!(kv(&s, "Metadata").contains("ISFT: Lavf"));
    }

    #[test]
    fn damage_is_safe() {
        for c in (0..A.len()).step_by(7) { let _ = parse(&A[..c]); }
        let mut m = A.to_vec();
        for i in (12..400).step_by(5) { m[i] = 0xff; }
        let _ = parse(&m);
    }
}
