//! Streaming containers: Flash Video (FLV) and MPEG transport streams (.ts / .m2ts).
use crate::model::*;
use std::collections::{BTreeMap, BTreeSet};

const TS_PACKET: usize = 188;
const MAX_FLV_TAGS: usize = 2_000_000;

pub fn sniff_flv(d: &[u8]) -> bool { d.len() >= 13 && d.starts_with(b"FLV\x01") && be32(d, 5) == Some(9) }

fn ts_stride(d: &[u8]) -> Option<(usize, usize)> {
    for (head, stride) in [(0usize, 188usize), (4, 192)] {
        if (0..4).all(|i| d.get(head + i * stride) == Some(&0x47)) { return Some((head, stride)) }
    }
    None
}

pub fn sniff_ts(d: &[u8]) -> bool { ts_stride(d).is_some() }

pub fn label_flv() -> &'static str { "Flash Video (FLV)" }

pub fn label_ts(d: &[u8]) -> &'static str { if ts_stride(d).is_some_and(|(_, s)| s == 192) { "Blu-ray / AVCHD transport stream (M2TS)" } else { "MPEG transport stream" } }

fn clip(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(100).collect() }

fn num(v: f64) -> String { if v.fract() == 0.0 { format!("{v:.0}") } else { format!("{v:.2}") } }

// ---------------------------------------------------------------- FLV

#[derive(Debug)]
enum Amf { Num(f64), Bool(bool), Str(String), Other }

fn amf_value(d: &[u8], p: &mut usize, depth: u8) -> Option<Amf> {
    let ty = *d.get(*p)?;
    *p += 1;
    Some(match ty {
        0 => { let v = f64::from_be_bytes(d.get(*p..*p + 8)?.try_into().ok()?); *p += 8; Amf::Num(v) }
        1 => { let v = *d.get(*p)? != 0; *p += 1; Amf::Bool(v) }
        2 => { let n = be16(d, *p)? as usize; let s = clip(d.get(*p + 2..*p + 2 + n)?); *p += 2 + n; Amf::Str(s) }
        3 | 8 => {
            if depth > 4 { return None }
            if ty == 8 { *p += 4 }
            while d.get(*p..*p + 3)? != [0, 0, 9] { let n = be16(d, *p)? as usize; *p += 2 + n; amf_value(d, p, depth + 1)?; }
            *p += 3;
            Amf::Other
        }
        5 | 6 => Amf::Other,
        _ => return None,
    })
}

fn flv_meta(body: &[u8]) -> Vec<(String, Amf)> {
    let mut p = 0;
    let mut out = Vec::new();
    if amf_value(body, &mut p, 0).is_none() { return out }
    if body.get(p) != Some(&8) { return out }
    p += 5;
    while body.get(p..p + 3).is_some_and(|e| e != [0, 0, 9]) && out.len() < 100 {
        let Some(n) = be16(body, p) else { break };
        let n = n as usize;
        let Some(key) = body.get(p + 2..p + 2 + n) else { break };
        let key = clip(key);
        p += 2 + n;
        match amf_value(body, &mut p, 1) { Some(v) => out.push((key, v)), None => break }
    }
    out
}

pub fn parse_flv(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff_flv(d) { return Err("not an FLV file".into()) }
    let flags = d[4];
    let (mut p, mut tags, mut last_ts) = (9usize, [0usize; 3], 0u32);
    let (mut audio, mut video, mut meta) = (None::<u8>, None::<u8>, Vec::new());
    while p + 15 <= d.len() && tags.iter().sum::<usize>() < MAX_FLV_TAGS {
        let ty = d[p + 4];
        let size = (d[p + 5] as usize) << 16 | (d[p + 6] as usize) << 8 | d[p + 7] as usize;
        let ts = (d[p + 11] as u32) << 24 | (d[p + 8] as u32) << 16 | (d[p + 9] as u32) << 8 | d[p + 10] as u32;
        let Some(body) = d.get(p + 15..p + 15 + size) else { break };
        match ty {
            8 => { tags[0] += 1; if audio.is_none() { audio = body.first().copied() } last_ts = last_ts.max(ts) }
            9 => { tags[1] += 1; if video.is_none() { video = body.first().copied() } last_ts = last_ts.max(ts) }
            18 => { tags[2] += 1; if meta.is_empty() { meta = flv_meta(body) } }
            _ => {}
        }
        p += 11 + size + 4;
    }
    let mut s = Section::new("Flash Video");
    s.kv("Version", d[3]).kv("Declares", [(4u8, "audio"), (1, "video")].iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(" + "));
    s.kv("Tags", format!("{} audio, {} video, {} script", tags[0], tags[1], tags[2])).kv("Last timestamp", format!("{:.2} s", last_ts as f64 / 1000.0));
    if let Some(b) = video {
        s.kv("Video codec", match b & 0x0f { 2 => "Sorenson H.263", 3 => "Screen video", 4 => "VP6", 5 => "VP6 with alpha", 6 => "Screen video 2", 7 => "H.264 (AVC)", 12 => "H.265 (HEVC)", _ => "other" });
    }
    if let Some(b) = audio {
        s.kv("Audio codec", match b >> 4 { 0 => "PCM", 1 => "ADPCM", 2 => "MP3", 3 => "PCM (little-endian)", 4 | 5 | 6 => "Nellymoser", 10 => "AAC", 11 => "Speex", 14 => "MP3 (8 kHz)", _ => "other" });
        s.kv("Audio channels (tag header)", if b & 1 == 1 { "stereo" } else { "mono" });
    }
    let mut m = Section::new("FLV metadata (onMetaData)");
    for (k, v) in &meta {
        let val = match v { Amf::Num(n) => num(*n), Amf::Bool(b) => yn(*b).to_string(), Amf::Str(t) => t.clone(), Amf::Other => continue };
        m.kv(k, val);
    }
    let mut out = vec![s];
    if !m.is_empty() { out.push(m); }
    Ok(out)
}

// ---------------------------------------------------------------- MPEG-TS

fn stream_type(t: u8) -> &'static str {
    match t { 0x01 => "MPEG-1 video", 0x02 => "MPEG-2 video", 0x03 => "MPEG-1 audio", 0x04 => "MPEG-2 audio", 0x06 => "private data (subtitles / AC-3 / DTS)", 0x0f => "AAC (ADTS)", 0x11 => "AAC (LATM)", 0x15 => "timed metadata", 0x1b => "H.264 video", 0x24 => "H.265 video", 0x81 => "AC-3 audio", 0x82 | 0x8a => "DTS audio", 0x87 => "E-AC-3 audio", 0x86 => "SCTE-35 cue", 0x90 => "PGS subtitles", _ => "other" }
}

fn section_at(pkt: &[u8]) -> Option<&[u8]> {
    if pkt[1] & 0x40 == 0 { return None }
    let mut o = 4;
    if pkt[3] & 0x20 != 0 { o += 1 + *pkt.get(4)? as usize }
    if pkt[3] & 0x10 == 0 { return None }
    let ptr = *pkt.get(o)? as usize;
    pkt.get(o + 1 + ptr..)
}

pub fn parse_ts(d: &[u8]) -> Result<Vec<Section>, String> {
    let (head, stride) = ts_stride(d).ok_or("not an MPEG transport stream")?;
    let (mut pmts, mut streams, mut programs): (BTreeSet<u16>, BTreeMap<u16, (u8, u16)>, BTreeMap<u16, u16>) = (BTreeSet::new(), BTreeMap::new(), BTreeMap::new());
    let (mut pids, mut errors, mut count, mut sync_lost) = (BTreeMap::<u16, usize>::new(), 0usize, 0usize, false);
    let (mut service, mut provider) = (None::<String>, None::<String>);
    let (mut pcr_pid, mut first_pcr, mut last_pcr) = (None::<u16>, None::<u64>, None::<u64>);
    let mut i = head;
    while i + TS_PACKET <= d.len() {
        let pkt = &d[i..i + TS_PACKET];
        i += stride;
        if pkt[0] != 0x47 { sync_lost = true; break }
        count += 1;
        let pid = ((pkt[1] & 0x1f) as u16) << 8 | pkt[2] as u16;
        if pkt[1] & 0x80 != 0 { errors += 1 }
        *pids.entry(pid).or_default() += 1;
        if pcr_pid == Some(pid) && pkt[3] & 0x20 != 0 && pkt[4] >= 7 && pkt[5] & 0x10 != 0 {
            let b = &pkt[6..12];
            let base = (b[0] as u64) << 25 | (b[1] as u64) << 17 | (b[2] as u64) << 9 | (b[3] as u64) << 1 | (b[4] as u64) >> 7;
            let ext = ((b[4] as u64) & 1) << 8 | b[5] as u64;
            let v = base * 300 + ext;
            first_pcr.get_or_insert(v);
            last_pcr = Some(v);
        }
        if pid == 0 || pmts.contains(&pid) || pid == 0x11 {
            let Some(sec) = section_at(pkt) else { continue };
            if sec.len() < 8 { continue }
            let len = ((sec[1] & 0x0f) as usize) << 8 | sec[2] as usize;
            let body = &sec[..(3 + len).min(sec.len())];
            match (pid, sec[0]) {
                (0, 0x00) => { for e in body.get(8..body.len().saturating_sub(4)).unwrap_or(&[]).chunks_exact(4) { let (n, p) = (u16::from_be_bytes([e[0], e[1]]), ((e[2] & 0x1f) as u16) << 8 | e[3] as u16); if n != 0 && pmts.len() < 64 { pmts.insert(p); programs.insert(p, n); } } }
                (_, 0x02) if body.len() >= 16 => {
                    if pcr_pid.is_none() { pcr_pid = Some(((body[8] & 0x1f) as u16) << 8 | body[9] as u16) }
                    let pil = ((body[10] & 0x0f) as usize) << 8 | body[11] as usize;
                    let mut q = 12 + pil;
                    while q + 5 <= body.len().saturating_sub(4) && streams.len() < 64 {
                        let (ty, es) = (body[q], ((body[q + 1] & 0x1f) as u16) << 8 | body[q + 2] as u16);
                        let il = ((body[q + 3] & 0x0f) as usize) << 8 | body[q + 4] as usize;
                        streams.insert(es, (ty, programs.get(&pid).copied().unwrap_or(0)));
                        q += 5 + il;
                    }
                }
                (0x11, 0x42) if body.len() > 20 => {
                    let mut q = 11;
                    while q + 5 <= body.len().saturating_sub(4) {
                        let dl = ((body[q + 3] & 0x0f) as usize) << 8 | body[q + 4] as usize;
                        let mut r = q + 5;
                        while r + 2 <= (q + 5 + dl).min(body.len()) {
                            let (tag, l) = (body[r], body[r + 1] as usize);
                            if tag == 0x48 && r + 4 <= body.len() {
                                let pl = body[r + 3] as usize;
                                provider.get_or_insert_with(|| clip(body.get(r + 4..r + 4 + pl).unwrap_or(&[])));
                                let sl = *body.get(r + 4 + pl).unwrap_or(&0) as usize;
                                service.get_or_insert_with(|| clip(body.get(r + 5 + pl..r + 5 + pl + sl).unwrap_or(&[])));
                            }
                            r += 2 + l;
                        }
                        q += 5 + dl;
                    }
                }
                _ => {}
            }
        }
    }
    let mut s = Section::new("MPEG transport stream");
    s.kv("Packet size", format!("{stride} bytes{}", if stride == 192 { " (with timestamp prefix)" } else { "" })).kv("Packets", count);
    if sync_lost { s.kv("Note", "sync byte lost partway through; counts cover the readable part"); }
    if errors > 0 { s.kv("Transport errors flagged", errors); }
    if let Some(v) = service.filter(|v| !v.is_empty()) { s.kv("Service name", v); }
    if let Some(v) = provider.filter(|v| !v.is_empty()) { s.kv("Service provider", v); }
    s.kv("Programs", programs.len());
    if let (Some(a), Some(b)) = (first_pcr, last_pcr) { if b > a { let secs = (b - a) as f64 / 27e6; s.kv("Duration (PCR span)", format!("{secs:.1} s")); s.kv("Average bitrate", format!("{:.0} kbit/s", d.len() as f64 * 8.0 / secs / 1000.0)); } }
    s.list("Elementary streams", streams.iter().map(|(pid, (ty, _))| format!("PID {pid:#06x}: {}", stream_type(*ty))).collect());
    s.kv("Distinct PIDs", pids.len());
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLV: &[u8] = include_bytes!("testdata/vid_test.flv");
    const TS: &[u8] = include_bytes!("testdata/vid_test.ts");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn flv_matches_ffprobe() {
        assert!(sniff_flv(FLV) && !sniff_flv(b"FLV\x01") && label_flv() == "Flash Video (FLV)");
        let s = parse_flv(FLV).unwrap();
        assert_eq!((kv(&s, "Flash Video", "Video codec").as_str(), kv(&s, "Flash Video", "Audio codec").as_str(), kv(&s, "Flash Video", "Declares").as_str()), ("Sorenson H.263", "AAC", "audio + video"));
        let m = "FLV metadata (onMetaData)";
        assert_eq!((kv(&s, m, "width").as_str(), kv(&s, m, "height").as_str(), kv(&s, m, "framerate").as_str(), kv(&s, m, "audiosamplerate").as_str(), kv(&s, m, "title").as_str()), ("64", "48", "10", "44100", "Flv Test"));
        assert_eq!(kv(&s, m, "duration"), "2.02");
        assert!(kv(&s, m, "encoder").starts_with("Lavf"));
    }

    #[test]
    fn transport_stream_matches_ffprobe() {
        assert!(sniff_ts(TS) && !sniff_ts(&TS[1..]) && label_ts(TS) == "MPEG transport stream");
        let s = parse_ts(TS).unwrap();
        let t = "MPEG transport stream";
        assert_eq!((kv(&s, t, "Packets").as_str(), kv(&s, t, "Programs").as_str(), kv(&s, t, "Service name").as_str(), kv(&s, t, "Service provider").as_str()), ("651", "1", "TS Test", "Prov"));
        assert_eq!(kv(&s, t, "Elementary streams"), "PID 0x0100: MPEG-2 video | PID 0x0101: MPEG-1 audio");
        assert_eq!(kv(&s, t, "Duration (PCR span)"), "1.9 s");
    }

    #[test]
    fn m2ts_prefix_and_damage() {
        let m2: Vec<u8> = TS.chunks(188).flat_map(|c| [&[0u8; 4][..], c].concat()).collect();
        assert!(sniff_ts(&m2) && label_ts(&m2).contains("M2TS"));
        assert_eq!(kv(&parse_ts(&m2).unwrap(), "MPEG transport stream", "Packets"), "651");
        for f in [FLV, TS] { for cut in (0..f.len().min(6000)).step_by(7) { let _ = sniff_flv(&f[..cut]); let _ = parse_flv(&f[..cut]); let _ = parse_ts(&f[..cut]); } }
        let mut b = FLV.to_vec(); for i in (20..400).step_by(3) { b[i] ^= 0x55; } let _ = parse_flv(&b);
    }
}
