//! Extra audio details: MP3 stream and ID3 specifics (VBR or CBR, encoder, gapless data, chapters) and MP4 audio chapters.
use crate::model::*;

fn syncsafe(b: &[u8]) -> usize { b.iter().take(4).fold(0, |v, &x| (v << 7) | (x & 0x7f) as usize) }

fn ts(ms: u64) -> String { format!("{}:{:02}:{:02}.{:03}", ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000) }

fn text(b: &[u8]) -> String {
    let (enc, body) = match b.split_first() { Some(x) => x, None => return String::new() };
    let s = match enc { 1 | 2 => { let u: Vec<u16> = body.chunks_exact(2).map(|c| if body.starts_with(&[0xff, 0xfe]) || *enc == 1 && !body.starts_with(&[0xfe, 0xff]) { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect(); String::from_utf16_lossy(&u) } _ => String::from_utf8_lossy(body).into_owned() };
    s.chars().filter(|c| !c.is_control() && *c != '\u{feff}').take(120).collect()
}

fn chapters(d: &[u8], len: usize, ver: u8) -> Vec<(u32, String)> {
    let (mut p, mut out) = (10usize, vec![]);
    while p + 10 <= len.min(d.len()) && out.len() < 200 {
        let id = &d[p..p + 4];
        if id[0] == 0 { break }
        let sz = if ver == 4 { syncsafe(&d[p + 4..p + 8]) } else { u32::from_be_bytes(d[p + 4..p + 8].try_into().unwrap()) as usize };
        let Some(body) = d.get(p + 10..p + 10 + sz) else { break };
        if id == b"CHAP" {
            if let Some(z) = body.iter().position(|&b| b == 0) {
                let r = &body[z + 1..];
                if r.len() >= 16 {
                    let start = u32::from_be_bytes(r[..4].try_into().unwrap());
                    let mut q = 16; let mut title = String::new();
                    while q + 10 <= r.len() {
                        let fs = if ver == 4 { syncsafe(&r[q + 4..q + 8]) } else { u32::from_be_bytes(r[q + 4..q + 8].try_into().unwrap()) as usize };
                        if &r[q..q + 4] == b"TIT2" { title = text(r.get(q + 10..q + 10 + fs).unwrap_or(&[])); }
                        q += 10 + fs;
                    }
                    out.push((start, title));
                }
            }
        }
        p += 10 + sz;
    }
    out.sort();
    out
}

fn mp3(d: &[u8]) -> Option<Section> {
    let mut s = Section::new("MP3 details");
    let mut start = 0;
    let mut chaps = vec![];
    if d.starts_with(b"ID3") && d.len() > 10 {
        let (ver, size) = (d[3], syncsafe(&d[6..10]));
        s.kv("ID3v2 version", format!("2.{ver}.{}", d[4])).kv("ID3v2 tag size", human_size(size as u64 + 10));
        start = size + 10 + if d[5] & 0x10 != 0 { 10 } else { 0 };
        if (3..=4).contains(&ver) && d[5] & 0x80 == 0 { chaps = chapters(d, size + 10, ver); }
    }
    let tail = &d[d.len().saturating_sub(300)..];
    s.kv("ID3v1 tag", yn(d.len() > 128 && &d[d.len() - 128..d.len() - 125] == b"TAG"));
    if tail.windows(8).any(|w| w == b"APETAGEX") { s.kv("APE tag", "yes"); }
    let h = (start..start.saturating_add(8192).min(d.len().saturating_sub(4))).find(|&i| d[i] == 0xff && d[i + 1] & 0xe0 == 0xe0 && (d[i + 1] >> 3) & 3 != 1 && (d[i + 1] >> 1) & 3 != 0 && d[i + 2] >> 4 != 15 && (d[i + 2] >> 2) & 3 != 3)?;
    let (v, mode) = ((d[h + 1] >> 3) & 3, d[h + 3] >> 6);
    s.kv("Channel mode", ["stereo", "joint stereo", "dual channel", "mono"][mode as usize]);
    let side = match (v == 3, mode == 3) { (true, false) => 32, (true, true) => 17, (false, false) => 17, (false, true) => 9 };
    let x = h + 4 + if d[h + 1] & 1 == 0 { 2 } else { 0 } + side;
    match d.get(x..x + 4) {
        Some(b"Xing") | Some(b"Info") => {
            s.kv("Stream type", if &d[x..x + 4] == b"Xing" { "VBR (Xing header)" } else { "CBR (Info header)" });
            let flags = be32(d, x + 4)?;
            if flags & 1 != 0 { s.kv("Frames (from header)", be32(d, x + 8)?); }
            let l = x + 8 + (flags as usize & 1) * 4 + (flags as usize >> 1 & 1) * 4 + (flags as usize >> 2 & 1) * 100 + (flags as usize >> 3 & 1) * 4;
            if let Some(e) = d.get(l..l + 9).filter(|e| e.iter().all(|&c| c == 0 || (32..127).contains(&c)) && e[0] != 0) {
                s.kv("Encoder", String::from_utf8_lossy(e).trim_end_matches('\0').trim().to_string());
                if let Some(g) = d.get(l + 21..l + 24) { s.kv("Encoder delay / padding", format!("{} / {} samples", (g[0] as u32) << 4 | (g[1] as u32) >> 4, ((g[1] as u32) & 15) << 8 | g[2] as u32)); }
            }
        }
        Some(b"VBRI") => { s.kv("Stream type", "VBR (VBRI header)"); }
        _ => { s.kv("Stream type", "no length header (CBR assumed)"); }
    }
    s.list("Chapters", chaps.into_iter().map(|(t, n)| format!("{} {n}", ts(t as u64))).collect());
    Some(s)
}

pub fn sections(d: &[u8]) -> Vec<Section> {
    if d.get(4..8) == Some(b"ftyp") { return super::videometa::mp4(d).into_iter().filter_map(|s| { let c = s.rows.into_iter().find(|(k, _)| k.starts_with("Chapters"))?; let mut o = Section::new("Chapters"); o.rows.push(c); Some(o) }).collect() }
    if d.starts_with(b"ID3") || d.first() == Some(&0xff) { return mp3(d).into_iter().collect() }
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;
    const C: &[u8] = include_bytes!("testdata/am_chap.mp3");
    const V: &[u8] = include_bytes!("testdata/am_vbr.mp3");
    const M: &[u8] = include_bytes!("testdata/am_chap.m4a");

    fn kv(s: &[Section], key: &str) -> String {
        match s.first().and_then(|s| s.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn mp3_details_match_mutagen() {
        let c = sections(C);
        assert_eq!((kv(&c, "ID3v2 version").as_str(), kv(&c, "Stream type").as_str(), kv(&c, "Channel mode").as_str(), kv(&c, "ID3v1 tag").as_str()), ("2.3.0", "CBR (Info header)", "mono", "no"));
        assert_eq!(kv(&c, "Chapters"), "0:00:00.000 Intro | 0:00:00.500 Main");
        let v = sections(V);
        assert_eq!((kv(&v, "ID3v2 version").as_str(), kv(&v, "Stream type").as_str(), kv(&v, "Frames (from header)").as_str(), kv(&v, "Encoder").as_str()), ("2.4.0", "VBR (Xing header)", "78", "Lavc60.31"));
    }

    #[test]
    fn m4a_chapters_and_damage() {
        assert_eq!(kv(&sections(M), "Chapters"), "0:00:00.000 Intro | 0:00:00.500 Main");
        for f in [C, V, M] { for c in (0..f.len()).step_by(5) { let _ = sections(&f[..c]); } let mut m = f.to_vec(); for i in (0..m.len().min(3000)).step_by(7) { m[i] ^= 0x5a; } let _ = sections(&m); }
        assert!(sections(b"hello").is_empty());
    }
}
