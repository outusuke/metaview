//! Audio formats without a tag library: AC-3, E-AC-3, DTS, CAF, Sun/NeXT AU, Creative VOC and TTA.
use crate::model::*;

#[derive(PartialEq, Clone, Copy)]
enum F { Ac3, Eac3, Dts, Caf, Au, Voc, Tta }

const AC3_RATES: [u32; 3] = [48000, 44100, 32000];
const AC3_KBPS: [u32; 19] = [32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 576, 640];
const AC3_WORDS: [[u16; 38]; 3] = [
    [64, 64, 80, 80, 96, 96, 112, 112, 128, 128, 160, 160, 192, 192, 224, 224, 256, 256, 320, 320, 384, 384, 448, 448, 512, 512, 640, 640, 768, 768, 896, 896, 1024, 1024, 1152, 1152, 1280, 1280],
    [69, 70, 87, 88, 104, 105, 121, 122, 139, 140, 174, 175, 208, 209, 243, 244, 278, 279, 348, 349, 417, 418, 487, 488, 557, 558, 696, 697, 835, 836, 975, 976, 1114, 1115, 1253, 1254, 1393, 1394],
    [96, 96, 120, 120, 144, 144, 168, 168, 192, 192, 240, 240, 288, 288, 336, 336, 384, 384, 480, 480, 576, 576, 672, 672, 768, 768, 960, 960, 1152, 1152, 1344, 1344, 1536, 1536, 1728, 1728, 1920, 1920],
];
const ACMOD_CH: [u32; 8] = [2, 1, 2, 3, 3, 4, 4, 5];

fn layout(ch: u32, lfe: bool) -> String {
    match (ch, lfe) { (1, false) => "mono".into(), (2, false) => "stereo".into(), (c, l) => format!("{}.{}", c, l as u32) }
}

fn ac3_frame(d: &[u8], p: usize) -> Option<(usize, u32)> {
    let h = d.get(p..p + 8)?;
    let (fs, code) = ((h[4] >> 6) as usize, (h[4] & 63) as usize);
    (h[0] == 0x0b && h[1] == 0x77 && fs < 3 && code < 38 && h[5] >> 3 <= 10).then(|| (AC3_WORDS[fs][code] as usize * 2, AC3_RATES[fs]))
}

fn eac3_frame(d: &[u8], p: usize) -> Option<(usize, u32, u32, bool)> {
    let h = d.get(p..p + 8)?;
    if h[0] != 0x0b || h[1] != 0x77 || h[5] >> 3 <= 10 || h[5] >> 3 > 16 { return None }
    let (fscod, blocks, rate) = if h[4] >> 6 == 3 { (3, 6, [24000, 22050, 16000].get(((h[4] >> 4) & 3) as usize).copied()?) } else { (h[4] >> 6, [1, 2, 3, 6][((h[4] >> 4) & 3) as usize], AC3_RATES[(h[4] >> 6) as usize]) };
    let _ = fscod;
    Some(((((h[2] as usize & 7) << 8 | h[3] as usize) + 1) * 2, rate, blocks, h[2] >> 6 == 1))
}

fn dts_frame(d: &[u8], p: usize) -> Option<(usize, u32, u32, u32, u32)> {
    let h = d.get(p..p + 10)?;
    if h[..4] != [0x7f, 0xfe, 0x80, 0x01] { return None }
    let bits = u64::from_be_bytes(h[2..10].try_into().ok()?) << 16;
    let f = |from: u32, n: u32| ((bits >> (64 - from - n)) & ((1 << n) - 1)) as u32;
    let (nblks, fsize, amode, sfreq, rate) = (f(7, 7), f(14, 14), f(28, 6), f(34, 4), f(38, 5));
    let hz = [0, 8000, 16000, 32000, 0, 0, 11025, 22050, 44100, 0, 0, 12000, 24000, 48000, 0, 0][sfreq as usize];
    (nblks >= 5 && fsize >= 95 && hz != 0).then_some((fsize as usize + 1, hz, (nblks + 1) * 32, amode, rate))
}

fn next_is(d: &[u8], n: usize, sync: &[u8]) -> bool { d.len() == n || d.get(n..n + sync.len()) == Some(sync) }

fn which(d: &[u8]) -> Option<F> {
    if d.len() < 16 { return None }
    if let Some((n, ..)) = eac3_frame(d, 0) { if n >= 8 && next_is(d, n, &[0x0b, 0x77]) { return Some(F::Eac3) } }
    if let Some((n, _)) = ac3_frame(d, 0) { if next_is(d, n, &[0x0b, 0x77]) { return Some(F::Ac3) } }
    if let Some((n, ..)) = dts_frame(d, 0) { if next_is(d, n, &[0x7f, 0xfe, 0x80, 0x01]) { return Some(F::Dts) } }
    if d.starts_with(b"caff\0\x01") && d.len() >= 20 && &d[8..12] == b"desc" { Some(F::Caf) }
    else if d.starts_with(b".snd") && be32(d, 4).is_some_and(|o| o >= 24) && be32(d, 20).is_some_and(|c| (1..=64).contains(&c)) { Some(F::Au) }
    else if d.len() >= 26 && d.starts_with(b"Creative Voice File\x1a") { Some(F::Voc) }
    else if d.starts_with(b"TTA1") && d.len() >= 22 && matches!(le16(d, 4), Some(1 | 2)) { Some(F::Tta) }
    else { None }
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) {
        Some(F::Ac3) => "Dolby Digital (AC-3) audio", Some(F::Eac3) => "Dolby Digital Plus (E-AC-3) audio", Some(F::Dts) => "DTS audio", Some(F::Caf) => "Core Audio Format (CAF)",
        Some(F::Au) => "Sun/NeXT audio (AU)", Some(F::Voc) => "Creative Voice File (VOC)", Some(F::Tta) => "TTA lossless audio", None => "Audio",
    }
}

fn secs(s: f64) -> String { format!("{s:.2} s") }

fn ac3(d: &[u8], s: &mut Section) {
    let (_, hz) = ac3_frame(d, 0).unwrap();
    let h = &d[..8];
    let acmod = (h[6] >> 5) as usize;
    let mut bit = 3;
    let mut skip = |n: u32, on: bool| if on { bit += n };
    skip(2, acmod & 1 != 0 && acmod != 1);
    skip(2, acmod & 4 != 0);
    skip(2, acmod == 2);
    let lfe = (u16::from_be_bytes([h[6], h[7]]) >> (15 - bit)) & 1 == 1;
    let code = (h[4] & 63) as usize;
    s.kv("Codec", format!("Dolby Digital (AC-3), bsid {}", h[5] >> 3)).kv("Sample rate", format!("{hz} Hz")).kv("Channels", layout(ACMOD_CH[acmod], lfe)).kv("Bitrate", format!("{} kbit/s", AC3_KBPS[code / 2]));
    let (mut p, mut n) = (0, 0u64);
    while let Some((len, _)) = ac3_frame(d, p) { n += 1; p += len; if n > 5_000_000 { break } }
    s.kv("Frames", n).kv("Duration", secs(n as f64 * 1536.0 / hz as f64));
    if p < d.len() { s.kv("Note", "data after the last complete frame was not counted"); }
}

fn eac3(d: &[u8], s: &mut Section) {
    let (_, hz, blocks, _) = eac3_frame(d, 0).unwrap();
    let (acmod, lfe) = ((d[4] >> 1) & 7, d[4] & 1 == 1);
    let (mut p, mut n, mut bytes) = (0, 0u64, 0usize);
    while let Some((len, _, _, dep)) = eac3_frame(d, p) { if !dep { n += 1; } bytes += len; p += len; if n > 5_000_000 { break } }
    let dur = n as f64 * 256.0 * blocks as f64 / hz as f64;
    s.kv("Codec", "Dolby Digital Plus (E-AC-3)").kv("Sample rate", format!("{hz} Hz")).kv("Channels (first substream)", layout(ACMOD_CH[acmod as usize], lfe));
    s.kv("Frames", n).kv("Duration", secs(dur));
    if dur > 0.0 { s.kv("Bitrate", format!("{} kbit/s", (bytes as f64 * 8.0 / dur / 1000.0).round())); }
}

fn dts(d: &[u8], s: &mut Section) {
    let (_, hz, samples, amode, rate) = dts_frame(d, 0).unwrap();
    let kbps = [32, 56, 64, 96, 112, 128, 192, 224, 256, 320, 384, 448, 512, 576, 640, 768, 960, 1024, 1152, 1280, 1344, 1408, 1411, 1472, 1536, 1920, 2048, 3072, 3840][..].get(rate as usize).map(|k| format!("{k} kbit/s")).unwrap_or_else(|| "open / variable / lossless".into());
    let ch = [1, 2, 2, 2, 2, 3, 3, 4, 4, 5, 6, 6, 6, 7, 8, 8].get(amode as usize).copied().unwrap_or(0);
    let (mut p, mut n) = (0, 0u64);
    while let Some((len, ..)) = dts_frame(d, p) { n += 1; p += len; if n > 5_000_000 { break } }
    s.kv("Codec", "DTS core (16-bit big-endian stream)").kv("Sample rate", format!("{hz} Hz")).kv("Channels (core, without LFE)", ch).kv("Core bitrate", kbps);
    s.kv("Frames", n).kv("Duration", secs(n as f64 * samples as f64 / hz as f64));
}

fn caf(d: &[u8], s: &mut Section) {
    let (mut p, mut rate, mut bpp, mut fpp, mut data, mut valid) = (8usize, 0f64, 0u32, 0u32, None::<u64>, None::<u64>);
    s.kv("Container", "Core Audio Format");
    for _ in 0..64 {
        let (Some(t), Some(sz)) = (d.get(p..p + 4), d.get(p + 4..p + 12).map(|b| i64::from_be_bytes(b.try_into().unwrap()))) else { break };
        let body = p + 12;
        let blen = if sz < 0 { d.len().saturating_sub(body) } else { (sz as usize).min(d.len().saturating_sub(body)) };
        let b = &d[body.min(d.len())..body.min(d.len()) + blen];
        match t {
            b"desc" if b.len() >= 32 => {
                rate = f64::from_be_bytes(b[..8].try_into().unwrap());
                bpp = be32(b, 16).unwrap_or(0); fpp = be32(b, 20).unwrap_or(0);
                s.kv("Format", String::from_utf8_lossy(&b[8..12]).trim().to_string()).kv("Sample rate", format!("{rate} Hz")).kv("Channels", be32(b, 24).unwrap_or(0)).kv("Bits per channel", be32(b, 28).unwrap_or(0));
            }
            b"data" => data = Some(blen as u64),
            b"pakt" if b.len() >= 24 => valid = Some(u64::from_be_bytes(b[8..16].try_into().unwrap())),
            b"info" if b.len() >= 4 => {
                let parts: Vec<String> = b[4..].split(|&c| c == 0).map(|x| String::from_utf8_lossy(x).chars().filter(|c| !c.is_control()).take(100).collect()).collect();
                s.list("Tags", parts.chunks_exact(2).filter(|c| !c[0].is_empty()).take(20).map(|c| format!("{}: {}", c[0], c[1])).collect());
            }
            _ => {}
        }
        if sz < 0 { break }
        p = body.saturating_add(sz as usize);
    }
    let frames = valid.or_else(|| data.filter(|_| bpp > 0 && fpp > 0).map(|n| n.saturating_sub(4) / bpp as u64 * fpp as u64));
    if let (Some(f), true) = (frames, rate > 0.0) { s.kv("Duration", secs(f as f64 / rate)); }
}

fn au(d: &[u8], s: &mut Section) {
    let (off, size, enc, rate, ch) = (be32(d, 4).unwrap_or(24) as usize, be32(d, 8).unwrap_or(0), be32(d, 12).unwrap_or(0), be32(d, 16).unwrap_or(0), be32(d, 20).unwrap_or(1));
    let (name, bytes) = match enc { 1 => ("mu-law 8-bit", 1), 2 => ("PCM 8-bit", 1), 3 => ("PCM 16-bit", 2), 4 => ("PCM 24-bit", 3), 5 => ("PCM 32-bit", 4), 6 => ("float 32-bit", 4), 7 => ("float 64-bit", 8), 27 => ("A-law 8-bit", 1), _ => ("other", 0) };
    s.kv("Encoding", if bytes == 0 { format!("code {enc}") } else { name.to_string() }).kv("Sample rate", format!("{rate} Hz")).kv("Channels", ch);
    let len = if size == u32::MAX { d.len().saturating_sub(off) as u64 } else { size as u64 };
    if bytes > 0 && rate > 0 { s.kv("Duration", secs(len as f64 / (bytes as f64 * ch as f64 * rate as f64))); }
    if let Some(a) = d.get(24..off.min(d.len())) { let t: String = String::from_utf8_lossy(a).trim_end_matches('\0').chars().filter(|c| !c.is_control()).take(200).collect(); if !t.is_empty() { s.kv("Annotation", t); } }
}

fn voc(d: &[u8], s: &mut Section) {
    let (mut p, mut total, mut first, mut cur) = (le16(d, 20).unwrap_or(26) as usize, 0f64, None::<(u32, u32, u32, u32)>, (1u32, 1u32, 8u32));
    s.kv("Version", format!("{}.{}", d[23], d[22]));
    for _ in 0..100_000 {
        let Some(&t) = d.get(p) else { break };
        if t == 0 { break }
        let len = d.get(p + 1..p + 4).map_or(0, |b| b[0] as usize | (b[1] as usize) << 8 | (b[2] as usize) << 16);
        match t {
            1 if len >= 2 => { let rate = 1_000_000 / (256 - d[p + 4] as u32); cur = (rate, 1, 8); if first.is_none() { first = Some((rate, 8, 1, d[p + 5] as u32)); } total += (len - 2) as f64 / rate as f64; }
            2 => total += len as f64 * 8.0 / (cur.2 * cur.1).max(1) as f64 / cur.0.max(1) as f64,
            9 if len >= 12 => { let (rate, bits, ch) = (le32(d, p + 4).unwrap_or(1), d[p + 8] as u32, d[p + 9] as u32); cur = (rate, ch, bits); if first.is_none() { first = Some((rate, bits, ch, le16(d, p + 10).unwrap_or(0) as u32)); } total += (len - 12) as f64 * 8.0 / (bits.max(1) * ch.max(1)) as f64 / rate.max(1) as f64; }
            _ => {}
        }
        p = p.saturating_add(4 + len);
    }
    if let Some((r, b, c, codec)) = first {
        let name = match codec { 0 => "unsigned PCM", 1 => "4-bit ADPCM", 2 => "3-bit ADPCM", 3 => "2-bit ADPCM", 4 => "signed PCM", 6 => "A-law", 7 => "mu-law", 0x200 => "4→16-bit ADPCM", _ => "other" };
        s.kv("Sample rate", format!("{r} Hz")).kv("Bits per sample", b).kv("Channels", c).kv("Encoding", name).kv("Duration", secs(total));
    }
}

fn tta(d: &[u8], s: &mut Section) {
    let (ch, bits, rate, n) = (le16(d, 6).unwrap_or(0), le16(d, 8).unwrap_or(0), le32(d, 10).unwrap_or(0), le32(d, 14).unwrap_or(0));
    s.kv("Format", if le16(d, 4) == Some(2) { "TTA1 (encrypted)" } else { "TTA1" }).kv("Sample rate", format!("{rate} Hz")).kv("Channels", ch).kv("Bits per sample", bits).kv("Samples", n);
    if rate > 0 { s.kv("Duration", secs(n as f64 / rate as f64)); }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = which(d).ok_or("not a recognised audio file")?;
    let mut s = Section::new("Audio");
    match f { F::Ac3 => ac3(d, &mut s), F::Eac3 => eac3(d, &mut s), F::Dts => dts(d, &mut s), F::Caf => caf(d, &mut s), F::Au => au(d, &mut s), F::Voc => voc(d, &mut s), F::Tta => tta(d, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const A48: &[u8] = include_bytes!("testdata/aud_mono48.ac3");
    const A44: &[u8] = include_bytes!("testdata/aud_stereo44.ac3");
    const E: &[u8] = include_bytes!("testdata/aud_mono48.eac3");
    const DTS: &[u8] = include_bytes!("testdata/aud_stereo48.dts");
    const CAF: &[u8] = include_bytes!("testdata/aud_tone.caf");
    const AU: &[u8] = include_bytes!("testdata/aud_mulaw.au");
    const VOC: &[u8] = include_bytes!("testdata/aud_u8.voc");
    const TTA: &[u8] = include_bytes!("testdata/aud_tone.tta");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn dolby_matches_ffprobe() {
        assert_eq!(label(A48), "Dolby Digital (AC-3) audio");
        assert_eq!((kv(A48, "Sample rate").as_str(), kv(A48, "Channels").as_str(), kv(A48, "Bitrate").as_str(), kv(A48, "Duration").as_str()), ("48000 Hz", "mono", "64 kbit/s", "1.02 s"));
        assert_eq!((kv(A44, "Sample rate").as_str(), kv(A44, "Channels").as_str(), kv(A44, "Bitrate").as_str(), kv(A44, "Duration").as_str()), ("44100 Hz", "stereo", "96 kbit/s", "1.01 s"));
        assert_eq!(label(E), "Dolby Digital Plus (E-AC-3) audio");
        assert_eq!((kv(E, "Sample rate").as_str(), kv(E, "Bitrate").as_str(), kv(E, "Duration").as_str()), ("48000 Hz", "64 kbit/s", "1.02 s"));
        assert!(!kv(A44, "Frames").is_empty() && parse(A44).unwrap()[0].rows.iter().all(|(k, _)| k != "Note"));
    }

    #[test]
    fn dts_matches_ffprobe() {
        assert_eq!((kv(DTS, "Sample rate").as_str(), kv(DTS, "Core bitrate").as_str(), kv(DTS, "Duration").as_str()), ("48000 Hz", "768 kbit/s", "0.26 s"));
        assert!(kv(DTS, "Channels (core, without LFE)") == "2");
    }

    #[test]
    fn containers_match_ffprobe() {
        assert_eq!((kv(CAF, "Format").as_str(), kv(CAF, "Sample rate").as_str(), kv(CAF, "Bits per channel").as_str(), kv(CAF, "Duration").as_str()), ("lpcm", "8000 Hz", "16", "1.00 s"));
        assert!(kv(CAF, "Tags").contains("title: Test tone"));
        assert_eq!((kv(AU, "Encoding").as_str(), kv(AU, "Sample rate").as_str(), kv(AU, "Duration").as_str()), ("mu-law 8-bit", "8000 Hz", "1.00 s"));
        assert_eq!((kv(VOC, "Sample rate").as_str(), kv(VOC, "Encoding").as_str(), kv(VOC, "Duration").as_str()), ("8000 Hz", "unsigned PCM", "1.00 s"));
        assert_eq!((kv(TTA, "Sample rate").as_str(), kv(TTA, "Bits per sample").as_str(), kv(TTA, "Duration").as_str()), ("8000 Hz", "16", "1.00 s"));
    }

    #[test]
    fn noise_is_not_audio_and_damage_is_safe() {
        assert!(!sniff(&[0x0b, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]) && !sniff(b"TTA1 not really a tta file"));
        for f in [A48, A44, E, DTS, CAF, AU, VOC, TTA] { for c in (0..f.len().min(3000)).step_by(7) { let _ = sniff(&f[..c]); let _ = parse(&f[..c]); } }
        for f in [CAF, AU, VOC, TTA, E] { let mut m = f.to_vec(); for i in (4..m.len().min(300)).step_by(3) { m[i] = 0xff; } if sniff(&m) { let _ = parse(&m); } }
    }
}
