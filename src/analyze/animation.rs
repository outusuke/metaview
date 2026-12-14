//! Animation details for GIF, animated PNG (APNG) and animated WebP: frame count, duration and loop count.
use crate::model::*;

pub fn sections(d: &[u8]) -> Vec<Section> {
    let s = if d.starts_with(b"GIF8") { gif(d) } else if d.starts_with(b"\x89PNG\r\n\x1a\n") { apng(d) } else if d.len() > 16 && &d[..4] == b"RIFF" && &d[8..12] == b"WEBP" { webp(d) } else { None };
    s.into_iter().collect()
}

fn dur(ms: u64) -> String { format!("{:.2} s", ms as f64 / 1000.0) }

fn summary(s: &mut Section, frames: u64, ms: u64, loops: Option<u64>) {
    s.kv("Frames", frames).kv("Animated", yn(frames > 1));
    if frames > 1 {
        s.kv("Total duration", dur(ms));
        if ms > 0 { s.kv("Average frame rate", format!("{:.1} fps", frames as f64 * 1000.0 / ms as f64)); }
        if let Some(l) = loops { s.kv("Loops", if l == 0 { "forever".to_string() } else { format!("{l} time(s)") }); }
    }
}

fn gif(d: &[u8]) -> Option<Section> {
    let packed = *d.get(10)?;
    let mut p = 13 + if packed & 0x80 != 0 { 3 << ((packed & 7) + 1) } else { 0 };
    let (mut frames, mut ms, mut loops, mut transp, mut comments) = (0u64, 0u64, None, false, 0u64);
    while let Some(&b) = d.get(p) {
        match b {
            0x21 => {
                let label = *d.get(p + 1)?;
                p += 2;
                if label == 0xf9 { let g = d.get(p + 1..p + 5)?; ms += u16::from_le_bytes([g[1], g[2]]) as u64 * 10; transp |= g[0] & 1 != 0; }
                if label == 0xff && d.get(p + 1..p + 12) == Some(b"NETSCAPE2.0") { if let Some(sub) = d.get(p + 12..p + 16) { if sub[0] == 3 && sub[1] == 1 { loops = Some(u16::from_le_bytes([sub[2], sub[3]]) as u64); } } }
                if label == 0xfe { comments += 1 }
                loop { let n = *d.get(p)? as usize; p += 1 + n; if n == 0 { break } }
            }
            0x2c => {
                let pk = *d.get(p + 9)?;
                p += 10 + if pk & 0x80 != 0 { 3 << ((pk & 7) + 1) } else { 0 } + 1;
                loop { let n = *d.get(p)? as usize; p += 1 + n; if n == 0 { break } }
                frames += 1;
                if frames > 1_000_000 { break }
            }
            _ => break,
        }
    }
    let mut s = Section::new("Animation");
    summary(&mut s, frames, ms, loops.or(Some(1)).filter(|_| frames > 1));
    s.kv("Transparency", yn(transp));
    if comments > 0 { s.kv("Comment blocks", comments); }
    Some(s)
}

fn apng(d: &[u8]) -> Option<Section> {
    let (mut p, mut ms, mut frames, mut plays) = (8usize, 0f64, None, 0u64);
    while let (Some(len), Some(t)) = (be32(d, p), d.get(p + 4..p + 8)) {
        let b = p + 8;
        match t {
            b"acTL" => { frames = be32(d, b); plays = be32(d, b + 4)? as u64 }
            b"fcTL" => { let (n, dn) = (be16(d, b + 20)? as f64, be16(d, b + 22)? as f64); ms += n * 1000.0 / if dn == 0.0 { 100.0 } else { dn } }
            b"IDAT" if frames.is_none() => return None,
            b"IEND" => break,
            _ => {}
        }
        p = b.checked_add(len as usize)?.checked_add(4)?;
    }
    let mut s = Section::new("Animation");
    s.kv("Format", "animated PNG (APNG)");
    summary(&mut s, frames? as u64, ms.round() as u64, Some(plays));
    Some(s)
}

fn webp(d: &[u8]) -> Option<Section> {
    let (mut p, mut frames, mut ms, mut loops, mut vp8x, mut enc) = (12usize, 0u64, 0u64, None, None, None);
    while let (Some(t), Some(len)) = (d.get(p..p + 4), le32(d, p + 4)) {
        let b = p + 8;
        match t {
            b"VP8X" => vp8x = d.get(b..b + 10).map(|x| (x[0], u32::from_le_bytes([x[4], x[5], x[6], 0]) + 1, u32::from_le_bytes([x[7], x[8], x[9], 0]) + 1)),
            b"ANIM" => loops = le16(d, b + 4).map(|x| x as u64),
            b"ANMF" => { frames += 1; ms += d.get(b + 12..b + 15).map_or(0, |x| u32::from_le_bytes([x[0], x[1], x[2], 0]) as u64) }
            b"VP8 " => enc = Some("lossy (VP8)"),
            b"VP8L" => enc = Some("lossless (VP8L)"),
            _ => {}
        }
        p = b.checked_add(len as usize + (len as usize & 1))?;
        if frames > 1_000_000 { break }
    }
    let mut s = Section::new("Animation");
    let (flags, ..) = vp8x.unwrap_or_default();
    if frames == 0 && flags & 2 == 0 { s.kv("Frames", 1).kv("Animated", "no").kv("Encoding", enc.unwrap_or("extended (VP8X)")); return Some(s) }
    summary(&mut s, frames, ms, loops);
    s.kv("Alpha channel", yn(flags & 0x10 != 0));
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(d: &[u8], key: &str) -> String {
        let s = sections(d);
        match s.first().and_then(|s| s.rows.iter().find(|(k, _)| k == key)).map(|(_, v)| v) { Some(Value::Text(t)) => t.clone(), o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn animated_images_match_pillow() {
        let (g, w, p) = (&include_bytes!("testdata/anim_loop.gif")[..], &include_bytes!("testdata/anim_loop.webp")[..], &include_bytes!("testdata/anim_loop.png")[..]);
        assert_eq!((kv(g, "Frames").as_str(), kv(g, "Total duration").as_str(), kv(g, "Loops").as_str(), kv(g, "Animated").as_str()), ("5", "0.60 s", "forever", "yes"));
        assert_eq!((kv(w, "Frames").as_str(), kv(w, "Total duration").as_str(), kv(w, "Loops").as_str(), kv(w, "Average frame rate").as_str()), ("5", "0.50 s", "3 time(s)", "10.0 fps"));
        assert_eq!((kv(p, "Frames").as_str(), kv(p, "Total duration").as_str(), kv(p, "Loops").as_str(), kv(p, "Format").as_str()), ("5", "0.50 s", "2 time(s)", "animated PNG (APNG)"));
    }

    #[test]
    fn still_images_and_damage() {
        let (g, w) = (&include_bytes!("testdata/anim_still.gif")[..], &include_bytes!("testdata/anim_still.webp")[..]);
        assert_eq!((kv(g, "Frames").as_str(), kv(g, "Animated").as_str(), kv(w, "Animated").as_str(), kv(w, "Encoding").as_str()), ("1", "no", "no", "lossless (VP8L)"));
        assert!(sections(include_bytes!("testdata/img_test.ico")).is_empty());
        for f in [g, w, include_bytes!("testdata/anim_loop.gif"), include_bytes!("testdata/anim_loop.webp"), include_bytes!("testdata/anim_loop.png")] { for c in 0..f.len() { let _ = sections(&f[..c]); } }
    }
}
