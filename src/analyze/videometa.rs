//! Extra video metadata beyond track lists: MP4 tags, chapters, codec profile, colour, rotation and creation time; Matroska tags, chapters, attachments and track flags.
use crate::model::*;

fn clip(b: &[u8], n: usize) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_string() }

fn ts(ms: u64) -> String { format!("{}:{:02}:{:02}.{:03}", ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000) }

// ---------- MP4 / QuickTime ----------

fn boxes(d: &[u8], s: usize, e: usize) -> Vec<([u8; 4], usize, usize)> {
    let (mut out, mut p) = (vec![], s);
    while p + 8 <= e.min(d.len()) && out.len() < 4096 {
        let (mut sz, t) = (be32(d, p).unwrap_or(0) as usize, [d[p + 4], d[p + 5], d[p + 6], d[p + 7]]);
        let mut hl = 8;
        if sz == 1 { sz = d.get(p + 8..p + 16).map_or(0, |b| u64::from_be_bytes(b.try_into().unwrap()) as usize); hl = 16 }
        if sz == 0 { sz = e - p }
        if sz < hl || p + sz > e { break }
        out.push((t, p + hl, p + sz));
        p += sz;
    }
    out
}

fn find(d: &[u8], s: usize, e: usize, t: &[u8; 4]) -> Option<(usize, usize)> { boxes(d, s, e).into_iter().find(|b| &b.0 == t).map(|b| (b.1, b.2)) }

fn lang(v: u16) -> String { let c = |x: u16| (((x & 31) as u8) + 0x60) as char; if v == 0 || v == 0x7fff { String::new() } else { [c(v >> 10), c(v >> 5), c(v)].iter().collect() } }

fn avc_profile(p: u8) -> &'static str { match p { 66 => "Baseline", 77 => "Main", 88 => "Extended", 100 => "High", 110 => "High 10", 122 => "High 4:2:2", 244 => "High 4:4:4", 44 => "CAVLC 4:4:4", _ => "other" } }

fn colour(p: u16, t: u16, m: u16, full: bool) -> String {
    let p = match p { 1 => "BT.709", 5 | 6 => "BT.601", 9 => "BT.2020", 11 => "DCI-P3", 12 => "Display P3", _ => "other" };
    let t = match t { 1 | 6 => "BT.709/601 curve", 13 => "sRGB", 14 | 15 => "BT.2020 curve", 16 => "PQ (HDR10)", 18 => "HLG (HDR)", _ => "other" };
    let m = match m { 1 => "BT.709", 5 | 6 => "BT.601", 9 => "BT.2020 non-constant", _ => "other" };
    format!("primaries {p}, transfer {t}, matrix {m}, {} range", if full { "full" } else { "limited" })
}

fn tags(d: &[u8], ilst: (usize, usize), s: &mut Section) {
    for (t, a, b) in boxes(d, ilst.0, ilst.1) {
        let Some((da, db)) = find(d, a, b, b"data") else { continue };
        let (ty, val) = (be32(d, da).unwrap_or(0) & 0xff_ffff, d.get(da + 8..db).unwrap_or(&[]));
        let name = match &t { b"\xa9nam" => "Title", b"\xa9ART" => "Artist", b"\xa9alb" => "Album", b"aART" => "Album artist", b"\xa9day" => "Date", b"\xa9gen" => "Genre", b"\xa9too" => "Encoder", b"\xa9cmt" => "Comment", b"desc" => "Description", b"ldes" => "Long description", b"cprt" => "Copyright", b"\xa9wrt" => "Composer", b"\xa9grp" => "Grouping", b"tvsh" => "Show", b"covr" => { s.kv("Cover art", "present"); continue } _ => continue };
        if ty == 1 || ty == 0 { s.kv(name, clip(val, 300)); }
    }
}

fn iso_basename(v: &[u8]) -> String { clip(v, 80) }

pub fn mp4(d: &[u8]) -> Vec<Section> {
    let Some((ms, me)) = find(d, 0, d.len(), b"moov") else { return vec![] };
    let mut s = Section::new("Video details");
    if let Some((a, _)) = find(d, ms, me, b"mvhd") {
        let c = if d.get(a) == Some(&1) { d.get(a + 4..a + 12).map(|b| u64::from_be_bytes(b.try_into().unwrap())) } else { be32(d, a + 4).map(u64::from) };
        if let Some(c) = c.filter(|&c| c > 2_082_844_800) { s.kv("Created", fmt_unix((c - 2_082_844_800) as i64)); }
    }
    let mut chapters = vec![];
    if let Some((us, ue)) = find(d, ms, me, b"udta") {
        for (t, a, b) in boxes(d, us, ue) {
            match &t {
                b"meta" => { if let Some(il) = find(d, a + 4, b, b"ilst") { tags(d, il, &mut s); } }
                b"chpl" => {
                    let n = d.get(a + 8).copied().unwrap_or(0) as usize;
                    let mut p = a + 9;
                    for _ in 0..n.min(500) {
                        let (Some(st), Some(&l)) = (d.get(p..p + 8), d.get(p + 8)) else { break };
                        let start = u64::from_be_bytes(st.try_into().unwrap()) / 10_000;
                        chapters.push(format!("{} {}", ts(start), clip(d.get(p + 9..p + 9 + l as usize).unwrap_or(&[]), 120)));
                        p += 9 + l as usize;
                    }
                }
                b"\xa9xyz" => { if let Some(v) = d.get(a + 4..b) { s.kv("Recorded location", iso_basename(v)); } }
                _ => {}
            }
        }
    }
    s.list("Chapters", cap(chapters, 100));
    let mut tracks = vec![];
    for (t, a, b) in boxes(d, ms, me) {
        if &t != b"trak" { continue }
        let mut line = String::new();
        let mut kind = String::new();
        if let Some((ta, _)) = find(d, a, b, b"tkhd") {
            let (id, mo) = if d.get(ta) == Some(&1) { (be32(d, ta + 20), ta + 52) } else { (be32(d, ta + 12), ta + 40) };
            line = format!("#{}", id.unwrap_or(0));
            if let Some(m) = d.get(mo..mo + 16) {
                let (a, b) = (i32::from_be_bytes(m[0..4].try_into().unwrap()) as f64, i32::from_be_bytes(m[4..8].try_into().unwrap()) as f64);
                let ccw = (-b.atan2(a).to_degrees()).rem_euclid(360.0).round() as u32 % 360;
                if ccw != 0 && (a != 0.0 || b != 0.0) { s.kv("Display rotation", format!("{ccw}° counter-clockwise")); }
            }
        }
        let Some((md, mde)) = find(d, a, b, b"mdia") else { continue };
        let (mut handler, mut hname, mut language) = (String::new(), String::new(), String::new());
        if let Some((h, he)) = find(d, md, mde, b"hdlr") { handler = clip(d.get(h + 8..h + 12).unwrap_or(&[]), 4); hname = clip(d.get(h + 24..he).unwrap_or(&[]), 40); }
        if let Some((h, _)) = find(d, md, mde, b"mdhd") { let o = if d.get(h) == Some(&1) { h + 32 } else { h + 20 }; language = be16(d, o).map(lang).unwrap_or_default(); }
        kind = match handler.as_str() { "vide" => "video", "soun" => "audio", "sbtl" | "subt" | "text" => "text/subtitle", "tmcd" => "timecode", "meta" => "metadata", _ => &handler }.to_string() + &kind;
        let mut detail = vec![];
        let stsd = find(d, md, mde, b"minf").and_then(|(a, b)| find(d, a, b, b"stbl")).and_then(|(a, b)| find(d, a, b, b"stsd"));
        if let Some((sa, se)) = stsd {
            if let (Some(sz), Some(ft)) = (be32(d, sa + 8), d.get(sa + 12..sa + 16)) {
                let e0 = sa + 8;
                let end = (e0 + sz as usize).min(se);
                detail.push(clip(ft, 4));
                if handler == "vide" {
                    for (ct, ca, cb) in boxes(d, e0 + 86, end) {
                        match &ct {
                            b"avcC" => { if let (Some(&p), Some(&l)) = (d.get(ca + 1), d.get(ca + 3)) { detail.push(format!("{} profile, level {}.{}", avc_profile(p), l / 10, l % 10)); } }
                            b"hvcC" => { if let (Some(&p), Some(&l)) = (d.get(ca + 1), d.get(ca + 12)) { detail.push(format!("{} profile{}, level {}.{}", match p & 31 { 1 => "Main", 2 => "Main 10", 3 => "Main Still Picture", 4 => "Range Extensions", _ => "other" }, if p & 32 != 0 { " (high tier)" } else { "" }, l / 30, l % 30 / 3)); } }
                            b"av1C" => { if let Some(&p) = d.get(ca + 1) { detail.push(format!("profile {}, level index {}", p >> 5, p & 31)); } }
                            b"colr" if d.get(ca..ca + 4) == Some(b"nclx") => { if let (Some(p), Some(t), Some(m), Some(&f)) = (be16(d, ca + 4), be16(d, ca + 6), be16(d, ca + 8), d.get(ca + 10)) { detail.push(colour(p, t, m, f & 0x80 != 0)); } }
                            b"clli" => { if let (Some(c), Some(f)) = (be16(d, ca), be16(d, ca + 2)) { detail.push(format!("MaxCLL {c} / MaxFALL {f} nits")); } }
                            b"mdcv" => detail.push("mastering display metadata".into()),
                            _ => { let _ = cb; }
                        }
                    }
                } else if handler == "soun" {
                    if let (Some(ch), Some(sr)) = (be16(d, e0 + 24), be16(d, e0 + 32)) { detail.push(format!("{ch} ch, {sr} Hz")); }
                }
            }
        }
        if !language.is_empty() { detail.push(format!("language {language}")); }
        if !hname.is_empty() && hname != "?" { detail.push(format!("handler \"{hname}\"")); }
        tracks.push(format!("{line} {kind}: {}", detail.join(", ")));
    }
    s.list("Track details", tracks);
    if s.is_empty() { vec![] } else { vec![s] }
}

// ---------- Matroska ----------

fn vint(d: &[u8], p: usize, id: bool) -> Option<(u64, usize)> {
    let b = *d.get(p)?;
    let n = b.leading_zeros() as usize + 1;
    if n > 8 { return None }
    let mut v = if id { b as u64 } else { (b & ((0xffu16 >> n) as u8)) as u64 };
    for i in 1..n { v = (v << 8) | *d.get(p + i)? as u64 }
    if !id && v == (1u64 << (7 * n)) - 1 { return Some((u64::MAX, n)) }
    Some((v, n))
}

fn elems(d: &[u8], s: usize, e: usize) -> Vec<(u64, usize, usize)> {
    let (mut out, mut p) = (vec![], s);
    while p < e.min(d.len()) && out.len() < 20_000 {
        let Some((id, il)) = vint(d, p, true) else { break };
        let Some((sz, sl)) = vint(d, p + il, false) else { break };
        let a = p + il + sl;
        let b = if sz == u64::MAX { e.min(d.len()) } else { a.saturating_add(sz as usize) };
        if b > d.len() { out.push((id, a, d.len())); break }
        out.push((id, a, b));
        p = b;
    }
    out
}

fn uint(d: &[u8], a: usize, b: usize) -> u64 { d.get(a..b).unwrap_or(&[]).iter().take(8).fold(0, |v, &x| (v << 8) | x as u64) }

fn sub(d: &[u8], a: usize, b: usize, id: u64) -> Option<(usize, usize)> { elems(d, a, b).into_iter().find(|e| e.0 == id).map(|e| (e.1, e.2)) }

pub fn matroska(d: &[u8]) -> Vec<Section> {
    let Some(seg) = elems(d, 0, d.len()).into_iter().find(|e| e.0 == 0x18538067) else { return vec![] };
    let mut s = Section::new("Matroska details");
    let (mut chapters, mut tags, mut files, mut tracks) = (vec![], vec![], vec![], vec![]);
    for (id, a, b) in elems(d, seg.1, seg.2) {
        match id {
            0x1F43B675 => break,
            0x1043A770 => for (_, ea, eb) in elems(d, a, b).into_iter().filter(|e| e.0 == 0x45B9) { for (_, ca, cb) in elems(d, ea, eb).into_iter().filter(|e| e.0 == 0xB6) {
                let start = sub(d, ca, cb, 0x91).map_or(0, |(x, y)| uint(d, x, y) / 1_000_000);
                let title = sub(d, ca, cb, 0x80).and_then(|(x, y)| sub(d, x, y, 0x85)).map(|(x, y)| clip(&d[x..y], 120)).unwrap_or_default();
                chapters.push(format!("{} {title}", ts(start)));
            } },
            0x1254C367 => for (_, ta, tb) in elems(d, a, b).into_iter().filter(|e| e.0 == 0x7373 && !sub(d, e.1, e.2, 0x63C0).is_some_and(|(x, y)| elems(d, x, y).iter().any(|t| t.0 == 0x63C5))) { for (_, xa, xb) in elems(d, ta, tb).into_iter().filter(|e| e.0 == 0x67C8) {
                if let (Some((na, nb)), Some((va, vb))) = (sub(d, xa, xb, 0x45A3), sub(d, xa, xb, 0x4487)) { tags.push(format!("{}: {}", clip(&d[na..nb], 40), clip(&d[va..vb], 200))); }
            } },
            0x1941A469 => for (_, fa, fb) in elems(d, a, b).into_iter().filter(|e| e.0 == 0x61A7) {
                let name = sub(d, fa, fb, 0x466E).map(|(x, y)| clip(&d[x..y], 80)).unwrap_or_default();
                let mime = sub(d, fa, fb, 0x4660).map(|(x, y)| clip(&d[x..y], 60)).unwrap_or_default();
                let size = sub(d, fa, fb, 0x465C).map_or(0, |(x, y)| y - x);
                files.push(format!("{name} ({mime}, {})", human_size(size as u64)));
            },
            0x1654AE6B => for (_, ta, tb) in elems(d, a, b).into_iter().filter(|e| e.0 == 0xAE) {
                let g = |id| sub(d, ta, tb, id);
                let num = g(0xD7).map_or(0, |(x, y)| uint(d, x, y));
                let ty = match g(0x83).map_or(0, |(x, y)| uint(d, x, y)) { 1 => "video", 2 => "audio", 17 => "subtitle", _ => "other" };
                let mut f = vec![];
                if g(0x88).map_or(true, |(x, y)| uint(d, x, y) == 1) && ty != "other" { f.push("default".to_string()) }
                if g(0x55AA).is_some_and(|(x, y)| uint(d, x, y) == 1) { f.push("forced".into()) }
                if g(0xB9).is_some_and(|(x, y)| uint(d, x, y) == 0) { f.push("disabled".into()) }
                if let Some((x, y)) = g(0x23E383) { let ns = uint(d, x, y); if ns > 0 && ty == "video" { f.push(format!("{:.3} fps", 1e9 / ns as f64)); } }
                if let Some((va, vb)) = g(0xE0) {
                    if let Some((ca, cb)) = sub(d, va, vb, 0x55B0) {
                        let u = |id| sub(d, ca, cb, id).map_or(0, |(x, y)| uint(d, x, y)) as u16;
                        let (pr, tr, mx) = (u(0x55BB), u(0x55BA), u(0x55B1));
                        if [pr, tr, mx].iter().any(|c| !matches!(c, 0 | 2)) { f.push(colour(pr, tr, mx, sub(d, ca, cb, 0x55B9).is_some_and(|(x, y)| uint(d, x, y) == 2))); }
                    }
                }
                tracks.push(format!("#{num} {ty}: {}", f.join(", ")));
            },
            _ => {}
        }
    }
    s.list("Tags", cap(tags, 40));
    s.list("Chapters", cap(chapters, 100));
    s.list("Attachments", cap(files, 30));
    s.list("Track flags", tracks);
    if s.is_empty() { vec![] } else { vec![s] }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MP4: &[u8] = include_bytes!("testdata/vm_movie.mp4");
    const MKV: &[u8] = include_bytes!("testdata/vm_movie.mkv");
    const HDR: &[u8] = include_bytes!("testdata/vm_hdr.mp4");
    const ROT: &[u8] = include_bytes!("testdata/vm_rot.mp4");

    fn kv(s: &[Section], key: &str) -> String {
        match s.first().and_then(|s| s.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn mp4_matches_ffprobe() {
        let s = mp4(MP4);
        assert_eq!((kv(&s, "Title").as_str(), kv(&s, "Artist").as_str(), kv(&s, "Date").as_str(), kv(&s, "Comment").as_str()), ("Test Movie", "Some Artist", "2020", "a note"));
        assert_eq!(kv(&s, "Chapters"), "0:00:00.000 Intro | 0:00:00.500 Main");
        let t = kv(&s, "Track details");
        assert!(t.contains("avc1, High profile, level 3.0, primaries BT.709, transfer BT.709/601 curve, matrix BT.709, limited range"), "{t}");
        assert!(t.contains("mp4a, 2 ch, 44100 Hz, language eng") && t.contains("language por"), "{t}");
    }

    #[test]
    fn hdr_and_rotation() {
        let t = kv(&mp4(HDR), "Track details");
        assert!(t.contains("Main 10 profile") && t.contains("primaries BT.2020, transfer PQ (HDR10), matrix BT.2020 non-constant"), "{t}");
        assert_eq!(kv(&mp4(ROT), "Display rotation"), "90° counter-clockwise");
        assert!(mp4(MP4).first().is_some_and(|s| !s.rows.iter().any(|(k, _)| k == "Display rotation")));
    }

    #[test]
    fn matroska_matches_ffprobe() {
        let s = matroska(MKV);
        assert_eq!(kv(&s, "Chapters"), "0:00:00.000 Intro | 0:00:00.500 Main");
        assert_eq!(kv(&s, "Tags"), "ARTIST: Some Artist | ENCODER: Lavf60.16.100");
        assert!(kv(&s, "Attachments").starts_with("font.ttf (application/x-truetype-font,"));
        let t = kv(&s, "Track flags");
        assert!(t.contains("#1 video: 25.000 fps") && !t.contains("primaries") && t.contains("#2 audio: default") && t.contains("#3 audio: ") && !t.contains("#3 audio: default"), "{t}");
    }

    #[test]
    fn damage_is_safe() {
        for f in [MP4, MKV, HDR, ROT] { for c in (0..f.len()).step_by(7) { let _ = mp4(&f[..c]); let _ = matroska(&f[..c]); } let mut m = f.to_vec(); for i in (20..m.len().min(5000)).step_by(11) { m[i] ^= 0xa5; } let _ = mp4(&m); let _ = matroska(&m); }
        assert!(mp4(b"not a video").is_empty() && matroska(&[]).is_empty());
    }
}
