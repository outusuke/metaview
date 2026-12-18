//! SWF, tracker modules (MOD/XM/IT/S3M), CHM help, QOI, TGA 2.0 and KTX/KTX2 textures.
use crate::model::*;
use std::io::Read;

#[derive(PartialEq, Clone, Copy)]
enum F { Swf, Mod, Xm, It, S3m, Chm, Qoi, Tga, Ktx, Ktx2 }

const KTX1_ID: &[u8] = b"\xabKTX 11\xbb\r\n\x1a\n";
const KTX2_ID: &[u8] = b"\xabKTX 20\xbb\r\n\x1a\n";
const TGA_FOOTER: &[u8] = b"TRUEVISION-XFILE.\0";

fn mod_channels(sig: &[u8]) -> Option<u32> {
    match sig {
        b"M.K." | b"M!K!" | b"FLT4" | b"4CHN" => Some(4),
        b"6CHN" => Some(6), b"8CHN" | b"FLT8" | b"OCTA" | b"CD81" => Some(8),
        [a, b, b'C', b'H'] | [a, b, b'C', b'N'] if a.is_ascii_digit() && b.is_ascii_digit() => Some(((a - b'0') * 10 + (b - b'0')) as u32),
        _ => None,
    }
}

fn which(d: &[u8]) -> Option<F> {
    if d.len() < 16 { return None }
    if matches!(&d[..3], b"FWS" | b"CWS" | b"ZWS") && d[3] > 0 && d[3] < 64 && le32(d, 4).is_some_and(|n| n >= 8) { return Some(F::Swf) }
    if d.starts_with(b"Extended Module: ") && d.len() >= 80 && d[37] == 0x1a { return Some(F::Xm) }
    if d.starts_with(b"IMPM") && d.len() >= 192 { return Some(F::It) }
    if d.len() >= 96 && &d[44..48] == b"SCRM" && d[29] == 16 { return Some(F::S3m) }
    if d.starts_with(b"ITSF") && le32(d, 4) == Some(3) && d.len() >= 96 { return Some(F::Chm) }
    if d.starts_with(b"qoif") && d.len() >= 14 && matches!(d[12], 3 | 4) && d[13] <= 1 { return Some(F::Qoi) }
    if d.starts_with(KTX1_ID) && d.len() >= 64 && le32(d, 12) == Some(0x04030201) { return Some(F::Ktx) }
    if d.starts_with(KTX2_ID) && d.len() >= 80 { return Some(F::Ktx2) }
    if d.len() >= 1084 && mod_channels(&d[1080..1084]).is_some() { return Some(F::Mod) }
    if d.len() >= 44 && d.ends_with(TGA_FOOTER) && matches!(d[2], 1 | 2 | 3 | 9 | 10 | 11) && d[1] <= 1 && matches!(d[16], 8 | 15 | 16 | 24 | 32) && le16(d, 12) > Some(0) && le16(d, 14) > Some(0) { return Some(F::Tga) }
    None
}

pub fn sniff(d: &[u8]) -> bool { which(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match which(d) {
        Some(F::Swf) => "Adobe Flash (SWF)", Some(F::Mod) => "ProTracker module (MOD)", Some(F::Xm) => "FastTracker 2 module (XM)", Some(F::It) => "Impulse Tracker module (IT)",
        Some(F::S3m) => "Scream Tracker 3 module (S3M)", Some(F::Chm) => "Compiled HTML Help (CHM)", Some(F::Qoi) => "QOI image", Some(F::Tga) => "Targa image (TGA)",
        Some(F::Ktx) => "KTX texture", Some(F::Ktx2) => "KTX2 texture", None => "File",
    }
}

fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

fn swf(d: &[u8], s: &mut Section) {
    let ver = d[3];
    let comp = match d[0] { b'F' => "none", b'C' => "zlib", _ => "LZMA" };
    s.kv("Version", ver).kv("Compression", comp).kv("Uncompressed size", human_size(le32(d, 4).unwrap_or(0) as u64));
    let body: Vec<u8> = match d[0] {
        b'F' => d[8..].iter().take(8 << 20).copied().collect(),
        b'C' => { let mut v = Vec::new(); let _ = flate2::read::ZlibDecoder::new(&d[8..]).take(8 << 20).read_to_end(&mut v); v }
        _ => return,
    };
    if body.is_empty() { return }
    let nb = (body[0] >> 3) as usize;
    let rect_len = (5 + nb * 4).div_ceil(8);
    if nb == 0 || nb > 31 || body.len() < rect_len + 4 { return }
    let bits = |from: usize, n: usize| (0..n).fold(0i64, |a, i| { let p = from + i; a << 1 | ((body[p / 8] >> (7 - p % 8)) & 1) as i64 });
    let sg = |from: usize| { let v = bits(from, nb); if v >> (nb - 1) & 1 == 1 { v - (1 << nb) } else { v } };
    let (x0, x1, y0, y1) = (sg(5), sg(5 + nb), sg(5 + 2 * nb), sg(5 + 3 * nb));
    s.kv("Stage size", format!("{} x {} px", (x1 - x0) / 20, (y1 - y0) / 20));
    let rate = body[rect_len + 1] as f64 + body[rect_len] as f64 / 256.0;
    let frames = le16(&body, rect_len + 2).unwrap_or(0);
    s.kv("Frame rate", format!("{rate:.2} fps")).kv("Frames", frames);
    if rate > 0.0 && frames > 0 { s.kv("Duration", format!("{:.2} s", frames as f64 / rate)); }
    let (mut p, mut tags, mut shapes, mut bitmaps, mut sounds, mut fonts, mut sprites, mut abc, mut act, mut meta) = (rect_len + 4, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, false);
    let mut as3 = None;
    while p + 2 <= body.len() && tags < 200_000 {
        let h = le16(&body, p).unwrap() as usize;
        let (code, mut len) = (h >> 6, h & 63);
        p += 2;
        if len == 63 { match le32(&body, p) { Some(l) => { len = l as usize; p += 4 } None => break } }
        if code == 0 { break }
        tags += 1;
        match code {
            2 | 22 | 32 | 83 => shapes += 1,
            6 | 20 | 21 | 35 | 36 => bitmaps += 1,
            14 | 18 | 19 => sounds += 1,
            10 | 48 | 62 | 75 => fonts += 1,
            39 => sprites += 1,
            82 => abc += 1,
            12 | 59 => act += 1,
            77 => meta = true,
            69 => as3 = body.get(p).map(|b| b & 8 != 0),
            _ => {}
        }
        p = match p.checked_add(len) { Some(n) => n, None => break };
    }
    s.kv("Tags", tags);
    for (k, n) in [("Shapes", shapes), ("Bitmaps", bitmaps), ("Sounds", sounds), ("Fonts", fonts), ("Sprites", sprites)] { if n > 0 { s.kv(k, n); } }
    if let Some(b) = as3 { s.kv("ActionScript 3", yn(b)); }
    s.kv("Contains code", yn(abc + act > 0)).kv("XMP metadata", yn(meta));
}

fn tracker_mod(d: &[u8], s: &mut Section) {
    let ch = mod_channels(&d[1080..1084]).unwrap_or(4);
    let order = d.get(952..1080).unwrap_or(&[]);
    let len = (d[950] as usize).min(128);
    let patterns = order.iter().max().map_or(0, |m| *m as usize + 1);
    let used = (0..31).filter(|i| be16(d, 20 + i * 30 + 22).is_some_and(|l| l > 1)).count();
    s.kv("Title", text(&d[..20])).kv("Signature", String::from_utf8_lossy(&d[1080..1084]).to_string()).kv("Channels", ch).kv("Song length", format!("{len} positions")).kv("Patterns", patterns).kv("Samples", format!("{used} of 31"));
}

fn tracker_xm(d: &[u8], s: &mut Section) {
    let g = |o| le16(d, o).unwrap_or(0);
    s.kv("Title", text(&d[17..37])).kv("Tracker", text(&d[38..58])).kv("Version", format!("{}.{:02}", g(58) >> 8, g(58) & 0xff)).kv("Channels", g(68)).kv("Patterns", g(70)).kv("Instruments", g(72)).kv("Song length", format!("{} positions", g(64)));
    s.kv("Frequency table", if g(74) & 1 == 1 { "linear" } else { "Amiga" }).kv("Default tempo", g(76)).kv("Default BPM", g(78));
}

fn tracker_it(d: &[u8], s: &mut Section) {
    let g = |o| le16(d, o).unwrap_or(0);
    s.kv("Title", text(&d[4..30])).kv("Created with", format!("{}.{:02x}", (g(40) >> 8) & 0xf, g(40) & 0xff)).kv("Compatible from", format!("{}.{:02x}", (g(42) >> 8) & 0xf, g(42) & 0xff));
    s.kv("Song length", format!("{} positions", g(32))).kv("Instruments", g(34)).kv("Samples", g(36)).kv("Patterns", g(38));
    s.kv("Output", if g(44) & 1 == 1 { "stereo" } else { "mono" }).kv("Mode", if g(44) & 4 != 0 { "instruments" } else { "samples" }).kv("Initial speed", d[50]).kv("Initial tempo", d[51]);
}

fn tracker_s3m(d: &[u8], s: &mut Section) {
    let g = |o| le16(d, o).unwrap_or(0);
    let ch = d[64..96].iter().filter(|&&b| b < 128).count();
    s.kv("Title", text(&d[..28])).kv("Created with", format!("{}.{:02x}", (g(40) >> 8) & 0xf, g(40) & 0xff)).kv("Channels", ch).kv("Song length", format!("{} positions", g(32))).kv("Instruments", g(34)).kv("Patterns", g(36));
    s.kv("Initial speed", d[49]).kv("Initial tempo", d[50]);
}

fn lang(id: u32) -> String {
    let n = match id {
        0x409 => "English (US)", 0x809 => "English (UK)", 0x407 => "German", 0x40c => "French", 0x410 => "Italian", 0x40a | 0xc0a => "Spanish", 0x416 => "Portuguese (Brazil)", 0x816 => "Portuguese",
        0x419 => "Russian", 0x411 => "Japanese", 0x412 => "Korean", 0x804 => "Chinese (Simplified)", 0x404 => "Chinese (Traditional)", 0x405 => "Czech", 0x415 => "Polish", 0x413 => "Dutch",
        _ => return format!("0x{id:x}"),
    };
    format!("{n} (0x{id:x})")
}

fn encint(d: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for _ in 0..9 {
        let b = *d.get(*p)?;
        *p += 1;
        v = v << 7 | (b & 0x7f) as u64;
        if b & 0x80 == 0 { return Some(v) }
    }
    None
}

fn chm(d: &[u8], s: &mut Section) {
    s.kv("Format version", le32(d, 4).unwrap_or(0)).kv("Language", lang(le32(d, 20).unwrap_or(0)));
    let (Some(dir_off), Some(dir_len), Some(data_off)) = (le64(d, 72), le64(d, 80), le64(d, 88)) else { return };
    let (dir_off, dir_len) = (dir_off as usize, dir_len as usize);
    let Some(dir) = d.get(dir_off..dir_off.saturating_add(dir_len).min(d.len())) else { return };
    if !dir.starts_with(b"ITSP") { return }
    let chunk = le32(dir, 16).unwrap_or(0) as usize;
    let nchunks = le32(dir, 40).unwrap_or(0) as usize;
    if chunk < 32 || chunk > 1 << 20 { return }
    let (mut files, mut topics, mut images, mut system) = (0u32, 0u32, 0u32, None);
    let (mut toc, mut index, mut search) = (false, false, false);
    for i in 0..nchunks.min(100_000) {
        let Some(c) = dir.get(84 + i * chunk..84 + (i + 1) * chunk) else { break };
        if !c.starts_with(b"PMGL") { continue }
        let end = chunk.saturating_sub(le32(c, 4).unwrap_or(0) as usize).max(20);
        let mut p = 20;
        while p < end {
            let Some(nl) = encint(c, &mut p) else { break };
            let Some(name) = c.get(p..p + nl as usize) else { break };
            p += nl as usize;
            let (Some(sec), Some(off), Some(len)) = (encint(c, &mut p), encint(c, &mut p), encint(c, &mut p)) else { break };
            let name = String::from_utf8_lossy(name).to_lowercase();
            if name == "/#system" && sec == 0 { system = Some((off, len)); }
            if name.contains("ftiftimain") { search = true; }
            if name.starts_with("/#") || name.starts_with("/$") || name.starts_with("::") || name.ends_with('/') || name.starts_with("/_#") { continue }
            files += 1;
            if name.ends_with(".hhc") { toc = true } else if name.ends_with(".hhk") { index = true }
            if name.ends_with(".htm") || name.ends_with(".html") { topics += 1 }
            if [".png", ".jpg", ".jpeg", ".gif", ".bmp", ".svg"].iter().any(|e| name.ends_with(e)) { images += 1 }
        }
    }
    s.kv("Files", files).kv("HTML topics", topics).kv("Images", images).kv("Table of contents", yn(toc)).kv("Index", yn(index)).kv("Full-text search", yn(search));
    if let Some((off, len)) = system {
        let start = (data_off + off) as usize;
        if let Some(sys) = d.get(start..start.saturating_add(len as usize).min(d.len())) {
            let mut p = 4;
            while p + 4 <= sys.len() {
                let (code, l) = (le16(sys, p).unwrap(), le16(sys, p + 2).unwrap() as usize);
                let Some(v) = sys.get(p + 4..p + 4 + l) else { break };
                match code { 3 => { s.kv("Title", text(v)); } 2 => { s.kv("Default topic", text(v)); } 9 => { s.kv("Compiler", text(v)); } _ => {} }
                p += 4 + l;
            }
        }
    }
}

fn qoi(d: &[u8], s: &mut Section) {
    let (w, h, ch) = (be32(d, 4).unwrap_or(0), be32(d, 8).unwrap_or(0), d[12]);
    s.kv("Dimensions", format!("{w} x {h}")).kv("Channels", format!("{ch} ({})", if ch == 4 { "RGBA" } else { "RGB" })).kv("Colour space", if d[13] == 0 { "sRGB with linear alpha" } else { "all linear" });
    let raw = w as u64 * h as u64 * ch as u64;
    if raw > 0 { s.kv("Compression", format!("{:.1}% of raw", d.len() as f64 * 100.0 / raw as f64)); }
}

fn tga(d: &[u8], s: &mut Section) {
    let ty = match d[2] { 1 => "colour-mapped", 2 => "true-colour", 3 => "greyscale", 9 => "colour-mapped (RLE)", 10 => "true-colour (RLE)", _ => "greyscale (RLE)" };
    s.kv("Dimensions", format!("{} x {}", le16(d, 12).unwrap_or(0), le16(d, 14).unwrap_or(0))).kv("Type", ty).kv("Bit depth", d[16]).kv("Alpha bits", d[17] & 15).kv("Origin", if d[17] & 0x20 != 0 { "top-left" } else { "bottom-left" });
    s.kv("Image ID field", yn(d[0] > 0)).kv("Extension area", yn(le32(d, d.len() - 26).unwrap_or(0) != 0));
}

fn gl_name(f: u32) -> String {
    match f {
        0x8058 => "RGBA8", 0x8051 => "RGB8", 0x8C43 => "SRGB8_ALPHA8", 0x8C41 => "SRGB8", 0x83F0 => "DXT1 RGB", 0x83F1 => "DXT1 RGBA", 0x83F2 => "DXT3", 0x83F3 => "DXT5",
        0x8E8C => "BC7", 0x9274 => "ETC2 RGB8", 0x9278 => "ETC2 RGBA8", 0x8D64 => "ETC1 RGB8", 0x93B0 => "ASTC 4x4", 0x93B7 => "ASTC 8x8", 0x8229 => "R8", 0x822B => "RG8",
        _ => return format!("0x{f:04X}"),
    }.to_string()
}

fn vk_name(f: u32) -> String {
    match f {
        0 => "undefined (Basis Universal)", 9 => "R8_UNORM", 16 => "R8G8_UNORM", 37 => "R8G8B8A8_UNORM", 43 => "R8G8B8A8_SRGB", 23 => "R8G8B8_UNORM", 29 => "R8G8B8_SRGB", 97 => "R16G16B16A16_SFLOAT",
        131 => "BC1_RGB_UNORM", 133 => "BC1_RGBA_UNORM", 135 => "BC2_UNORM", 137 => "BC3_UNORM", 139 => "BC4_UNORM", 141 => "BC5_UNORM", 143 => "BC6H_UFLOAT", 145 => "BC7_UNORM", 146 => "BC7_SRGB",
        147 => "ETC2_R8G8B8_UNORM", 149 => "ETC2_R8G8B8A1_UNORM", 151 => "ETC2_R8G8B8A8_UNORM", 157 => "ASTC_4x4_UNORM", 158 => "ASTC_4x4_SRGB", 171 => "ASTC_8x8_UNORM",
        _ => return format!("VkFormat {f}"),
    }.to_string()
}

fn ktx(d: &[u8], s: &mut Section) {
    let g = |o| le32(d, o).unwrap_or(0);
    s.kv("Internal format", gl_name(g(28))).kv("Dimensions", format!("{} x {}{}", g(36), g(40), if g(44) > 1 { format!(" x {}", g(44)) } else { String::new() }));
    s.kv("Mip levels", g(56).max(1)).kv("Array layers", g(48).max(1)).kv("Faces", if g(52) == 6 { "6 (cube map)".to_string() } else { g(52).max(1).to_string() }).kv("Key/value data", human_size(g(60) as u64));
}

fn ktx2(d: &[u8], s: &mut Section) {
    let g = |o| le32(d, o).unwrap_or(0);
    let sc = match g(44) { 0 => "none", 1 => "BasisLZ", 2 => "Zstandard", 3 => "zlib", _ => "other" };
    s.kv("Format", vk_name(g(12))).kv("Dimensions", format!("{} x {}{}", g(20), g(24), if g(28) > 1 { format!(" x {}", g(28)) } else { String::new() }));
    s.kv("Mip levels", g(40).max(1)).kv("Array layers", g(32).max(1)).kv("Faces", if g(36) == 6 { "6 (cube map)".to_string() } else { g(36).max(1).to_string() }).kv("Supercompression", sc);
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let f = which(d).ok_or("not a recognised file")?;
    let mut s = Section::new(label(d));
    match f { F::Swf => swf(d, &mut s), F::Mod => tracker_mod(d, &mut s), F::Xm => tracker_xm(d, &mut s), F::It => tracker_it(d, &mut s), F::S3m => tracker_s3m(d, &mut s), F::Chm => chm(d, &mut s), F::Qoi => qoi(d, &mut s), F::Tga => tga(d, &mut s), F::Ktx => ktx(d, &mut s), F::Ktx2 => ktx2(d, &mut s) }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            o => panic!("{key}: {o:?}"),
        }
    }
    const SWF: &[u8] = include_bytes!("testdata/flash_video.swf");
    const CHM: &[u8] = include_bytes!("testdata/help_sample.chm");

    #[test]
    fn swf_header() {
        assert_eq!(label(SWF), "Adobe Flash (SWF)");
        assert_eq!((kv(SWF, "Version").as_str(), kv(SWF, "Stage size").as_str(), kv(SWF, "Frame rate").as_str()), ("6", "160 x 120 px", "12.00 fps"));
        assert_eq!(kv(SWF, "Compression"), "none");
    }

    #[test]
    fn swf_zlib_matches_plain() {
        let mut z = b"CWS".to_vec();
        z.extend_from_slice(&SWF[3..8]);
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut e, &SWF[8..]).unwrap();
        z.extend(e.finish().unwrap());
        assert_eq!(kv(&z, "Compression"), "zlib");
        assert_eq!((kv(&z, "Stage size"), kv(&z, "Frames")), (kv(SWF, "Stage size"), kv(SWF, "Frames")));
    }

    #[test]
    fn trackers() {
        let m = include_bytes!("testdata/trk_sample.mod");
        assert_eq!((kv(m, "Title").as_str(), kv(m, "Channels").as_str(), kv(m, "Patterns").as_str(), kv(m, "Samples").as_str()), ("test song", "4", "2", "2 of 31"));
        let x = include_bytes!("testdata/trk_sample.xm");
        assert_eq!((kv(x, "Title").as_str(), kv(x, "Version").as_str(), kv(x, "Channels").as_str(), kv(x, "Instruments").as_str()), ("xm tune", "1.04", "8", "4"));
        let i = include_bytes!("testdata/trk_sample.it");
        assert_eq!((kv(i, "Title").as_str(), kv(i, "Created with").as_str(), kv(i, "Samples").as_str(), kv(i, "Output").as_str()), ("it tune", "2.14", "3", "stereo"));
        let s = include_bytes!("testdata/trk_sample.s3m");
        assert_eq!((kv(s, "Title").as_str(), kv(s, "Channels").as_str(), kv(s, "Instruments").as_str()), ("s3m tune", "6", "3"));
    }

    #[test]
    fn chm_matches_chmls() {
        assert_eq!(label(CHM), "Compiled HTML Help (CHM)");
        assert_eq!((kv(CHM, "Files").as_str(), kv(CHM, "HTML topics").as_str(), kv(CHM, "Table of contents").as_str(), kv(CHM, "Title").as_str()), ("3", "2", "yes", "Sample Help"));
        assert!(kv(CHM, "Language").starts_with("English (US)"));
    }

    #[test]
    fn images_and_textures() {
        let q = include_bytes!("testdata/img_plain.qoi");
        assert_eq!((kv(q, "Dimensions").as_str(), kv(q, "Channels").as_str()), ("64 x 48", "3 (RGB)"));
        let t = include_bytes!("testdata/img_footer.tga");
        assert_eq!((kv(t, "Dimensions").as_str(), kv(t, "Type").as_str(), kv(t, "Bit depth").as_str()), ("64 x 48", "true-colour (RLE)", "24"));
        let k = include_bytes!("testdata/tex_sample.ktx");
        assert_eq!((kv(k, "Internal format").as_str(), kv(k, "Dimensions").as_str(), kv(k, "Mip levels").as_str()), ("RGBA8", "256 x 128", "9"));
        let k2 = include_bytes!("testdata/tex_sample.ktx2");
        assert_eq!((kv(k2, "Format").as_str(), kv(k2, "Dimensions").as_str(), kv(k2, "Supercompression").as_str()), ("R8G8B8A8_SRGB", "512 x 512", "Zstandard"));
    }

    #[test]
    fn damaged_input_does_not_panic() {
        for f in [SWF, CHM, include_bytes!("testdata/trk_sample.mod"), include_bytes!("testdata/trk_sample.s3m"), include_bytes!("testdata/img_footer.tga")] {
            for n in (0..f.len().min(400)).step_by(7) { let _ = parse(&f[..n]); }
            let mut b = f.to_vec();
            for i in (8..b.len().min(600)).step_by(5) { b[i] ^= 0xff; let _ = parse(&b); }
        }
    }
}
