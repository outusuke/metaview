//! Image metadata beyond EXIF/XMP: ICC colour profiles, IPTC captions, PNG text chunks (including AI generation settings) and C2PA content-credential markers.
use crate::model::*;
use std::io::Read;

const MAX_TEXT_INFLATE: u64 = 1 << 20;
const SHOWN_KEYS: [&str; 8] = ["Software", "Description", "Title", "Author", "Copyright", "Comment", "Source", "Creation Time"];
const GENERATION_KEYS: [&str; 3] = ["parameters", "prompt", "workflow"];

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ' || *c == '\n').take(n).collect::<String>().replace('\n', " / ") }

pub fn sections(d: &[u8]) -> Vec<Section> {
    let mut icc = None;
    let mut out = Vec::new();
    if d.starts_with(&[0xff, 0xd8]) { jpeg(d, &mut out, &mut icc) } else if d.starts_with(b"\x89PNG\r\n\x1a\n") { png(d, &mut out, &mut icc) } else if d.len() > 12 && &d[..4] == b"RIFF" && &d[8..12] == b"WEBP" { webp(d, &mut icc) }
    if let Some(p) = icc.as_deref().and_then(icc_section) { out.insert(0, p); }
    out
}

fn jpeg(d: &[u8], out: &mut Vec<Section>, icc: &mut Option<Vec<u8>>) {
    let (mut p, mut icc_parts, mut comments, mut credentials) = (2usize, Vec::<(u8, Vec<u8>)>::new(), Vec::new(), None::<String>);
    let mut iptc = None;
    while p + 4 <= d.len() {
        if d[p] != 0xff { break }
        let m = d[p + 1];
        if m == 0xff { p += 1; continue }
        if m == 0xda || m == 0xd9 || !(0xc0..=0xfe).contains(&m) { break }
        let len = u16::from_be_bytes([d[p + 2], d[p + 3]]) as usize;
        let Some(body) = d.get(p + 4..p + 2 + len.max(2)) else { break };
        match m {
            0xe2 if body.starts_with(b"ICC_PROFILE\0") && body.len() > 14 => icc_parts.push((body[12], body[14..].to_vec())),
            0xed if body.starts_with(b"Photoshop 3.0\0") => if iptc.is_none() { iptc = iim(&body[14..]) },
            0xeb if body.starts_with(b"JP") && credentials.is_none() => credentials = jumbf_label(body),
            0xfe if comments.len() < 5 => comments.push(clip(&String::from_utf8_lossy(body), 200)),
            _ => {}
        }
        p += 2 + len;
    }
    icc_parts.sort_by_key(|(i, _)| *i);
    if !icc_parts.is_empty() { *icc = Some(icc_parts.into_iter().flat_map(|(_, b)| b).collect()); }
    if let Some(i) = iptc.filter(|s| !s.is_empty()) { out.push(i); }
    if !comments.is_empty() { let mut s = Section::new("JPEG comments"); s.list("Comments", comments); out.push(s); }
    if let Some(l) = credentials { out.push(credentials_section(&l)); }
}

fn jumbf_label(body: &[u8]) -> Option<String> {
    let t = body.get(8..)?;
    let i = t.windows(4).position(|w| w == b"jumd")?;
    let desc = t.get(i + 4 + 16 + 1..)?;
    let end = desc.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&desc[..end]).chars().filter(|c| c.is_ascii_graphic()).take(40).collect())
}

fn credentials_section(label: &str) -> Section {
    let mut s = Section::new("Content credentials");
    s.kv("JUMBF label", label);
    if label == "c2pa" { s.kv("C2PA manifest", "present (signature and claims are not verified here)"); }
    s
}

fn iim(res: &[u8]) -> Option<Section> {
    let mut p = 0;
    let mut data = None;
    while res.get(p..p + 4)? == b"8BIM" {
        let id = u16::from_be_bytes(res.get(p + 4..p + 6)?.try_into().ok()?);
        let nl = *res.get(p + 6)? as usize;
        let name_end = p + 7 + (nl + 1 + 1) / 2 * 2 - 1;
        let size = u32::from_be_bytes(res.get(name_end..name_end + 4)?.try_into().ok()?) as usize;
        let body = res.get(name_end + 4..name_end.checked_add(4)?.checked_add(size)?)?;
        if id == 0x0404 { data = Some(body) }
        p = name_end + 4 + size + (size & 1);
        if p + 4 > res.len() { break }
    }
    let data = data?;
    let mut s = Section::new("IPTC");
    let (mut q, mut keywords) = (0, Vec::new());
    while data.get(q) == Some(&0x1c) && q + 5 <= data.len() {
        let (rec, set) = (data[q + 1], data[q + 2]);
        let len = u16::from_be_bytes([data[q + 3], data[q + 4]]) as usize;
        let Some(v) = data.get(q + 5..q + 5 + len) else { break };
        q += 5 + len;
        if rec != 2 { continue }
        let v = clip(&String::from_utf8_lossy(v), 300);
        let name = match set { 5 => "Title", 25 => { if keywords.len() < 50 { keywords.push(v) } continue }, 55 => "Date created", 80 => "By-line", 90 => "City", 95 => "State", 101 => "Country", 105 => "Headline", 110 => "Credit", 115 => "Source", 116 => "Copyright", 120 => "Caption", 122 => "Caption writer", _ => continue };
        s.kv(name, if set == 55 && v.len() == 8 { format!("{}-{}-{}", &v[..4], &v[4..6], &v[6..]) } else { v });
    }
    s.list("Keywords", keywords);
    Some(s)
}

fn png(d: &[u8], out: &mut Vec<Section>, icc: &mut Option<Vec<u8>>) {
    let (mut p, mut texts, mut credentials) = (8usize, Vec::<(String, String)>::new(), false);
    while p + 12 <= d.len() && texts.len() < 200 {
        let len = u32::from_be_bytes(d[p..p + 4].try_into().unwrap()) as usize;
        let ty = &d[p + 4..p + 8];
        let Some(body) = d.get(p + 8..p.saturating_add(8).saturating_add(len)) else { break };
        match ty {
            b"tEXt" => if let Some(i) = body.iter().position(|&b| b == 0) { texts.push((String::from_utf8_lossy(&body[..i]).into_owned(), String::from_utf8_lossy(&body[i + 1..]).into_owned())) },
            b"zTXt" => if let Some(i) = body.iter().position(|&b| b == 0) { if let Some(t) = inflate(body.get(i + 2..).unwrap_or(&[])) { texts.push((String::from_utf8_lossy(&body[..i]).into_owned(), t)) } },
            b"iTXt" => if let Some(i) = body.iter().position(|&b| b == 0) {
                let rest = body.get(i + 1..).unwrap_or(&[]);
                let (compressed, after) = (rest.first() == Some(&1), rest.get(2..).unwrap_or(&[]));
                let mut parts = after.splitn(3, |&b| b == 0);
                if let (Some(_lang), Some(_tkey), Some(txt)) = (parts.next(), parts.next(), parts.next()) {
                    let t = if compressed { inflate(txt) } else { Some(String::from_utf8_lossy(txt).into_owned()) };
                    if let Some(t) = t { texts.push((String::from_utf8_lossy(&body[..i]).into_owned(), t)) }
                }
            },
            b"iCCP" => if let Some(i) = body.iter().position(|&b| b == 0) { if let Some(t) = inflate_bytes(body.get(i + 2..).unwrap_or(&[])) { *icc = Some(t) } },
            b"caBX" => credentials = true,
            _ => {}
        }
        p += 12 + len;
    }
    if !texts.is_empty() {
        let mut s = Section::new("PNG text");
        let mut other = Vec::new();
        let mut generation = false;
        for (k, v) in &texts {
            let key = clip(k, 40);
            if GENERATION_KEYS.contains(&key.as_str()) { generation = true; s.kv(&format!("{key} ({} chars)", v.chars().count()), clip(v, 400)); }
            else if SHOWN_KEYS.contains(&key.as_str()) { s.kv(&key, clip(v, 300)); }
            else { other.push(format!("{key} ({} bytes)", v.len())); }
        }
        s.list("Other text chunks", other);
        if generation { s.kv("Looks like", "AI image generation settings (Stable Diffusion / ComfyUI style)"); }
        out.push(s);
    }
    if credentials { out.push(credentials_section("c2pa")); }
}

fn inflate_bytes(b: &[u8]) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    let _ = flate2::read::ZlibDecoder::new(b).take(MAX_TEXT_INFLATE).read_to_end(&mut v);
    (!v.is_empty()).then_some(v)
}

fn inflate(b: &[u8]) -> Option<String> { inflate_bytes(b).map(|v| String::from_utf8_lossy(&v).into_owned()) }

fn webp(d: &[u8], icc: &mut Option<Vec<u8>>) {
    let mut p = 12;
    while p + 8 <= d.len() {
        let len = u32::from_le_bytes(d[p + 4..p + 8].try_into().unwrap()) as usize;
        if &d[p..p + 4] == b"ICCP" { *icc = d.get(p + 8..p + 8 + len).map(<[u8]>::to_vec); break }
        p += 8 + len + (len & 1);
    }
}

fn tag4(b: &[u8]) -> String { String::from_utf8_lossy(b).trim_end().chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect() }

fn icc_text(p: &[u8], tag: &[u8; 4]) -> Option<String> {
    let n = u32::from_be_bytes(p.get(128..132)?.try_into().ok()?) as usize;
    for i in 0..n.min(200) {
        let e = p.get(132 + 12 * i..144 + 12 * i)?;
        if &e[..4] != tag { continue }
        let (off, size) = (u32::from_be_bytes(e[4..8].try_into().ok()?) as usize, u32::from_be_bytes(e[8..12].try_into().ok()?) as usize);
        let t = p.get(off..off.checked_add(size)?)?;
        return match t.get(..4)? {
            b"desc" => { let n = u32::from_be_bytes(t.get(8..12)?.try_into().ok()?) as usize; Some(String::from_utf8_lossy(t.get(12..12 + n.saturating_sub(1))?).into_owned()) }
            b"text" => Some(String::from_utf8_lossy(t.get(8..)?).trim_end_matches('\0').to_string()),
            b"mluc" => { let (len, o) = (u32::from_be_bytes(t.get(20..24)?.try_into().ok()?) as usize, u32::from_be_bytes(t.get(24..28)?.try_into().ok()?) as usize); let u: Vec<u16> = t.get(o..o.checked_add(len)?)?.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect(); String::from_utf16(&u).ok() }
            _ => None,
        }.map(|s| clip(&s, 200));
    }
    None
}

pub fn icc_section(p: &[u8]) -> Option<Section> {
    if p.len() < 132 || &p[36..40] != b"acsp" { return None }
    let mut s = Section::new("ICC profile");
    if let Some(d) = icc_text(p, b"desc") { s.kv("Description", d); }
    s.kv("Profile version", format!("{}.{}", p[8], p[9] >> 4));
    s.kv("Device class", match &p[12..16] { b"mntr" => "display", b"scnr" => "input (scanner / camera)", b"prtr" => "output (printer)", b"link" => "device link", b"spac" => "colour space conversion", b"abst" => "abstract", b"nmcl" => "named colours", c => return Some({ s.kv("Device class", tag4(c)); s }) });
    s.kv("Colour space", tag4(&p[16..20])).kv("Connection space", tag4(&p[20..24])).kv("Profile size", human_size(p.len() as u64));
    if let Some(c) = icc_text(p, b"cprt") { s.kv("Copyright", c); }
    Some(s)
}

pub fn icc_sniff(d: &[u8]) -> bool { d.len() >= 132 && &d[36..40] == b"acsp" && u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize == d.len() }

#[cfg(test)]
mod tests {
    use super::*;

    const JPG: &[u8] = include_bytes!("testdata/img_meta.jpg");
    const PNG: &[u8] = include_bytes!("testdata/img_meta.png");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn jpeg_icc_iptc_comment_and_c2pa_marker() {
        let s = sections(JPG);
        assert_eq!((kv(&s, "ICC profile", "Description").as_str(), kv(&s, "ICC profile", "Device class").as_str(), kv(&s, "ICC profile", "Colour space").as_str(), kv(&s, "ICC profile", "Connection space").as_str(), kv(&s, "ICC profile", "Profile version").as_str()), ("sRGB built-in", "display", "RGB", "XYZ", "4.4"));
        assert_eq!(kv(&s, "ICC profile", "Copyright"), "No copyright, use freely");
        assert_eq!((kv(&s, "IPTC", "Title").as_str(), kv(&s, "IPTC", "By-line").as_str(), kv(&s, "IPTC", "Date created").as_str(), kv(&s, "IPTC", "Country").as_str(), kv(&s, "IPTC", "Keywords").as_str()), ("Sunset", "Ada L", "2021-03-04", "Brazil", "beach | travel"));
        assert_eq!((kv(&s, "IPTC", "Copyright").as_str(), kv(&s, "IPTC", "Caption").as_str()), ("(c) Ada L", "A caption"));
        assert_eq!(kv(&s, "JPEG comments", "Comments"), "hello commen");
        assert_eq!(kv(&s, "Content credentials", "JUMBF label"), "c2pa");
    }

    #[test]
    fn png_text_icc_and_generation_settings() {
        let s = sections(PNG);
        assert_eq!(kv(&s, "ICC profile", "Description"), "sRGB built-in");
        assert!(kv(&s, "PNG text", "parameters").starts_with("a red fox, masterpiece / Negative prompt: blurry / Steps: 20"));
        assert_eq!(kv(&s, "PNG text", "Software"), "TestGen 1.0");
        assert_eq!(kv(&s, "PNG text", "Description"), "Beschreibung ü");
        assert_eq!(kv(&s, "PNG text", "workflow"), "{\"1\":{\"class_type\":\"KSampler\"}}");
        assert!(kv(&s, "PNG text", "Looks like").contains("AI image generation"));
    }

    #[test]
    fn plain_images_add_nothing_and_damage_is_safe() {
        assert!(sections(include_bytes!("testdata/img_anim.gif")).is_empty() && sections(b"").is_empty());
        for f in [JPG, PNG] { for cut in 0..f.len() { let _ = sections(&f[..cut]); } let mut b = f.to_vec(); for i in (20..b.len()).step_by(5) { b[i] ^= 0x5a; } let _ = sections(&b); }
    }

    #[test]
    fn standalone_profile() {
        let p = include_bytes!("testdata/doc_srgb.icc");
        assert!(icc_sniff(p) && !icc_sniff(&p[..200]));
        let s = icc_section(p).unwrap();
        assert!(s.rows.iter().any(|(k, v)| k == "Description" && matches!(v, Value::Text(t) if t.starts_with("sRGB IEC61966-2.1"))));
        assert!(s.rows.iter().any(|(k, v)| k == "Device class" && matches!(v, Value::Text(t) if t == "display")));
    }
}
