//! PNG, JPEG, GIF, WebP, TIFF, HEIC/AVIF, BMP, ICO and PSD: dimensions via imagesize, EXIF and GPS via kamadak-exif, XMP via roxmltree.
use crate::model::*;
use exif::{In, Reader, Tag, Value as Ev};
use imagesize::ImageType;
use std::io::Cursor;

fn le16(d: &[u8], o: usize) -> Option<u16> { d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) }

pub fn sniff(d: &[u8]) -> Option<ImageType> {
    if super::tiff::is_bigtiff(d) { return Some(ImageType::Tiff) }
    let t = imagesize::image_type(d).ok()?;
    match t {
        ImageType::Png | ImageType::Jpeg | ImageType::Gif | ImageType::Webp | ImageType::Tiff => Some(t),
        // M4A/MP4 also start with "ftyp"; only image brands count.
        ImageType::Bmp => (d.get(6..10) == Some(&[0; 4]) && matches!(le32(d, 14), Some(12 | 40 | 52 | 56 | 64 | 108 | 124))).then_some(t),
        ImageType::Ico => (d.starts_with(&[0, 0, 1, 0]) && le16(d, 4).is_some_and(|n| (1..=256).contains(&n)) && matches!(d.get(9), Some(0))).then_some(t),
        ImageType::Psd => d.starts_with(b"8BPS").then_some(t),
        ImageType::Jxl => (d.starts_with(&[0xff, 0x0a]) || d.starts_with(&[0, 0, 0, 0x0c, b'J', b'X', b'L', b' '])).then_some(t),
        ImageType::Heif(_) => matches!(d.get(8..12), Some(b"heic" | b"heix" | b"hevc" | b"hevx" | b"avif" | b"avis" | b"mif1" | b"msf1")).then_some(t),
        _ => None,
    }
}

pub fn label(t: ImageType) -> &'static str {
    match t {
        ImageType::Png => "PNG image", ImageType::Jpeg => "JPEG image", ImageType::Gif => "GIF image", ImageType::Webp => "WebP image",
        ImageType::Tiff => "TIFF image", ImageType::Bmp => "BMP image", ImageType::Ico => "Windows icon (ICO)", ImageType::Psd => "Photoshop document (PSD)", ImageType::Heif(_) => "HEIC / AVIF image", ImageType::Jxl => "JPEG XL image", _ => "Image",
    }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn ascii(v: &Ev) -> Option<String> {
    let Ev::Ascii(parts) = v else { return None };
    let s: Vec<String> = parts.iter().map(|p| clip(String::from_utf8_lossy(p).trim_matches(|c: char| c == '\0' || c == ' '), 200)).filter(|p| !p.is_empty()).collect();
    if s.is_empty() { None } else { Some(s.join(", ")) }
}

fn exif_date(s: &str) -> String {
    let b = s.as_bytes();
    if s.is_ascii() && b.len() >= 19 && b[4] == b':' && b[7] == b':' { format!("{}-{}-{}{}", &s[..4], &s[5..7], &s[8..10], &s[10..]) } else { s.to_string() }
}

fn dms(v: &Ev) -> Option<f64> {
    let Ev::Rational(r) = v else { return None };
    let f = |i: usize| r.get(i).filter(|x| x.denom != 0).map(|x| x.to_f64());
    Some(f(0)? + f(1)? / 60.0 + f(2)? / 3600.0)
}

pub(super) fn exif_sections(d: &[u8]) -> Vec<Section> {
    let Ok(ex) = Reader::new().read_from_container(&mut Cursor::new(d)) else { return vec![] };
    let get = |t: Tag| ex.get_field(t, In::PRIMARY);
    let mut x = Section::new("EXIF");
    const ROWS: [(Tag, &str, bool); 16] = [
        (Tag::Make, "Make", false), (Tag::Model, "Model", false), (Tag::Software, "Software", false), (Tag::Artist, "Artist", false), (Tag::Copyright, "Copyright", false),
        (Tag::DateTimeOriginal, "Taken", true), (Tag::DateTimeDigitized, "Digitized", true), (Tag::DateTime, "Modified", true), (Tag::ExposureTime, "Exposure", false),
        (Tag::FNumber, "Aperture", false), (Tag::PhotographicSensitivity, "ISO", false), (Tag::FocalLength, "Focal length", false), (Tag::LensModel, "Lens", false),
        (Tag::BodySerialNumber, "Body serial number", false), (Tag::CameraOwnerName, "Camera owner", false), (Tag::ImageUniqueID, "Image unique ID", false),
    ];
    for (tag, name, date) in ROWS {
        let Some(f) = get(tag) else { continue };
        let v = ascii(&f.value).unwrap_or_else(|| f.display_value().with_unit(&ex).to_string());
        if !v.is_empty() { x.kv(name, if date { exif_date(&v) } else { v }); }
    }
    if let Some(f) = get(Tag::Orientation) { x.kv("Orientation", f.display_value().to_string()); }

    let mut g = Section::new("GPS location");
    let coord = |val: Tag, rf: Tag, neg: &str| {
        let v = dms(&get(val)?.value)?;
        Some(if ascii(&get(rf)?.value)?.starts_with(neg) { -v } else { v })
    };
    if let (Some(la), Some(lo)) = (coord(Tag::GPSLatitude, Tag::GPSLatitudeRef, "S"), coord(Tag::GPSLongitude, Tag::GPSLongitudeRef, "W")) {
        g.kv("Position", format!("{la:.6}, {lo:.6}"));
    }
    if let Some(Ev::Rational(r)) = get(Tag::GPSAltitude).map(|f| &f.value) {
        if let Some(a) = r.first().filter(|a| a.denom != 0) {
            let below = get(Tag::GPSAltitudeRef).and_then(|f| f.value.get_uint(0)) == Some(1);
            g.kv("Altitude", format!("{:.1} m{}", a.to_f64(), if below { " below sea level" } else { "" }));
        }
    }
    if let Some(s) = get(Tag::GPSDateStamp).and_then(|f| ascii(&f.value)) { g.kv("GPS date", exif_date(&s)); }
    [x, g].into_iter().filter(|s| !s.is_empty()).collect()
}

fn xmp_items(d: &[u8]) -> Option<(usize, Vec<String>)> {
    let a = d.windows(10).position(|w| w == b"<x:xmpmeta")?;
    let e = a + d[a..].windows(12).position(|w| w == b"</x:xmpmeta>")? + 12;
    let t = String::from_utf8_lossy(&d[a..e]);
    let doc = roxmltree::Document::parse_with_options(&t, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() }).ok()?;
    const KEYS: [&str; 14] = ["creator", "title", "rights", "description", "CreatorTool", "CreateDate", "ModifyDate", "MetadataDate", "DocumentID", "OriginalDocumentID", "InstanceID", "softwareAgent", "Make", "Model"];
    let mut out: Vec<String> = Vec::new();
    for n in doc.descendants().filter(|n| n.is_element()) {
        let nm = n.tag_name().name();
        for a in n.attributes().filter(|a| KEYS.contains(&a.name())) { out.push(format!("{}: {}", a.name(), clip(a.value(), 200))) }
        if KEYS.contains(&nm) {
            let v: String = n.descendants().filter(|c| c.is_text()).filter_map(|c| c.text()).map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ");
            if !v.is_empty() { out.push(format!("{nm}: {}", clip(&v, 200))) }
        }
    }
    out.sort();
    out.dedup();
    out.truncate(40);
    Some((e - a, out))
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let ty = sniff(d).ok_or("not a recognised image")?;
    let mut img = Section::new("Image");
    img.kv("Format", label(ty));
    match imagesize::blob_size(d) {
        Ok(sz) => { img.kv("Dimensions", format!("{} × {}", sz.width, sz.height)); }
        Err(e) => { match super::tiff::dims(d) { Some((w, h)) => img.kv("Dimensions", format!("{w} × {h}")), None => img.kv("Dimensions", format!("unreadable ({e})")) }; }
    }
    if ty == ImageType::Jxl { img.kv("Container", yn(d.starts_with(&[0, 0, 0, 0x0c]))); }
    let mut out = vec![img];
    out.extend(exif_sections(d));
    out.extend(super::imgextra::sections(d));
    out.extend(super::animation::sections(d));
    if ty == ImageType::Tiff { out.extend(super::tiff::sections(d)); }
    if let Some((len, items)) = xmp_items(d) {
        let mut m = Section::new("Embedded metadata");
        m.kv("XMP packet", format!("{len} bytes"));
        m.list("XMP fields", items);
        out.push(m);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val<'a>(secs: &'a [Section], title: &str, key: &str) -> Option<&'a Value> {
        secs.iter().find(|s| s.title == title)?.rows.iter().find(|(k, _)| k.starts_with(key)).map(|(_, v)| v)
    }
    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match val(secs, title, key) { Some(Value::Text(t)) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    const JPG: &[u8] = include_bytes!("testdata/img_photo.jpg");
    const PNG: &[u8] = include_bytes!("testdata/img_photo.png");
    const WEBP: &[u8] = include_bytes!("testdata/img_photo.webp");

    #[test]
    fn jpeg_xl_codestream() {
        let b = include_bytes!("testdata/img_test.jxl");
        assert_eq!(sniff(b), Some(ImageType::Jxl));
        let s = parse(b).unwrap();
        assert_eq!((text(&s, "Image", "Format"), text(&s, "Image", "Dimensions"), text(&s, "Image", "Container")), ("JPEG XL image", "64 × 48", "no"));
    }

    #[test]
    fn jpeg_exif_gps_and_xmp() {
        let s = parse(JPG).unwrap();
        assert_eq!(text(&s, "Image", "Dimensions"), "16 × 8");
        assert_eq!(text(&s, "EXIF", "Make"), "Acme");
        assert_eq!(text(&s, "EXIF", "Exposure"), "1/250 s");
        assert_eq!(text(&s, "EXIF", "Aperture"), "f/2.8");
        assert_eq!(text(&s, "EXIF", "Taken"), "2021-03-04 05:06:07");
        assert_eq!(text(&s, "GPS location", "Position"), "-23.550520, -46.633308");
        assert_eq!(text(&s, "GPS location", "Altitude"), "760.0 m");
        let Some(Value::List(x)) = val(&s, "Embedded metadata", "XMP fields") else { panic!("no XMP") };
        assert!(x.contains(&"creator: Ada L".to_string()));
    }

    #[test]
    fn png_and_webp_exif() {
        let p = parse(PNG).unwrap();
        assert_eq!(text(&p, "Image", "Dimensions"), "16 × 8");
        assert_eq!(text(&p, "GPS location", "Position"), "1.500000, 2.250000");
        let w = parse(WEBP).unwrap();
        assert_eq!(text(&w, "EXIF", "Make"), "Acme");
        assert_eq!(text(&w, "GPS location", "Position"), "-23.550000, -46.630000");
    }

    #[test]
    fn bmp_ico_and_psd() {
        for (d, fmt) in [(&include_bytes!("testdata/img_test.bmp")[..], "BMP image"), (include_bytes!("testdata/img_test.ico"), "Windows icon (ICO)"), (include_bytes!("testdata/img_test.psd"), "Photoshop document (PSD)")] {
            let s = parse(d).unwrap();
            assert_eq!((text(&s, "Image", "Format"), text(&s, "Image", "Dimensions")), (fmt, "16 × 8"));
        }
        assert!(sniff(b"BM plain text that merely starts with BM").is_none());
    }

    #[test]
    fn gif_and_lossless_webp_have_dimensions() {
        assert_eq!(text(&parse(include_bytes!("testdata/img_anim.gif")).unwrap(), "Image", "Dimensions").is_empty(), false);
        assert_eq!(text(&parse(include_bytes!("testdata/img_lossless.webp")).unwrap(), "Image", "Dimensions"), "16 × 8");
    }

    #[test]
    fn corrupted_files_never_panic() {
        for f in [JPG, PNG, WEBP, include_bytes!("testdata/img_anim.gif")] {
            for cut in [8, 12, 30, 100, f.len() / 2, f.len() - 1] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (20..bad.len()).step_by(7) { bad[i] ^= 0xA5; }
            let _ = parse(&bad);
        }
    }
}
