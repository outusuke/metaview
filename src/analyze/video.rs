//! Video containers: MP4 / QuickTime via mp4, Matroska / WebM via matroska-demuxer.
use crate::model::*;
use matroska_demuxer::{MatroskaFile, TrackType as MkvType};
use mp4::{Mp4Reader, TrackType};
use std::io::Cursor;

pub fn is_matroska(d: &[u8]) -> bool { d.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) }

pub fn is_iso_bmff(d: &[u8]) -> bool { d.get(4..8) == Some(b"ftyp") }

const CONTAINERS: [&[u8; 4]; 11] = [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"udta", b"dinf", b"mvex", b"moof", b"traf"];

/// The mp4 crate can loop forever on a damaged box tree, so check the sizes of the nested boxes it walks before handing it the file.
fn boxes_sane(d: &[u8], start: usize, end: usize, depth: u32, budget: &mut u32) -> bool {
    let mut p = start;
    while p < end {
        if depth > 10 || *budget == 0 { return false }
        *budget -= 1;
        let (Some(size), Some(ty)) = (be32(d, p), d.get(p + 4..p + 8)) else { return false };
        let (header, total) = match size {
            0 if depth == 0 => (8, end - p),
            0 => return false,
            1 => match d.get(p + 8..p + 16).and_then(|b| usize::try_from(u64::from_be_bytes(b.try_into().ok()?)).ok()) { Some(s) => (16, s), None => return false },
            s => (8, s as usize),
        };
        if total < header || total > end - p { return false }
        if CONTAINERS.iter().any(|c| c.as_slice() == ty) && !boxes_sane(d, p + header, p + total, depth + 1, budget) { return false }
        p += total;
    }
    true
}

fn sane(d: &[u8]) -> bool { boxes_sane(d, 0, d.len(), 0, &mut 200_000) }

pub fn has_video_track(d: &[u8]) -> bool {
    sane(d) && Mp4Reader::read_header(Cursor::new(d), d.len() as u64).is_ok_and(|m| m.tracks().values().any(|t| matches!(t.track_type(), Ok(TrackType::Video))))
}

fn secs(s: f64) -> String { format!("{}:{:06.3}", (s / 60.0) as u64, s % 60.0) }

pub fn mp4(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sane(d) { return Err("damaged MP4 box structure".into()) }
    let m = Mp4Reader::read_header(Cursor::new(d), d.len() as u64).map_err(|e| e.to_string())?;
    let mut s = Section::new("Video container");
    s.kv("Major brand", m.major_brand());
    s.kv("Compatible brands", m.compatible_brands().iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", "));
    s.kv("Duration", secs(m.duration().as_secs_f64()));
    s.kv("Fragmented", yn(m.is_fragmented()));
    let mut ids: Vec<_> = m.tracks().keys().copied().collect();
    ids.sort();
    let mut tracks = Vec::new();
    for id in ids {
        let t = &m.tracks()[&id];
        let kind = t.track_type().map(|k| k.to_string().to_lowercase()).unwrap_or_else(|_| "unknown".into());
        let codec = t.media_type().map(|c| c.to_string()).or_else(|_| t.box_type().map(|b| b.to_string())).unwrap_or_else(|_| "?".into());
        let mut line = format!("#{id} {kind}, {codec}");
        if matches!(t.track_type(), Ok(TrackType::Video)) { line.push_str(&format!(", {}×{}, {:.2} fps", t.width(), t.height(), t.frame_rate())); }
        if t.bitrate() > 0 { line.push_str(&format!(", {} kbps", t.bitrate() / 1000)); }
        if !t.language().is_empty() && t.language() != "und" { line.push_str(&format!(", {}", t.language())); }
        tracks.push(line);
    }
    s.list("Tracks", tracks);
    let mut out = vec![s];
    out.extend(super::videometa::mp4(d));
    Ok(out)
}

pub fn matroska(d: &[u8]) -> Result<Vec<Section>, String> {
    let m = MatroskaFile::open(Cursor::new(d)).map_err(|e| e.to_string())?;
    let mut s = Section::new("Video container");
    s.kv("Document type", m.ebml_header().doc_type());
    let i = m.info();
    if let Some(t) = i.title() { s.kv("Title", t); }
    if let Some(dur) = i.duration() { s.kv("Duration", secs(dur * i.timestamp_scale().get() as f64 / 1e9)); }
    s.kv("Muxing application", i.muxing_app());
    s.kv("Writing application", i.writing_app());
    if let Some(t) = i.date_utc() { s.kv("Date", fmt_unix(978_307_200 + t / 1_000_000_000)); }
    let mut tracks = Vec::new();
    for t in m.tracks() {
        let kind = match t.track_type() { MkvType::Video => "video", MkvType::Audio => "audio", MkvType::Subtitle => "subtitle", _ => "other" };
        let mut line = format!("#{} {kind}, {}", t.track_number(), t.codec_id());
        if let Some(v) = t.video() { line.push_str(&format!(", {}×{}", v.pixel_width(), v.pixel_height())); }
        if let Some(a) = t.audio() { line.push_str(&format!(", {} Hz, {} ch", a.sampling_frequency(), a.channels())); }
        if let Some(l) = t.language().filter(|l| *l != "und") { line.push_str(&format!(", {l}")); }
        if let Some(n) = t.name() { line.push_str(&format!(", \"{n}\"")); }
        tracks.push(line);
    }
    s.list("Tracks", tracks);
    let mut out = vec![s];
    out.extend(super::videometa::matroska(d));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracks(s: &[Section]) -> &[String] {
        match s[0].rows.iter().find(|(k, _)| k.starts_with("Tracks")) { Some((_, Value::List(l))) => l, o => panic!("{o:?}") }
    }

    #[test]
    fn damaged_box_tree_is_rejected_instead_of_hanging() {
        for d in [&include_bytes!("testdata/vid_damaged_boxes.mp4")[..], &include_bytes!("testdata/vid_damaged_boxes2.mp4")[..]] {
            assert!(is_iso_bmff(d) && !has_video_track(d));
            assert!(mp4(d).is_err());
        }
    }

    #[test]
    fn mp4_tracks() {
        let d = include_bytes!("testdata/vid_test.mp4");
        assert!(is_iso_bmff(d) && has_video_track(d));
        let t = tracks(&mp4(d).unwrap()).to_vec();
        assert!(t.iter().any(|l| l.contains("video") && l.contains("64×48")), "{t:?}");
        assert!(t.iter().any(|l| l.contains("audio")), "{t:?}");
    }

    #[test]
    fn audio_only_mp4_is_not_video() {
        assert!(!has_video_track(include_bytes!("testdata/au_tags.m4a")));
    }

    #[test]
    fn matroska_and_webm() {
        for (d, doc) in [(&include_bytes!("testdata/vid_test.mkv")[..], "matroska"), (include_bytes!("testdata/vid_test.webm"), "webm")] {
            assert!(is_matroska(d));
            let s = matroska(d).unwrap();
            assert!(s[0].rows.iter().any(|(k, v)| k == "Document type" && matches!(v, Value::Text(t) if t == doc)));
            assert!(tracks(&s).iter().any(|l| l.contains("video") && l.contains("64×48")), "{:?}", tracks(&s));
        }
    }

    #[test]
    fn damaged_input_never_panics() {
        let d = include_bytes!("testdata/vid_test.mp4");
        for cut in [8, 40, 200, d.len() / 2] { let _ = mp4(&d[..cut]); }
        let k = include_bytes!("testdata/vid_test.mkv");
        for cut in [4, 30, 100, k.len() / 2] { let _ = matroska(&k[..cut]); }
    }
}
