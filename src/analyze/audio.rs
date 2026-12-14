//! Audio files via lofty: MP3, FLAC, Ogg Vorbis/Opus/Speex, WAV, AIFF, AAC, APE, MP4/M4A, Musepack, WavPack.
use crate::model::*;
use lofty::config::ParseOptions;
use lofty::file::{FileType, TaggedFileExt};
use lofty::prelude::AudioFile;
use lofty::probe::Probe;
use lofty::tag::{ItemValue, TagType};
use std::collections::BTreeMap;
use std::io::Cursor;

pub fn sniff(d: &[u8]) -> Option<FileType> {
    let t = Probe::new(Cursor::new(d)).guess_file_type().ok()?.file_type()?;
    // lofty finds MPEG/ADTS sync words anywhere in the first bytes; random data is not audio.
    let sync = d.starts_with(b"ID3") || (d.len() > 1 && d[0] == 0xFF && d[1] & 0xE0 == 0xE0);
    if matches!(t, FileType::Mpeg | FileType::Aac) && !sync { return None }
    Some(t)
}

pub fn label(t: FileType) -> &'static str {
    match t {
        FileType::Mpeg => "MP3 / MPEG audio", FileType::Flac => "FLAC audio", FileType::Opus => "Ogg Opus audio", FileType::Vorbis => "Ogg Vorbis audio",
        FileType::Speex => "Ogg Speex audio", FileType::Wav => "WAV audio", FileType::Aiff => "AIFF audio", FileType::Aac => "AAC (ADTS) audio",
        FileType::Ape => "Monkey's Audio (APE)", FileType::Mp4 => "MP4 / M4A audio", FileType::Mpc => "Musepack audio", FileType::WavPack => "WavPack audio",
        _ => "Audio",
    }
}

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn secs(s: f64) -> String { format!("{}:{:06.3}", (s / 60.0) as u64, s % 60.0) }

fn humanize(k: &str) -> String {
    let mut o = String::new();
    for (i, c) in k.chars().enumerate() {
        if i > 0 && c.is_uppercase() { o.push(' ') }
        o.extend(if i > 0 { c.to_lowercase().collect::<Vec<_>>() } else { vec![c] });
    }
    o
}

fn tag_title(t: TagType) -> &'static str {
    match t {
        TagType::Id3v1 => "ID3v1 tag", TagType::Id3v2 => "ID3v2 tag", TagType::VorbisComments => "Vorbis comments", TagType::Ape => "APE tag",
        TagType::Mp4Ilst => "MP4 tags", TagType::RiffInfo => "RIFF INFO tag", TagType::AiffText => "AIFF text chunks", _ => "Tag",
    }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let opts = ParseOptions::new();
    let file = Probe::new(Cursor::new(d)).options(opts).guess_file_type().map_err(|e| e.to_string())?.read().map_err(|e| e.to_string())?;
    let p = file.properties();
    let mut a = Section::new("Audio");
    a.kv("Format", label(file.file_type()));
    a.kv("Duration", secs(p.duration().as_secs_f64()));
    if let Some(b) = p.overall_bitrate() { a.kv("Overall bitrate", format!("{b} kbps")); }
    if let Some(b) = p.audio_bitrate() { a.kv("Audio bitrate", format!("{b} kbps")); }
    if let Some(r) = p.sample_rate() { a.kv("Sample rate", format!("{r} Hz")); }
    if let Some(b) = p.bit_depth() { a.kv("Bit depth", b); }
    if let Some(c) = p.channels() { a.kv("Channels", c); }
    let mut out = vec![a];
    for tag in file.tags() {
        let mut s = Section::new(tag_title(tag.tag_type()));
        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for it in tag.items() {
            let name = match it.key() { lofty::tag::ItemKey::Unknown(u) => u.clone(), k => humanize(&format!("{k:?}")) };
            let v = match it.value() {
                ItemValue::Text(t) | ItemValue::Locator(t) => clip(t, 300),
                ItemValue::Binary(b) => format!("({} bytes)", b.len()),
            };
            if !v.is_empty() { grouped.entry(name).or_default().push(v) }
        }
        for (k, v) in grouped { s.kv(&k, v.join(" / ")); }
        let pics: Vec<String> = tag.pictures().iter().map(|p| {
            let mime = p.mime_type().map(|m| m.to_string()).unwrap_or_else(|| "unknown type".into());
            let dims = imagesize::blob_size(p.data()).map(|s| format!("{}×{}, ", s.width, s.height)).unwrap_or_default();
            format!("{:?}, {mime}, {dims}{} bytes", p.pic_type(), p.data().len())
        }).collect();
        s.list("Pictures", pics);
        out.push(s);
    }
    out.extend(super::audiometa::sections(d));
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

    #[test]
    fn detects_every_fixture() {
        for (d, t) in [
            (&include_bytes!("testdata/au_cbr.mp3")[..], FileType::Mpeg), (include_bytes!("testdata/au_tags23.mp3"), FileType::Mpeg),
            (include_bytes!("testdata/au_tags.flac"), FileType::Flac), (include_bytes!("testdata/au_vorbis.ogg"), FileType::Vorbis),
            (include_bytes!("testdata/au_opus.opus"), FileType::Opus), (include_bytes!("testdata/au_info.wav"), FileType::Wav),
            (include_bytes!("testdata/au_tags.m4a"), FileType::Mp4), (include_bytes!("testdata/au_tags.aiff"), FileType::Aiff),
        ] {
            assert_eq!(sniff(d), Some(t));
        }
    }

    #[test]
    fn mp3_properties_and_id3v2() {
        let s = parse(include_bytes!("testdata/au_tags23.mp3")).unwrap();
        assert_eq!(text(&s, "Audio", "Format"), "MP3 / MPEG audio");
        assert_eq!(text(&s, "ID3v2 tag", "Track title"), "Sinusoïde");
        let v = parse(include_bytes!("testdata/au_mpeg1.mp3")).unwrap();
        assert_eq!(text(&v, "Audio", "Sample rate"), "44100 Hz");
    }

    #[test]
    fn flac_vorbis_comments_and_cover() {
        let s = parse(include_bytes!("testdata/au_tags.flac")).unwrap();
        assert_eq!((text(&s, "Audio", "Sample rate"), text(&s, "Audio", "Duration"), text(&s, "Audio", "Bit depth")), ("22050 Hz", "0:00.100", "16"));
        assert!(val(&s, "Vorbis comments", "Pictures").is_some());
    }

    #[test]
    fn wav_info_chunks() {
        let s = parse(include_bytes!("testdata/au_info.wav")).unwrap();
        assert_eq!(text(&s, "Audio", "Format"), "WAV audio");
        assert!(s.iter().any(|x| x.title == "RIFF INFO tag" && !x.rows.is_empty()));
    }

    #[test]
    fn mp4_and_aiff_are_new_formats() {
        let m = parse(include_bytes!("testdata/au_tags.m4a")).unwrap();
        assert_eq!(text(&m, "MP4 tags", "Track title"), "Sinus");
        let a = parse(include_bytes!("testdata/au_tags.aiff")).unwrap();
        assert_eq!(text(&a, "Audio", "Format"), "AIFF audio");
    }

    #[test]
    fn truncated_and_garbage_input_is_an_error_not_a_panic() {
        let f = include_bytes!("testdata/au_tags.flac");
        for cut in [4, 20, 100, f.len() / 2] { let _ = parse(&f[..cut]); }
        let _ = parse(&[0x55; 4000]);
    }
}
