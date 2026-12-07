//! Subtitle files: SubRip (.srt), WebVTT (.vtt) and Advanced SubStation Alpha (.ass/.ssa).
use crate::model::*;

const MAX_PARSE: usize = 64 << 20;

#[derive(PartialEq, Clone, Copy)]
enum Fmt { Srt, Vtt, Ass }

fn text(d: &[u8]) -> String {
    let d = d.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(d);
    String::from_utf8_lossy(&d[..d.len().min(MAX_PARSE)]).into_owned()
}

/// "HH:MM:SS,mmm", "MM:SS.mmm" or "H:MM:SS.cc" to milliseconds.
fn stamp(t: &str) -> Option<u64> {
    let t = t.trim();
    let (clock, frac) = t.split_once([',', '.']).map_or((t, ""), |(a, b)| (a, b));
    let parts: Vec<u64> = clock.split(':').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let secs = match parts[..] { [h, m, s] => h * 3600 + m * 60 + s, [m, s] => m * 60 + s, _ => return None };
    let ms = if frac.is_empty() { 0 } else if frac.len() <= 3 && frac.bytes().all(|b| b.is_ascii_digit()) {
        frac.parse::<u64>().ok()? * 10u64.pow(3 - frac.len() as u32)
    } else { return None };
    Some(secs * 1000 + ms)
}

fn show(ms: u64) -> String { format!("{:02}:{:02}:{:02}.{:03}", ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000) }

fn kind(d: &[u8]) -> Option<Fmt> {
    let s = text(&d[..d.len().min(4096)]);
    let s = s.trim_start();
    if s.starts_with("WEBVTT") && s[6..].chars().next().is_none_or(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) { return Some(Fmt::Vtt) }
    if s.starts_with("[Script Info]") { return Some(Fmt::Ass) }
    let mut l = s.lines().filter(|l| !l.trim().is_empty());
    let first = l.next()?;
    if !first.trim().bytes().all(|b| b.is_ascii_digit()) { return None }
    let (a, b) = l.next()?.split_once("-->")?;
    (stamp(a).is_some() && stamp(b.split_whitespace().next()?).is_some()).then_some(Fmt::Srt)
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match kind(d) { Some(Fmt::Vtt) => "WebVTT subtitles", Some(Fmt::Ass) => "ASS/SSA subtitles", _ => "SubRip subtitles (.srt)" }
}

struct Cue { start: u64, end: u64, chars: usize }

fn plain_len(t: &str) -> usize {
    let (mut n, mut tag) = (0, 0u8);
    for c in t.chars() {
        match (c, tag) { ('<' | '{', _) => tag = 1, ('>' | '}', 1) => tag = 0, (_, 0) if !c.is_control() => n += 1, _ => {} }
    }
    n
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let fmt = kind(d).ok_or("not a subtitle file")?;
    let s = text(d);
    let mut cues = Vec::new();
    let mut extra = Vec::new();
    let mut info = Section::new("Subtitles");
    info.kv("Format", match fmt { Fmt::Srt => "SubRip (.srt)", Fmt::Vtt => "WebVTT", Fmt::Ass => "Advanced SubStation Alpha" });
    info.kv("Line endings", if s.contains("\r\n") { "CRLF" } else { "LF" });
    if d.starts_with(&[0xef, 0xbb, 0xbf]) { info.kv("Byte order mark", "yes (UTF-8)"); }
    if std::str::from_utf8(d).is_err() { info.kv("Encoding", "not valid UTF-8 (likely a legacy code page)"); }

    match fmt {
        Fmt::Srt | Fmt::Vtt => {
            let mut lines = s.lines().peekable();
            if fmt == Fmt::Vtt { if let Some(h) = lines.next().and_then(|l| l.trim().strip_prefix("WEBVTT")).map(str::trim).filter(|h| !h.is_empty()) { info.kv("Header", h.chars().take(100).collect::<String>()); } }
            let (mut notes, mut styles, mut regions, mut tagged) = (0, 0, 0, 0);
            while let Some(l) = lines.next() {
                if let Some((a, b)) = l.split_once("-->") {
                    let (Some(start), Some(end)) = (stamp(a), b.split_whitespace().next().and_then(stamp)) else { continue };
                    let mut chars = 0;
                    while let Some(t) = lines.next_if(|t| !t.trim().is_empty()) { chars += plain_len(t); if t.contains("<i>") || t.contains("<b>") || t.contains("<c.") { tagged += 1 } }
                    if cues.len() < 2_000_000 { cues.push(Cue { start, end, chars }); }
                } else if fmt == Fmt::Vtt {
                    match l.trim_end() { t if t.starts_with("NOTE") => notes += 1, "STYLE" => styles += 1, "REGION" => regions += 1, _ => {} }
                }
            }
            if fmt == Fmt::Vtt && notes + styles + regions > 0 { extra.push(format!("{notes} comment block(s), {styles} STYLE block(s), {regions} REGION block(s)")); }
            if tagged > 0 { extra.push(format!("{tagged} line(s) with inline formatting tags")); }
        }
        Fmt::Ass => {
            let (mut section, mut fmt_cols): (String, Vec<String>) = (String::new(), Vec::new());
            let (mut styles, mut fonts, mut overrides) = (0, std::collections::BTreeSet::new(), 0);
            let mut style_cols: Vec<String> = Vec::new();
            for l in s.lines() {
                let l = l.trim();
                if l.starts_with('[') && l.ends_with(']') { section = l.to_ascii_lowercase(); continue }
                let Some((k, v)) = l.split_once(':') else { continue };
                let v = v.trim();
                match section.as_str() {
                    "[script info]" => match k.to_ascii_lowercase().as_str() {
                        "title" => { info.kv("Title", v.chars().take(100).collect::<String>()); }
                        "scripttype" => { info.kv("Script type", v); }
                        "playresx" => { info.kv("Play resolution X", v); }
                        "playresy" => { info.kv("Play resolution Y", v); }
                        "original script" => { info.kv("Original author", v.chars().take(100).collect::<String>()); }
                        _ => {}
                    },
                    "[v4+ styles]" | "[v4 styles]" => {
                        if k.eq_ignore_ascii_case("format") { style_cols = v.split(',').map(|c| c.trim().to_ascii_lowercase()).collect(); }
                        else if k.eq_ignore_ascii_case("style") {
                            styles += 1;
                            let i = style_cols.iter().position(|c| c == "fontname").unwrap_or(1);
                            if let Some(f) = v.split(',').nth(i) { if fonts.len() < 50 { fonts.insert(f.trim().chars().take(60).collect::<String>()); } }
                        }
                    }
                    "[events]" => {
                        if k.eq_ignore_ascii_case("format") { fmt_cols = v.split(',').map(|c| c.trim().to_ascii_lowercase()).collect(); }
                        else if k.eq_ignore_ascii_case("dialogue") {
                            let ci = |n: &str, dflt: usize| fmt_cols.iter().position(|c| c == n).unwrap_or(dflt);
                            let n = fmt_cols.len().max(10);
                            let f: Vec<&str> = v.splitn(n, ',').collect();
                            let (Some(a), Some(b), Some(t)) = (f.get(ci("start", 1)).and_then(|x| stamp(x)), f.get(ci("end", 2)).and_then(|x| stamp(x)), f.get(ci("text", n - 1))) else { continue };
                            if t.contains("{\\") { overrides += 1 }
                            if cues.len() < 2_000_000 { cues.push(Cue { start: a, end: b, chars: plain_len(t.replace("\\N", " ").as_str()) }); }
                        }
                    }
                    _ => {}
                }
            }
            info.kv("Styles", styles);
            info.list("Fonts", fonts.into_iter().collect());
            if overrides > 0 { extra.push(format!("{overrides} line(s) with override tags (positioning, effects or inline styling)")); }
        }
    }

    info.kv("Cues", cues.len());
    if !cues.is_empty() {
        let first = cues.iter().map(|c| c.start).min().unwrap_or(0);
        let last = cues.iter().map(|c| c.end).max().unwrap_or(0);
        info.kv("First cue starts", show(first)).kv("Last cue ends", show(last));
        let shown: u64 = cues.iter().map(|c| c.end.saturating_sub(c.start)).sum();
        info.kv("Time on screen", show(shown));
        let chars: usize = cues.iter().map(|c| c.chars).sum();
        if shown > 0 { info.kv("Average reading speed", format!("{:.1} characters/second", chars as f64 * 1000.0 / shown as f64)); }
        let bad = cues.iter().filter(|c| c.end < c.start).count();
        if bad > 0 { extra.push(format!("{bad} cue(s) end before they start")); }
        let overlap = { let mut v: Vec<(u64, u64)> = cues.iter().map(|c| (c.start, c.end)).collect(); v.sort_unstable(); v.windows(2).filter(|w| w[1].0 < w[0].1).count() };
        if overlap > 0 && fmt != Fmt::Ass { extra.push(format!("{overlap} cue(s) overlap the previous one")); }
    }
    info.list("Notes", extra);
    Ok(vec![info])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRT: &[u8] = include_bytes!("testdata/sub_test.srt");
    const VTT: &[u8] = include_bytes!("testdata/sub_test.vtt");
    const ASS: &[u8] = include_bytes!("testdata/sub_test.ass");

    fn row<'a>(s: &'a [Section], k: &str) -> &'a str {
        match s[0].rows.iter().find(|(key, _)| key == k) { Some((_, Value::Text(t))) => t, o => panic!("{k}: {o:?}") }
    }

    #[test]
    fn same_three_cues_in_every_format() {
        for (d, name) in [(SRT, "srt"), (VTT, "vtt"), (ASS, "ass")] {
            assert!(sniff(d), "{name}");
            let s = parse(d).unwrap();
            assert_eq!(row(&s, "Cues"), "3", "{name}");
            assert_eq!(row(&s, "First cue starts"), "00:00:01.000", "{name}");
            assert_eq!(row(&s, "Last cue ends"), "01:02:05.750", "{name}");
            assert_eq!(row(&s, "Time on screen"), "00:00:07.000", "{name}");
        }
        assert_eq!(label(VTT), "WebVTT subtitles");
        assert_eq!(label(ASS), "ASS/SSA subtitles");
    }

    #[test]
    fn ass_script_info_and_styles() {
        let s = parse(ASS).unwrap();
        assert_eq!((row(&s, "Script type"), row(&s, "Play resolution X"), row(&s, "Styles")), ("v4.00+", "384", "1"));
        assert!(s[0].rows.iter().any(|(k, v)| k.starts_with("Fonts") && matches!(v, Value::List(l) if l == &["Arial"])));
    }

    #[test]
    fn inline_tags_are_not_counted_as_text() {
        let s = parse(SRT).unwrap();
        assert_eq!(row(&s, "Average reading speed"), "7.9 characters/second");
    }

    #[test]
    fn bom_and_crlf_are_handled() {
        let mut d = vec![0xef, 0xbb, 0xbf];
        d.extend(String::from_utf8_lossy(SRT).replace('\n', "\r\n").bytes());
        assert!(sniff(&d));
        let s = parse(&d).unwrap();
        assert_eq!((row(&s, "Line endings"), row(&s, "Cues")), ("CRLF", "3"));
    }

    #[test]
    fn plain_text_is_not_a_subtitle() {
        assert!(!sniff(b"1\nhello\n"));
        assert!(!sniff(b"WEBVTTX\n"));
        assert!(!sniff(b""));
        for cut in (0..SRT.len()).step_by(5) { let _ = parse(&SRT[..cut]); }
    }
}
