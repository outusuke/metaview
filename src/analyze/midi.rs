//! Standard MIDI files (.mid): format, tracks, tempo, time signature, key, track names, note counts and duration.
use crate::model::*;

const MAX_TRACKS: usize = 512;
const MAX_EVENTS: usize = 5_000_000;
const KEYS: [&str; 15] = ["Cb", "Gb", "Db", "Ab", "Eb", "Bb", "F", "C", "G", "D", "A", "E", "B", "F#", "C#"];
const MINOR: [&str; 15] = ["Ab", "Eb", "Bb", "F", "C", "G", "D", "A", "E", "B", "F#", "C#", "G#", "D#", "A#"];

pub fn sniff(d: &[u8]) -> bool { d.len() >= 14 && d.starts_with(b"MThd") && be32(d, 4) == Some(6) && be16(d, 8).is_some_and(|f| f <= 2) }

pub fn label() -> &'static str { "Standard MIDI file" }

fn clip(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(100).collect::<String>().trim().to_string() }

fn vlq(d: &[u8], p: &mut usize) -> Option<u32> {
    let mut v = 0u32;
    for _ in 0..4 { let b = *d.get(*p)?; *p += 1; v = v << 7 | (b & 0x7f) as u32; if b & 0x80 == 0 { return Some(v) } }
    None
}

#[derive(Default)]
struct Track { name: Option<String>, notes: usize, channels: u16, programs: Vec<u8>, end: u64 }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a MIDI file".into()) }
    let (format, declared, division) = (be16(d, 8).unwrap_or(0), be16(d, 10).unwrap_or(0) as usize, be16(d, 12).unwrap_or(0));
    let (mut p, mut tracks, mut tempos, mut events) = (14usize, Vec::<Track>::new(), Vec::<(u64, u32)>::new(), 0usize);
    let (mut copyright, mut sig, mut key, mut texts) = (None, None, None, Vec::new());
    let mut truncated = false;
    while p + 8 <= d.len() && tracks.len() < MAX_TRACKS {
        let (id, len) = (&d[p..p + 4], be32(d, p + 4).unwrap_or(0) as usize);
        let body_end = (p + 8).saturating_add(len);
        let body = d.get(p + 8..body_end.min(d.len())).unwrap_or(&[]);
        if body_end > d.len() { truncated = true }
        p = body_end;
        if id != b"MTrk" { continue }
        let (mut t, mut q, mut running, mut tick) = (Track::default(), 0usize, 0u8, 0u64);
        while q < body.len() && events < MAX_EVENTS {
            events += 1;
            let Some(dt) = vlq(body, &mut q) else { truncated = true; break };
            tick += dt as u64;
            let Some(&first) = body.get(q) else { break };
            let status = if first & 0x80 != 0 { q += 1; first } else { running };
            if status == 0 { truncated = true; break }
            match status {
                0xff => {
                    let (Some(&ty), true) = (body.get(q), q < body.len()) else { break };
                    q += 1;
                    let Some(l) = vlq(body, &mut q) else { break };
                    let Some(m) = body.get(q..q + l as usize) else { truncated = true; break };
                    q += l as usize;
                    match ty {
                        0x01 if texts.len() < 10 => texts.push(clip(m)),
                        0x02 if copyright.is_none() => copyright = Some(clip(m)),
                        0x03 if t.name.is_none() => t.name = Some(clip(m)),
                        0x51 if m.len() == 3 => tempos.push((tick, u32::from_be_bytes([0, m[0], m[1], m[2]]))),
                        0x58 if m.len() >= 2 && sig.is_none() => sig = Some(format!("{}/{}", m[0], 1u32 << m[1].min(15))),
                        0x59 if m.len() == 2 && key.is_none() => { let k = m[0] as i8; if (-7..=7).contains(&k) { key = Some(if m[1] == 0 { format!("{} major", KEYS[(k + 7) as usize]) } else { format!("{} minor", MINOR[(k + 7) as usize]) }) } }
                        0x2f => break,
                        _ => {}
                    }
                }
                0xf0 | 0xf7 => { let Some(l) = vlq(body, &mut q) else { break }; q += l as usize }
                s => {
                    running = s;
                    let n = if matches!(s & 0xf0, 0xc0 | 0xd0) { 1 } else { 2 };
                    let Some(args) = body.get(q..q + n) else { truncated = true; break };
                    q += n;
                    t.channels |= 1 << (s & 0x0f);
                    match s & 0xf0 { 0x90 if args[1] > 0 => t.notes += 1, 0xc0 if t.programs.len() < 8 && !t.programs.contains(&args[0]) => t.programs.push(args[0]), _ => {} }
                }
            }
        }
        t.end = tick;
        tracks.push(t);
    }
    let mut s = Section::new("MIDI file");
    s.kv("Format", match format { 0 => "0 (single track)", 1 => "1 (simultaneous tracks)", _ => "2 (independent sequences)" });
    s.kv("Tracks", format!("{}{}", tracks.len(), if tracks.len() != declared { format!(" (header declares {declared})") } else { String::new() }));
    let smpte = division & 0x8000 != 0;
    s.kv("Timing", if smpte { format!("SMPTE {} fps, {} ticks per frame", -((division >> 8) as i8), division & 0xff) } else { format!("{division} ticks per quarter note") });
    if let Some(c) = copyright.filter(|c| !c.is_empty()) { s.kv("Copyright", c); }
    if let Some(v) = sig { s.kv("Time signature", v); }
    if let Some(v) = key { s.kv("Key", v); }
    tempos.sort();
    if let Some(&(_, t)) = tempos.first() { s.kv("Initial tempo", format!("{:.1} BPM", 60_000_000.0 / t.max(1) as f64)); }
    if tempos.len() > 1 { s.kv("Tempo changes", tempos.len() - 1); }
    let total = tracks.iter().map(|t| t.end).max().unwrap_or(0);
    if !smpte && division > 0 && !tempos.is_empty() {
        let (mut secs, mut last, mut cur) = (0f64, 0u64, 500_000u32);
        for &(at, t) in &tempos { let at = at.min(total); secs += (at - last.min(at)) as f64 * cur as f64 / division as f64 / 1e6; last = at.max(last); cur = t; }
        secs += total.saturating_sub(last) as f64 * cur as f64 / division as f64 / 1e6;
        s.kv("Duration", format!("{secs:.1} s"));
    } else if !smpte && division > 0 { s.kv("Duration", format!("{:.1} s (default 120 BPM)", total as f64 * 500_000.0 / division as f64 / 1e6)); }
    s.kv("Notes", tracks.iter().map(|t| t.notes).sum::<usize>());
    s.list("Track list", tracks.iter().enumerate().take(100).map(|(i, t)| format!("{}: {} ({} notes, channels {})", i, t.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| "(unnamed)".into()), t.notes, (0..16).filter(|c| t.channels >> c & 1 == 1).map(|c| (c + 1).to_string()).collect::<Vec<_>>().join(",").chars().take(40).collect::<String>())).collect());
    s.list("Text events", texts);
    if truncated { s.kv("Note", "file ends inside a track or contains malformed events"); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const MID: &[u8] = include_bytes!("testdata/aud_test.mid");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn matches_mido() {
        assert!(sniff(MID) && !sniff(b"MThd\0\0\0\x07\0\0\0\x01\0\x60"));
        let s = parse(MID).unwrap();
        assert_eq!((kv(&s, "Format").as_str(), kv(&s, "Tracks").as_str(), kv(&s, "Timing").as_str()), ("1 (simultaneous tracks)", "3", "480 ticks per quarter note"));
        assert_eq!((kv(&s, "Initial tempo").as_str(), kv(&s, "Tempo changes").as_str(), kv(&s, "Time signature").as_str(), kv(&s, "Key").as_str(), kv(&s, "Copyright").as_str()), ("120.0 BPM", "1", "3/4", "D minor", "(c) Test"));
        assert_eq!(kv(&s, "Duration"), "6.0 s");
        assert_eq!(kv(&s, "Notes"), "5");
        assert_eq!(kv(&s, "Track list"), "0: Conductor (0 notes, channels ) | 1: Piano (4 notes, channels 1) | 2: Drums (1 notes, channels 10)");
    }

    #[test]
    fn truncation_is_flagged_and_damage_is_safe() {
        assert_eq!(kv(&parse(&MID[..MID.len() - 10]).unwrap(), "Note"), "file ends inside a track or contains malformed events");
        for cut in 0..MID.len() { let _ = sniff(&MID[..cut]); let _ = parse(&MID[..cut]); }
        let mut b = MID.to_vec(); for i in (14..b.len()).step_by(3) { b[i] ^= 0xa5; } let _ = parse(&b);
    }
}
