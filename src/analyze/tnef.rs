//! TNEF containers (winmail.dat): message class, subject, sent date and the attachment names and sizes. Body text and recipients are never shown.
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool { le32(d, 0) == Some(0x223E_9F78) && d.len() >= 12 }

pub fn label() -> &'static str { "TNEF message container (winmail.dat)" }

fn text(b: &[u8]) -> String { String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(b)).chars().filter(|c| !c.is_control()).take(200).collect() }

fn mapi_long_name(b: &[u8]) -> Option<String> {
    let n = le32(b, 0)? as usize;
    let mut p = 4usize;
    for _ in 0..n.min(500) {
        let tag = le32(b, p)?;
        p += 4;
        let (ty, id) = (tag & 0xffff, tag >> 16);
        if id >= 0x8000 {
            p = p.checked_add(16)?;
            p = if le32(b, p)? == 1 { p.checked_add(8)?.checked_add((le32(b, p + 4)? as usize).checked_mul(2)?.checked_add(3)? / 4 * 4)? } else { p.checked_add(8)? };
        }
        let val = match ty {
            0x0002..=0x0004 | 0x000B => { p += 4; None }
            0x0005..=0x0007 | 0x0014 | 0x0040 => { p += 8; None }
            0x001E | 0x001F | 0x0102 | 0x000D => {
                if le32(b, p)? != 1 { return None }
                let len = le32(b, p + 4)? as usize;
                let v = b.get(p + 8..p.checked_add(8)?.checked_add(len)?)?;
                p = (p + 8 + len).checked_add(3)? / 4 * 4;
                Some(v)
            }
            _ => return None,
        };
        if id == 0x3707 {
            if let Some(v) = val {
                return Some(if ty == 0x001F { String::from_utf16_lossy(&v.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect::<Vec<_>>()).chars().filter(|c| !c.is_control()).take(200).collect() } else { text(v) });
            }
        }
    }
    None
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("not a TNEF file".into()) }
    let mut s = Section::new("TNEF message");
    let mut p = 6usize;
    let (mut atts, mut cur): (Vec<(String, Option<usize>)>, Option<usize>) = (vec![], None);
    let mut body = false;
    while p + 9 <= d.len() {
        let (level, id, len) = (d[p], le32(d, p + 1).unwrap_or(0), le32(d, p + 5).unwrap_or(0) as usize);
        let Some(data) = p.checked_add(9).and_then(|a| d.get(a..a.checked_add(len)?)) else { break };
        p += 9 + len + 2;
        match (level, id) {
            (1, 0x7_8008) => { s.kv("Message class", text(data)); }
            (1, 0x1_8004) => { s.kv("Subject", text(data)); }
            (1, 0x3_8005) if data.len() >= 12 => {
                let g = |i: usize| le16(data, i).unwrap_or(0);
                s.kv("Sent", format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", g(0), g(2), g(4), g(6), g(8), g(10)));
            }
            (1, 0x2_800C) => body = !data.is_empty(),
            (2, 0x6_9002) => { atts.push((String::new(), None)); cur = Some(atts.len() - 1); }
            (2, 0x1_8010) => if let Some(i) = cur { atts[i].0 = text(data) },
            (2, 0x6_800F) => if let Some(i) = cur { atts[i].1 = Some(data.len()) },
            (2, 0x6_9005) => if let (Some(i), Some(n)) = (cur, mapi_long_name(data)) { atts[i].0 = n },
            _ => {}
        }
        if atts.len() > 500 { break }
    }
    s.kv("Body text", yn(body));
    s.kv("Attachments", atts.len());
    let mut out = vec![s];
    if !atts.is_empty() {
        let mut a = Section::new("Attachments");
        a.list("Files", atts.iter().take(100).map(|(n, sz)| {
            let n = if n.is_empty() { "(unnamed)" } else { n.as_str() };
            match sz { Some(z) => format!("{n} ({})", human_size(*z as u64)), None => n.to_string() }
        }).collect());
        out.push(a);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], t: &str, k: &str) -> String {
        format!("{:?}", s.iter().find(|x| x.title == t).unwrap().rows.iter().find(|(n, _)| n == k || n.starts_with(&format!("{k} ("))).unwrap().1)
    }

    #[test]
    fn message_fields_and_attachments() {
        let d = include_bytes!("testdata/em_winmail.dat");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        assert!(val(&s, "TNEF message", "Message class").contains("IPM.Microsoft Mail.Note") && val(&s, "TNEF message", "Subject").contains("Quarterly report"));
        assert!(val(&s, "TNEF message", "Sent").contains("2024-03-14 09:30:00") && val(&s, "TNEF message", "Attachments").contains('2'));
        let f = val(&s, "Attachments", "Files");
        assert!(f.contains("Quarterly report final.pdf (130 B)") && f.contains("NOTES.TXT (10 B)"), "{f}");
        assert!(!format!("{s:?}").contains("Hello, see attached") && !f.contains("REPORT~1"));
    }

    #[test]
    fn damaged_input_never_panics() {
        let d = include_bytes!("testdata/em_winmail.dat");
        for n in 0..d.len() { let _ = parse(&d[..n]); }
        let mut b = d.to_vec();
        for i in (6..b.len()).step_by(7) { b[i] = 0xff; }
        let _ = parse(&b);
        assert!(!sniff(b"not tnef at all") && parse(b"xxxx").is_err());
    }
}
