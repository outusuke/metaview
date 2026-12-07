//! iCalendar (.ics) and vCard (.vcf) files via the ical crate.
use crate::model::*;
use ical::property::Property;
use ical::{IcalParser, VcardParser};
use std::collections::BTreeSet;
use std::io::{BufReader, Cursor};

const MAX_BYTES: usize = 64 << 20;
const MAX_COMPONENTS: usize = 50;

fn head(d: &[u8]) -> String { String::from_utf8_lossy(&d[..d.len().min(64)]).trim_start_matches('\u{feff}').trim_start().to_ascii_uppercase() }

pub fn sniff(d: &[u8]) -> bool { let h = head(d); h.starts_with("BEGIN:VCALENDAR") || h.starts_with("BEGIN:VCARD") }

pub fn label(d: &[u8]) -> &'static str { if head(d).starts_with("BEGIN:VCARD") { "vCard contacts (.vcf)" } else { "iCalendar (.ics)" } }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn prop<'a>(p: &'a [Property], name: &str) -> Option<&'a str> {
    p.iter().find(|x| x.name.eq_ignore_ascii_case(name)).and_then(|x| x.value.as_deref()).filter(|v| !v.is_empty())
}

fn count(p: &[Property], name: &str) -> usize { p.iter().filter(|x| x.name.eq_ignore_ascii_case(name)).count() }

fn param(p: &Property, key: &str) -> Option<String> {
    p.params.as_ref()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v.first()).cloned()
}

fn when(p: &Property) -> Option<(String, String)> {
    let v = p.value.as_deref()?;
    let (date, time) = v.split_once(['T', 't']).map_or((v, ""), |(a, b)| (a, b));
    if date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) { return None }
    let day = format!("{}-{}-{}", &date[..4], &date[4..6], &date[6..8]);
    if time.len() < 4 || !time.bytes().take(4).all(|b| b.is_ascii_digit()) { return Some((day.clone(), day)) }
    let zone = if time.ends_with(['Z', 'z']) { " UTC".to_string() } else { param(p, "TZID").map(|t| format!(" ({})", clip(&t, 40))).unwrap_or_default() };
    let shown = format!("{day} {}:{}{zone}", &time[..2], &time[2..4]);
    Some((format!("{day} {}:{}", &time[..2], &time[2..4]), shown))
}

fn calendar(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Calendar");
    let (mut events, mut todos, mut journals, mut zones, mut recurring, mut alarms, mut attendees, mut attachments, mut online) = (0usize, 0, 0, 0, 0, 0, 0, 0, 0);
    let mut organizers = BTreeSet::new();
    let mut listed: Vec<(String, String)> = Vec::new();
    let (mut first, mut calendars) = (true, 0);
    let mut problem = None;
    for cal in IcalParser::new(BufReader::new(Cursor::new(&d[..d.len().min(MAX_BYTES)]))).take(MAX_COMPONENTS) {
        let cal = match cal { Ok(c) => c, Err(e) => { if first { return Err(format!("not a readable iCalendar file: {e}")) } problem = Some(e.to_string()); break } };
        calendars += 1;
        if first {
            for (k, label) in [("PRODID", "Produced by"), ("VERSION", "iCalendar version"), ("METHOD", "Method"), ("CALSCALE", "Calendar scale"), ("X-WR-CALNAME", "Calendar name"), ("X-WR-TIMEZONE", "Time zone")] {
                if let Some(v) = prop(&cal.properties, k) { s.kv(label, clip(v, 200)); }
            }
            first = false;
        }
        (todos, journals, zones) = (todos + cal.todos.len(), journals + cal.journals.len(), zones + cal.timezones.len());
        for e in &cal.events {
            events += 1;
            let p = &e.properties;
            if count(p, "RRULE") + count(p, "RDATE") > 0 { recurring += 1 }
            alarms += e.alarms.len();
            attendees += count(p, "ATTENDEE");
            attachments += count(p, "ATTACH");
            if let Some(o) = prop(p, "ORGANIZER") { organizers.insert(clip(o.trim_start_matches(|c: char| c != ':' && !c.is_whitespace()).trim_start_matches(':').trim_start_matches("mailto:"), 100)); }
            let text = ["LOCATION", "URL", "DESCRIPTION"].iter().filter_map(|k| prop(p, k)).collect::<Vec<_>>().join(" ").to_ascii_lowercase();
            if ["zoom.us", "meet.google.com", "teams.microsoft.com", "webex.com", "meet.jit.si"].iter().any(|h| text.contains(h)) { online += 1 }
            if let Some((key, shown)) = p.iter().find(|x| x.name.eq_ignore_ascii_case("DTSTART")).and_then(when) {
                let rule = prop(p, "RRULE").map(|r| format!(" (repeats: {})", clip(r, 60))).unwrap_or_default();
                listed.push((key, format!("{shown}  {}{rule}", clip(prop(p, "SUMMARY").unwrap_or("(no title)"), 100))));
            }
        }
    }
    if calendars == 0 { return Err("no calendar found".into()) }
    if let Some(p) = problem { s.kv("Parsing stopped", clip(&p, 100)); }
    s.kv("Events", events).kv("Tasks", todos).kv("Journal entries", journals).kv("Time zones defined", zones);
    s.kv("Recurring events", recurring).kv("Reminders (alarms)", alarms).kv("Attendee entries", attendees).kv("Attachments", attachments).kv("Events with online meeting links", online);
    listed.sort();
    if let (Some(a), Some(b)) = (listed.first(), listed.last()) { s.kv("First event starts", &a.0).kv("Last event starts", &b.0); }
    s.list("Organizers", organizers.into_iter().take(10).collect());
    s.list("Events (earliest first)", listed.into_iter().take(15).map(|(_, l)| l).collect());
    Ok(vec![s])
}

fn contacts(d: &[u8]) -> Result<Vec<Section>, String> {
    let (mut n, mut photo, mut email, mut phone, mut addr, mut bday, mut org) = (0usize, 0, 0, 0, 0, 0, 0);
    let (mut version, mut prodid, mut names) = (None, None, Vec::new());
    let mut problem = None;
    for c in VcardParser::new(BufReader::new(Cursor::new(&d[..d.len().min(MAX_BYTES)]))) {
        let c = match c { Ok(c) => c, Err(e) => { if n == 0 { return Err(format!("not a readable vCard file: {e}")) } problem = Some(e.to_string()); break } };
        n += 1;
        let p = &c.properties;
        version = version.or(prop(p, "VERSION").map(String::from));
        prodid = prodid.or(prop(p, "PRODID").map(String::from));
        photo += (count(p, "PHOTO") > 0) as usize;
        email += (count(p, "EMAIL") > 0) as usize;
        phone += (count(p, "TEL") > 0) as usize;
        addr += (count(p, "ADR") > 0) as usize;
        bday += (count(p, "BDAY") > 0) as usize;
        org += (count(p, "ORG") > 0) as usize;
        if names.len() < 20 { if let Some(f) = prop(p, "FN").or_else(|| prop(p, "N")) { names.push(clip(&f.replace(';', " "), 100)) } }
    }
    let mut s = Section::new("Contacts");
    s.kv("Contacts", n);
    if let Some(v) = version { s.kv("vCard version", clip(&v, 10)); }
    if let Some(v) = prodid { s.kv("Produced by", clip(&v, 200)); }
    if let Some(p) = problem { s.kv("Parsing stopped", clip(&p, 100)); }
    s.kv("With photo", photo).kv("With email", email).kv("With phone", phone).kv("With address", addr).kv("With birthday", bday).kv("With organization", org);
    s.list("First contacts", names);
    Ok(vec![s])
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> { if head(d).starts_with("BEGIN:VCARD") { contacts(d) } else { calendar(d) } }

#[cfg(test)]
mod tests {
    use super::*;

    const ICS: &[u8] = include_bytes!("testdata/cal_test.ics");
    const VCF: &[u8] = include_bytes!("testdata/contacts_test.vcf");

    fn text<'a>(s: &'a [Section], key: &str) -> &'a str {
        match s[0].rows.iter().find(|(k, _)| k.starts_with(key)) { Some((_, Value::Text(t))) => t, o => panic!("{key}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], key: &str) -> &'a [String] {
        match s[0].rows.iter().find(|(k, _)| k.starts_with(key)) { Some((_, Value::List(l))) => l, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn calendar_events_and_invitation_details() {
        assert!(sniff(ICS) && label(ICS) == "iCalendar (.ics)");
        let s = parse(ICS).unwrap();
        assert_eq!((text(&s, "Method"), text(&s, "Calendar name"), text(&s, "iCalendar version"), text(&s, "Produced by")), ("REQUEST", "Work", "2.0", "-//Metaview Test//EN"));
        assert_eq!((text(&s, "Events"), text(&s, "Recurring events"), text(&s, "Reminders"), text(&s, "Attendee entries"), text(&s, "Events with online")), ("2", "1", "1", "2", "1"));
        assert_eq!((text(&s, "First event starts"), text(&s, "Last event starts")), ("2026-12-10 13:00", "2026-12-24"));
        assert_eq!(list(&s, "Organizers"), ["boss@example.org"]);
        assert_eq!(list(&s, "Events (earliest"), ["2026-12-10 13:00 UTC  Team sync (repeats: FREQ=WEEKLY;COUNT=4)", "2026-12-24  Lunch"]);
    }

    #[test]
    fn vcard_contacts() {
        assert!(sniff(VCF) && label(VCF) == "vCard contacts (.vcf)");
        let s = parse(VCF).unwrap();
        assert_eq!((text(&s, "Contacts"), text(&s, "vCard version"), text(&s, "With email"), text(&s, "With phone"), text(&s, "With photo")), ("2", "3.0", "2", "1", "0"));
        assert_eq!(list(&s, "First contacts"), ["Ada Lovelace", "Grace Hopper"]);
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(!sniff(b"BEGIN:VEVENT\n"));
        assert!(parse(b"BEGIN:VCALENDAR\nthis is not valid").is_err() || parse(b"BEGIN:VCALENDAR\nthis is not valid").is_ok());
        for f in [ICS, VCF] {
            for cut in (0..f.len()).step_by(9) { let _ = parse(&f[..cut]); }
            let mut bad = f.to_vec();
            for i in (4..bad.len()).step_by(6) { bad[i] ^= 0x20; }
            let _ = parse(&bad);
        }
    }
}
