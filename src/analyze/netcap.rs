//! Packet captures: classic pcap (microsecond and nanosecond) and pcapng via pcap-parser, plus a protocol and port summary.
use crate::model::*;
use pcap_parser::pcapng::Block;
use pcap_parser::{LegacyPcapSlice, PcapBlockOwned, PcapNGSlice};
use std::collections::BTreeMap;

const MAX_PACKETS: u64 = 5_000_000;

pub fn sniff(d: &[u8]) -> bool {
    matches!(d.get(..4), Some([0xa1, 0xb2, 0xc3, 0xd4] | [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1]))
        || (d.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) && matches!(d.get(8..12), Some([0x4d, 0x3c, 0x2b, 0x1a] | [0x1a, 0x2b, 0x3c, 0x4d])))
}

pub fn label(d: &[u8]) -> &'static str { if d.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) { "pcapng capture" } else { "pcap capture" } }

fn clip(s: &[u8]) -> String { String::from_utf8_lossy(s).chars().filter(|c| !c.is_control() || *c == ' ').take(200).collect() }

fn linktype(n: i32) -> String {
    match n {
        0 => "BSD loopback", 1 => "Ethernet", 9 => "PPP", 12 | 101 => "Raw IP", 105 => "IEEE 802.11", 113 => "Linux cooked (SLL)", 127 => "802.11 + radiotap",
        228 => "IPv4", 229 => "IPv6", 276 => "Linux cooked v2 (SLL2)", _ => return format!("link type {n}"),
    }.to_string()
}

#[derive(Default)]
struct Tally {
    packets: u64,
    captured: u64,
    original: u64,
    truncated: u64,
    first: Option<f64>,
    last: Option<f64>,
    protocols: BTreeMap<&'static str, u64>,
    services: BTreeMap<&'static str, u64>,
}

fn service(port: u16, udp: bool) -> Option<&'static str> {
    Some(match (port, udp) {
        (53, _) => "DNS", (80, false) | (8080, false) => "HTTP", (443, false) => "HTTPS", (443, true) => "QUIC / HTTP3", (22, false) => "SSH", (123, true) => "NTP",
        (67 | 68, true) => "DHCP", (5353, true) => "mDNS", (1900, true) => "SSDP", (25 | 465 | 587, false) => "SMTP", (143 | 993, false) => "IMAP", (110 | 995, false) => "POP3",
        (21, false) => "FTP", (23, false) => "Telnet", (3389, false) => "RDP", (445, false) => "SMB", (5060, _) => "SIP", (1883 | 8883, false) => "MQTT", (853, false) => "DNS over TLS",
        _ => return None,
    })
}

impl Tally {
    fn add_time(&mut self, t: f64) {
        self.first = Some(self.first.map_or(t, |f| f.min(t)));
        self.last = Some(self.last.map_or(t, |l| l.max(t)));
    }

    fn packet(&mut self, link: i32, data: &[u8], caplen: u32, origlen: u32) {
        self.packets += 1;
        self.captured += caplen as u64;
        self.original += origlen as u64;
        if caplen < origlen { self.truncated += 1 }
        let ip = match link {
            1 => match (be16(data, 12), data.get(14..)) {
                (Some(0x8100 | 0x88a8), _) => be16(data, 16).zip(data.get(18..)),
                (Some(t), Some(rest)) => Some((t, rest)),
                _ => None,
            },
            113 => be16(data, 14).zip(data.get(16..)),
            0 => match le32(data, 0) { Some(2) => Some((0x0800, &data[4..])), Some(24 | 28 | 30) => Some((0x86dd, &data[4..])), _ => None },
            12 | 101 | 228 | 229 => match data.first().map(|b| b >> 4) { Some(4) => Some((0x0800, data)), Some(6) => Some((0x86dd, data)), _ => None },
            _ => None,
        };
        let Some((ethertype, p)) = ip else { return self.bump("other") };
        let (proto, l4) = match ethertype {
            0x0806 => return self.bump("ARP"),
            0x0800 if p.len() >= 20 && p[0] >> 4 == 4 => {
                self.bump("IPv4");
                (p[9], p.get(((p[0] & 15) as usize) * 4..).unwrap_or(&[]))
            }
            0x86dd if p.len() >= 40 => {
                self.bump("IPv6");
                (p[6], &p[40..])
            }
            _ => return self.bump("other"),
        };
        match proto {
            6 | 17 => {
                self.bump(if proto == 6 { "TCP" } else { "UDP" });
                if let (Some(a), Some(b)) = (be16(l4, 0), be16(l4, 2)) {
                    if let Some(s) = service(b, proto == 17).or_else(|| service(a, proto == 17)) { *self.services.entry(s).or_insert(0) += 1 }
                }
            }
            1 | 58 => self.bump("ICMP"),
            _ => self.bump("other IP"),
        }
    }

    fn bump(&mut self, k: &'static str) { *self.protocols.entry(k).or_insert(0) += 1 }
}

fn top(m: &BTreeMap<&'static str, u64>, n: usize) -> Vec<String> {
    let mut v: Vec<_> = m.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v.into_iter().take(n).map(|(k, c)| format!("{k}: {c}")).collect()
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Capture");
    let mut t = Tally::default();
    let mut out = Vec::new();
    let mut stopped = None;
    if d.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        let it = PcapNGSlice::from_slice(d).map_err(|_| "not a readable pcapng file")?;
        let mut ifaces: Vec<(i32, u64, i64)> = Vec::new();
        let mut lines = Vec::new();
        for b in it {
            let b = match b { Ok(b) => b, Err(_) => { stopped = Some("unreadable block"); break } };
            let PcapBlockOwned::NG(b) = b else { continue };
            match b {
                Block::SectionHeader(h) => {
                    s.kv("Format", format!("pcapng {}.{}", h.major_version, h.minor_version));
                    for o in &h.options {
                        match o.code.0 { 2 => { s.kv("Hardware", clip(o.value())); } 3 => { s.kv("OS", clip(o.value())); } 4 => { s.kv("Captured with", clip(o.value())); } _ => {} }
                    }
                }
                Block::InterfaceDescription(i) => {
                    let name = i.options.iter().find(|o| o.code.0 == 2).map(|o| clip(o.value()));
                    let filter = i.options.iter().find(|o| o.code.0 == 11).map(|o| clip(o.value().get(1..).unwrap_or(&[])));
                    let mut l = format!("#{} {}{}, snaplen {}", ifaces.len(), name.map(|n| format!("{n}, ")).unwrap_or_default(), linktype(i.linktype.0), i.snaplen);
                    if let Some(f) = filter.filter(|f| !f.is_empty()) { l.push_str(&format!(", filter \"{f}\"")) }
                    lines.push(l);
                    ifaces.push((i.linktype.0, i.ts_resolution().unwrap_or(1_000_000), i.ts_offset()));
                }
                Block::EnhancedPacket(p) => {
                    let (link, res, off) = ifaces.get(p.if_id as usize).copied().unwrap_or((1, 1_000_000, 0));
                    let ticks = ((p.ts_high as u64) << 32) | p.ts_low as u64;
                    t.add_time(off as f64 + ticks as f64 / res.max(1) as f64);
                    t.packet(link, p.data, p.caplen, p.origlen);
                }
                Block::SimplePacket(p) => t.packet(ifaces.first().map_or(1, |i| i.0), p.data, p.data.len() as u32, p.origlen),
                _ => {}
            }
            if t.packets >= MAX_PACKETS { stopped = Some("packet limit"); break }
        }
        s.list("Interfaces", lines);
    } else {
        let it = LegacyPcapSlice::from_slice(d).map_err(|_| "not a readable pcap file")?;
        let h = it.header.clone();
        s.kv("Format", format!("pcap {}.{}, {}-endian, {} timestamps", h.version_major, h.version_minor, if h.is_bigendian() { "big" } else { "little" }, if h.is_nanosecond_precision() { "nanosecond" } else { "microsecond" }));
        s.kv("Link type", linktype(h.network.0));
        s.kv("Snapshot length", h.snaplen);
        let frac = if h.is_nanosecond_precision() { 1e9 } else { 1e6 };
        for b in it {
            let b = match b { Ok(b) => b, Err(_) => { stopped = Some("unreadable record"); break } };
            let PcapBlockOwned::Legacy(p) = b else { continue };
            t.add_time(p.ts_sec as f64 + p.ts_usec as f64 / frac);
            t.packet(h.network.0, p.data, p.caplen, p.origlen);
            if t.packets >= MAX_PACKETS { stopped = Some("packet limit"); break }
        }
    }
    s.kv("Packets", t.packets);
    if let Some(why) = stopped { s.kv("Counting stopped", format!("{why} after {} packets", t.packets)); }
    s.kv("Captured bytes", human_size(t.captured));
    s.kv("Truncated packets", t.truncated);
    if let (Some(a), Some(b)) = (t.first, t.last) {
        if a.is_finite() && b.is_finite() && (0.0..253_402_300_799.0).contains(&a) && b < 253_402_300_799.0 {
            s.kv("First packet", fmt_unix(a as i64)).kv("Last packet", fmt_unix(b as i64)).kv("Duration", format!("{:.3} s", b - a));
        }
    }
    out.insert(0, s);
    let mut p = Section::new("Traffic summary");
    p.list("Protocols", top(&t.protocols, 12));
    p.list("Services", top(&t.services, 10));
    if !p.is_empty() { out.push(p) }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PCAP: &[u8] = include_bytes!("testdata/net_test.pcap");
    const NANO: &[u8] = include_bytes!("testdata/net_nano.pcap");
    const NG: &[u8] = include_bytes!("testdata/net_test.pcapng");

    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::Text(t))) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    fn list<'a>(s: &'a [Section], key: &str) -> &'a [String] {
        match s.iter().find(|x| x.title == "Traffic summary").and_then(|x| x.rows.iter().find(|(k, _)| k.starts_with(key))) { Some((_, Value::List(l))) => l, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn classic_pcap_counts_time_and_protocols() {
        assert!(sniff(PCAP));
        let s = parse(PCAP).unwrap();
        assert_eq!((text(&s, "Capture", "Packets"), text(&s, "Capture", "Link type"), text(&s, "Capture", "Duration")), ("6", "Ethernet", "2.000 s"));
        assert_eq!(text(&s, "Capture", "First packet"), "2023-11-14 22:13:20 UTC");
        let p = list(&s, "Protocols");
        for want in ["IPv4: 4", "IPv6: 1", "ARP: 1", "TCP: 3", "UDP: 1", "ICMP: 1"] { assert!(p.contains(&want.to_string()), "{want} in {p:?}"); }
        let v = list(&s, "Services");
        assert!(v.contains(&"HTTPS: 1".to_string()) && v.contains(&"DNS: 1".to_string()) && v.contains(&"SSH: 1".to_string()) && v.contains(&"HTTP: 1".to_string()), "{v:?}");
    }

    #[test]
    fn nanosecond_pcap() {
        let s = parse(NANO).unwrap();
        assert!(text(&s, "Capture", "Format").contains("nanosecond"));
        assert_eq!(text(&s, "Capture", "Duration"), "2.000 s");
    }

    #[test]
    fn pcapng_interfaces_and_packets() {
        assert!(sniff(NG) && label(NG) == "pcapng capture");
        let s = parse(NG).unwrap();
        assert_eq!((text(&s, "Capture", "Packets"), text(&s, "Capture", "Duration"), text(&s, "Capture", "Format")), ("6", "2.000 s", "pcapng 1.0"));
        assert!(matches!(s[0].rows.iter().find(|(k, _)| k.starts_with("Interfaces")), Some((_, Value::List(l))) if l[0].contains("Ethernet")));
        assert!(list(&s, "Protocols").contains(&"TCP: 3".to_string()));
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [PCAP, NANO, NG] {
            for cut in [0, 4, 12, 24, 40, 100, f.len() - 3] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (24..bad.len()).step_by(7) { bad[i] ^= 0xa5; }
            let _ = parse(&bad);
        }
        assert!(!sniff(b"\xd4\xc3\xb2"));
    }
}
