//! Property list reader for Info.plist and provisioning profiles (XML and binary).
use crate::model::fmt_unix;

#[derive(Debug, Clone, PartialEq)]
pub enum Pv {
    Str(String),
    Int(i64),
    Real(f64),
    Bool(bool),
    Date(String),
    Data(Vec<u8>),
    Arr(Vec<Pv>),
    Dict(Vec<(String, Pv)>),
}

impl Pv {
    pub fn get(&self, k: &str) -> Option<&Pv> {
        match self {
            Pv::Dict(d) => d.iter().find(|(n, _)| n == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn arr(&self) -> &[Pv] {
        if let Pv::Arr(a) = self { a } else { &[] }
    }
    pub fn text(&self) -> String {
        match self {
            Pv::Str(s) | Pv::Date(s) => s.clone(),
            Pv::Int(i) => i.to_string(),
            Pv::Real(r) => r.to_string(),
            Pv::Bool(b) => b.to_string(),
            Pv::Data(d) => format!("<{} bytes>", d.len()),
            Pv::Arr(a) => a.iter().map(|x| x.text()).collect::<Vec<_>>().join(", "),
            Pv::Dict(d) => d.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", "),
        }
    }
}

pub fn parse(d: &[u8]) -> Result<Pv, String> {
    if d.starts_with(b"bplist00") { binary(d) } else { xml(d) }
}

pub fn b64(s: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn xml(d: &[u8]) -> Result<Pv, String> {
    let text = std::str::from_utf8(d).map_err(|_| "plist is not UTF-8")?;
    let opts = roxmltree::ParsingOptions { allow_dtd: true, nodes_limit: 1_000_000, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(text, opts).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    if root.tag_name().name() != "plist" { return Err("not a property list".into()); }
    let first = root.children().find(|n| n.is_element()).ok_or("empty plist")?;
    xml_node(first, 0)
}

fn xml_node(n: roxmltree::Node, depth: u32) -> Result<Pv, String> {
    if depth > 64 { return Err("plist nested too deeply".into()); }
    let text = || n.text().unwrap_or("").trim().to_string();
    Ok(match n.tag_name().name() {
        "string" => Pv::Str(n.text().unwrap_or("").to_string()),
        "integer" => text().parse().map(Pv::Int).unwrap_or_else(|_| Pv::Str(text())),
        "real" => text().parse().map(Pv::Real).unwrap_or_else(|_| Pv::Str(text())),
        "true" => Pv::Bool(true),
        "false" => Pv::Bool(false),
        "date" => Pv::Date(text()),
        "data" => Pv::Data(b64(&text())),
        "array" => Pv::Arr(n.children().filter(|c| c.is_element()).map(|c| xml_node(c, depth + 1)).collect::<Result<_, _>>()?),
        "dict" => {
            let kids: Vec<_> = n.children().filter(|c| c.is_element()).collect();
            let mut out = Vec::new();
            for pair in kids.chunks(2) {
                if pair.len() == 2 && pair[0].tag_name().name() == "key" {
                    out.push((pair[0].text().unwrap_or("").to_string(), xml_node(pair[1], depth + 1)?));
                }
            }
            Pv::Dict(out)
        }
        other => return Err(format!("unexpected plist element <{other}>")),
    })
}

struct Bin<'a> {
    d: &'a [u8],
    offs: Vec<usize>,
    rsz: usize,
    budget: u32,
}

fn be(d: &[u8], at: usize, n: usize) -> Option<u64> {
    d.get(at..at.checked_add(n)?).map(|b| b.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
}

fn binary(d: &[u8]) -> Result<Pv, String> {
    let bad = || "corrupt binary plist".to_string();
    let t = d.len().checked_sub(32).filter(|_| d.len() >= 40).ok_or_else(bad)?;
    let (osz, rsz) = (d[t + 6] as usize, d[t + 7] as usize);
    let n = be(d, t + 8, 8).ok_or_else(bad)? as usize;
    let top = be(d, t + 16, 8).ok_or_else(bad)? as usize;
    let table = be(d, t + 24, 8).ok_or_else(bad)? as usize;
    if !(1..=8).contains(&osz) || !(1..=8).contains(&rsz) || n > d.len() || top >= n.max(1) { return Err(bad()); }
    let mut offs = Vec::with_capacity(n);
    for i in 0..n {
        let o = be(d, table.checked_add(i * osz).ok_or_else(bad)?, osz).ok_or_else(bad)? as usize;
        if o >= t { return Err(bad()); }
        offs.push(o);
    }
    Bin { d, offs, rsz, budget: 200_000 }.obj(top, 0)
}

impl Bin<'_> {
    fn len(&self, at: usize, lo: usize) -> Option<(usize, usize)> {
        if lo != 0xf { return Some((lo, 1)); }
        let m = *self.d.get(at + 1)?;
        if m >> 4 != 1 { return None; }
        let sz = 1usize << (m & 15);
        Some((be(self.d, at + 2, sz.min(8))? as usize, 2 + sz))
    }

    fn obj(&mut self, idx: usize, depth: u32) -> Result<Pv, String> {
        let bad = || "corrupt binary plist".to_string();
        if depth > 64 || self.budget == 0 { return Err(bad()); }
        self.budget -= 1;
        let at = *self.offs.get(idx).ok_or_else(bad)?;
        let m = self.d[at];
        let (hi, lo) = ((m >> 4) as usize, (m & 15) as usize);
        Ok(match hi {
            0 => match lo { 8 => Pv::Bool(false), 9 => Pv::Bool(true), _ => Pv::Str(String::new()) },
            1 => {
                let sz = 1usize << lo;
                let v = be(self.d, at + 1 + sz.saturating_sub(8), sz.min(8)).ok_or_else(bad)?;
                Pv::Int(v as i64)
            }
            2 => match lo {
                2 => Pv::Real(f32::from_bits(be(self.d, at + 1, 4).ok_or_else(bad)? as u32) as f64),
                3 => Pv::Real(f64::from_bits(be(self.d, at + 1, 8).ok_or_else(bad)?)),
                _ => return Err(bad()),
            },
            3 => {
                let s = f64::from_bits(be(self.d, at + 1, 8).ok_or_else(bad)?);
                Pv::Date(fmt_unix(978_307_200 + s as i64))
            }
            4 | 5 | 6 => {
                let (n, h) = self.len(at, lo).ok_or_else(bad)?;
                let bytes = if hi == 6 { n.checked_mul(2).ok_or_else(bad)? } else { n };
                let body = self.d.get(at + h..at.checked_add(h).and_then(|x| x.checked_add(bytes)).ok_or_else(bad)?).ok_or_else(bad)?;
                match hi {
                    4 => Pv::Data(body.to_vec()),
                    5 => Pv::Str(String::from_utf8_lossy(body).into_owned()),
                    _ => Pv::Str(String::from_utf16_lossy(&body.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>())),
                }
            }
            0xa | 0xd => {
                let (n, h) = self.len(at, lo).ok_or_else(bad)?;
                let refs = |s: &Self, i: usize| be(s.d, at + h + i * s.rsz, s.rsz).map(|v| v as usize);
                let count = if hi == 0xd { n.checked_mul(2).ok_or_else(bad)? } else { n };
                if count > self.d.len() { return Err(bad()); }
                let mut items = Vec::with_capacity(count);
                for i in 0..count {
                    let r = refs(self, i).ok_or_else(bad)?;
                    items.push(self.obj(r, depth + 1)?);
                }
                if hi == 0xa { Pv::Arr(items) } else {
                    let vals = items.split_off(n);
                    Pv::Dict(items.into_iter().zip(vals).map(|(k, v)| (k.text(), v)).collect())
                }
            }
            _ => return Err(bad()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIN: &[u8] = include_bytes!("testdata/info.bplist");
    const XML: &[u8] = include_bytes!("testdata/info.xml.plist");

    fn check(p: &Pv) {
        assert_eq!(p.get("CFBundleIdentifier").map(Pv::text).as_deref(), Some("com.example.demo"));
        assert_eq!(p.get("UIDeviceFamily"), Some(&Pv::Arr(vec![Pv::Int(1), Pv::Int(2)])));
        assert_eq!(p.get("NSAllowsFlag"), Some(&Pv::Bool(true)));
        assert_eq!(p.get("Off"), Some(&Pv::Bool(false)));
        assert_eq!(p.get("Pi"), Some(&Pv::Real(3.5)));
        assert_eq!(p.get("Big"), Some(&Pv::Int(1 << 40)));
        assert_eq!(p.get("Neg"), Some(&Pv::Int(-7)));
        assert_eq!(p.get("Unicode").map(Pv::text).as_deref(), Some("héllo ✓"));
        assert_eq!(p.get("Blob"), Some(&Pv::Data(vec![0, 1, 0xfe, 0xff])));
        assert_eq!(p.get("When").map(Pv::text).as_deref().map(|s| &s[..10]), Some("2024-05-17"));
        let schemes = p.get("CFBundleURLTypes").unwrap().arr()[0].get("CFBundleURLSchemes").unwrap();
        assert_eq!(schemes.text(), "demo, demo2");
        assert_eq!(p.get("Nested").unwrap().get("a").unwrap().get("b").unwrap().arr()[1].arr()[1], Pv::Int(3));
    }

    #[test]
    fn binary_and_xml_agree_with_plistlib() {
        check(&parse(BIN).unwrap());
        check(&parse(XML).unwrap());
    }

    #[test]
    fn truncated_binary_plists_never_panic() {
        for n in 0..BIN.len() {
            let _ = parse(&BIN[..n]);
        }
    }

    #[test]
    fn corrupted_binary_plists_never_panic() {
        for i in 0..BIN.len() {
            let mut t = BIN.to_vec();
            t[i] ^= 0xff;
            let _ = parse(&t);
        }
    }

    fn dag(levels: u8) -> Vec<u8> {
        let mut d = b"bplist00".to_vec();
        let mut offs = Vec::new();
        for i in 0..levels {
            offs.push(d.len() as u8);
            d.extend_from_slice(&[0xa2, i + 1, i + 1]);
        }
        offs.push(d.len() as u8);
        d.push(0x08);
        let table = d.len() as u64;
        d.extend_from_slice(&offs);
        d.extend_from_slice(&[0; 6]);
        d.extend_from_slice(&[1, 1]);
        d.extend_from_slice(&(offs.len() as u64).to_be_bytes());
        d.extend_from_slice(&0u64.to_be_bytes());
        d.extend_from_slice(&table.to_be_bytes());
        d
    }

    #[test]
    fn shared_references_cannot_blow_up() {
        assert!(parse(&dag(3)).is_ok());
        // 2^40 expansions if shared references were followed without a budget.
        assert!(parse(&dag(40)).is_err());
    }

    #[test]
    fn base64_decoder() {
        assert_eq!(b64("AAH+/w=="), vec![0, 1, 0xfe, 0xff]);
        assert_eq!(b64("aGVsbG8"), b"hello");
    }
}
