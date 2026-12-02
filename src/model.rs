//! Shared data model: what an analyzer returns and the UI renders.

#[derive(Clone, Debug)]
pub enum Value {
    Text(String),
    List(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct Section {
    pub title: String,
    pub rows: Vec<(String, Value)>,
}

pub struct Report {
    pub kind: String,
    pub sections: Vec<Section>,
}

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn json_error(path: &str, err: &str) -> String {
    format!("{{\"path\":{},\"error\":{}}}", json_str(path), json_str(err))
}

impl Report {
    /// One compact JSON object per report, so several files give newline-delimited JSON.
    pub fn to_json(&self, path: &str) -> String {
        let secs: Vec<String> = self.sections.iter().filter(|s| !s.rows.is_empty()).map(|sec| {
            let rows: Vec<String> = sec.rows.iter().map(|(k, v)| match v {
                Value::Text(t) => format!("{{\"key\":{},\"value\":{}}}", json_str(k), json_str(t)),
                Value::List(l) => {
                    let items: Vec<String> = l.iter().map(|i| json_str(i)).collect();
                    format!("{{\"key\":{},\"list\":[{}]}}", json_str(k), items.join(","))
                }
            }).collect();
            format!("{{\"title\":{},\"rows\":[{}]}}", json_str(&sec.title), rows.join(","))
        }).collect();
        format!("{{\"path\":{},\"kind\":{},\"sections\":[{}]}}", json_str(path), json_str(&self.kind), secs.join(","))
    }

    pub fn to_text(&self) -> String {
        let mut out = format!("# {}\n", self.kind);
        for sec in self.sections.iter().filter(|s| !s.rows.is_empty()) {
            out.push_str(&format!("\n## {}\n", sec.title));
            for (k, v) in &sec.rows {
                match v {
                    Value::Text(t) => out.push_str(&format!("{k}: {t}\n")),
                    Value::List(l) => {
                        out.push_str(&format!("{k}:\n"));
                        for i in l { out.push_str(&format!("  - {i}\n")); }
                    }
                }
            }
        }
        out
    }
}

impl Section {
    pub fn new(title: &str) -> Self {
        Section { title: title.into(), rows: Vec::new() }
    }
    pub fn kv(&mut self, k: &str, v: impl ToString) -> &mut Self {
        self.rows.push((k.into(), Value::Text(v.to_string())));
        self
    }
    pub fn list(&mut self, k: &str, items: Vec<String>) -> &mut Self {
        if !items.is_empty() {
            self.rows.push((format!("{} ({})", k, items.len()), Value::List(cap(items, 1000))));
        }
        self
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// Limit very long lists so the UI stays responsive.
pub fn cap(mut v: Vec<String>, n: usize) -> Vec<String> {
    if v.len() > n {
        let extra = v.len() - n;
        v.truncate(n);
        v.push(format!("… and {extra} more"));
    }
    v
}

pub fn yn(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn human_size(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut f = n as f64;
    let mut i = 0;
    while f >= 1024.0 && i < units.len() - 1 {
        f /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{f:.2} {}", units[i]) }
}

pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut c = [0u64; 256];
    for &b in data {
        c[b as usize] += 1;
    }
    let n = data.len() as f64;
    -c.iter().filter(|&&x| x > 0).map(|&x| { let p = x as f64 / n; p * p.log2() }).sum::<f64>()
}

/// Unix timestamp → "YYYY-MM-DD HH:MM:SS UTC" (no external time crate).
pub fn fmt_unix(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, secs % 3600 / 60, secs % 60)
}

// Little/big-endian readers returning Option so malformed files never panic.
pub fn le16(d: &[u8], o: usize) -> Option<u16> { d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) }
pub fn le32(d: &[u8], o: usize) -> Option<u32> { d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) }
pub fn le64(d: &[u8], o: usize) -> Option<u64> { d.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap())) }
pub fn be16(d: &[u8], o: usize) -> Option<u16> { d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]])) }
pub fn be32(d: &[u8], o: usize) -> Option<u32> { d.get(o..o + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_text_format() {
        let mut a = Section::new("General");
        a.kv("Name", "x").list("Libs", vec!["a".into(), "b".into()]);
        let r = Report { kind: "Demo".into(), sections: vec![a, Section::new("Empty")] };
        assert_eq!(r.to_text(), "# Demo\n\n## General\nName: x\nLibs (2):\n  - a\n  - b\n");
    }

    #[test]
    fn json_shape_and_escaping() {
        let mut a = Section::new("General");
        a.kv("Name", "q\"\\\n\t\u{1}é").list("Libs", vec!["a".into()]);
        let r = Report { kind: "Demo".into(), sections: vec![a, Section::new("Empty")] };
        assert_eq!(
            r.to_json("/tmp/f"),
            r#"{"path":"/tmp/f","kind":"Demo","sections":[{"title":"General","rows":[{"key":"Name","value":"q\"\\\n\t\u0001é"},{"key":"Libs (1)","list":["a"]}]}]}"#
        );
    }

    #[test]
    fn json_error_shape() {
        assert_eq!(json_error("a\"b", "x"), r#"{"path":"a\"b","error":"x"}"#);
    }
}
