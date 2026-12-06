//! Minimal Android binary XML (AXML) reader — enough for AndroidManifest.xml.
use crate::model::*;

pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub depth: usize,
}

impl Element {
    pub fn attr(&self, k: &str) -> Option<&str> {
        self.attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
}

pub(crate) fn read_pool(chunk: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let (Some(hs), Some(count), Some(flags), Some(start)) =
        (le16(chunk, 2), le32(chunk, 8), le32(chunk, 16), le32(chunk, 20))
    else { return out };
    let utf8 = flags & (1 << 8) != 0;
    for i in 0..count as usize {
        let Some(off) = le32(chunk, hs as usize + i * 4) else { break };
        let base = start as usize + off as usize;
        let s = if utf8 {
            let mut p = base;
            // skip UTF-16 length, then read UTF-8 byte length
            let l1 = *chunk.get(p).unwrap_or(&0) as usize;
            p += if l1 & 0x80 != 0 { 2 } else { 1 };
            let b = *chunk.get(p).unwrap_or(&0) as usize;
            let (len, adv) = if b & 0x80 != 0 {
                (((b & 0x7f) << 8) | *chunk.get(p + 1).unwrap_or(&0) as usize, 2)
            } else { (b, 1) };
            p += adv;
            chunk.get(p..p + len).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default()
        } else {
            let mut p = base;
            let mut len = le16(chunk, p).unwrap_or(0) as usize;
            p += 2;
            if len & 0x8000 != 0 {
                len = ((len & 0x7fff) << 16) | le16(chunk, p).unwrap_or(0) as usize;
                p += 2;
            }
            let units: Vec<u16> = (0..len).filter_map(|k| le16(chunk, p + k * 2)).collect();
            String::from_utf16_lossy(&units)
        };
        out.push(s);
    }
    out
}

pub fn parse(data: &[u8]) -> Result<Vec<Element>, String> {
    if le16(data, 0) != Some(0x0003) {
        return Err("not a binary XML file".into());
    }
    let mut pos = le16(data, 2).unwrap_or(8) as usize;
    let mut strings: Vec<String> = Vec::new();
    let mut elems = Vec::new();
    let mut depth = 0usize;
    let st = |idx: i32, s: &Vec<String>| -> String {
        if idx < 0 { String::new() } else { s.get(idx as usize).cloned().unwrap_or_default() }
    };
    while pos + 8 <= data.len() {
        let ty = le16(data, pos).unwrap_or(0);
        let size = le32(data, pos + 4).unwrap_or(0) as usize;
        if size < 8 || pos + size > data.len() {
            break;
        }
        let chunk = &data[pos..pos + size];
        match ty {
            0x0001 => strings = read_pool(chunk),
            0x0102 => {
                let name_idx = le32(chunk, 20).unwrap_or(u32::MAX) as i32;
                let a_start = le16(chunk, 24).unwrap_or(20) as usize;
                let a_size = le16(chunk, 26).unwrap_or(20).max(20) as usize;
                let a_count = le16(chunk, 28).unwrap_or(0) as usize;
                let mut attrs = Vec::new();
                for i in 0..a_count {
                    let o = 16 + a_start + i * a_size;
                    let name = st(le32(chunk, o + 4).unwrap_or(u32::MAX) as i32, &strings);
                    let raw = le32(chunk, o + 8).unwrap_or(u32::MAX) as i32;
                    let dtype = chunk.get(o + 15).copied().unwrap_or(0);
                    let data_v = le32(chunk, o + 16).unwrap_or(0);
                    let val = if raw >= 0 {
                        st(raw, &strings)
                    } else {
                        match dtype {
                            0x01 => format!("@0x{data_v:08x}"),
                            0x03 => st(data_v as i32, &strings),
                            0x10 => (data_v as i32).to_string(),
                            0x11 => format!("0x{data_v:x}"),
                            0x12 => (data_v != 0).to_string(),
                            _ => format!("0x{data_v:x}"),
                        }
                    };
                    attrs.push((name, val));
                }
                elems.push(Element { name: st(name_idx, &strings), attrs, depth });
                depth += 1;
            }
            0x0103 => depth = depth.saturating_sub(1),
            _ => {}
        }
        pos += size;
    }
    Ok(elems)
}
