//! Machine-learning model files: GGUF (llama.cpp) and safetensors, read from their headers without touching tensor data.
use crate::model::*;
use std::collections::BTreeMap;

const MAX_HEADER: u64 = 100 << 20;
const MAX_ITEMS: u64 = 1_000_000;

pub fn is_gguf(d: &[u8]) -> bool { d.starts_with(b"GGUF") }

pub fn is_safetensors(d: &[u8]) -> bool {
    let Some(n) = le64(d, 0).filter(|&n| (2..=MAX_HEADER).contains(&n)) else { return false };
    let Some(h) = usize::try_from(n).ok().and_then(|n| d.get(8..8usize.checked_add(n)?)) else { return false };
    h.first() == Some(&b'{') && h.iter().rev().find(|&&c| c != b' ') == Some(&b'}')
}

pub fn label(d: &[u8]) -> &'static str { if is_gguf(d) { "GGUF model" } else { "safetensors model" } }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> { if is_gguf(d) { gguf(d) } else { safetensors(d) } }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn count(n: u128) -> String {
    match n {
        0..=999 => n.to_string(),
        1_000..=999_999 => format!("{:.1} K", n as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} M", n as f64 / 1e6),
        _ => format!("{:.2} B", n as f64 / 1e9),
    }
}

struct Cur<'a> { d: &'a [u8], p: usize }

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let e = self.p.checked_add(n)?;
        let s = self.d.get(self.p..e)?;
        self.p = e;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> { self.take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap())) }
    fn u64(&mut self) -> Option<u64> { self.take(8).map(|b| u64::from_le_bytes(b.try_into().unwrap())) }
    fn str(&mut self) -> Option<String> {
        let n = usize::try_from(self.u64()?).ok()?;
        self.take(n).map(|b| clip(&String::from_utf8_lossy(b), 400))
    }
}

enum V { Text(String), Array(u64) }

fn fixed_size(ty: u32) -> Option<usize> {
    match ty { 0 | 1 | 7 => Some(1), 2 | 3 => Some(2), 4..=6 => Some(4), 10..=12 => Some(8), _ => None }
}

fn scalar(c: &mut Cur, ty: u32) -> Option<String> {
    let b = c.take(fixed_size(ty)?)?;
    Some(match ty {
        0 => b[0].to_string(),
        1 => (b[0] as i8).to_string(),
        2 => u16::from_le_bytes([b[0], b[1]]).to_string(),
        3 => i16::from_le_bytes([b[0], b[1]]).to_string(),
        4 => u32::from_le_bytes(b.try_into().ok()?).to_string(),
        5 => i32::from_le_bytes(b.try_into().ok()?).to_string(),
        6 => f32::from_le_bytes(b.try_into().ok()?).to_string(),
        7 => (b[0] != 0).to_string(),
        10 => u64::from_le_bytes(b.try_into().ok()?).to_string(),
        11 => i64::from_le_bytes(b.try_into().ok()?).to_string(),
        _ => f64::from_le_bytes(b.try_into().ok()?).to_string(),
    })
}

fn value(c: &mut Cur, ty: u32) -> Option<V> {
    if ty == 8 { return c.str().map(V::Text) }
    if ty != 9 { return scalar(c, ty).map(V::Text) }
    let (et, n) = (c.u32()?, c.u64()?);
    match (et, fixed_size(et)) {
        (_, Some(sz)) => { c.take(usize::try_from(n).ok()?.checked_mul(sz)?)?; }
        (8, _) => {
            if n > (c.d.len() - c.p) as u64 / 8 { return None }
            for _ in 0..n { let l = usize::try_from(c.u64()?).ok()?; c.take(l)?; }
        }
        _ => return None,
    }
    Some(V::Array(n))
}

const FILE_TYPES: [(u32, &str); 31] = [
    (0, "F32"), (1, "F16"), (2, "Q4_0"), (3, "Q4_1"), (7, "Q8_0"), (8, "Q5_0"), (9, "Q5_1"), (10, "Q2_K"), (11, "Q3_K_S"), (12, "Q3_K_M"), (13, "Q3_K_L"),
    (14, "Q4_K_S"), (15, "Q4_K_M"), (16, "Q5_K_S"), (17, "Q5_K_M"), (18, "Q6_K"), (19, "IQ2_XXS"), (20, "IQ2_XS"), (21, "Q2_K_S"), (22, "IQ3_XS"),
    (23, "IQ3_XXS"), (24, "IQ1_S"), (25, "IQ4_NL"), (26, "IQ3_S"), (27, "IQ3_M"), (28, "IQ2_S"), (29, "IQ2_M"), (30, "IQ4_XS"), (31, "IQ1_M"), (32, "BF16"), (33, "Q4_0_4_4"),
];

const TENSOR_TYPES: [&str; 31] = [
    "F32", "F16", "Q4_0", "Q4_1", "", "", "Q5_0", "Q5_1", "Q8_0", "Q8_1", "Q2_K", "Q3_K", "Q4_K", "Q5_K", "Q6_K", "Q8_K", "IQ2_XXS", "IQ2_XS", "IQ3_XXS",
    "IQ1_S", "IQ4_NL", "IQ3_S", "IQ2_S", "IQ4_XS", "I8", "I16", "I32", "I64", "F64", "IQ1_M", "BF16",
];

fn gguf(d: &[u8]) -> Result<Vec<Section>, String> {
    let bad = || "truncated GGUF header".to_string();
    let mut c = Cur { d, p: 4 };
    let version = c.u32().ok_or_else(bad)?;
    if !(2..=3).contains(&version) { return Err(format!("GGUF version {version} is not supported")) }
    let (tensors, kvs) = (c.u64().ok_or_else(bad)?, c.u64().ok_or_else(bad)?);
    if tensors > MAX_ITEMS || kvs > MAX_ITEMS { return Err("implausible GGUF header".into()) }

    let mut meta: BTreeMap<String, V> = BTreeMap::new();
    let mut complete = true;
    for _ in 0..kvs {
        let Some((k, ty)) = c.str().zip(c.u32()) else { complete = false; break };
        match value(&mut c, ty) {
            Some(v) => { meta.insert(k, v); }
            None => { complete = false; break }
        }
    }
    let text = |k: &str| match meta.get(k) { Some(V::Text(t)) if !t.is_empty() => Some(t.clone()), _ => None };
    let arch = text("general.architecture");

    let mut s = Section::new("GGUF model");
    s.kv("Version", version).kv("Tensors", tensors).kv("Metadata entries", kvs);
    if !complete { s.kv("Metadata", "stopped early (unreadable entry)"); }
    for (k, label) in [("general.name", "Name"), ("general.basename", "Base name"), ("general.finetune", "Fine-tune"), ("general.version", "Model version"), ("general.size_label", "Size label"),
        ("general.author", "Author"), ("general.organization", "Organization"), ("general.license", "License"), ("general.url", "URL"), ("general.repo_url", "Repository"), ("general.description", "Description")] {
        if let Some(v) = text(k) { s.kv(label, v); }
    }
    if let Some(a) = &arch { s.kv("Architecture", a); }
    if let Some(t) = text("general.file_type").and_then(|t| t.parse::<u32>().ok()) {
        s.kv("File type", FILE_TYPES.iter().find(|(n, _)| *n == t).map_or_else(|| format!("type {t}"), |(_, n)| n.to_string()));
    }
    if let Some(v) = text("general.quantization_version") { s.kv("Quantization version", v); }
    let mut out = vec![s];

    if let Some(a) = &arch {
        let mut m = Section::new("Model shape");
        for (k, label) in [("context_length", "Context length"), ("embedding_length", "Embedding size"), ("block_count", "Layers"), ("feed_forward_length", "Feed-forward size"),
            ("attention.head_count", "Attention heads"), ("attention.head_count_kv", "KV heads"), ("expert_count", "Experts"), ("expert_used_count", "Experts used"), ("rope.freq_base", "RoPE base")] {
            if let Some(v) = text(&format!("{a}.{k}")) { m.kv(label, v); }
        }
        if !m.is_empty() { out.push(m) }
    }

    let mut t = Section::new("Tokenizer");
    if let Some(v) = text("tokenizer.ggml.model") { t.kv("Model", v); }
    if let Some(V::Array(n)) = meta.get("tokenizer.ggml.tokens") { t.kv("Vocabulary", n); }
    for (k, label) in [("tokenizer.ggml.bos_token_id", "BOS token id"), ("tokenizer.ggml.eos_token_id", "EOS token id")] {
        if let Some(v) = text(k) { t.kv(label, v); }
    }
    if let Some(v) = text("tokenizer.chat_template") { t.kv("Chat template", format!("present ({} chars)", v.chars().count())); }
    if !t.is_empty() { out.push(t) }

    if complete {
        let (mut params, mut kinds) = (0u128, BTreeMap::<String, u64>::new());
        let mut read = 0u64;
        while read < tensors {
            let Some(info) = (|| {
                c.str()?;
                let dims = c.u32()?;
                if dims > 8 { return None }
                let mut n = 1u128;
                for _ in 0..dims { n = n.saturating_mul(c.u64()? as u128) }
                let ty = c.u32()?;
                c.u64()?;
                Some((n, ty))
            })() else { break };
            params = params.saturating_add(info.0);
            let name = TENSOR_TYPES.get(info.1 as usize).filter(|n| !n.is_empty()).map_or_else(|| format!("type {}", info.1), |n| n.to_string());
            *kinds.entry(name).or_insert(0) += 1;
            read += 1;
        }
        if read == tensors {
            let mut w = Section::new("Weights");
            w.kv("Parameters", count(params));
            w.list("Tensor types", kinds.iter().map(|(k, v)| format!("{k}: {v} tensors")).collect());
            out.push(w);
        }
    }
    Ok(out)
}

fn safetensors(d: &[u8]) -> Result<Vec<Section>, String> {
    let n = le64(d, 0).and_then(|n| usize::try_from(n).ok()).ok_or("truncated header")?;
    let hdr = d.get(8..8usize.checked_add(n).ok_or("bad header length")?).ok_or("header extends past end of file")?;
    let json: serde_json::Value = serde_json::from_slice(hdr).map_err(|e| format!("header is not valid JSON: {e}"))?;
    let obj = json.as_object().ok_or("header is not a JSON object")?;

    let mut s = Section::new("safetensors model");
    let (mut params, mut end, mut tensors) = (0u128, 0u64, 0u64);
    let mut kinds: BTreeMap<String, (u64, u128)> = BTreeMap::new();
    let mut biggest: Vec<(u128, String)> = Vec::new();
    for (name, t) in obj.iter().filter(|(k, _)| *k != "__metadata__") {
        let (Some(dtype), Some(shape)) = (t["dtype"].as_str(), t["shape"].as_array()) else { continue };
        let n = shape.iter().map(|x| x.as_u64().unwrap_or(0) as u128).fold(1u128, |a, x| a.saturating_mul(x));
        params = params.saturating_add(n);
        tensors += 1;
        end = end.max(t["data_offsets"][1].as_u64().unwrap_or(0));
        let e = kinds.entry(dtype.to_string()).or_insert((0, 0));
        e.0 += 1;
        e.1 = e.1.saturating_add(n);
        let dims: Vec<String> = shape.iter().map(|x| x.to_string()).collect();
        biggest.push((n, format!("{} {dtype} [{}]", clip(name, 120), dims.join(", "))));
    }
    s.kv("Tensors", tensors).kv("Parameters", count(params));
    let data_len = (d.len() - 8 - n) as u64;
    s.kv("Data size matches header", match end.cmp(&data_len) {
        std::cmp::Ordering::Equal => "yes".to_string(),
        std::cmp::Ordering::Greater => format!("no, file is {} short", human_size(end - data_len)),
        std::cmp::Ordering::Less => format!("no, {} of trailing data", human_size(data_len - end)),
    });
    s.list("Data types", kinds.iter().map(|(k, (c, p))| format!("{k}: {c} tensors, {} parameters", count(*p))).collect());
    biggest.sort_by(|a, b| b.0.cmp(&a.0));
    s.list("Largest tensors", biggest.into_iter().take(5).map(|(_, l)| l).collect());
    let mut out = vec![s];
    if let Some(m) = obj.get("__metadata__").and_then(|m| m.as_object()) {
        let mut ms = Section::new("Metadata");
        for (k, v) in m.iter().take(100) { ms.kv(&clip(k, 100), clip(v.as_str().unwrap_or(&v.to_string()), 300)); }
        if !ms.is_empty() { out.push(ms) }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GGUF: &[u8] = include_bytes!("testdata/model_tiny.gguf");
    const ST: &[u8] = include_bytes!("testdata/model_tiny.safetensors");

    fn val<'a>(s: &'a [Section], title: &str, key: &str) -> Option<&'a Value> {
        s.iter().find(|x| x.title == title)?.rows.iter().find(|(k, _)| k.starts_with(key)).map(|(_, v)| v)
    }
    fn text<'a>(s: &'a [Section], title: &str, key: &str) -> &'a str {
        match val(s, title, key) { Some(Value::Text(t)) => t, o => panic!("{title}/{key}: {o:?}") }
    }

    #[test]
    fn gguf_metadata_tokenizer_and_weights() {
        assert!(is_gguf(GGUF) && !is_safetensors(GGUF));
        let s = parse(GGUF).unwrap();
        let g = |k| text(&s, "GGUF model", k);
        assert_eq!((g("Name"), g("Architecture"), g("File type"), g("License"), g("Tensors")), ("Tiny Test", "llama", "F16", "mit", "2"));
        assert_eq!((text(&s, "Model shape", "Context length"), text(&s, "Model shape", "Layers")), ("2048", "2"));
        assert_eq!((text(&s, "Tokenizer", "Vocabulary"), text(&s, "Tokenizer", "Model")), ("4", "llama"));
        assert_eq!(text(&s, "Tokenizer", "Chat template"), "present (14 chars)");
        assert_eq!(text(&s, "Weights", "Parameters"), "40");
        assert!(matches!(val(&s, "Weights", "Tensor types"), Some(Value::List(l)) if l.contains(&"F16: 1 tensors".to_string())));
    }

    #[test]
    fn safetensors_header() {
        assert!(is_safetensors(ST) && !is_gguf(ST));
        let s = parse(ST).unwrap();
        assert_eq!((text(&s, "safetensors model", "Tensors"), text(&s, "safetensors model", "Parameters"), text(&s, "safetensors model", "Data size matches header")), ("3", "70", "yes"));
        assert_eq!(text(&s, "Metadata", "author"), "Ada L");
        assert!(matches!(val(&s, "safetensors model", "Largest tensors"), Some(Value::List(l)) if l[0].starts_with("embed F16 [4, 8]")));
        let short = parse(&ST[..ST.len() - 10]).unwrap();
        assert!(text(&short, "safetensors model", "Data size matches header").starts_with("no, file is"));
    }

    #[test]
    fn plain_data_is_not_a_model() {
        assert!(!is_safetensors(b"{\"a\": 1} this is just json text"));
        assert!(!is_safetensors(&[0u8; 64]));
    }

    #[test]
    fn damaged_input_never_panics() {
        for f in [GGUF, ST] {
            for cut in [0, 4, 8, 16, 30, 100, 300, f.len() - 1] { let _ = parse(&f[..cut.min(f.len())]); }
            let mut bad = f.to_vec();
            for i in (4..bad.len()).step_by(3) { bad[i] ^= 0xa5; }
            let _ = parse(&bad);
        }
        let mut huge = GGUF.to_vec();
        huge[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(&huge).is_err());
    }
}
