//! tar (+ gzip/xz/zstd wrappers), 7-Zip, RAR5 and ISO 9660. Integrity checks: gzip CRC, 7z header CRCs, RAR5 header CRCs.
use super::packages::{decompress, MAX_UNPACKED};
use crate::model::*;
use std::collections::BTreeMap;
use std::io::Cursor;

fn mtime_range(ts: &[i64]) -> Option<String> {
    let (a, b) = (ts.iter().min()?, ts.iter().max()?);
    Some(if a == b { fmt_unix(*a) } else { format!("{}  to  {}", fmt_unix(*a), fmt_unix(*b)) })
}

pub fn is_tar(d: &[u8]) -> bool { d.len() >= 512 && &d[257..262] == b"ustar" }

fn tar_sections(d: &[u8]) -> Vec<Section> {
    let mut s = Section::new("Tar archive");
    let mut w = Section::new("Warnings");
    let (mut kinds, mut owners): (BTreeMap<&str, usize>, BTreeMap<String, usize>) = (BTreeMap::new(), BTreeMap::new());
    let (mut list, mut warn, mut times, mut total, mut n) = (Vec::new(), Vec::new(), Vec::new(), 0u64, 0usize);
    let mut err = None;
    let mut ar = tar::Archive::new(Cursor::new(d));
    match ar.entries() {
        Err(e) => err = Some(e.to_string()),
        Ok(it) => for e in it {
            let e = match e { Ok(e) => e, Err(x) => { err = Some(x.to_string()); break } };
            n += 1;
            if n > 1_000_000 { err = Some("more than 1,000,000 entries; stopped".into()); break }
            let h = e.header();
            let et = h.entry_type();
            let (size, mode) = (h.size().unwrap_or(0), h.mode().unwrap_or(0));
            let path = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            let link = e.link_name_bytes().map(|b| String::from_utf8_lossy(&b).into_owned());
            *kinds.entry(match et {
                tar::EntryType::Regular | tar::EntryType::Continuous => "files", tar::EntryType::Directory => "directories", tar::EntryType::Symlink => "symlinks",
                tar::EntryType::Link => "hard links", tar::EntryType::Char | tar::EntryType::Block => "device nodes", tar::EntryType::Fifo => "fifos", _ => "other",
            }).or_insert(0) += 1;
            if matches!(et, tar::EntryType::Regular | tar::EntryType::Continuous) { total = total.saturating_add(size) }
            if let Ok(t) = h.mtime() { times.push(t as i64) }
            let who = match (h.username(), h.uid()) { (Ok(Some(u)), _) if !u.is_empty() => u.to_string(), (_, Ok(u)) => format!("uid {u}"), _ => "?".into() };
            *owners.entry(who).or_insert(0) += 1;
            if warn.len() < 100 {
                if path.starts_with('/') { warn.push(format!("absolute path: {path}")) }
                if path.split('/').any(|c| c == "..") { warn.push(format!("path traversal: {path}")) }
                if mode & 0o6000 != 0 && matches!(et, tar::EntryType::Regular) { warn.push(format!("setuid/setgid file: {path} ({:o})", mode & 0o7777)) }
                if matches!(et, tar::EntryType::Char | tar::EntryType::Block) { warn.push(format!("device node: {path}")) }
                if let (tar::EntryType::Symlink | tar::EntryType::Link, Some(l)) = (et, &link) {
                    if l.starts_with('/') || l.split('/').any(|c| c == "..") { warn.push(format!("link leaves the tree: {path} -> {l}")) }
                }
            }
            if list.len() < 200 {
                let t = match et { tar::EntryType::Directory => 'd', tar::EntryType::Symlink => 'l', tar::EntryType::Link => 'h', tar::EntryType::Char => 'c', tar::EntryType::Block => 'b', _ => '-' };
                list.push(format!("{t}{:04o} {:>10}  {path}{}", mode & 0o7777, size, link.map(|l| format!(" -> {l}")).unwrap_or_default()));
            }
        },
    }
    s.kv("Entries", n);
    for (k, v) in &kinds { s.kv(&format!("  {k}"), v); }
    s.kv("Total file size", human_size(total));
    if let Some(r) = mtime_range(&times) { s.kv("Modified", r); }
    s.list("Owners", owners.iter().map(|(k, v)| format!("{k}  ×{v}")).collect());
    if let Some(e) = err { s.kv("Parse error", format!("{e} (after {n} entries)")); }
    s.list("Contents", list);
    w.list("Findings", warn);
    let mut out = vec![s];
    if !w.is_empty() { out.push(w) }
    out
}

pub fn tar(d: &[u8]) -> Result<Vec<Section>, String> { Ok(tar_sections(d)) }

pub fn compressed(d: &[u8], ext: &str, describe: &dyn Fn(&[u8]) -> &'static str) -> Result<Vec<Section>, String> {
    let mut s = Section::new("Compressed stream");
    match ext {
        "gz" => {
            s.kv("Format", "gzip");
            if d.len() >= 10 {
                let f = d[3];
                let mt = le32(d, 4).unwrap_or(0);
                if mt != 0 { s.kv("Modified", fmt_unix(mt as i64)); }
                s.kv("Origin OS", match d[9] { 0 => "FAT", 3 => "Unix", 7 => "Macintosh", 11 => "NTFS", 255 => "unknown", _ => "other" });
                let mut p = 10;
                if f & 4 != 0 { p += 2 + le16(d, p).unwrap_or(0) as usize }
                if f & 8 != 0 { if let Some(z) = d.get(p..).and_then(|r| r.iter().position(|&b| b == 0)) { s.kv("Original name", String::from_utf8_lossy(&d[p..p + z])); } }
            }
        }
        "xz" => {
            s.kv("Format", "xz");
            s.kv("Integrity check", match d.get(7).map(|b| b & 15) { Some(0) => "none", Some(1) => "CRC32", Some(4) => "CRC64", Some(10) => "SHA-256", _ => "unknown" });
        }
        _ => {
            s.kv("Format", "Zstandard");
            if let Some(&fhd) = d.get(4) { s.kv("Content checksum", yn(fhd & 4 != 0)); }
        }
    }
    s.kv("Compressed size", human_size(d.len() as u64));
    let mut out = vec![];
    match decompress(&format!("x.{ext}"), d, MAX_UNPACKED) {
        Ok(raw) => {
            s.kv("Decoded", format!("yes ({} decompressed, ratio {:.1}:1)", human_size(raw.len() as u64), raw.len() as f64 / d.len().max(1) as f64));
            if ext == "gz" { s.kv("CRC-32 and length", "verified by the decoder"); }
            if is_tar(&raw) { s.kv("Contents", "tar archive"); out = tar_sections(&raw) } else { s.kv("Contents", describe(&raw)); }
        }
        Err(e) => { s.kv("Decoded", format!("FAILED: {e}")); }
    }
    out.insert(0, s);
    Ok(out)
}

struct R<'a> { d: &'a [u8], i: usize }

impl<'a> R<'a> {
    fn u8(&mut self) -> Option<u8> { let b = *self.d.get(self.i)?; self.i += 1; Some(b) }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> { let b = self.d.get(self.i..self.i.checked_add(n)?)?; self.i += n; Some(b) }
    fn u32(&mut self) -> Option<u32> { le32(self.bytes(4)?, 0) }
    fn num(&mut self) -> Option<u64> {
        let f = self.u8()?;
        let (mut mask, mut v) = (0x80u8, 0u64);
        for i in 0..8 {
            if f & mask == 0 { return Some(v | (((f & (mask - 1)) as u64) << (8 * i))) }
            v |= (self.u8()? as u64) << (8 * i);
            mask >>= 1;
        }
        Some(v)
    }
    fn bits(&mut self, n: usize) -> Option<Vec<bool>> {
        let b = self.bytes(n.div_ceil(8))?;
        Some((0..n).map(|i| b[i / 8] & (0x80 >> (i % 8)) != 0).collect())
    }
    fn defined(&mut self, n: usize) -> Option<Vec<bool>> { if self.u8()? != 0 { Some(vec![true; n]) } else { self.bits(n) } }
}

struct Coder { id: Vec<u8>, props: Vec<u8> }
struct Folder { coders: Vec<Coder>, unpack: u64, crc: Option<u32> }
#[derive(Default)]
struct Streams { pack_pos: u64, pack_sizes: Vec<u64>, folders: Vec<Folder>, sub_sizes: Vec<u64> }

const LIM: u64 = 1_000_000;

fn digests(r: &mut R, n: usize) -> Option<Vec<Option<u32>>> {
    let def = r.defined(n)?;
    def.iter().map(|&d| if d { r.u32().map(Some) } else { Some(None) }).collect()
}

fn streams(r: &mut R) -> Option<Streams> {
    let mut st = Streams::default();
    let mut sub_counts: Vec<u64> = Vec::new();
    loop {
        match r.u8()? {
            0 => break,
            0x06 => {
                st.pack_pos = r.num()?;
                let n = r.num()?.min(LIM);
                loop {
                    match r.u8()? {
                        0 => break,
                        0x09 => for _ in 0..n { st.pack_sizes.push(r.num()?) },
                        0x0A => { digests(r, n as usize)?; }
                        _ => return None,
                    }
                }
            }
            0x07 => {
                if r.u8()? != 0x0B { return None }
                let nf = r.num()?.min(LIM) as usize;
                if r.u8()? != 0 { return None }
                let mut outs: Vec<(Vec<Coder>, usize, Vec<usize>)> = Vec::new();
                for _ in 0..nf {
                    let nc = r.num()?;
                    if nc == 0 || nc > 32 { return None }
                    let (mut coders, mut tin, mut tout) = (Vec::new(), 0u64, 0u64);
                    for _ in 0..nc {
                        let f = r.u8()?;
                        let id = r.bytes((f & 15) as usize)?.to_vec();
                        let (ni, no) = if f & 0x10 != 0 { (r.num()?, r.num()?) } else { (1, 1) };
                        let props = if f & 0x20 != 0 { let n = r.num()? as usize; r.bytes(n)?.to_vec() } else { vec![] };
                        tin += ni;
                        tout += no;
                        coders.push(Coder { id, props });
                    }
                    if tout == 0 || tout > 64 { return None }
                    let mut bound = Vec::new();
                    for _ in 0..tout - 1 { r.num()?; bound.push(r.num()? as usize); }
                    let np = tin.checked_sub(tout - 1)?;
                    if np > 1 { for _ in 0..np { r.num()?; } }
                    outs.push((coders, tout as usize, bound));
                }
                if r.u8()? != 0x0C { return None }
                let mut folders = Vec::new();
                for (coders, tout, bound) in outs {
                    let sizes: Vec<u64> = (0..tout).map(|_| r.num()).collect::<Option<_>>()?;
                    let main = (0..tout).find(|i| !bound.contains(i))?;
                    folders.push(Folder { coders, unpack: sizes[main], crc: None });
                }
                loop {
                    match r.u8()? {
                        0 => break,
                        0x0A => { let c = digests(r, nf)?; for (f, c) in folders.iter_mut().zip(c) { f.crc = c } }
                        _ => return None,
                    }
                }
                st.folders = folders;
            }
            0x08 => {
                sub_counts = vec![1; st.folders.len()];
                let mut sizes_read = false;
                loop {
                    match r.u8()? {
                        0 => break,
                        0x0D => for c in sub_counts.iter_mut() { *c = r.num()?.min(LIM) },
                        0x09 => {
                            sizes_read = true;
                            for (f, &c) in st.folders.iter().zip(&sub_counts) {
                                if c == 0 { continue }
                                let mut sum = 0u64;
                                for _ in 1..c { let v = r.num()?; sum = sum.checked_add(v)?; st.sub_sizes.push(v) }
                                st.sub_sizes.push(f.unpack.checked_sub(sum)?);
                            }
                        }
                        0x0A => {
                            let unknown: u64 = st.folders.iter().zip(&sub_counts).map(|(f, &c)| if c == 1 && f.crc.is_some() { 0 } else { c }).sum();
                            digests(r, unknown.min(LIM) as usize)?;
                        }
                        _ => return None,
                    }
                }
                if !sizes_read { st.sub_sizes = st.folders.iter().zip(&sub_counts).filter(|(_, &c)| c == 1).map(|(f, _)| f.unpack).collect(); }
            }
            _ => return None,
        }
    }
    if sub_counts.is_empty() { st.sub_sizes = st.folders.iter().map(|f| f.unpack).collect(); }
    Some(st)
}

fn method(id: &[u8]) -> String {
    match hex(id).as_str() {
        "00" => "Copy".into(), "21" => "LZMA2".into(), "030101" => "LZMA".into(), "030401" => "PPMd".into(), "040202" => "BZip2".into(), "040108" => "Deflate".into(),
        "040109" => "Deflate64".into(), "06f10701" => "AES-256 + SHA-256".into(), "03" => "Delta".into(), "04" | "03030103" => "BCJ x86".into(), "0303011b" => "BCJ2".into(),
        "05" | "03030205" => "BCJ PPC".into(), "07" | "03030501" => "BCJ ARM".into(), "0a" => "BCJ ARM64".into(), h => format!("method {h}"),
    }
}

struct File7 { name: String, size: u64, dir: bool, mtime: Option<i64> }

fn files(r: &mut R, st: &Streams) -> Option<Vec<File7>> {
    let n = r.num()?.min(LIM) as usize;
    let (mut empty, mut efile, mut names, mut mt): (Vec<bool>, Vec<bool>, Vec<String>, Vec<Option<i64>>) = (vec![false; n], vec![], vec![], vec![None; n]);
    loop {
        let id = r.u8()?;
        if id == 0 { break }
        let size = r.num()? as usize;
        let body = r.bytes(size)?;
        let mut b = R { d: body, i: 0 };
        match id {
            0x0E => empty = b.bits(n)?,
            0x0F => efile = b.bits(empty.iter().filter(|&&e| e).count())?,
            0x11 => {
                if b.u8()? != 0 { return None }
                let u: Vec<u16> = body[1..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                names = u.split(|&c| c == 0).take(n).map(String::from_utf16_lossy).collect();
            }
            0x14 => {
                let def = b.defined(n)?;
                if b.u8()? != 0 { return None }
                for (i, d) in def.iter().enumerate() {
                    if *d { let ft = le64(b.bytes(8)?, 0)?; mt[i] = Some((ft / 10_000_000) as i64 - 11_644_473_600) }
                }
            }
            _ => {}
        }
    }
    let (mut si, mut ei) = (0usize, 0usize);
    let mut out = Vec::new();
    for i in 0..n {
        let name = names.get(i).cloned().unwrap_or_default();
        if empty[i] {
            let is_file = efile.get(ei).copied().unwrap_or(false);
            ei += 1;
            out.push(File7 { name, size: 0, dir: !is_file, mtime: mt[i] });
        } else {
            out.push(File7 { name, size: st.sub_sizes.get(si).copied().unwrap_or(0), dir: false, mtime: mt[i] });
            si += 1;
        }
    }
    Some(out)
}

fn lzma_family(c: &Coder, packed: &[u8], unpack: u64) -> Option<Vec<u8>> {
    if unpack > 64 << 20 || packed.len() > 64 << 20 { return None }
    let mut out = Vec::new();
    match hex(&c.id).as_str() {
        "00" => out = packed.to_vec(),
        "030101" if c.props.len() == 5 => {
            let mut s = c.props.clone();
            s.extend_from_slice(&unpack.to_le_bytes());
            s.extend_from_slice(packed);
            lzma_rs::lzma_decompress(&mut Cursor::new(s), &mut out).ok()?;
        }
        "21" => lzma_rs::lzma2_decompress(&mut Cursor::new(packed), &mut out).ok()?,
        _ => return None,
    }
    Some(out)
}

pub fn sevenz(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.len() < 32 { return Err("truncated 7z".into()) }
    let mut s = Section::new("7-Zip archive");
    s.kv("Format version", format!("{}.{}", d[6], d[7]));
    let crc = |b: &[u8]| { let mut c = flate2::Crc::new(); c.update(b); c.sum() };
    let ok = |b: bool| if b { "valid" } else { "INVALID" };
    s.kv("Start header CRC", ok(crc(&d[12..32]) == le32(d, 8).unwrap()));
    let (off, size, ncrc) = (le64(d, 12).unwrap(), le64(d, 20).unwrap(), le32(d, 28).unwrap());
    if size == 0 { s.kv("Contents", "empty archive"); return Ok(vec![s]) }
    let end = 32u64.checked_add(off).and_then(|a| a.checked_add(size)).filter(|&e| e <= d.len() as u64);
    let Some(end) = end else { s.kv("Header", "lies outside the file (truncated or damaged)"); return Ok(vec![s]) };
    let next = &d[(end - size) as usize..end as usize];
    s.kv("Header CRC", ok(crc(next) == ncrc));
    let mut hdr = next.to_vec();
    let mut how = "plain".to_string();
    for _ in 0..4 {
        match hdr.first() {
            Some(0x17) => {
                let Some(st) = streams(&mut R { d: &hdr, i: 1 }) else { s.kv("Header", "unreadable encoded header"); return Ok(vec![s]) };
                let (Some(f), Some(&ps)) = (st.folders.first(), st.pack_sizes.first()) else { s.kv("Header", "encoded header without data"); return Ok(vec![s]) };
                let names: Vec<String> = f.coders.iter().map(|c| method(&c.id)).collect();
                if names.iter().any(|n| n.starts_with("AES")) { s.kv("Header", "ENCRYPTED (file names hidden)"); return Ok(vec![s]) }
                let p0 = 32u64.saturating_add(st.pack_pos);
                let Some(packed) = d.get(p0 as usize..p0.saturating_add(ps).min(d.len() as u64) as usize) else { s.kv("Header", "packed header outside the file"); return Ok(vec![s]) };
                let dec = if f.coders.len() == 1 { lzma_family(&f.coders[0], packed, f.unpack) } else { None };
                let Some(dec) = dec else { s.kv("Header", format!("compressed with {} (not decoded)", names.join(" + "))); return Ok(vec![s]) };
                if let Some(c) = f.crc { s.kv("Decoded header CRC", ok(crc(&dec) == c)); }
                how = format!("{}-compressed", names.join(" + "));
                hdr = dec;
            }
            Some(0x01) => break,
            _ => { s.kv("Header", "unrecognized header type"); return Ok(vec![s]) }
        }
    }
    s.kv("Header", how);
    let mut r = R { d: &hdr, i: 1 };
    let (mut st, mut fl) = (Streams::default(), None);
    loop {
        let Some(id) = r.u8() else { break };
        match id {
            0 => break,
            0x02 => loop { match r.u8() { Some(0) | None => break, Some(_) => { let n = r.num().unwrap_or(0) as usize; if r.bytes(n).is_none() { break } } } },
            0x03 => { if streams(&mut r).is_none() { break } }
            0x04 => match streams(&mut r) { Some(x) => st = x, None => { s.kv("Streams", "unreadable"); break } },
            0x05 => { fl = files(&mut r, &st); break }
            _ => break,
        }
    }
    let mut methods: Vec<String> = st.folders.iter().map(|f| f.coders.iter().map(|c| method(&c.id)).collect::<Vec<_>>().join(" + ")).collect();
    methods.sort();
    methods.dedup();
    s.kv("Folders (solid blocks)", st.folders.len());
    s.kv("Packed size", human_size(st.pack_sizes.iter().sum()));
    s.list("Methods", methods.clone());
    s.kv("Encrypted content", yn(methods.iter().any(|m| m.contains("AES"))));
    let mut out = vec![];
    if let Some(f) = fl {
        s.kv("Entries", f.len());
        s.kv("Directories", f.iter().filter(|x| x.dir).count());
        s.kv("Total unpacked size", human_size(f.iter().map(|x| x.size).sum()));
        if let Some(t) = mtime_range(&f.iter().filter_map(|x| x.mtime).collect::<Vec<_>>()) { s.kv("Modified", t); }
        s.list("Contents", f.iter().take(200).map(|x| format!("{:>10}  {}{}", x.size, x.name, if x.dir { "/" } else { "" })).collect());
    } else { s.kv("File list", "not available"); }
    s.kv("Verification", "header CRCs only; file contents are not decompressed or checked");
    out.insert(0, s);
    Ok(out)
}

fn vint(r: &mut R) -> Option<u64> {
    let (mut v, mut sh) = (0u64, 0);
    loop {
        let b = r.u8()?;
        v |= ((b & 0x7f) as u64).checked_shl(sh)?;
        if b & 0x80 == 0 { return Some(v) }
        sh += 7;
    }
}

pub fn rar(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("RAR archive");
    if d.starts_with(b"Rar!\x1a\x07\x00") {
        s.kv("Format", "RAR 1.5–4.x");
        s.kv("Entries", "not listed (only RAR 5 headers are parsed)");
        return Ok(vec![s]);
    }
    s.kv("Format", "RAR 5");
    let (mut i, mut blocks, mut bad) = (8usize, 0usize, 0usize);
    let (mut files, mut dirs, mut total, mut enc_files, mut enc_headers, mut ended) = (0usize, 0usize, 0u64, 0usize, false, false);
    let (mut list, mut times) = (Vec::new(), Vec::new());
    while i + 5 < d.len() && blocks < 1_000_000 {
        let mut r = R { d, i: i + 4 };
        let (Some(hs), ) = (vint(&mut r), ) else { break };
        let body_start = r.i;
        let Some(body_end) = body_start.checked_add(hs as usize).filter(|&e| e <= d.len()) else { s.kv("Truncated block", format!("at offset {i}")); break };
        let mut c = flate2::Crc::new();
        c.update(&d[i + 4..body_end]);
        if c.sum() != le32(d, i).unwrap() { bad += 1 }
        let mut b = R { d: &d[..body_end], i: body_start };
        let (Some(ty), Some(fl)) = (vint(&mut b), vint(&mut b)) else { break };
        let extra = if fl & 1 != 0 { vint(&mut b).unwrap_or(0) } else { 0 };
        let data = if fl & 2 != 0 { vint(&mut b).unwrap_or(0) } else { 0 };
        match ty {
            1 => if let Some(af) = vint(&mut b) {
                let f: Vec<&str> = [(1, "volume"), (4, "solid"), (8, "recovery record"), (16, "locked")].iter().filter(|(m, _)| af & m != 0).map(|(_, n)| *n).collect();
                s.kv("Archive flags", if f.is_empty() { "none".to_string() } else { f.join(", ") });
            },
            4 => { enc_headers = true; blocks += 1; break }
            2 => {
                let (Some(ff), Some(us), Some(_attr)) = (vint(&mut b), vint(&mut b), vint(&mut b)) else { break };
                let mt = if ff & 2 != 0 { b.u32() } else { None };
                if ff & 4 != 0 { b.u32(); }
                let (Some(ci), Some(_os), Some(nl)) = (vint(&mut b), vint(&mut b), vint(&mut b)) else { break };
                let name = b.bytes(nl as usize).map(|n| String::from_utf8_lossy(n).into_owned()).unwrap_or_default();
                let dir = ff & 1 != 0;
                if dir { dirs += 1 } else { files += 1; total = total.saturating_add(us) }
                if let Some(t) = mt { times.push(t as i64) }
                let mut enc = false;
                if extra > 0 {
                    let ex = &d[body_end - (extra as usize).min(hs as usize)..body_end];
                    let mut e = R { d: ex, i: 0 };
                    while e.i < ex.len() {
                        let Some(sz) = vint(&mut e) else { break };
                        let next = e.i.saturating_add(sz as usize);
                        match vint(&mut e) {
                            Some(1) => enc = true,
                            Some(3) if mt.is_none() => if let Some(f) = vint(&mut e) {
                                if f & 2 != 0 {
                                    let t = if f & 1 != 0 { e.u32().map(|x| x as i64) } else { e.bytes(8).and_then(|b| le64(b, 0)).map(|ft| (ft / 10_000_000) as i64 - 11_644_473_600) };
                                    if let Some(t) = t { times.push(t) }
                                }
                            },
                            _ => {}
                        }
                        e.i = next;
                    }
                }
                if enc { enc_files += 1 }
                if list.len() < 200 { list.push(format!("{:>10}  {name}{}{}  [m{}{}]", us, if dir { "/" } else { "" }, if enc { "  (encrypted)" } else { "" }, (ci >> 7) & 7, if ci & 0x40 != 0 { ", solid" } else { "" })) }
            }
            5 => ended = true,
            _ => {}
        }
        blocks += 1;
        i = body_end.saturating_add(data as usize);
        if ended { break }
    }
    s.kv("Header blocks", blocks);
    s.kv("Header CRCs", if bad == 0 { "all valid".to_string() } else { format!("{bad} INVALID") });
    if enc_headers { s.kv("Headers", "ENCRYPTED (file names hidden)"); }
    s.kv("Files", files);
    s.kv("Directories", dirs);
    s.kv("Total unpacked size", human_size(total));
    s.kv("Encrypted files", enc_files);
    if let Some(t) = mtime_range(&times) { s.kv("Modified", t); }
    s.kv("End of archive", if ended { "present" } else { "missing (truncated or multi-volume)" });
    s.list("Contents", list);
    s.kv("Verification", "header CRCs only; file data is not decompressed or checked");
    Ok(vec![s])
}

fn txt(b: &[u8]) -> String { String::from_utf8_lossy(b).trim_matches(|c: char| c == ' ' || c == '\0').to_string() }

fn iso_date(b: &[u8]) -> Option<String> {
    let t = std::str::from_utf8(b.get(..16)?).ok()?;
    if !t.bytes().all(|c| c.is_ascii_digit()) || t.starts_with("0000") { return None }
    let tz = b.get(16).map(|&x| x as i8 as i32 * 15).unwrap_or(0);
    Some(format!("{}-{}-{} {}:{}:{} (UTC{:+03}:{:02})", &t[..4], &t[4..6], &t[6..8], &t[8..10], &t[10..12], &t[12..14], tz / 60, (tz % 60).abs()))
}

fn iso_dir(d: &[u8], bs: usize, ext: usize, len: usize, joliet: bool, prefix: &str, depth: u32, seen: &mut Vec<usize>, out: &mut Vec<String>) {
    if depth > 12 || seen.contains(&ext) || out.len() >= 5000 { return }
    seen.push(ext);
    let Some(dir) = ext.checked_mul(bs).and_then(|o| d.get(o..o.checked_add(len)?)) else { return };
    let mut p = 0;
    while p < dir.len() && out.len() < 5000 {
        let l = dir[p] as usize;
        if l == 0 { p = (p / bs + 1) * bs; continue }
        let Some(rec) = dir.get(p..p + l) else { break };
        p += l;
        if rec.len() < 34 { continue }
        let nl = rec[32] as usize;
        let Some(nb) = rec.get(33..33 + nl) else { continue };
        if nb == [0] || nb == [1] { continue }
        let mut name = if joliet { String::from_utf16_lossy(&nb.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { String::from_utf8_lossy(nb).into_owned() };
        if let Some(i) = name.rfind(';') { name.truncate(i) }
        let (e2, sz) = (le32(rec, 2).unwrap_or(0) as usize, le32(rec, 10).unwrap_or(0) as usize);
        let path = format!("{prefix}{name}");
        if rec[25] & 2 != 0 {
            out.push(format!("{:>10}  {path}/", ""));
            iso_dir(d, bs, e2, sz, joliet, &format!("{path}/"), depth + 1, seen, out);
        } else { out.push(format!("{sz:>10}  {path}")) }
    }
}

pub fn iso(d: &[u8]) -> Result<Vec<Section>, String> {
    let mut s = Section::new("ISO 9660 image");
    let (mut pvd, mut joliet, mut boot) = (None, None, None);
    for k in 0..32 {
        let o = 0x8000 + k * 2048;
        let Some(v) = d.get(o..o + 2048) else { break };
        if &v[1..6] != b"CD001" { break }
        match v[0] {
            0 if v[7..30] == *b"EL TORITO SPECIFICATION" => boot = le32(v, 71),
            1 => pvd = Some(v),
            2 if v[88..120].windows(3).any(|w| w == b"%/@" || w == b"%/C" || w == b"%/E") => joliet = Some(v),
            255 => break,
            _ => {}
        }
    }
    let p = pvd.ok_or("no primary volume descriptor")?;
    let bs = le16(p, 128).unwrap_or(2048).max(512) as usize;
    let vol = le32(p, 80).unwrap_or(0) as u64 * bs as u64;
    for (o, n, l) in [(8, 32, "System"), (40, 32, "Volume label"), (190, 128, "Volume set"), (318, 128, "Publisher"), (446, 128, "Preparer"), (574, 128, "Application")] {
        let t = txt(&p[o..o + n]);
        if !t.is_empty() { s.kv(l, t); }
    }
    for (o, l) in [(813, "Created"), (830, "Modified"), (847, "Expires"), (864, "Effective")] { if let Some(t) = iso_date(&p[o..o + 17]) { s.kv(l, t); } }
    s.kv("Volume size", human_size(vol));
    if vol > d.len() as u64 { s.kv("File length", format!("SHORT: image is {} but volume declares {}", human_size(d.len() as u64), human_size(vol))); }
    s.kv("Joliet extensions", yn(joliet.is_some()));
    s.kv("MBR boot signature (hybrid)", yn(d.get(510..512) == Some(&[0x55, 0xAA])));
    let mut plats = Vec::new();
    if let Some(lba) = boot {
        if let Some(c) = (lba as usize).checked_mul(bs).and_then(|o| d.get(o..o + 2048)) {
            let name = |p: u8| match p { 0 => "BIOS (x86)", 1 => "PowerPC", 2 => "Mac", 0xEF => "EFI", _ => "other" };
            if c[0] == 1 { plats.push(format!("{} (default entry {})", name(c[1]), if c[32] == 0x88 { "bootable" } else { "not bootable" })) }
            let mut o = 64;
            while o + 32 <= c.len() && (c[o] == 0x90 || c[o] == 0x91) && plats.len() < 16 {
                plats.push(name(c[o + 1]).to_string());
                o += 32 + 32 * le16(c, o + 2).unwrap_or(0) as usize;
            }
        }
        s.list("El Torito boot platforms", plats);
    }
    let r = joliet.unwrap_or(p);
    let mut out = Vec::new();
    iso_dir(d, bs, le32(r, 158).unwrap_or(0) as usize, le32(r, 166).unwrap_or(0) as usize, joliet.is_some(), "", 0, &mut Vec::new(), &mut out);
    s.kv("Entries listed", format!("{}{}", out.len(), if out.len() >= 5000 { " (limit reached)" } else { "" }));
    s.list("Contents", out.into_iter().take(200).collect());
    let mut res = vec![s];
    res.extend(super::partitions::sections(d));
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val<'a>(secs: &'a [Section], title: &str, key: &str) -> Option<&'a Value> {
        let rows = &secs.iter().find(|s| s.title == title)?.rows;
        rows.iter().find(|(k, _)| k == key).or_else(|| rows.iter().find(|(k, _)| k.starts_with(key))).map(|(_, v)| v)
    }
    fn text<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a str {
        match val(secs, title, key) { Some(Value::Text(t)) => t, o => panic!("{title}/{key}: {o:?}") }
    }
    fn items<'a>(secs: &'a [Section], title: &str, key: &str) -> &'a [String] {
        match val(secs, title, key) { Some(Value::List(l)) => l, o => panic!("{title}/{key}: {o:?}") }
    }
    fn gz(d: &[u8]) -> Vec<Section> { compressed(d, "gz", &|_| "other").unwrap() }

    const TAR: &[u8] = include_bytes!("testdata/arc_plain.tar");
    const SEVENZ: &[u8] = include_bytes!("testdata/arc_enc.7z");
    const RAR: &[u8] = include_bytes!("testdata/arc_v5.rar");
    const ISO: &[u8] = include_bytes!("testdata/arc_plain.iso");

    #[test]
    fn tar_listing_and_link_warning() {
        let s = tar(TAR).unwrap();
        assert_eq!(text(&s, "Tar archive", "Entries"), "7");
        assert_eq!(text(&s, "Tar archive", "  symlinks"), "2");
        assert_eq!(text(&s, "Tar archive", "Total file size"), "2.94 KiB");
        let c = items(&s, "Tar archive", "Contents");
        assert!(c.contains(&"-0644       3000  sub/big.txt".to_string()));
        assert!(c.contains(&"l0777          0  link -> a.txt".to_string()));
        assert_eq!(items(&s, "Warnings", "Findings"), ["link leaves the tree: sub/escape -> ../../etc/passwd"]);
    }

    #[test]
    fn tar_traversal_and_setuid_are_flagged() {
        let t = compressed(include_bytes!("testdata/arc_trav.tar.gz"), "gz", &|_| "").unwrap();
        assert!(items(&t, "Warnings", "Findings").contains(&"path traversal: ../evil.txt".to_string()));
        let u = compressed(include_bytes!("testdata/arc_suid.tar.gz"), "gz", &|_| "").unwrap();
        assert_eq!(items(&u, "Warnings", "Findings"), ["setuid/setgid file: a.txt (4755)"]);
    }

    #[test]
    fn compressed_wrappers() {
        let g = gz(include_bytes!("testdata/arc_named.tar.gz"));
        assert_eq!(text(&g, "Compressed stream", "Original name"), "plain.tar");
        assert_eq!(text(&g, "Compressed stream", "Contents"), "tar archive");
        assert_eq!(text(&g, "Tar archive", "Entries"), "7");
        let x = compressed(include_bytes!("testdata/arc_plain.tar.xz"), "xz", &|_| "").unwrap();
        assert_eq!(text(&x, "Compressed stream", "Integrity check"), "CRC64");
        assert_eq!(text(&x, "Tar archive", "Entries"), "7");
        let z = compressed(include_bytes!("testdata/arc_plain.tar.zst"), "zst", &|_| "").unwrap();
        assert_eq!(text(&z, "Compressed stream", "Content checksum"), "yes");
        assert_eq!(text(&z, "Tar archive", "Entries"), "7");
        let t = gz(include_bytes!("testdata/arc_text.gz"));
        assert_eq!(text(&t, "Compressed stream", "Contents"), "other");
    }

    #[test]
    fn gzip_checksum_damage_is_reported() {
        let mut d = include_bytes!("testdata/arc_named.tar.gz").to_vec();
        let n = d.len();
        d[n - 6] ^= 1;
        assert!(text(&gz(&d), "Compressed stream", "Decoded").starts_with("FAILED"));
    }

    #[test]
    fn sevenz_encoded_and_plain_headers() {
        let s = sevenz(SEVENZ).unwrap();
        assert_eq!(text(&s, "7-Zip archive", "Start header CRC"), "valid");
        assert_eq!(text(&s, "7-Zip archive", "Decoded header CRC"), "valid");
        assert_eq!(text(&s, "7-Zip archive", "Header"), "LZMA-compressed");
        assert_eq!((text(&s, "7-Zip archive", "Entries"), text(&s, "7-Zip archive", "Directories")), ("6", "2"));
        assert_eq!(text(&s, "7-Zip archive", "Total unpacked size"), "2.95 KiB");
        assert_eq!(text(&s, "7-Zip archive", "Modified"), "2021-03-04 05:06:07 UTC  to  2026-12-04 00:52:22 UTC");
        assert!(items(&s, "7-Zip archive", "Contents").contains(&"      3000  sub/big.txt".to_string()));
        let p = sevenz(include_bytes!("testdata/arc_plainhdr.7z")).unwrap();
        assert_eq!(text(&p, "7-Zip archive", "Header"), "plain");
        assert_eq!(items(&p, "7-Zip archive", "Contents"), items(&s, "7-Zip archive", "Contents"));
        let st = sevenz(include_bytes!("testdata/arc_store.7z")).unwrap();
        assert_eq!(items(&st, "7-Zip archive", "Methods"), ["Copy"]);
    }

    #[test]
    fn sevenz_encryption_is_reported() {
        let h = sevenz(include_bytes!("testdata/arc_hdrenc.7z")).unwrap();
        assert!(text(&h, "7-Zip archive", "Header").starts_with("ENCRYPTED"));
        let d = sevenz(include_bytes!("testdata/arc_dataenc.7z")).unwrap();
        assert_eq!(text(&d, "7-Zip archive", "Encrypted content"), "yes");
        assert_eq!(text(&sevenz(SEVENZ).unwrap(), "7-Zip archive", "Encrypted content"), "no");
    }

    #[test]
    fn sevenz_header_damage_is_detected() {
        let mut d = SEVENZ.to_vec();
        let n = d.len();
        d[n - 3] ^= 1;
        assert_eq!(text(&sevenz(&d).unwrap(), "7-Zip archive", "Header CRC"), "INVALID");
        let mut d = SEVENZ.to_vec();
        d[13] ^= 1;
        assert_eq!(text(&sevenz(&d).unwrap(), "7-Zip archive", "Start header CRC"), "INVALID");
        let s = sevenz(&SEVENZ[..SEVENZ.len() - 20]).unwrap();
        assert!(text(&s, "7-Zip archive", "Header").contains("outside the file"));
    }

    #[test]
    fn rar5_listing_encryption_and_crc() {
        let s = rar(RAR).unwrap();
        assert_eq!((text(&s, "RAR archive", "Files"), text(&s, "RAR archive", "Directories")), ("4", "2"));
        assert_eq!(text(&s, "RAR archive", "Header CRCs"), "all valid");
        assert_eq!(text(&s, "RAR archive", "Modified"), "2021-03-04 05:06:07 UTC  to  2026-12-04 00:52:22 UTC");
        assert_eq!(text(&s, "RAR archive", "End of archive"), "present");
        assert!(items(&s, "RAR archive", "Contents").iter().any(|l| l.contains("3000  sub/big.txt")));
        assert_eq!(text(&rar(include_bytes!("testdata/arc_v5p.rar")).unwrap(), "RAR archive", "Encrypted files"), "4");
        assert!(text(&rar(include_bytes!("testdata/arc_v5hp.rar")).unwrap(), "RAR archive", "Headers").starts_with("ENCRYPTED"));
        let mut d = RAR.to_vec();
        d[20] ^= 1;
        assert!(text(&rar(&d).unwrap(), "RAR archive", "Header CRCs").ends_with("INVALID"));
        assert_eq!(text(&rar(b"Rar!\x1a\x07\x00rest").unwrap(), "RAR archive", "Format"), "RAR 1.5–4.x");
    }

    #[test]
    fn hybrid_iso_shows_partition_table() {
        let s = iso(include_bytes!("testdata/arc_hybrid.iso")).unwrap();
        assert_eq!(text(&s, "ISO 9660 image", "Volume label"), "HYBRID_TEST");
        assert!(items(&s, "Partition table", "Entries").iter().any(|e| e.contains("EFI System, 64.00 KiB")));
    }

    #[test]
    fn iso_labels_dates_joliet_and_listing() {
        let s = iso(ISO).unwrap();
        assert_eq!(text(&s, "ISO 9660 image", "Volume label"), "TESTVOL");
        assert_eq!(text(&s, "ISO 9660 image", "Publisher"), "Ada Lovelace");
        assert_eq!(text(&s, "ISO 9660 image", "Joliet extensions"), "yes");
        assert_eq!(text(&s, "ISO 9660 image", "Volume size"), "70.00 KiB");
        assert_eq!(items(&s, "ISO 9660 image", "Contents"), ["      5000  data.bin", "        12  readme.txt"]);
        assert!(text(&iso(&ISO[..ISO.len() / 2]).unwrap(), "ISO 9660 image", "File length").starts_with("SHORT"));
    }

    #[test]
    fn iso_el_torito_platforms() {
        let s = iso(include_bytes!("testdata/arc_boot.iso")).unwrap();
        assert_eq!(items(&s, "ISO 9660 image", "El Torito"), ["BIOS (x86) (default entry bootable)", "EFI"]);
        assert_eq!(text(&s, "ISO 9660 image", "Entries listed"), "7");
    }

    #[test]
    fn corrupted_archives_never_panic() {
        type F = fn(&[u8]) -> Result<Vec<Section>, String>;
        let all: [(&[u8], F); 7] = [(TAR, tar), (SEVENZ, sevenz), (include_bytes!("testdata/arc_dataenc.7z"), sevenz), (RAR, rar),
            (include_bytes!("testdata/arc_v5p.rar"), rar), (ISO, iso), (include_bytes!("testdata/arc_boot.iso"), iso)];
        for (f, parse) in all {
            let step = (f.len() / 700).max(1);
            for cut in (0..f.len()).step_by(step) { let _ = parse(&f[..cut]); }
            for pos in (0..f.len().min(4096)).step_by(3) {
                let mut t = f.to_vec();
                t[pos] ^= 0xFF;
                let _ = parse(&t);
            }
        }
        for f in [&include_bytes!("testdata/arc_named.tar.gz")[..], &include_bytes!("testdata/arc_plain.tar.xz")[..], &include_bytes!("testdata/arc_plain.tar.zst")[..]] {
            let ext = if f[0] == 0x1f { "gz" } else if f[0] == 0xfd { "xz" } else { "zst" };
            for pos in 0..f.len() { let mut t = f.to_vec(); t[pos] ^= 0xFF; let _ = compressed(&t, ext, &|_| ""); }
        }
    }
}
