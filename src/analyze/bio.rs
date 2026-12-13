//! Bioinformatics files: FASTA, FASTQ, SAM, BAM, VCF and GFF3. Only headers and summary counts are read; sequences, genotypes and attributes are never listed.
use crate::model::*;
use flate2::read::MultiGzDecoder;
use std::collections::BTreeMap;
use std::io::{BufReader, Read};

const SCAN: usize = 64 << 20;

#[derive(PartialEq, Clone, Copy)]
enum F { Fasta, Fastq, Sam, Vcf, Gff, Bam }

fn lines(d: &[u8]) -> impl Iterator<Item = &[u8]> { d.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l)) }

fn bam(d: &[u8]) -> bool {
    if d.len() < 18 || d[..3] != [0x1f, 0x8b, 8] || d[3] & 4 == 0 || d[12..14] != *b"BC" { return false }
    let mut b = [0u8; 4];
    MultiGzDecoder::new(d).read_exact(&mut b).is_ok() && b == *b"BAM\x01"
}

fn kind(d: &[u8]) -> Option<F> {
    if bam(d) { return Some(F::Bam) }
    let d = d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d);
    let t = &d[..d.len().min(8192)];
    if t.starts_with(b"##fileformat=VCF") { return Some(F::Vcf) }
    if t.starts_with(b"##gff-version") { return Some(F::Gff) }
    if [&b"@HD\t"[..], b"@SQ\t", b"@RG\t", b"@PG\t", b"@CO\t"].iter().any(|p| t.starts_with(p)) { return Some(F::Sam) }
    let mut it = lines(t);
    let (a, b) = (it.next()?, it.next()?);
    let nuc = |l: &[u8]| !l.is_empty() && l.iter().all(|c| b"ACGTUNacgtun-.*RYKMSWBDHVrykmswbdhv".contains(c));
    if a.first() == Some(&b'>') && a.len() > 1 && b.len() >= 10 && (nuc(b) || b.iter().all(|c| b"ACDEFGHIKLMNPQRSTVWYBXZUO*-".contains(c))) { return Some(F::Fasta) }
    if a.first() == Some(&b'@') && a.len() > 1 && nuc(b) && b.iter().all(|c| b"ACGTNacgtn.".contains(c)) {
        let (c, q) = (it.next()?, it.next()?);
        if c.first() == Some(&b'+') && q.len() == b.len() { return Some(F::Fastq) }
    }
    None
}

pub fn sniff(d: &[u8]) -> bool { kind(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match kind(d) { Some(F::Fasta) => "FASTA sequences", Some(F::Fastq) => "FASTQ reads", Some(F::Sam) => "SAM alignments", Some(F::Bam) => "BAM alignments", Some(F::Vcf) => "VCF variant calls", Some(F::Gff) => "GFF3 annotations", None => "Bioinformatics file" }
}

fn clip(b: &[u8], n: usize) -> String { String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(n).collect() }

fn pct(a: u64, b: u64) -> String { if b == 0 { "n/a".into() } else { format!("{:.1}%", a as f64 * 100.0 / b as f64) } }

fn fasta(d: &[u8], s: &mut Section) {
    let (mut ids, mut lens, mut cur, mut n, mut gc, mut acgt, mut nn, mut low, mut tot) = (vec![], vec![], None::<u64>, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut nuc = 0u64;
    for l in lines(&d[..d.len().min(SCAN)]) {
        if l.first() == Some(&b'>') {
            if let Some(c) = cur.take() { lens.push(c); }
            cur = Some(0); n += 1;
            if ids.len() < 5 { ids.push(clip(l[1..].split(|&c| c == b' ' || c == b'\t').next().unwrap_or(&[]), 60)); }
        } else if let Some(c) = cur.as_mut() {
            for &b in l { if b == b' ' { continue } *c += 1; tot += 1; match b.to_ascii_uppercase() { b'G' | b'C' => { gc += 1; acgt += 1; nuc += 1 } b'A' | b'T' | b'U' => { acgt += 1; nuc += 1 } b'N' => { nn += 1; nuc += 1 } _ => {} } if b.is_ascii_lowercase() { low += 1 } }
        }
    }
    if let Some(c) = cur { lens.push(c); }
    let protein = tot > 0 && nuc * 10 < tot * 9;
    s.kv("Type", if protein { "protein" } else { "nucleotide" }).kv("Sequences", n).kv(if protein { "Residues" } else { "Bases" }, tot);
    if let (Some(mn), Some(mx)) = (lens.iter().min(), lens.iter().max()) { s.kv("Shortest / longest", format!("{mn} / {mx}")); }
    if !protein { 
        s.kv("GC content", pct(gc, acgt)).kv("Ambiguous N", nn);
        if low > 0 { s.kv("Soft-masked (lowercase)", pct(low, tot)); }
        let mut sorted = lens.clone(); sorted.sort_unstable_by(|a, b| b.cmp(a));
        let (mut acc, half) = (0u64, tot.div_ceil(2));
        if let Some(n50) = sorted.iter().find(|&&l| { acc += l; acc >= half }) { s.kv("N50", n50); }
    }
    if d.len() > SCAN { s.kv("Note", "statistics cover the first 64 MiB only"); }
    s.list("First sequence IDs", ids);
}

fn fastq(d: &[u8], s: &mut Section) {
    let (mut n, mut tot, mut gc, mut acgt, mut qsum, mut qmin, mut mn, mut mx) = (0u64, 0u64, 0u64, 0u64, 0u64, 255u8, u64::MAX, 0u64);
    let mut it = lines(&d[..d.len().min(SCAN)]);
    let mut qs: Vec<(u64, u64)> = vec![];
    while let (Some(h), Some(sq), Some(_), Some(q)) = (it.next(), it.next(), it.next(), it.next()) {
        if h.first() != Some(&b'@') || q.len() != sq.len() { break }
        n += 1; let l = sq.len() as u64; tot += l; mn = mn.min(l); mx = mx.max(l);
        for &b in sq { match b.to_ascii_uppercase() { b'G' | b'C' => { gc += 1; acgt += 1 } b'A' | b'T' => acgt += 1, _ => {} } }
        qs.push((q.iter().map(|&c| c as u64).sum(), l));
        qmin = qmin.min(q.iter().copied().min().unwrap_or(255));
    }
    let off = if qmin >= 64 { 64 } else { 33 };
    for (sum, l) in &qs { qsum += sum - l * off; }
    s.kv("Reads", n).kv("Bases", tot);
    if n > 0 {
        s.kv("Read length min / mean / max", format!("{mn} / {:.1} / {mx}", tot as f64 / n as f64)).kv("GC content", pct(gc, acgt)).kv("Mean base quality", format!("Q{:.1}", qsum as f64 / tot.max(1) as f64)).kv("Quality encoding", if off == 64 { "Phred+64" } else { "Phred+33" });
    }
    if d.len() > SCAN { s.kv("Note", "statistics cover the first 64 MiB only"); }
}

fn header_rows(text: &str, s: &mut Section) {
    let (mut refs, mut pg, mut rg) = (vec![], vec![], vec![]);
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        let tag = |k: &str| f.iter().skip(1).find_map(|x| x.strip_prefix(k)).map(|v| v.chars().filter(|c| !c.is_control()).take(80).collect::<String>());
        match f[0] {
            "@HD" => { if let Some(v) = tag("VN:") { s.kv("Format version", v); } if let Some(v) = tag("SO:") { s.kv("Sort order", v); } }
            "@SQ" => refs.push(format!("{} ({} bp)", tag("SN:").unwrap_or_default(), tag("LN:").unwrap_or_default())),
            "@PG" => pg.push(format!("{} {}", tag("PN:").or(tag("ID:")).unwrap_or_default(), tag("VN:").unwrap_or_default()).trim().to_string()),
            "@RG" => rg.push(format!("{}{}", tag("ID:").unwrap_or_default(), tag("SM:").map(|v| format!(" (sample {v})")).unwrap_or_default())),
            _ => {}
        }
    }
    s.kv("Reference sequences", refs.len());
    s.list("References", cap(refs, 20));
    s.list("Read groups", cap(rg, 20));
    s.list("Programs", cap(pg, 10));
}

fn sam(d: &[u8], s: &mut Section) {
    let (mut hdr, mut n, mut un) = (String::new(), 0u64, 0u64);
    for l in lines(&d[..d.len().min(SCAN)]) {
        if l.first() == Some(&b'@') { hdr.push_str(&String::from_utf8_lossy(l)); hdr.push('\n'); continue }
        let f: Vec<&[u8]> = l.splitn(3, |&b| b == b'\t').collect();
        if f.len() < 3 { continue }
        n += 1;
        if std::str::from_utf8(f[1]).ok().and_then(|x| x.parse::<u32>().ok()).is_some_and(|x| x & 4 != 0) { un += 1 }
    }
    header_rows(&hdr, s);
    s.kv("Reads", n).kv("Unmapped", un);
    if d.len() > SCAN { s.kv("Note", "counts cover the first 64 MiB only"); }
}

fn bam_parse(d: &[u8], s: &mut Section) -> Result<(), String> {
    let mut r = BufReader::new(MultiGzDecoder::new(d).take(SCAN as u64 * 4));
    let mut b4 = [0u8; 4];
    let rd = |r: &mut dyn Read, n: usize| -> Result<Vec<u8>, String> { let mut v = vec![0u8; n]; r.read_exact(&mut v).map_err(|_| "truncated BAM")?; Ok(v) };
    rd(&mut r, 4)?;
    b4.copy_from_slice(&rd(&mut r, 4)?);
    let lt = u32::from_le_bytes(b4) as usize;
    if lt > 16 << 20 { return Err("BAM header text too large".into()) }
    let text = String::from_utf8_lossy(&rd(&mut r, lt)?).into_owned();
    header_rows(&text, s);
    b4.copy_from_slice(&rd(&mut r, 4)?);
    let nref = u32::from_le_bytes(b4);
    let (mut refs, mut n, mut un) = (vec![], 0u64, 0u64);
    for _ in 0..nref.min(100_000) {
        b4.copy_from_slice(&rd(&mut r, 4)?);
        let ln = u32::from_le_bytes(b4) as usize;
        if ln > 1 << 16 { return Err("BAM reference name too long".into()) }
        let nm = rd(&mut r, ln)?;
        b4.copy_from_slice(&rd(&mut r, 4)?);
        if refs.len() < 20 { refs.push(format!("{} ({} bp)", clip(nm.split(|&c| c == 0).next().unwrap_or(&[]), 80), u32::from_le_bytes(b4))); }
    }
    if text.lines().all(|l| !l.starts_with("@SQ")) { s.kv("Reference sequences", nref); s.list("References", refs); }
    loop {
        let mut h = [0u8; 4];
        if r.read_exact(&mut h).is_err() { break }
        let bs = u32::from_le_bytes(h) as u64;
        if bs < 32 { break }
        let Ok(rec) = rd(&mut r, 32) else { break };
        n += 1;
        if u16::from_le_bytes([rec[14], rec[15]]) & 4 != 0 { un += 1 }
        if std::io::copy(&mut (&mut r).take(bs - 32), &mut std::io::sink()).is_err() { break }
    }
    s.kv("Reads", n).kv("Unmapped", un);
    Ok(())
}

fn vcf(d: &[u8], s: &mut Section) {
    let (mut n, mut snv, mut indel, mut other, mut pass, mut multi) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut contigs, mut samples, mut per) = (vec![], vec![], BTreeMap::<String, u64>::new());
    for l in lines(&d[..d.len().min(SCAN)]) {
        if let Some(h) = l.strip_prefix(b"##") {
            let t = String::from_utf8_lossy(h);
            if let Some(v) = t.strip_prefix("fileformat=") { s.kv("Version", clip(v.as_bytes(), 20)); }
            if let Some(v) = t.strip_prefix("source=") { s.kv("Source", clip(v.as_bytes(), 80)); }
            if let Some(v) = t.strip_prefix("reference=") { s.kv("Reference", clip(v.as_bytes(), 120)); }
            if let Some(v) = t.strip_prefix("contig=<") { if contigs.len() < 20 { contigs.push(clip(v.trim_end_matches('>').as_bytes(), 80)); } }
        } else if l.starts_with(b"#CHROM") {
            samples = l.split(|&b| b == b'\t').skip(9).map(|x| clip(x, 60)).collect();
        } else if !l.is_empty() {
            let f: Vec<&[u8]> = l.splitn(8, |&b| b == b'\t').collect();
            if f.len() < 5 { continue }
            n += 1;
            if per.len() < 500 || per.contains_key(&clip(f[0], 40)) { *per.entry(clip(f[0], 40)).or_default() += 1; }
            let alts: Vec<&[u8]> = f[4].split(|&b| b == b',').collect();
            if alts.len() > 1 { multi += 1 }
            if alts.iter().all(|a| a.len() == 1 && f[3].len() == 1) { snv += 1 } else if alts.iter().any(|a| a.len() != f[3].len() && a.first() != Some(&b'<')) { indel += 1 } else { other += 1 }
            if f.get(6).is_some_and(|x| *x == b"PASS") { pass += 1 }
        }
    }
    s.kv("Samples", samples.len()).kv("Records", n).kv("SNVs", snv).kv("Indels", indel).kv("Other", other).kv("Multi-allelic", multi).kv("Passing filters", pass);
    s.list("Sample names", cap(samples, 20));
    s.list("Contigs declared", contigs);
    s.list("Records per chromosome", cap(per.into_iter().map(|(k, v)| format!("{k}: {v}")).collect(), 30));
    if d.len() > SCAN { s.kv("Note", "counts cover the first 64 MiB only"); }
}

fn gff(d: &[u8], s: &mut Section) {
    let (mut types, mut seq, mut n) = (BTreeMap::<String, u64>::new(), BTreeMap::<String, u64>::new(), 0u64);
    for l in lines(&d[..d.len().min(SCAN)]) {
        if let Some(v) = l.strip_prefix(b"##gff-version") { s.kv("Version", clip(v, 10).trim().to_string()); continue }
        if l.first() == Some(&b'#') || l.is_empty() { continue }
        if l == b"##FASTA" { break }
        let f: Vec<&[u8]> = l.splitn(4, |&b| b == b'\t').collect();
        if f.len() < 4 { continue }
        n += 1;
        if types.len() < 200 || types.contains_key(&clip(f[2], 40)) { *types.entry(clip(f[2], 40)).or_default() += 1; }
        if seq.len() < 5000 || seq.contains_key(&clip(f[0], 60)) { *seq.entry(clip(f[0], 60)).or_default() += 1; }
    }
    s.kv("Features", n).kv("Sequences referenced", seq.len());
    let mut t: Vec<_> = types.into_iter().collect();
    t.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    s.list("Feature types", cap(t.into_iter().map(|(k, v)| format!("{k}: {v}")).collect(), 20));
    if d.len() > SCAN { s.kv("Note", "counts cover the first 64 MiB only"); }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let k = kind(d).ok_or("not a recognised bioinformatics file")?;
    let mut s = Section::new(label(d));
    let t = d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d);
    match k { F::Fasta => fasta(t, &mut s), F::Fastq => fastq(t, &mut s), F::Sam => sam(t, &mut s), F::Vcf => vcf(t, &mut s), F::Gff => gff(t, &mut s), F::Bam => bam_parse(d, &mut s)? }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    const FA: &[u8] = include_bytes!("testdata/bio_seqs.fasta");
    const FAA: &[u8] = include_bytes!("testdata/bio_prot.faa");
    const FQ: &[u8] = include_bytes!("testdata/bio_reads.fastq");
    const GFF: &[u8] = include_bytes!("testdata/bio_feat.gff3");
    const VCF: &[u8] = include_bytes!("testdata/bio_calls.vcf");
    const SAM: &[u8] = include_bytes!("testdata/bio_aln.sam");
    const BAM: &[u8] = include_bytes!("testdata/bio_aln.bam");

    fn kv(d: &[u8], key: &str) -> String {
        let s = parse(d).unwrap();
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn fasta_matches_python() {
        assert_eq!(label(FA), "FASTA sequences");
        assert_eq!((kv(FA, "Type").as_str(), kv(FA, "Sequences").as_str(), kv(FA, "Bases").as_str(), kv(FA, "Shortest / longest").as_str()), ("nucleotide", "3", "242", "40 / 122"));
        assert_eq!((kv(FA, "GC content").as_str(), kv(FA, "Ambiguous N").as_str(), kv(FA, "N50").as_str()), ("58.3%", "2", "122"));
        assert_eq!(kv(FA, "First sequence IDs"), "chr1 | chr2 | chrM");
        assert_eq!((kv(FAA, "Type").as_str(), kv(FAA, "Sequences").as_str()), ("protein", "2"));
        assert_eq!(kv(FAA, "First sequence IDs"), "sp|P0001|TEST_HUMAN | sp|P0002|TEST2");
    }

    #[test]
    fn fastq_matches_python() {
        assert_eq!((kv(FQ, "Reads").as_str(), kv(FQ, "Bases").as_str(), kv(FQ, "Read length min / mean / max").as_str()), ("4", "215", "50 / 53.8 / 60"));
        assert_eq!((kv(FQ, "GC content").as_str(), kv(FQ, "Mean base quality").as_str(), kv(FQ, "Quality encoding").as_str()), ("40.5%", "Q24.2", "Phred+33"));
    }

    #[test]
    fn alignments_match_pysam() {
        for f in [SAM, BAM] {
            assert_eq!((kv(f, "Sort order").as_str(), kv(f, "Reference sequences").as_str(), kv(f, "Reads").as_str(), kv(f, "Unmapped").as_str()), ("coordinate", "2", "5", "1"));
            assert_eq!(kv(f, "References"), "chr1 (1000 bp) | chr2 (500 bp)");
            assert_eq!(kv(f, "Read groups"), "rg1 (sample sampleA)");
            assert_eq!(kv(f, "Programs"), "testaligner 1.0");
        }
        assert_eq!(label(BAM), "BAM alignments");
    }

    #[test]
    fn vcf_and_gff() {
        assert_eq!((kv(VCF, "Version").as_str(), kv(VCF, "Samples").as_str(), kv(VCF, "Records").as_str(), kv(VCF, "SNVs").as_str(), kv(VCF, "Indels").as_str(), kv(VCF, "Passing filters").as_str()), ("VCFv4.2", "2", "4", "2", "2", "3"));
        assert_eq!((kv(VCF, "Sample names").as_str(), kv(VCF, "Records per chromosome").as_str()), ("S1 | S2", "chr1: 2 | chr2: 2"));
        assert!(!format!("{:?}", parse(VCF).unwrap()[0].rows).contains("0/1"));
        assert_eq!((kv(GFF, "Version").as_str(), kv(GFF, "Features").as_str(), kv(GFF, "Sequences referenced").as_str(), kv(GFF, "Feature types").as_str()), ("3", "5", "2", "exon: 2 | gene: 2 | mRNA: 1"));
    }

    #[test]
    fn plain_text_is_not_matched_and_damage_is_safe() {
        for t in [&b">quoted reply\nHello there, how are you?\n"[..], b"@someone hi\nthere\n+x\nab\n", b"# notes\nACGT\n", b""] { assert!(!sniff(t)); }
        for f in [FA, FAA, FQ, GFF, VCF, SAM, BAM] { assert!(sniff(f)); for c in 0..f.len() { if sniff(&f[..c]) { let _ = parse(&f[..c]); } } }
        let mut m = BAM.to_vec(); for i in (30..m.len()).step_by(4) { m[i] ^= 0x55; } if sniff(&m) { let _ = parse(&m); }
    }
}
