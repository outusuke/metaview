//! Small Linux filesystem images: cramfs and swap areas.
use crate::model::*;

const CRAMFS_MAGIC: u32 = 0x28cd3d45;
const CRAMFS_SIG: &[u8] = b"Compressed ROMFS";
const SWAP_SIG: &[u8] = b"SWAPSPACE2";
const SWAP_PAGES: [usize; 4] = [4096, 8192, 16384, 65536];

fn cram_big(d: &[u8]) -> Option<bool> {
    if d.get(16..32)? != CRAMFS_SIG { return None }
    match le32(d, 0)? { CRAMFS_MAGIC => Some(false), m if m.swap_bytes() == CRAMFS_MAGIC => Some(true), _ => None }
}

fn swap_page(d: &[u8]) -> Option<usize> { SWAP_PAGES.iter().copied().find(|&p| d.get(p - 10..p) == Some(SWAP_SIG)) }

pub fn sniff(d: &[u8]) -> bool { cram_big(d).is_some() || swap_page(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { if cram_big(d).is_some() { "cramfs image" } else { "Linux swap area" } }

fn name(b: &[u8]) -> String { String::from_utf8_lossy(&b[..b.iter().position(|&x| x == 0).unwrap_or(b.len())]).chars().filter(|c| !c.is_control()).collect() }

fn uuid(b: &[u8]) -> Option<String> {
    (b.len() == 16 && b.iter().any(|&x| x != 0)).then(|| { let h = hex(b); format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]) })
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if let Some(big) = cram_big(d) { return cramfs(d, big) }
    if let Some(page) = swap_page(d) { return swap(d, page) }
    Err("not a cramfs or swap image".into())
}

fn cramfs(d: &[u8], big: bool) -> Result<Vec<Section>, String> {
    let rd = |o: usize| le32(d, o).map(|v| if big { v.swap_bytes() } else { v }).ok_or_else(|| "truncated cramfs header".to_string());
    let (size, flags) = (rd(4)?, rd(8)?);
    let mut s = Section::new("cramfs");
    s.kv("Byte order", if big { "big-endian" } else { "little-endian" });
    s.kv("Image size", human_size(size as u64)).kv("File size", human_size(d.len() as u64));
    let n = name(d.get(48..64).ok_or("truncated cramfs header")?);
    if !n.is_empty() { s.kv("Name", n); }
    s.kv("Files", rd(44)?).kv("Blocks", rd(40)?).kv("Edition", rd(36)?).kv("CRC32", format!("{:08x}", rd(32)?));
    let names: Vec<String> = [(0x1, "FSID v2"), (0x2, "sorted directories"), (0x100, "holes"), (0x200, "shifted root offset")].iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| n.to_string()).collect();
    s.list("Features", names);
    if (size as u64) > d.len() as u64 { s.kv("Note", "file is shorter than the size recorded in the header"); }
    Ok(vec![s])
}

fn swap(d: &[u8], page: usize) -> Result<Vec<Section>, String> {
    let at = |o: usize| le32(d, o).ok_or_else(|| "truncated swap header".to_string());
    let mut s = Section::new("Swap area");
    s.kv("Page size", human_size(page as u64)).kv("Version", at(1024)?);
    s.kv("Size", human_size((at(1028)? as u64 + 1) * page as u64));
    s.kv("Bad pages", at(1032)?);
    if let Some(u) = uuid(d.get(1036..1052).unwrap_or(&[])) { s.kv("UUID", u); }
    let l = name(d.get(1052..1068).unwrap_or(&[]));
    if !l.is_empty() { s.kv("Label", l); }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRAM: &[u8] = include_bytes!("testdata/fs_test.cramfs");
    const SWAP: &[u8] = include_bytes!("testdata/fs_test.swap");

    fn kv(s: &[Section], key: &str) -> String {
        match s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")) ).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(","),
            o => panic!("{key}: {o:?}"),
        }
    }

    #[test]
    fn cramfs_header_matches_the_builder() {
        assert!(sniff(CRAM) && !sniff(SWAP[..2000].as_ref()));
        assert_eq!(label(CRAM), "cramfs image");
        let s = parse(CRAM).unwrap();
        assert_eq!((kv(&s, "Name").as_str(), kv(&s, "Files").as_str(), kv(&s, "Blocks").as_str(), kv(&s, "Edition").as_str()), ("meta-cram", "5", "4", "0"));
        assert_eq!(kv(&s, "CRC32"), format!("{:08x}", 203289719u32));
        assert_eq!(kv(&s, "Features"), "FSID v2,sorted directories");
        assert_eq!(kv(&s, "Byte order"), "little-endian");
        assert_eq!(kv(&s, "Image size"), human_size(4096));
    }

    #[test]
    fn big_endian_cramfs_reads_the_same() {
        let mut b = CRAM.to_vec();
        for o in [0usize, 4, 8, 12, 32, 36, 40, 44] { b[o..o + 4].reverse(); }
        let (a, c) = (parse(CRAM).unwrap(), parse(&b).unwrap());
        assert_eq!(kv(&c, "Byte order"), "big-endian");
        for k in ["Files", "Blocks", "CRC32", "Features", "Image size"] { assert_eq!(kv(&a, k), kv(&c, k), "{k}"); }
    }

    #[test]
    fn swap_header_matches_mkswap() {
        assert!(sniff(SWAP) && !sniff(&SWAP[..4000]));
        assert_eq!(label(SWAP), "Linux swap area");
        let s = parse(SWAP).unwrap();
        assert_eq!(kv(&s, "UUID"), "66666666-7777-8888-9999-000000000000");
        assert_eq!(kv(&s, "Label"), "meta-swap");
        assert_eq!(kv(&s, "Version"), "1");
        assert_eq!(kv(&s, "Size"), human_size(512 * 4096));
        assert_eq!(kv(&s, "Bad pages"), "0");
    }

    #[test]
    fn damaged_input_never_panics() {
        for img in [CRAM, SWAP] { for cut in (0..img.len()).step_by(29) { let _ = sniff(&img[..cut]); let _ = parse(&img[..cut]); } }
    }
}
