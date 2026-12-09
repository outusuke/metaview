//! ext2/ext3/ext4 filesystem images (and partitions dumped with dd), read from the primary superblock at byte 1024.
use crate::model::*;

const SB: usize = 1024;
const MAGIC: u16 = 0xEF53;

const COMPAT: [(u32, &str); 6] = [(0x1, "dir_prealloc"), (0x2, "imagic_inodes"), (0x4, "has_journal"), (0x8, "ext_attr"), (0x10, "resize_inode"), (0x20, "dir_index")];
const INCOMPAT: [(u32, &str); 16] = [
    (0x1, "compression"), (0x2, "filetype"), (0x4, "needs_recovery"), (0x8, "journal_dev"), (0x10, "meta_bg"), (0x40, "extents"), (0x80, "64bit"), (0x100, "mmp"),
    (0x200, "flex_bg"), (0x400, "ea_inode"), (0x1000, "dirdata"), (0x2000, "csum_seed"), (0x4000, "largedir"), (0x8000, "inline_data"), (0x10000, "encrypt"), (0x20000, "casefold"),
];
const RO_COMPAT: [(u32, &str); 14] = [
    (0x1, "sparse_super"), (0x2, "large_file"), (0x4, "btree_dir"), (0x8, "huge_file"), (0x10, "uninit_bg"), (0x20, "dir_nlink"), (0x40, "extra_isize"),
    (0x100, "quota"), (0x200, "bigalloc"), (0x400, "metadata_csum"), (0x1000, "read-only"), (0x2000, "project"), (0x8000, "verity"), (0x800, "replica"),
];

struct Sb<'a>(&'a [u8]);

impl Sb<'_> {
    fn u16(&self, o: usize) -> u16 { le16(self.0, SB + o).unwrap_or(0) }
    fn u32(&self, o: usize) -> u32 { le32(self.0, SB + o).unwrap_or(0) }
    fn u64(&self, o: usize) -> u64 { le64(self.0, SB + o).unwrap_or(0) }
    fn bytes(&self, o: usize, n: usize) -> &[u8] { self.0.get(SB + o..SB + o + n).unwrap_or(&[]) }
}

fn plausible(d: &[u8]) -> bool {
    let s = Sb(d);
    d.len() >= SB + 264 && s.u16(56) == MAGIC && s.u32(24) <= 6 && s.u32(0) > 0 && s.u32(4) > 0 && s.u32(32) > 0 && s.u32(40) > 0 && s.u32(76) <= 1 && s.u16(58) & !7 == 0
}

pub fn sniff(d: &[u8]) -> bool { plausible(d) }

fn flags(v: u32, table: &[(u32, &'static str)]) -> Vec<String> { table.iter().filter(|(b, _)| v & b != 0).map(|(_, n)| n.to_string()).collect() }

fn kind(compat: u32, incompat: u32, ro: u32) -> &'static str {
    if incompat & 0x8 != 0 { "ext journal device" }
    else if incompat & (0x40 | 0x80 | 0x200 | 0x400 | 0x8000) != 0 || ro & (0x8 | 0x20 | 0x40 | 0x200 | 0x400) != 0 { "ext4" }
    else if compat & 0x4 != 0 { "ext3" } else { "ext2" }
}

pub fn label(d: &[u8]) -> &'static str {
    let s = Sb(d);
    match kind(s.u32(92), s.u32(96), s.u32(100)) { "ext4" => "ext4 filesystem image", "ext3" => "ext3 filesystem image", "ext journal device" => "ext external journal", _ => "ext2 filesystem image" }
}

fn uuid(b: &[u8]) -> Option<String> {
    (b.len() == 16 && b.iter().any(|&x| x != 0)).then(|| { let h = hex(b); format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]) })
}

fn text(b: &[u8]) -> String { String::from_utf8_lossy(&b[..b.iter().position(|&x| x == 0).unwrap_or(b.len())]).chars().filter(|c| !c.is_control()).collect() }

fn when(t: u32) -> Option<String> { (t != 0).then(|| fmt_unix(t as i64)) }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !plausible(d) { return Err("no ext2/3/4 superblock".into()) }
    let s = Sb(d);
    let (compat, incompat, ro) = (s.u32(92), s.u32(96), s.u32(100));
    let bits64 = incompat & 0x80 != 0;
    let bs = 1024u64 << s.u32(24);
    let hi = |o: usize| if bits64 { (s.u32(o) as u64) << 32 } else { 0 };
    let blocks = s.u32(4) as u64 | hi(336);
    let free = s.u32(12) as u64 | hi(344);
    let reserved = s.u32(8) as u64 | hi(340);
    let mut f = Section::new("Filesystem");
    f.kv("Type", kind(compat, incompat, ro));
    if let Some(l) = Some(text(s.bytes(120, 16))).filter(|l| !l.is_empty()) { f.kv("Volume label", l); }
    if let Some(u) = uuid(s.bytes(104, 16)) { f.kv("UUID", u); }
    f.kv("Block size", human_size(bs)).kv("Volume size", human_size(blocks.saturating_mul(bs)));
    f.kv("Free space", format!("{} ({}%)", human_size(free.saturating_mul(bs)), if blocks > 0 { free * 100 / blocks } else { 0 }));
    f.kv("Reserved for root", human_size(reserved.saturating_mul(bs)));
    f.kv("Inodes", format!("{} total, {} free", s.u32(0), s.u32(16)));
    f.kv("Inode size", format!("{} B", s.u16(88).max(if s.u32(76) == 0 { 128 } else { 0 })));
    f.kv("Revision", if s.u32(76) == 0 { "0 (original)" } else { "1 (dynamic)" });
    f.kv("Creator OS", match s.u32(72) { 0 => "Linux", 1 => "Hurd", 2 => "Masix", 3 => "FreeBSD", 4 => "Lites", _ => "unknown" });
    let state = s.u16(58);
    let states: Vec<&str> = [(1, "clean"), (2, "errors detected"), (4, "orphans being recovered")].iter().filter(|(b, _)| state & b != 0).map(|(_, n)| *n).collect();
    f.kv("State", if states.is_empty() { "not cleanly unmounted".to_string() } else { states.join(", ") });
    f.kv("On errors", match s.u16(60) { 1 => "continue", 2 => "remount read-only", 3 => "panic", _ => "unspecified" });
    if let Some(t) = when(s.u32(264)) { f.kv("Created", t); }
    if let Some(t) = when(s.u32(48)) { f.kv("Last written", t); }
    if let Some(t) = when(s.u32(44)) { f.kv("Last mounted", t); }
    let mp = text(s.bytes(136, 64));
    if !mp.is_empty() { f.kv("Last mount point", mp); }
    f.kv("Mount count", s.u16(52));
    if let Some(t) = when(s.u32(64)) { f.kv("Last fsck", t); }
    let kb = s.u64(376);
    if kb > 0 { f.kv("Lifetime writes", human_size(kb.saturating_mul(1024))); }
    if compat & 0x4 != 0 { f.kv("Journal inode", s.u32(224)); }
    if incompat & 0x4 != 0 { f.kv("Needs journal recovery", "yes (unclean shutdown)"); }
    if let Some(u) = uuid(s.bytes(208, 16)) { f.kv("External journal UUID", u); }

    let mut ft = Section::new("Features");
    ft.list("Compatible", flags(compat, &COMPAT));
    ft.list("Incompatible", flags(incompat, &INCOMPAT));
    ft.list("Read-only compatible", flags(ro, &RO_COMPAT));
    let mut notes = Vec::new();
    if incompat & 0x10000 != 0 { notes.push("Encrypted directories (fscrypt) are present".to_string()); }
    if ro & 0x1000 != 0 { notes.push("Marked read-only".into()); }
    if incompat & 0x20000 != 0 { notes.push("Case-insensitive directory support".into()); }
    if ro & 0x8000 != 0 { notes.push("fs-verity is enabled".into()); }
    if !notes.is_empty() { ft.list("Notes", notes); }
    Ok(vec![f, ft])
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXT2: &[u8] = include_bytes!("testdata/fs_ext2.bin");
    const EXT3: &[u8] = include_bytes!("testdata/fs_ext3.bin");
    const EXT4: &[u8] = include_bytes!("testdata/fs_ext4.bin");

    fn kv(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(","),
            other => panic!("{title}/{key}: {other:?}"),
        }
    }

    #[test]
    fn types_follow_the_feature_flags() {
        for (img, ty) in [(EXT2, "ext2"), (EXT3, "ext3"), (EXT4, "ext4")] {
            assert!(sniff(img));
            assert_eq!(kv(&parse(img).unwrap(), "Filesystem", "Type"), ty);
        }
        assert_eq!(label(EXT4), "ext4 filesystem image");
        assert!(!sniff(&[0u8; 4096]) && !sniff(&EXT4[..1100]));
    }

    #[test]
    fn superblock_fields_match_dumpe2fs() {
        let s = parse(EXT4).unwrap();
        assert_eq!(kv(&s, "Filesystem", "Volume label"), "meta-ext4");
        assert_eq!(kv(&s, "Filesystem", "UUID"), "11111111-2222-3333-4444-555555555554");
        assert_eq!(kv(&s, "Filesystem", "Block size"), human_size(1024));
        assert_eq!(kv(&s, "Filesystem", "Volume size"), human_size(16 << 20));
        assert_eq!(kv(&s, "Filesystem", "Free space"), format!("{} (85%)", human_size(14059 * 1024)));
        assert_eq!(kv(&s, "Filesystem", "Inodes"), "4096 total, 4085 free");
        assert_eq!(kv(&s, "Filesystem", "Inode size"), "256 B");
        assert_eq!(kv(&s, "Filesystem", "State"), "clean");
        assert_eq!(kv(&s, "Filesystem", "Journal inode"), "8");
        assert_eq!(kv(&s, "Filesystem", "Created"), fmt_unix(1796777971));
        assert_eq!(kv(&s, "Features", "Incompatible"), "filetype,extents,64bit,flex_bg");
        assert_eq!(kv(&s, "Features", "Read-only compatible"), "sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum");
        let e2 = parse(EXT2).unwrap();
        assert_eq!(kv(&e2, "Features", "Compatible"), "ext_attr,resize_inode,dir_index");
        assert_eq!(kv(&e2, "Filesystem", "Free space"), format!("{} (92%)", human_size(15211 * 1024)));
    }

    #[test]
    fn damaged_input_never_panics() {
        for cut in (0..EXT4.len()).step_by(37) { let _ = sniff(&EXT4[..cut]); let _ = parse(&EXT4[..cut]); }
        let mut bad = EXT4.to_vec();
        bad[SB + 24] = 200;
        assert!(!sniff(&bad) && parse(&bad).is_err());
    }
}
