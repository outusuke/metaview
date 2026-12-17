//! Raw disk images with an MBR or GPT partition table: partition types, sizes, labels and flags. Only the table is read, never the partitions' contents.
use crate::model::*;

fn gpt_at(d: &[u8]) -> Option<usize> { [512usize, 4096].into_iter().find(|&o| d.get(o..o + 8) == Some(b"EFI PART")) }

fn looks_like_boot_sector(d: &[u8]) -> bool {
    matches!(d.first(), Some(0xEB | 0xE9)) && le16(d, 11).is_some_and(|b| [512, 1024, 2048, 4096].contains(&b)) && d.get(13).is_some_and(|&s| s.is_power_of_two())
        || d.get(3..11) == Some(b"NTFS    ") || d.get(3..11) == Some(b"EXFAT   ")
}

fn mbr_entries(d: &[u8]) -> Option<Vec<(u8, u8, u32, u32)>> {
    if d.len() < 512 || d[510] != 0x55 || d[511] != 0xAA || looks_like_boot_sector(d) { return None }
    let mut v = vec![];
    for i in 0..4 {
        let o = 446 + i * 16;
        let (status, ty, start, size) = (d[o], d[o + 4], le32(d, o + 8)?, le32(d, o + 12)?);
        if status != 0 && status != 0x80 { return None }
        if ty != 0 && (size == 0 || start.checked_add(size).is_none()) { return None }
        if ty == 0 && (start != 0 || size != 0) { return None }
        v.push((status, ty, start, size));
    }
    v.iter().any(|e| e.1 != 0).then_some(v)
}

pub fn sniff(d: &[u8]) -> bool { gpt_at(d).is_some_and(|o| le32(d, o + 12).is_some_and(|h| (92..=4096).contains(&h))) || mbr_entries(d).is_some() }

pub fn label(d: &[u8]) -> &'static str { if gpt_at(d).is_some() { "Disk image (GPT partition table)" } else { "Disk image (MBR partition table)" } }

fn mbr_type(t: u8) -> String {
    let n = match t {
        0x01 => "FAT12", 0x04 | 0x06 | 0x0E => "FAT16", 0x05 | 0x0F => "extended", 0x07 => "NTFS / exFAT", 0x0B | 0x0C => "FAT32", 0x27 => "Windows recovery",
        0x82 => "Linux swap", 0x83 => "Linux", 0x8E => "Linux LVM", 0xA5 => "FreeBSD", 0xAF => "HFS+", 0xEE => "GPT protective", 0xEF => "EFI System", 0xFD => "Linux RAID", 0xFB => "VMware VMFS",
        _ => return format!("type 0x{t:02X}"),
    };
    format!("{n} (0x{t:02X})")
}

fn guid_text(b: &[u8]) -> Option<String> {
    let g = b.get(..16)?;
    Some(format!("{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}", g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]))
}

fn gpt_type(g: &str) -> String {
    let n = match g {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System", "21686148-6449-6E6F-744E-656564454649" => "BIOS boot", "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft reserved",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft basic data", "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows recovery", "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap", "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM", "A19D880F-05FC-4D3B-A006-743F0F84911E" => "Linux RAID",
        "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709" => "Linux root (x86-64)", "B921B045-1DF0-41C3-AF44-4C6F280D3FAE" => "Linux root (ARM64)", "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" => "Linux /home",
        "BC13C2FF-59E6-4262-A352-B275FD6F7172" => "Linux extended boot", "7C3457EF-0000-11AA-AA11-00306543ECAC" => "Apple APFS", "48465300-0000-11AA-AA11-00306543ECAC" => "Apple HFS+",
        _ => return g.to_string(),
    };
    n.to_string()
}

/// Partition table of a hybrid image (an ISO written to a USB stick), if it has one.
pub fn sections(d: &[u8]) -> Vec<Section> { if sniff(d) { parse(d).unwrap_or_default() } else { vec![] } }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if let Some(o) = gpt_at(d) { return gpt(d, o) }
    let e = mbr_entries(d).ok_or("no partition table")?;
    let mut s = Section::new("Partition table");
    s.kv("Scheme", "MBR");
    let rows: Vec<String> = e.iter().enumerate().filter(|(_, p)| p.1 != 0).map(|(i, &(status, ty, start, size))| {
        format!("{}: {}, {}, starts at sector {start}{}", i + 1, mbr_type(ty), human_size(size as u64 * 512), if status == 0x80 { ", bootable" } else { "" })
    }).collect();
    s.kv("Partitions", rows.len());
    s.list("Entries", rows);
    Ok(vec![s])
}

fn gpt(d: &[u8], o: usize) -> Result<Vec<Section>, String> {
    let sector = o as u64;
    let mut s = Section::new("Partition table");
    s.kv("Scheme", "GPT");
    s.kv("Sector size", sector);
    if let Some(v) = le32(d, o + 8) { s.kv("Revision", format!("{}.{}", v >> 16, v & 0xffff)); }
    if let Some(b) = le64(d, o + 32).filter(|&b| b < (1 << 40)) { s.kv("Disk size", human_size((b + 1) * sector)); }
    let (lba, n, sz) = (le64(d, o + 72).unwrap_or(0), le32(d, o + 80).unwrap_or(0) as usize, le32(d, o + 84).unwrap_or(0) as usize);
    if !(128..=1024).contains(&sz) || n > 1024 { return Ok(vec![s]) }
    let base = usize::try_from(lba.saturating_mul(sector)).unwrap_or(usize::MAX);
    let mut rows = vec![];
    for i in 0..n {
        let Some(e) = base.checked_add(i * sz).and_then(|a| d.get(a..a.checked_add(128)?)) else { break };
        if e[..16].iter().all(|&b| b == 0) { continue }
        let (first, last, attrs) = (le64(e, 32).unwrap_or(0), le64(e, 40).unwrap_or(0), le64(e, 48).unwrap_or(0));
        let name = String::from_utf16_lossy(&e[56..128].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect::<Vec<_>>());
        let mut flags = vec![];
        if attrs & 1 != 0 { flags.push("required") }
        if attrs & 4 != 0 { flags.push("legacy BIOS bootable") }
        if attrs & (1 << 60) != 0 { flags.push("read-only") }
        if attrs & (1 << 62) != 0 { flags.push("hidden") }
        if attrs & (1 << 63) != 0 { flags.push("no automount") }
        let size = last.checked_sub(first).map(|n| human_size((n + 1).saturating_mul(sector))).unwrap_or_else(|| "?".into());
        let name: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
        let mut row = format!("{}: {}, {size}, starts at sector {first}", rows.len() + 1, gpt_type(&guid_text(e).unwrap_or_default()));
        if !name.is_empty() { row.push_str(&format!(", \"{name}\"")); }
        if !flags.is_empty() { row.push_str(&format!(", {}", flags.join(", "))); }
        rows.push(row);
    }
    s.kv("Partitions", rows.len());
    s.list("Entries", rows);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], k: &str) -> String {
        format!("{:?}", s[0].rows.iter().find(|(n, _)| n == k || n.starts_with(&format!("{k} ("))).unwrap().1).replace("\\\"", "\"")
    }

    #[test]
    fn gpt_table() {
        let d = include_bytes!("testdata/disk_gpt.img");
        assert!(sniff(d) && label(d) == "Disk image (GPT partition table)");
        let s = parse(d).unwrap();
        assert!(val(&s, "Partitions").contains('3') && val(&s, "Sector size").contains("512") && val(&s, "Disk size").contains("4.00 GiB"));
        let e = val(&s, "Entries");
        assert!(e.contains("1: EFI System, 100.00 MiB, starts at sector 2048, \"EFI System\", legacy BIOS bootable"), "{e}");
        assert!(e.contains("2: Linux filesystem, 1.00 GiB") && e.contains("\"rootfs\"") && e.contains("3: Linux swap, 2.00 GiB"));
    }

    #[test]
    fn mbr_table() {
        let d = include_bytes!("testdata/disk_mbr.img");
        assert!(sniff(d) && label(d) == "Disk image (MBR partition table)");
        let e = val(&parse(d).unwrap(), "Entries");
        assert!(e.contains("1: Linux (0x83), 100.00 MiB, starts at sector 2048, bootable") && e.contains("2: Linux swap (0x82), 50.00 MiB"));
        assert!(e.contains("3: NTFS / exFAT (0x07)") && e.contains("4: EFI System (0xEF), 1.00 MiB"));
    }

    #[test]
    fn filesystems_and_noise_are_not_partition_tables() {
        let mut fat = vec![0u8; 512];
        fat[0] = 0xEB; fat[11] = 0; fat[12] = 2; fat[13] = 8; fat[510] = 0x55; fat[511] = 0xAA;
        assert!(!sniff(&fat));
        let mut blank = vec![0u8; 512]; blank[510] = 0x55; blank[511] = 0xAA;
        assert!(!sniff(&blank) && !sniff(&[0xAA; 600]) && !sniff(b"plain text"));
    }

    #[test]
    fn damaged_tables_never_panic() {
        let g = include_bytes!("testdata/disk_gpt.img");
        for n in [0, 100, 511, 520, 600, 1024, 2000, 5000, 20000] { let _ = parse(&g[..n.min(g.len())]); }
        let mut bad = g.to_vec();
        bad[512 + 72..512 + 80].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = parse(&bad);
        bad[512 + 80..512 + 84].copy_from_slice(&u32::MAX.to_le_bytes());
        let _ = parse(&bad);
    }
}
