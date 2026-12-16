//! OVF virtual appliance descriptors and .ova packages: system name, guest OS, virtual hardware, disks and files. Network addresses, annotations and licence text are never shown.
use crate::model::*;
use roxmltree::{Document, Node};
use std::io::{Cursor, Read};

const MAX: u64 = 4 << 20;

pub fn sniff_xml(d: &[u8]) -> bool {
    let h = &d[..d.len().min(4096)];
    let t = h.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(h);
    t.starts_with(b"<") && find(h, b"schemas.dmtf.org/ovf/envelope") && find(h, b"Envelope")
}

fn find(h: &[u8], n: &[u8]) -> bool { h.windows(n.len()).any(|w| w == n) }

pub fn sniff_ova(d: &[u8]) -> bool {
    d.len() >= 512 && &d[257..262] == b"ustar" && d[..100].iter().take_while(|&&b| b != 0).copied().collect::<Vec<u8>>().ends_with(b".ovf")
}

pub fn label(d: &[u8]) -> &'static str { if d.starts_with(b"<") || d.starts_with(&[0xEF, 0xBB, 0xBF]) { "OVF virtual appliance descriptor" } else { "OVA virtual appliance" } }

fn local<'a>(n: &Node<'a, 'a>) -> &'a str { n.tag_name().name() }
fn child<'a>(n: Node<'a, 'a>, name: &str) -> Option<Node<'a, 'a>> { n.children().find(|c| c.is_element() && local(c) == name) }
fn text(n: Node, name: &str) -> Option<String> {
    child(n, name).and_then(|c| c.text()).map(|t| t.trim().chars().filter(|c| !c.is_control()).take(120).collect::<String>()).filter(|t| !t.is_empty())
}
fn attr<'a>(n: &'a Node, name: &str) -> Option<&'a str> { n.attributes().find(|a| a.name() == name).map(|a| a.value()) }

fn units(u: Option<&str>) -> u64 {
    let Some(u) = u else { return 1 };
    match u.split("2^").nth(1).and_then(|p| p.trim().parse::<u32>().ok()) { Some(p) if p < 64 => 1u64 << p, _ => 1 }
}

fn descriptor(xml: &str) -> Option<Vec<Section>> {
    let doc = Document::parse(xml).ok()?;
    let root = doc.root_element();
    if local(&root) != "Envelope" { return None }
    let systems: Vec<Node> = root.descendants().filter(|n| n.is_element() && local(n) == "VirtualSystem").collect();
    let mut s = Section::new("Virtual appliance");
    if let Some(v) = systems.first() {
        if let Some(n) = text(*v, "Name") { s.kv("Name", n); }
        if systems.len() > 1 { s.kv("Virtual systems", systems.len()); }
        if let Some(os) = child(*v, "OperatingSystemSection") {
            if let Some(d) = text(os, "Description") { s.kv("Guest OS", d); }
            if let Some(t) = attr(&os, "osType") { s.kv("OS type", t.chars().take(60).collect::<String>()); }
        }
        if let Some(hw) = child(*v, "VirtualHardwareSection") {
            if let Some(t) = child(hw, "System").and_then(|y| text(y, "VirtualSystemType")) { s.kv("Hardware type", t); }
            let (mut cpus, mut mem, mut nics, mut disks, mut cds) = (None, None, 0, 0, 0);
            for item in hw.children().filter(|c| c.is_element() && local(c) == "Item") {
                let rt = text(item, "ResourceType").and_then(|t| t.parse::<u32>().ok());
                let q = text(item, "VirtualQuantity").and_then(|t| t.parse::<u64>().ok());
                match rt {
                    Some(3) => cpus = q,
                    Some(4) => mem = q.map(|q| q.saturating_mul(units(text(item, "AllocationUnits").as_deref().or(Some("byte * 2^20"))))),
                    Some(10) => nics += 1,
                    Some(17) => disks += 1,
                    Some(15) => cds += 1,
                    _ => {}
                }
            }
            if let Some(c) = cpus { s.kv("CPUs", c); }
            if let Some(m) = mem { s.kv("Memory", human_size(m)); }
            s.kv("Network adapters", nics);
            s.kv("Disk devices", disks);
            if cds > 0 { s.kv("CD/DVD drives", cds); }
        }
        if let Some(p) = child(*v, "ProductSection") {
            let parts: Vec<String> = ["Product", "Vendor", "Version"].iter().filter_map(|k| text(p, k)).collect();
            if !parts.is_empty() { s.kv("Product", parts.join(" | ")); }
        }
    }
    let mut out = vec![s];
    let disks: Vec<String> = root.descendants().filter(|n| n.is_element() && local(n) == "Disk" && attr(n, "capacity").is_some()).take(50).map(|n| {
        let cap = attr(&n, "capacity").and_then(|c| c.parse::<u64>().ok()).map(|c| human_size(c.saturating_mul(units(attr(&n, "capacityAllocationUnits")))));
        let fmt = attr(&n, "format").map(|f| { let (u, v) = f.split_once('#').unwrap_or((f, "")); let base = u.rsplit('/').next().unwrap_or(u).trim_end_matches(".html"); if v.is_empty() { base.chars().take(40).collect::<String>() } else { format!("{}, {}", base.chars().take(30).collect::<String>(), v.chars().take(30).collect::<String>()) } });
        let id = attr(&n, "diskId").unwrap_or("?").chars().take(40).collect::<String>();
        format!("{id}: {}{}", cap.unwrap_or_else(|| "unknown size".into()), fmt.map(|f| format!(" ({f})")).unwrap_or_default())
    }).collect();
    let files: Vec<String> = root.descendants().filter(|n| n.is_element() && local(n) == "File").take(100).filter_map(|n| {
        let h: String = attr(&n, "href")?.chars().filter(|c| !c.is_control()).take(100).collect();
        Some(match attr(&n, "size").and_then(|s| s.parse::<u64>().ok()) { Some(sz) => format!("{h} ({})", human_size(sz)), None => h })
    }).collect();
    if !disks.is_empty() || !files.is_empty() {
        let mut f = Section::new("Disks and files");
        if !disks.is_empty() { f.list("Disks", disks); }
        if !files.is_empty() { f.list("Files", files); }
        out.push(f);
    }
    Some(out)
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff_ova(d) {
        let t = String::from_utf8_lossy(&d[..d.len().min(MAX as usize)]);
        return descriptor(t.trim_start_matches('\u{feff}')).ok_or_else(|| "not an OVF descriptor".into());
    }
    let mut ar = tar::Archive::new(Cursor::new(d));
    let (mut xml, mut members) = (None, vec![]);
    for e in ar.entries().map_err(|e| e.to_string())?.take(200) {
        let Ok(mut e) = e else { break };
        let name: String = e.path().map(|p| p.to_string_lossy().chars().filter(|c| !c.is_control()).take(100).collect()).unwrap_or_default();
        let size = e.size();
        if xml.is_none() && name.ends_with(".ovf") {
            let mut b = String::new();
            std::io::Read::read_to_string(&mut e.by_ref().take(MAX), &mut b).ok();
            xml = Some(b);
        }
        members.push(format!("{name} ({})", human_size(size)));
    }
    let mut out = descriptor(xml.as_deref().ok_or("no OVF descriptor in package")?.trim_start_matches('\u{feff}')).ok_or("unreadable OVF descriptor")?;
    let mut p = Section::new("Package");
    p.list("Members", members);
    out.push(p);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], t: &str, k: &str) -> String {
        format!("{:?}", s.iter().find(|x| x.title == t).unwrap().rows.iter().find(|(n, _)| n == k || n.starts_with(&format!("{k} ("))).unwrap().1)
    }

    #[test]
    fn ova_package_and_descriptor() {
        let d = include_bytes!("testdata/vm_sample.ova");
        assert!(sniff_ova(d) && !sniff_xml(d) && label(d) == "OVA virtual appliance");
        let s = parse(d).unwrap();
        assert!(val(&s, "Virtual appliance", "Name").contains("sample-vm") && val(&s, "Virtual appliance", "Guest OS").contains("Ubuntu"));
        assert!(val(&s, "Virtual appliance", "CPUs").contains('2') && val(&s, "Virtual appliance", "Memory").contains("4.00 GiB"));
        assert!(val(&s, "Virtual appliance", "Network adapters").contains('1') && val(&s, "Virtual appliance", "Hardware type").contains("vmx-14"));
        assert!(val(&s, "Disks and files", "Disks").contains("vmdisk1: 20.00 GiB (vmdk, streamOptimized)") && val(&s, "Disks and files", "Files").contains("sample-disk1.vmdk (1.00 KiB)"));
        assert!(val(&s, "Package", "Members").contains("sample-vm.ovf"));
        assert!(!format!("{s:?}").contains("00:50:56") && !format!("{s:?}").contains("private note"));
        let x = include_bytes!("testdata/vm_sample.ovf");
        assert!(sniff_xml(x) && label(x) == "OVF virtual appliance descriptor");
        assert!(val(&parse(x).unwrap(), "Virtual appliance", "Name").contains("sample-vm"));
    }

    #[test]
    fn damaged_input_never_panics() {
        let d = include_bytes!("testdata/vm_sample.ova");
        for n in [0, 100, 257, 300, 512, 600, 1500, d.len() - 1] { let _ = parse(&d[..n.min(d.len())]); }
        let x = include_bytes!("testdata/vm_sample.ovf");
        for n in [0, 10, 200, 900, x.len() - 5] { let _ = parse(&x[..n.min(x.len())]); }
        assert!(parse(b"<Envelope xmlns=\"x\"/>").is_ok() || parse(b"<a/>").is_err());
        assert!(parse(b"<root/>").is_err());
    }
}
