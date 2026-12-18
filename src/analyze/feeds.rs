//! RSS, Atom and OPML files: feed title, item counts and date range, enclosures, and for OPML the number of subscriptions and folders. Item text and feed URLs are never shown, only hosts.
use crate::model::*;
use roxmltree::{Document, Node};

const MAX: usize = 32 << 20;

fn root_name(d: &[u8]) -> Option<String> {
    let h = String::from_utf8_lossy(&d[..d.len().min(4096)]);
    let mut rest: &str = h.trim_start_matches('\u{feff}').trim_start();
    loop {
        rest = rest.trim_start();
        if rest.starts_with("<?") { rest = &rest[rest.find("?>")? + 2..] } else if rest.starts_with("<!--") { rest = &rest[rest.find("-->")? + 3..] } else if rest.starts_with("<!") { rest = &rest[rest.find('>')? + 1..] } else { break }
    }
    let rest = rest.strip_prefix('<')?;
    let name: String = rest.chars().take_while(|c| !c.is_whitespace() && *c != '>' && *c != '/').collect();
    let local = name.rsplit(':').next()?.to_string();
    let ok = match local.as_str() { "rss" | "opml" => true, "feed" => h.contains("Atom") || h.contains("atom"), "RDF" => h.contains("purl.org/rss"), _ => false };
    ok.then_some(local)
}

pub fn sniff(d: &[u8]) -> bool { root_name(d).is_some() }

pub fn label(d: &[u8]) -> &'static str {
    match root_name(d).as_deref() { Some("opml") => "OPML subscription list", Some("feed") => "Atom feed", _ => "RSS feed" }
}

fn host(u: &str) -> Option<String> { let r = u.split("://").nth(1)?; Some(r.split(['/', '?', '#']).next()?.rsplit('@').next()?.chars().take(100).collect()) }
fn child<'a>(n: Node<'a, 'a>, name: &str) -> Option<Node<'a, 'a>> { n.children().find(|c| c.is_element() && c.tag_name().name() == name) }
fn txt(n: Node, name: &str) -> Option<String> {
    child(n, name).and_then(|c| c.text()).map(|t| t.trim().chars().filter(|c| !c.is_control()).take(200).collect::<String>()).filter(|t| !t.is_empty())
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if d.len() > MAX { return Err("feed too large to scan".into()) }
    let text = String::from_utf8_lossy(d);
    let doc = Document::parse_with_options(text.trim_start_matches('\u{feff}'), roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() }).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    let mut s;
    match root.tag_name().name() {
        "opml" => {
            s = Section::new("OPML");
            if let Some(h) = child(root, "head") {
                if let Some(t) = txt(h, "title") { s.kv("Title", t); }
                if let Some(t) = txt(h, "dateCreated") { s.kv("Created", t); }
                if let Some(t) = txt(h, "dateModified") { s.kv("Modified", t); }
                if let Some(t) = txt(h, "ownerName") { s.kv("Owner", t); }
            }
            let outlines: Vec<Node> = root.descendants().filter(|n| n.is_element() && n.tag_name().name() == "outline").collect();
            let feeds = outlines.iter().filter(|n| n.attribute("xmlUrl").is_some()).count();
            s.kv("Subscriptions", feeds);
            s.kv("Folders", outlines.iter().filter(|n| n.attribute("xmlUrl").is_none() && n.children().any(|c| c.is_element())).count());
            let mut hosts: Vec<String> = outlines.iter().filter_map(|n| n.attribute("xmlUrl").and_then(host)).collect();
            hosts.sort(); hosts.dedup();
            s.kv("Distinct hosts", hosts.len());
        }
        "feed" => {
            s = Section::new("Atom feed");
            if let Some(t) = txt(root, "title") { s.kv("Title", t); }
            if let Some(t) = txt(root, "subtitle") { s.kv("Subtitle", t); }
            if let Some(h) = root.children().filter(|c| c.is_element() && c.tag_name().name() == "link").find(|l| matches!(l.attribute("rel"), None | Some("alternate"))).and_then(|l| l.attribute("href")).and_then(host) { s.kv("Site", h); }
            if let Some(a) = child(root, "author").and_then(|a| txt(a, "name")) { s.kv("Author", a); }
            if let Some(t) = txt(root, "updated") { s.kv("Updated", t); }
            if let Some(t) = txt(root, "generator") { s.kv("Generator", t); }
            let entries: Vec<Node> = root.children().filter(|c| c.is_element() && c.tag_name().name() == "entry").collect();
            s.kv("Entries", entries.len());
            let dates: Vec<String> = entries.iter().filter_map(|e| txt(*e, "updated").or_else(|| txt(*e, "published"))).collect();
            if let (Some(a), Some(b)) = (dates.first(), dates.last()) { s.kv("First entry listed", a.clone()); s.kv("Last entry listed", b.clone()); }
        }
        _ => {
            s = Section::new("RSS feed");
            let ch = child(root, "channel").ok_or("no channel element")?;
            if let Some(t) = txt(ch, "title") { s.kv("Title", t); }
            if let Some(t) = txt(ch, "description") { s.kv("Description", t); }
            if let Some(h) = txt(ch, "link").and_then(|l| host(&l)) { s.kv("Site", h); }
            if let Some(t) = txt(ch, "language") { s.kv("Language", t); }
            if let Some(t) = txt(ch, "lastBuildDate").or_else(|| txt(ch, "pubDate")) { s.kv("Last build", t); }
            if let Some(t) = txt(ch, "generator") { s.kv("Generator", t); }
            if let Some(t) = txt(ch, "author") { s.kv("Author", t); }
            let items: Vec<Node> = root.descendants().filter(|n| n.is_element() && n.tag_name().name() == "item").collect();
            s.kv("Items", items.len());
            let dates: Vec<String> = items.iter().filter_map(|i| txt(*i, "pubDate").or_else(|| txt(*i, "date"))).collect();
            if let (Some(a), Some(b)) = (dates.first(), dates.last()) { s.kv("First item listed", a.clone()); s.kv("Last item listed", b.clone()); }
            let enc: Vec<&str> = items.iter().filter_map(|i| child(*i, "enclosure")).filter_map(|e| e.attribute("type")).collect();
            if !enc.is_empty() { let mut kinds: Vec<String> = enc.iter().map(|t| t.chars().take(40).collect()).collect(); kinds.sort(); kinds.dedup(); s.kv("Enclosures", format!("{} ({})", enc.len(), kinds.join(", "))); }
        }
    }
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(s: &[Section], k: &str) -> String { format!("{:?}", s[0].rows.iter().find(|(n, _)| n == k).unwrap().1) }

    #[test]
    fn rss_podcast_feed() {
        let d = include_bytes!("testdata/feed_podcast.rss");
        assert!(sniff(d) && label(d) == "RSS feed");
        let s = parse(d).unwrap();
        assert!(val(&s, "Title").contains("Example Podcast") && val(&s, "Site").contains("example.org") && !val(&s, "Site").contains("http"));
        assert!(val(&s, "Items").contains('3') && val(&s, "Enclosures").contains("3 (audio/mpeg)"));
        assert!(val(&s, "First item listed").contains("10 Mar 2024") && val(&s, "Last item listed").contains("01 Mar 2024"));
        assert!(!format!("{s:?}").contains("secret-episode-text"));
    }

    #[test]
    fn atom_feed() {
        let d = include_bytes!("testdata/feed_blog.atom");
        assert!(sniff(d) && label(d) == "Atom feed");
        let s = parse(d).unwrap();
        assert!(val(&s, "Title").contains("Example Blog") && val(&s, "Entries").contains('2') && val(&s, "Author").contains("Example Author"));
        assert!(val(&s, "Updated").contains("2024-03-12T10:00:00Z") && val(&s, "Site").contains("blog.example.org"));
    }

    #[test]
    fn opml_list_counts_without_urls() {
        let d = include_bytes!("testdata/feed_list.opml");
        assert!(sniff(d) && label(d) == "OPML subscription list");
        let s = parse(d).unwrap();
        assert!(val(&s, "Subscriptions").contains('4') && val(&s, "Folders").contains('2') && val(&s, "Distinct hosts").contains('3'));
        assert!(!format!("{s:?}").contains("token=abc"));
    }

    #[test]
    fn other_xml_and_damage_are_safe() {
        assert!(!sniff(b"<?xml version=\"1.0\"?><root><a/></root>") && !sniff(b"<html></html>") && !sniff(b"plain"));
        for f in [&include_bytes!("testdata/feed_podcast.rss")[..], &include_bytes!("testdata/feed_blog.atom")[..], &include_bytes!("testdata/feed_list.opml")[..]] {
            for n in [0, 20, 100, f.len() / 2, f.len() - 3] { let _ = parse(&f[..n]); }
        }
    }
}
