//! GPS and map files: GPX tracks, KML and KMZ, read with roxmltree.
use crate::model::*;
use std::io::Read;

const MAX_POINTS: usize = 2_000_000;
const MAX_KML: u64 = 64 << 20;

pub fn sniff(d: &[u8]) -> Option<&'static str> {
    let h = String::from_utf8_lossy(&d[..d.len().min(2048)]);
    let root = h.trim_start_matches('\u{feff}').split('<').skip(1).find(|t| !t.starts_with(['?', '!']))?;
    let name: String = root.chars().take_while(|c| c.is_alphanumeric() || *c == ':').collect();
    match name.rsplit(':').next()? { "gpx" => Some("GPX"), "kml" => Some("KML"), _ => None }
}

pub fn label(d: &[u8]) -> &'static str {
    match (d.starts_with(b"PK"), sniff(d)) { (true, _) => "KMZ map archive", (_, Some("GPX")) => "GPX track file", _ => "KML map file" }
}

pub fn is_kmz<'a>(mut names: impl Iterator<Item = &'a str>) -> bool { names.any(|n| n == "doc.kml") }

fn clip(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control() || *c == ' ').take(n).collect() }

fn child_text<'a>(n: roxmltree::Node<'a, 'a>, name: &str) -> Option<String> {
    n.children().find(|c| c.is_element() && c.tag_name().name() == name).and_then(|c| c.text()).map(|t| clip(t.trim(), 300)).filter(|t| !t.is_empty())
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

fn rfc3339(s: &str) -> Option<f64> {
    let s = s.trim();
    let b = s.as_bytes();
    let num = |a: usize, n: usize| s.get(a..a + n).filter(|x| x.bytes().all(|c| c.is_ascii_digit())).and_then(|x| x.parse::<i64>().ok());
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') { return None }
    let (y, mo, d, h, mi, sec) = (num(0, 4)?, num(5, 2)?, num(8, 2)?, num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 { return None }
    let mut t = (days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec) as f64;
    let mut rest = &s[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let n = frac.bytes().take_while(u8::is_ascii_digit).count();
        t += format!("0.{}", &frac[..n]).parse::<f64>().unwrap_or(0.0);
        rest = &frac[n..];
    }
    if let Some(sign) = rest.strip_prefix(['+', '-']) {
        let off = sign.get(..2)?.parse::<i64>().ok()? * 3600 + sign.get(3..5).or(sign.get(2..4)).and_then(|m| m.parse::<i64>().ok()).unwrap_or(0) * 60;
        t -= if rest.starts_with('-') { -off } else { off } as f64;
    }
    Some(t)
}

fn haversine(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (p1, p2) = (a.0.to_radians(), b.0.to_radians());
    let (dp, dl) = (p2 - p1, (b.1 - a.1).to_radians());
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6_371_000.0 * h.sqrt().asin()
}

#[derive(Default)]
struct Bounds { min: Option<(f64, f64)>, max: Option<(f64, f64)>, n: usize }

impl Bounds {
    fn add(&mut self, lat: f64, lon: f64) {
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) { return }
        self.n += 1;
        self.min = Some(self.min.map_or((lat, lon), |m| (m.0.min(lat), m.1.min(lon))));
        self.max = Some(self.max.map_or((lat, lon), |m| (m.0.max(lat), m.1.max(lon))));
    }
    fn row(&self, s: &mut Section) {
        if let (Some(a), Some(b)) = (self.min, self.max) { s.kv("Bounding box", format!("{:.5}, {:.5} to {:.5}, {:.5}", a.0, a.1, b.0, b.1)); }
    }
}

fn km(m: f64) -> String { format!("{:.2} km", m / 1000.0) }

fn gpx(doc: &roxmltree::Document) -> Vec<Section> {
    let root = doc.root_element();
    let mut s = Section::new("GPX file");
    for (a, label) in [("creator", "Created by"), ("version", "GPX version")] { if let Some(v) = root.attribute(a) { s.kv(label, clip(v, 200)); } }
    if let Some(m) = root.children().find(|c| c.tag_name().name() == "metadata") {
        for (k, label) in [("name", "Name"), ("desc", "Description"), ("keywords", "Keywords")] { if let Some(v) = child_text(m, k) { s.kv(label, v); } }
        if let Some(a) = m.children().find(|c| c.tag_name().name() == "author").and_then(|a| child_text(a, "name")) { s.kv("Author", a); }
        if let Some(t) = child_text(m, "time") { s.kv("Metadata time", t); }
    }
    let (mut wpts, mut routes, mut tracks, mut segs, mut pts) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let (mut b, mut dist) = (Bounds::default(), 0.0f64);
    let (mut t0, mut t1): (Option<f64>, Option<f64>) = (None, None);
    let (mut emin, mut emax, mut up, mut down): (Option<f64>, Option<f64>, f64, f64) = (None, None, 0.0, 0.0);
    let mut names = Vec::new();
    let (mut hr, mut cad) = (false, false);
    for n in doc.descendants().filter(|n| n.is_element()) {
        match n.tag_name().name() {
            "wpt" => { wpts += 1; if let (Some(la), Some(lo)) = (n.attribute("lat").and_then(|v| v.parse().ok()), n.attribute("lon").and_then(|v| v.parse().ok())) { b.add(la, lo) } if names.len() < 10 { if let Some(nm) = child_text(n, "name") { names.push(nm) } } }
            "rte" => routes += 1,
            "trk" => tracks += 1,
            "hr" => hr = true,
            "cad" => cad = true,
            "trkseg" => {
                segs += 1;
                let mut prev: Option<(f64, f64)> = None;
                let mut prev_ele: Option<f64> = None;
                for p in n.children().filter(|c| c.is_element() && c.tag_name().name() == "trkpt").take(MAX_POINTS.saturating_sub(pts)) {
                    pts += 1;
                    let (Some(la), Some(lo)) = (p.attribute("lat").and_then(|v| v.parse::<f64>().ok()), p.attribute("lon").and_then(|v| v.parse::<f64>().ok())) else { continue };
                    b.add(la, lo);
                    if let Some(q) = prev { dist += haversine(q, (la, lo)) }
                    prev = Some((la, lo));
                    if let Some(e) = child_text(p, "ele").and_then(|v| v.parse::<f64>().ok()) {
                        emin = Some(emin.map_or(e, |m| m.min(e)));
                        emax = Some(emax.map_or(e, |m| m.max(e)));
                        if let Some(pe) = prev_ele { if e > pe { up += e - pe } else { down += pe - e } }
                        prev_ele = Some(e);
                    }
                    if let Some(t) = child_text(p, "time").as_deref().and_then(rfc3339) {
                        t0 = Some(t0.map_or(t, |m| m.min(t)));
                        t1 = Some(t1.map_or(t, |m| m.max(t)));
                    }
                }
            }
            _ => {}
        }
    }
    s.kv("Tracks", tracks).kv("Track segments", segs).kv("Track points", pts).kv("Waypoints", wpts).kv("Routes", routes);
    if dist > 0.0 { s.kv("Track length (2D, approx.)", km(dist)); }
    if let (Some(a), Some(z)) = (t0, t1) {
        s.kv("First point time", fmt_unix(a as i64)).kv("Last point time", fmt_unix(z as i64));
        if z > a { s.kv("Duration", format!("{}:{:02}:{:02}", (z - a) as u64 / 3600, (z - a) as u64 / 60 % 60, (z - a) as u64 % 60)); if dist > 0.0 { s.kv("Average speed", format!("{:.1} km/h", dist / (z - a) * 3.6)); } }
    }
    if let (Some(lo), Some(hi)) = (emin, emax) { s.kv("Elevation range", format!("{lo:.0} to {hi:.0} m")).kv("Ascent / descent (raw)", format!("{up:.0} m / {down:.0} m")); }
    b.row(&mut s);
    if hr || cad { s.kv("Sensor data (heart rate, cadence)", "yes"); }
    s.kv("Contains location history", yn(b.n > 0));
    s.list("Waypoint names", names);
    vec![s]
}

fn kml(doc: &roxmltree::Document) -> Vec<Section> {
    let mut s = Section::new("KML file");
    let (mut places, mut points, mut lines, mut polys, mut tracks, mut overlays) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let (mut b, mut dist, mut coords) = (Bounds::default(), 0.0f64, 0usize);
    let (mut links, mut names) = (Vec::new(), Vec::new());
    if let Some(first) = doc.descendants().find(|n| n.is_element() && matches!(n.tag_name().name(), "Document" | "Folder")) {
        if let Some(n) = child_text(first, "name") { s.kv("Name", n); }
        if let Some(n) = child_text(first, "description") { s.kv("Description", n); }
    }
    for n in doc.descendants().filter(|n| n.is_element()) {
        match n.tag_name().name() {
            "Placemark" => { places += 1; if names.len() < 15 { if let Some(nm) = child_text(n, "name") { names.push(nm) } } }
            "Point" => points += 1,
            "LineString" => lines += 1,
            "Polygon" => polys += 1,
            "Track" => tracks += 1,
            "GroundOverlay" | "ScreenOverlay" | "PhotoOverlay" => overlays += 1,
            "NetworkLink" => { if links.len() < 10 { if let Some(h) = n.descendants().find(|c| c.tag_name().name() == "href").and_then(|c| c.text()) { links.push(clip(h.trim(), 200)) } } }
            "coordinates" if coords < MAX_POINTS => {
                let mut prev: Option<(f64, f64)> = None;
                for tok in n.text().unwrap_or("").split_whitespace().take(MAX_POINTS - coords) {
                    coords += 1;
                    let mut p = tok.split(',');
                    let (Some(lo), Some(la)) = (p.next().and_then(|v| v.parse::<f64>().ok()), p.next().and_then(|v| v.parse::<f64>().ok())) else { continue };
                    b.add(la, lo);
                    if n.parent().is_some_and(|p| p.tag_name().name() == "LineString") { if let Some(q) = prev { dist += haversine(q, (la, lo)) } prev = Some((la, lo)) }
                }
            }
            _ => {}
        }
    }
    s.kv("Placemarks", places).kv("Points", points).kv("Lines", lines).kv("Polygons", polys).kv("GPS tracks", tracks).kv("Overlays", overlays).kv("Coordinates", coords);
    if dist > 0.0 { s.kv("Total line length", km(dist)); }
    b.row(&mut s);
    s.kv("Contains location data", yn(b.n > 0));
    s.list("Placemark names", names);
    s.list("Network links (loaded from the web)", links);
    vec![s]
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let owned;
    let bytes = if d.starts_with(b"PK") {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(d)).map_err(|e| e.to_string())?;
        let mut v = Vec::new();
        z.by_name("doc.kml").map_err(|_| "no doc.kml in archive")?.take(MAX_KML).read_to_end(&mut v).map_err(|e| e.to_string())?;
        owned = v;
        &owned[..]
    } else { d };
    let text = std::str::from_utf8(&bytes[..bytes.len().min(MAX_KML as usize)]).map_err(|_| "file is not valid UTF-8")?;
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).map_err(|e| format!("invalid XML: {e}"))?;
    match doc.root_element().tag_name().name() { "gpx" => Ok(gpx(&doc)), "kml" => Ok(kml(&doc)), other => Err(format!("unexpected root element <{other}>")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GPX: &[u8] = include_bytes!("testdata/geo_run.gpx");
    const KML: &[u8] = include_bytes!("testdata/geo_places.kml");
    const KMZ: &[u8] = include_bytes!("testdata/geo_places.kmz");

    fn text<'a>(s: &'a [Section], key: &str) -> &'a str {
        match s[0].rows.iter().find(|(k, _)| k.starts_with(key)) { Some((_, Value::Text(t))) => t, o => panic!("{key}: {o:?}") }
    }

    #[test]
    fn gpx_track_matches_gpxpy() {
        assert_eq!(sniff(GPX), Some("GPX"));
        let s = parse(GPX).unwrap();
        assert_eq!((text(&s, "Created by"), text(&s, "Name"), text(&s, "Author"), text(&s, "Track points"), text(&s, "Waypoints")), ("metaview-test", "Morning run", "Ada L", "60", "1"));
        // gpxpy reports 3.75 km because it uses the 6378 km equatorial radius; the mean radius gives 3.74 km.
        assert_eq!(text(&s, "Track length"), "3.74 km");
        assert_eq!((text(&s, "First point time"), text(&s, "Duration")), ("2024-05-06 07:00:00 UTC", "0:09:50"));
        assert_eq!(text(&s, "Ascent / descent"), "30 m / 34 m");
        assert_eq!(text(&s, "Elevation range"), "750 to 770 m");
        assert_eq!(text(&s, "Contains location history"), "yes");
    }

    #[test]
    fn kml_and_kmz() {
        assert_eq!(sniff(KML), Some("KML"));
        for d in [KML, KMZ] {
            let s = parse(d).unwrap();
            assert_eq!((text(&s, "Name"), text(&s, "Placemarks"), text(&s, "Points"), text(&s, "Lines"), text(&s, "Polygons")), ("Places", "4", "2", "1", "1"));
            assert_eq!(text(&s, "Bounding box"), "-23.55000, -46.63000 to -22.00000, -43.17000");
        }
        assert_eq!(label(KMZ), "KMZ map archive");
        assert!(is_kmz(["doc.kml"].into_iter()));
    }

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339("2024-05-06T07:00:00Z"), Some(1_714_978_800.0));
        assert_eq!(rfc3339("2024-05-06T04:00:00-03:00"), Some(1_714_978_800.0));
        assert_eq!(rfc3339("2024-05-06T07:00:00.500Z"), Some(1_714_978_800.5));
        assert_eq!(rfc3339("not a time"), None);
    }

    #[test]
    fn damaged_input_never_panics() {
        assert_eq!(sniff(b"<html><gpx"), None);
        assert_eq!(sniff(b"<?xml version=\"1.0\"?>\n<!-- c -->\n<gpx version=\"1.1\">"), Some("GPX"));
        for f in [GPX, KML, KMZ] {
            for cut in (0..f.len()).step_by(13) { let _ = parse(&f[..cut]); }
            let mut bad = f.to_vec();
            for i in (6..bad.len()).step_by(11) { bad[i] ^= 0x1f; }
            let _ = parse(&bad);
        }
    }
}
