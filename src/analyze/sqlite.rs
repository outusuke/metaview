//! SQLite databases: the file header, plus the schema and per-table row counts read straight from the b-trees (no SQL engine involved).
use crate::model::*;

pub fn sniff(d: &[u8]) -> bool { d.starts_with(b"SQLite format 3\0") && d.len() >= 100 }

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    if !sniff(d) { return Err("truncated SQLite header".into()) }
    let mut s = Section::new("SQLite database");
    let ps = be16(d, 16).unwrap_or(0);
    s.kv("Page size", if ps == 1 { 65536 } else { ps as u32 });
    s.kv("Pages (header)", be32(d, 28).unwrap_or(0));
    s.kv("Journal mode", if d[18] == 2 { "WAL" } else { "rollback journal" });
    s.kv("Text encoding", match be32(d, 56) { Some(1) => "UTF-8", Some(2) => "UTF-16le", Some(3) => "UTF-16be", _ => "unknown" });
    s.kv("Schema format", be32(d, 44).unwrap_or(0));
    s.kv("Freelist pages", be32(d, 36).unwrap_or(0));
    s.kv("Auto-vacuum", yn(be32(d, 52).unwrap_or(0) != 0));
    s.kv("User version", be32(d, 60).unwrap_or(0) as i32);
    let app = be32(d, 68).unwrap_or(0);
    if app != 0 {
        let tag: String = app.to_be_bytes().iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '.' }).collect();
        s.kv("Application ID", format!("{app:#010x} ({tag})"));
    }
    let v = be32(d, 96).unwrap_or(0);
    s.kv("Written by SQLite", format!("{}.{}.{}", v / 1_000_000, v / 1000 % 1000, v % 1000));
    let mut out = vec![s];
    match schema(d) {
        Some(sec) => out.extend(sec),
        None => { let mut n = Section::new("Schema"); n.kv("Note", "schema could not be read (damaged, truncated or UTF-16 database)"); out.push(n); }
    }
    Ok(out)
}

const MAX_TABLES: usize = 200;

struct Db<'a> { d: &'a [u8], ps: usize, usable: usize, budget: usize }

enum Val { Null, Int(i64), Text(String), Other }

impl<'a> Db<'a> {
    fn new(d: &'a [u8]) -> Option<Self> {
        let ps = match be16(d, 16)? { 1 => 65536, n if n >= 512 && n.is_power_of_two() => n as usize, _ => return None };
        let usable = ps.checked_sub(*d.get(20)? as usize)?;
        (usable >= 480 && be32(d, 56) == Some(1)).then(|| Db { d, ps, usable, budget: d.len() / ps * 4 + 1000 })
    }

    fn page(&self, n: u32) -> Option<&'a [u8]> {
        let start = (n as usize).checked_sub(1)?.checked_mul(self.ps)?;
        self.d.get(start..start.checked_add(self.ps)?)
    }

    fn spend(&mut self) -> Option<()> { self.budget = self.budget.checked_sub(1)?; Some(()) }

    /// Full payload of a table-leaf cell at `off`, following overflow pages.
    fn payload(&mut self, pg: &[u8], off: usize) -> Option<Vec<u8>> {
        let mut p = off;
        let total = varint(pg, &mut p)? as usize;
        varint(pg, &mut p)?;
        let x = self.usable - 35;
        if total <= x { return Some(pg.get(p..p.checked_add(total)?)?.to_vec()) }
        let m = (self.usable - 12) * 32 / 255 - 23;
        let k = m + (total - m) % (self.usable - 4);
        let local = if k <= x { k } else { m };
        let mut out = pg.get(p..p.checked_add(local)?)?.to_vec();
        let mut next = be32(pg, p + local)?;
        while out.len() < total && next != 0 {
            self.spend()?;
            let o = self.page(next)?;
            let take = (total - out.len()).min(self.usable - 4);
            out.extend_from_slice(o.get(4..4 + take)?);
            next = be32(o, 0)?;
        }
        (out.len() == total).then_some(out)
    }

    /// Calls `f` with each cell's payload of the table b-tree rooted at `root`.
    fn each_row(&mut self, root: u32, f: &mut dyn FnMut(&[u8])) -> Option<()> {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            self.spend()?;
            let pg = self.page(n)?;
            let h = if n == 1 { 100 } else { 0 };
            let cells = be16(pg, h + 3)? as usize;
            match *pg.get(h)? {
                0x0d => for i in 0..cells {
                    let off = be16(pg, h + 8 + 2 * i)? as usize;
                    let row = self.payload(pg, off)?;
                    f(&row);
                },
                0x05 => {
                    stack.push(be32(pg, h + 8)?);
                    for i in (0..cells).rev() { stack.push(be32(pg, be16(pg, h + 12 + 2 * i)? as usize)?); }
                }
                _ => return None,
            }
        }
        Some(())
    }

    /// Number of rows (table b-tree) or entries (index b-tree, which is what WITHOUT ROWID tables use).
    fn count(&mut self, root: u32) -> Option<u64> {
        let (mut total, mut stack) = (0u64, vec![root]);
        while let Some(n) = stack.pop() {
            self.spend()?;
            let pg = self.page(n)?;
            let cells = be16(pg, 3)? as usize;
            match *pg.first()? {
                0x0d => total += cells as u64,
                0x0a => total += cells as u64,
                0x05 | 0x02 => {
                    if pg[0] == 0x02 { total += cells as u64 }
                    stack.push(be32(pg, 8)?);
                    for i in 0..cells { stack.push(be32(pg, be16(pg, 12 + 2 * i)? as usize)?); }
                }
                _ => return None,
            }
        }
        Some(total)
    }
}

fn varint(d: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let b = *d.get(*p)?;
        *p += 1;
        if i == 8 { return Some(v << 8 | b as u64) }
        v = v << 7 | (b & 0x7f) as u64;
        if b & 0x80 == 0 { return Some(v) }
    }
    None
}

fn record(r: &[u8], want: usize) -> Option<Vec<Val>> {
    let mut p = 0;
    let hdr = varint(r, &mut p)? as usize;
    let mut types = Vec::new();
    while p < hdr && types.len() < want { types.push(varint(r, &mut p)?); }
    let mut off = hdr;
    let mut out = Vec::new();
    for t in types {
        let len = match t { 0 | 8 | 9 => 0, 1 => 1, 2 => 2, 3 => 3, 4 => 4, 5 => 6, 6 | 7 => 8, 10 | 11 => return None, n => (n as usize - 12) / 2 };
        let b = r.get(off..off.checked_add(len)?)?;
        off += len;
        out.push(match t {
            0 => Val::Null, 8 => Val::Int(0), 9 => Val::Int(1),
            1..=6 => Val::Int(b.iter().fold(if b.first().is_some_and(|x| x & 0x80 != 0) { -1i64 } else { 0 }, |a, &x| a << 8 | x as i64)),
            7 => Val::Other,
            n if n & 1 == 1 => Val::Text(String::from_utf8_lossy(b).into_owned()),
            _ => Val::Other,
        });
    }
    Some(out)
}

fn text(v: &Val) -> &str { if let Val::Text(s) = v { s } else { "" } }

struct Entry { kind: String, name: String, root: u32, sql: String }

fn schema(d: &[u8]) -> Option<Vec<Section>> {
    let mut db = Db::new(d)?;
    let mut entries = Vec::new();
    db.each_row(1, &mut |row| {
        if let Some(v) = record(row, 5).filter(|v| v.len() == 5) {
            let root = if let Val::Int(n) = v[3] { n.max(0) as u32 } else { 0 };
            if entries.len() < 20_000 { entries.push(Entry { kind: text(&v[0]).into(), name: text(&v[1]).chars().filter(|c| !c.is_control()).take(100).collect(), root, sql: text(&v[4]).into() }); }
        }
    })?;
    let mut s = Section::new("Schema");
    let tables: Vec<&Entry> = entries.iter().filter(|e| e.kind == "table").collect();
    s.kv("Tables", tables.len());
    for (k, label) in [("index", "Indexes"), ("view", "Views"), ("trigger", "Triggers")] { let n = entries.iter().filter(|e| e.kind == k).count(); if n > 0 { s.kv(label, n); } }
    let mut rows = Vec::new();
    for e in tables.iter().take(MAX_TABLES) {
        let count = if e.root == 0 || e.sql.to_ascii_uppercase().starts_with("CREATE VIRTUAL") { "virtual".to_string() } else { db.count(e.root).map_or("?".into(), |n| format!("{n} rows")) };
        rows.push(format!("{}: {count}", e.name));
    }
    if tables.len() > MAX_TABLES { rows.push(format!("... and {} more", tables.len() - MAX_TABLES)); }
    s.list("Table list", rows);
    let names: Vec<&str> = tables.iter().map(|e| e.name.as_str()).collect();
    let mut out = vec![s];
    if let Some((app, sensitive)) = identify(&names, &entries) {
        let mut a = Section::new("Application data");
        a.kv("Looks like", app);
        if let Some(note) = sensitive { a.kv("Privacy", note); }
        out.push(a);
    }
    Some(out)
}

const APPS: [(&[&str], &str, Option<&str>); 14] = [
    (&["moz_places", "moz_historyvisits"], "Firefox places (history and bookmarks)", Some("browsing history and bookmarks")),
    (&["moz_cookies"], "Firefox cookies", Some("session cookies that can be replayed")),
    (&["moz_formhistory"], "Firefox form history", Some("text typed into web forms")),
    (&["urls", "visits", "visit_source"], "Chromium browser history", Some("browsing history")),
    (&["history_items", "history_visits"], "Safari history", Some("browsing history")),
    (&["autofill", "credit_cards"], "Chromium Web Data (autofill)", Some("autofill entries and possibly payment card metadata")),
    (&["logins", "stats", "insecure_credentials"], "Chromium saved logins", Some("saved usernames and encrypted passwords")),
    (&["message", "handle", "chat", "chat_message_join"], "Apple Messages (chat.db)", Some("private message content")),
    (&["ZWAMESSAGE", "ZWACHATSESSION"], "WhatsApp for iOS", Some("private message content")),
    (&["message", "jid", "chat"], "WhatsApp for Android (msgstore)", Some("private message content")),
    (&["sms", "threads", "pdu"], "Android SMS/MMS provider", Some("private message content")),
    (&["raw_contacts", "contacts", "data"], "Android contacts provider", Some("contact details")),
    (&["col", "notes", "cards", "revlog"], "Anki collection", None),
    (&["room_master_table"], "Android Room database", None),
];

fn identify(names: &[&str], entries: &[Entry]) -> Option<(String, Option<String>)> {
    let has = |t: &str| names.contains(&t);
    for (need, app, note) in APPS {
        if need.iter().all(|t| has(t)) { return Some((app.to_string(), note.map(|n| format!("likely holds {n}; contents are not shown here")))) }
    }
    let cookies = entries.iter().find(|e| e.name == "cookies" && e.sql.contains("host_key"));
    if has("meta") && cookies.is_some() { return Some(("Chromium cookies".into(), Some("likely holds session cookies that can be replayed; contents are not shown here".into()))) }
    if has("urls") && has("visits") { return Some(("Chromium browser history".into(), Some("likely holds browsing history; contents are not shown here".into()))) }
    if has("Z_METADATA") { return Some(("Apple Core Data store".into(), None)) }
    if has("android_metadata") { return Some(("Android app database".into(), None)) }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields() {
        let d = include_bytes!("testdata/db_test.sqlite");
        assert!(sniff(d));
        let s = parse(d).unwrap();
        let t = |k: &str| match s[0].rows.iter().find(|(x, _)| x == k) { Some((_, Value::Text(t))) => t.clone(), o => panic!("{k}: {o:?}") };
        assert_eq!((t("Page size").as_str(), t("Text encoding").as_str(), t("User version").as_str()), ("4096", "UTF-8", "7"));
        assert!(t("Application ID").contains("0x47503130"));
    }

    const HIST: &[u8] = include_bytes!("testdata/db_hist.sqlite");
    const MISC: &[u8] = include_bytes!("testdata/db_misc.sqlite");

    fn rows(s: &[Section], title: &str, key: &str) -> String {
        match s.iter().find(|x| x.title == title).and_then(|x| x.rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} (")))).map(|(_, v)| v) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::List(l)) => l.join(" | "),
            o => panic!("{title}/{key}: {o:?}"),
        }
    }

    #[test]
    fn row_counts_match_the_sqlite_library_across_interior_pages() {
        let s = parse(HIST).unwrap();
        assert_eq!(rows(&s, "Schema", "Tables"), "3");
        assert_eq!(rows(&s, "Schema", "Table list"), "urls: 500 rows | sqlite_sequence: 1 rows | visits: 1000 rows");
        assert_eq!(rows(&s, "Schema", "Indexes"), "1");
        assert_eq!(rows(&s, "Application data", "Looks like"), "Chromium browser history");
        assert!(rows(&s, "Application data", "Privacy").contains("browsing history"));
        assert_eq!(rows(&parse(include_bytes!("testdata/db_test.sqlite")).unwrap(), "Schema", "Table list"), "t: 0 rows");
    }

    #[test]
    fn without_rowid_overflowing_schema_views_and_virtual_tables() {
        let s = parse(MISC).unwrap();
        let list = rows(&s, "Schema", "Table list");
        assert!(list.starts_with("kv: 800 rows | notes: 5 rows | odd name: 0 rows | android_metadata: 1 rows | fts: virtual | fts_data: "), "{list}");
        assert_eq!((rows(&s, "Schema", "Views").as_str(), rows(&s, "Schema", "Triggers").as_str()), ("1", "1"));
        assert_eq!(rows(&s, "Application data", "Looks like"), "Android app database");
    }

    #[test]
    fn damaged_databases_keep_the_header_section_and_never_panic() {
        for cut in (0..HIST.len()).step_by(997) { let _ = sniff(&HIST[..cut]); let _ = parse(&HIST[..cut]); }
        let mut b = HIST.to_vec();
        b[1024 + 3] = 0xff; b[1024 + 4] = 0xff;
        for i in 2048..2200 { b[i] = 0xa5; }
        let s = parse(&b).unwrap();
        assert!(s.len() >= 2);
        let mut looped = MISC.to_vec();
        looped[1024..1028].copy_from_slice(&[0x05, 0, 0, 0]);
        let _ = parse(&looped);
    }

    #[test]
    fn truncated_header_is_an_error() {
        assert!(parse(&include_bytes!("testdata/db_test.sqlite")[..50]).is_err());
    }
}
