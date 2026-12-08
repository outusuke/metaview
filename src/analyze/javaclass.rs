//! Java class files: class summary, members and notable API use. Parsing is done by cafebabe.
use crate::model::*;
use cafebabe::constant_pool::{ConstantPoolItem, LiteralConstant};

const MAX_LIST: usize = 300;

fn pretty(desc: &str) -> String {
    let (mut out, mut dims) = (String::new(), 0);
    let mut it = desc.chars().peekable();
    let mut seen = Vec::new();
    while let Some(c) = it.next() {
        let name = match c {
            '(' | ')' => { if c == ')' { seen.push(std::mem::take(&mut out)); } continue }
            '[' => { dims += 1; continue }
            'B' => "byte".to_string(), 'C' => "char".into(), 'D' => "double".into(), 'F' => "float".into(), 'I' => "int".into(),
            'J' => "long".into(), 'S' => "short".into(), 'Z' => "boolean".into(), 'V' => "void".into(),
            'L' => { let mut n = String::new(); for x in it.by_ref() { if x == ';' { break } n.push(x) } n.rsplit('/').next().unwrap_or("").to_string() }
            _ => "?".into(),
        };
        let ty = format!("{name}{}", "[]".repeat(dims));
        dims = 0;
        if !out.is_empty() { out.push_str(", ") }
        out.push_str(&ty);
    }
    let ret = out;
    let params = seen.into_iter().next().unwrap_or_default();
    if desc.starts_with('(') { format!("{ret} ({params})") } else { ret }
}

fn modifiers(flags: u16, class: bool) -> String {
    let mut v = Vec::new();
    for (bit, name) in [(0x1, "public"), (0x4, "protected"), (0x2, "private"), (0x400, "abstract"), (0x8, "static"), (0x10, "final"), (0x20, if class { "" } else { "synchronized" }), (0x100, "native")] {
        if flags & bit != 0 && !name.is_empty() { v.push(name) }
    }
    v.join(" ")
}

fn java_release(major: u16) -> String {
    match major { 45 => "1.1".into(), 46..=48 => format!("1.{}", major - 44), m if m >= 49 => (m - 44).to_string(), m => format!("(class version {m})") }
}

pub fn parse(d: &[u8]) -> Result<Vec<Section>, String> {
    let c = cafebabe::parse_class(d).map_err(|e| format!("{e:?}"))?;
    let mut s = Section::new("Java class");
    let name = c.this_class.to_string().replace('/', ".");
    s.kv("Class", name.clone());
    let f = c.access_flags.bits();
    let kind = if f & 0x2000 != 0 { "annotation" } else if f & 0x200 != 0 { "interface" } else if f & 0x4000 != 0 { "enum" } else if c.super_class.as_ref().is_some_and(|s| s.to_string() == "java/lang/Record") { "record" } else if f & 0x8000 != 0 { "module" } else if f & 0x400 != 0 { "abstract class" } else { "class" };
    s.kv("Kind", format!("{kind}{}{}", if f & 0x10 != 0 { ", final" } else { "" }, if f & 0x1 != 0 { ", public" } else { ", package-private" }));
    if let Some(sup) = &c.super_class { if sup.to_string() != "java/lang/Object" { s.kv("Extends", sup.to_string().replace('/', ".")); } }
    s.list("Implements", c.interfaces.iter().map(|i| i.to_string().replace('/', ".")).collect());
    s.kv("Compiled for", format!("Java {} (class version {}.{}){}", java_release(c.major_version), c.major_version, c.minor_version, if c.minor_version == 0xffff { ", preview features enabled" } else { "" }));
    let src = c.attributes.iter().find_map(|a| match &a.data { cafebabe::attributes::AttributeData::SourceFile(f) => Some(f.to_string()), _ => None });
    if let Some(f) = src { s.kv("Source file", f.chars().filter(|c| !c.is_control()).take(200).collect::<String>()); }

    let synthetic = |x: u16| x & 0x1000 != 0;
    let native = c.methods.iter().filter(|m| m.access_flags.bits() & 0x100 != 0).count();
    s.kv("Fields", c.fields.iter().filter(|x| !synthetic(x.access_flags.bits())).count());
    s.kv("Methods", c.methods.iter().filter(|m| !synthetic(m.access_flags.bits())).count());
    if native > 0 { s.kv("Native methods", native); }
    let has_main = c.methods.iter().any(|m| m.name == "main" && m.access_flags.bits() & 0x9 == 0x9 && m.descriptor.to_string() == "([Ljava/lang/String;)V");
    if has_main { s.kv("Program entry point", "has public static void main(String[])"); }
    s.list("Method list", c.methods.iter().filter(|m| !synthetic(m.access_flags.bits())).take(MAX_LIST).map(|m| {
        let p = pretty(&m.descriptor.to_string());
        let (ret, params) = p.split_once(" (").map_or((p.as_str(), ")"), |x| x);
        format!("{} {} {}({}", modifiers(m.access_flags.bits(), false), ret, m.name, params).trim().replace("  ", " ")
    }).collect());
    s.list("Field list", c.fields.iter().filter(|x| !synthetic(x.access_flags.bits())).take(MAX_LIST).map(|x| format!("{} {} {}", modifiers(x.access_flags.bits(), true), pretty(&x.descriptor.to_string()), x.name).trim().replace("  ", " ")).collect());

    let mut uses: Vec<(&str, bool)> = vec![
        ("Starts external processes", false), ("Uses reflection", false), ("Opens network connections", false), ("Loads native libraries", native > 0),
        ("Loads classes at run time", false), ("Deserializes objects", false), ("Uses sun.misc.Unsafe", false), ("Evaluates scripts", false),
    ];
    let mut urls: Vec<String> = Vec::new();
    let mut classes = 0usize;
    for item in c.constantpool_iter().take(200_000) {
        match item {
            ConstantPoolItem::MethodRef(m) | ConstantPoolItem::InterfaceMethodRef(m) => {
                let (cl, n) = (m.class_name.as_ref(), m.name_and_type.name.as_ref());
                if (cl == "java/lang/Runtime" && n == "exec") || (cl == "java/lang/ProcessBuilder" && n == "start") { uses[0].1 = true }
                if (cl == "java/lang/Class" && matches!(n, "forName" | "getDeclaredMethod" | "getDeclaredMethods" | "getMethod" | "getDeclaredField" | "getDeclaredConstructor")) || cl.starts_with("java/lang/reflect/") { uses[1].1 = true }
                if matches!(cl, "java/net/URL" | "java/net/Socket" | "java/net/HttpURLConnection" | "java/net/URLConnection" | "java/net/http/HttpClient" | "java/net/ServerSocket" | "java/net/DatagramSocket") { uses[2].1 = true }
                if cl == "java/lang/System" && matches!(n, "loadLibrary" | "load") { uses[3].1 = true }
                if (cl == "java/lang/ClassLoader" && n == "defineClass") || cl == "java/net/URLClassLoader" || (cl.ends_with("MethodHandles$Lookup") && n == "defineClass") { uses[4].1 = true }
                if cl == "java/io/ObjectInputStream" && n.starts_with("read") { uses[5].1 = true }
                if cl.ends_with("misc/Unsafe") { uses[6].1 = true }
                if cl.starts_with("javax/script/") { uses[7].1 = true }
            }
            ConstantPoolItem::ClassInfo(n) => { classes += 1; if n.ends_with("misc/Unsafe") { uses[6].1 = true } }
            ConstantPoolItem::LiteralConstant(LiteralConstant::String(t)) => {
                if ["http://", "https://", "ftp://", "ws://", "wss://"].iter().any(|p| t.starts_with(p)) && urls.len() < 30 && !urls.iter().any(|u| *u == *t) { urls.push(t.chars().filter(|c| !c.is_control()).take(200).collect()) }
            }
            _ => {}
        }
    }
    s.kv("Referenced classes", classes);
    s.list("Notable API use", uses.into_iter().filter(|u| u.1).map(|u| u.0.to_string()).collect());
    s.list("URLs in string constants", urls);
    Ok(vec![s])
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &[u8] = include_bytes!("testdata/java_App.class");

    fn find<'a>(s: &'a [Section], key: &str) -> &'a Value {
        s[0].rows.iter().find(|(k, _)| k == key || k.starts_with(&format!("{key} ("))).map(|(_, v)| v).unwrap_or_else(|| panic!("{key}"))
    }
    fn text<'a>(s: &'a [Section], k: &str) -> &'a str { match find(s, k) { Value::Text(x) => x, v => panic!("{v:?}") } }
    fn list<'a>(s: &'a [Section], k: &str) -> &'a [String] { match find(s, k) { Value::List(x) => x, v => panic!("{v:?}") } }

    #[test]
    fn class_summary_matches_javap() {
        let s = parse(APP).unwrap();
        assert_eq!((text(&s, "Class"), text(&s, "Kind"), text(&s, "Compiled for")), ("com.example.App", "class, public", "Java 11 (class version 55.0)"));
        assert_eq!(list(&s, "Implements"), ["java.lang.Runnable", "java.io.Serializable"]);
        assert_eq!((text(&s, "Source file"), text(&s, "Native methods"), text(&s, "Program entry point")), ("App.java", "1", "has public static void main(String[])"));
        assert_eq!((text(&s, "Fields"), text(&s, "Methods")), ("3", "5"));
    }

    #[test]
    fn members_are_readable() {
        let s = parse(APP).unwrap();
        let m = list(&s, "Method list");
        assert!(m.contains(&"public static void main(String[])".to_string()), "{m:?}");
        assert!(m.contains(&"private synchronized String helper(int, String[], long[][])".to_string()), "{m:?}");
        assert!(m.contains(&"static native int nativeCall(long)".to_string()));
        let f = list(&s, "Field list");
        assert!(f.contains(&"public static final String ENDPOINT".to_string()) && f.contains(&"private int counter".to_string()), "{f:?}");
    }

    #[test]
    fn notable_api_use_and_urls() {
        let s = parse(APP).unwrap();
        assert_eq!(list(&s, "Notable API use"), ["Starts external processes", "Uses reflection", "Opens network connections", "Loads native libraries"]);
        assert_eq!(list(&s, "URLs in string constants"), ["https://api.example.org/v1/data"]);
    }

    #[test]
    fn interface_enum_record_and_newer_release() {
        let kind = |b: &[u8]| text(&parse(b).unwrap(), "Kind").to_string();
        assert_eq!(kind(include_bytes!("testdata/java_Shape.class")), "interface, public");
        assert_eq!(kind(include_bytes!("testdata/java_Color.class")), "enum, final, public");
        let p = parse(include_bytes!("testdata/java_Point.class")).unwrap();
        assert_eq!((text(&p, "Kind"), text(&p, "Compiled for")), ("record, final, public", "Java 21 (class version 65.0)"));
        assert_eq!(list(&p, "Implements"), ["com.example.Shape"]);
        assert!(s_notes_empty(&parse(include_bytes!("testdata/java_Shape.class")).unwrap()));
    }

    fn s_notes_empty(s: &[Section]) -> bool { s[0].rows.iter().all(|(k, _)| !k.starts_with("Notable API use")) }

    #[test]
    fn damaged_input_never_panics() {
        for cut in (0..APP.len()).step_by(23) { let _ = parse(&APP[..cut]); }
        let mut bad = APP.to_vec();
        for i in (8..bad.len()).step_by(13) { bad[i] ^= 0x71; }
        let _ = parse(&bad);
        assert!(parse(b"\xca\xfe\xba\xbe\0\0\0\0").is_err());
    }
}
