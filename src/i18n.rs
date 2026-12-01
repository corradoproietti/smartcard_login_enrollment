use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

const EMBEDDED_IT_PO: &str = include_str!("../po/it.po");

struct Catalog {
    lang: String,
    messages: HashMap<String, String>,
}

static CATALOG: OnceLock<Catalog> = OnceLock::new();

pub fn init() {
    let _ = CATALOG.get_or_init(load_catalog);
}

#[allow(dead_code)]
pub fn current_lang() -> &'static str {
    &CATALOG.get_or_init(load_catalog).lang
}

pub fn tr(msgid: &str) -> String {
    let cat = CATALOG.get_or_init(load_catalog);
    if cat.lang == "en" {
        return msgid.to_string();
    }
    cat.messages
        .get(msgid)
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| msgid.to_string())
}

pub fn tr_args(msgid: &str, args: &[&dyn std::fmt::Display]) -> String {
    let mut out = tr(msgid);
    for (idx, arg) in args.iter().enumerate() {
        let placeholder = format!("{{{idx}}}");
        out = out.replace(&placeholder, &arg.to_string());
    }
    out
}

#[macro_export]
macro_rules! trf {
    ($msgid:expr, $($arg:expr),+ $(,)?) => {
        $crate::i18n::tr_args($msgid, &[$(&$arg),+])
    };
}

fn detect_language_code() -> String {
    for var in ["SMARTCARD_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed != "C" && trimmed != "POSIX" {
                // Extract primary 2-letter code (e.g. "it_IT.UTF-8" -> "it", "en_US.UTF-8" -> "en")
                let lang = trimmed
                    .split(&['_', '.', '-', '@'][..])
                    .next()
                    .unwrap_or("en")
                    .to_ascii_lowercase();
                if !lang.is_empty() {
                    return lang;
                }
            }
        }
    }
    // Primary language is English
    "en".to_string()
}

fn load_catalog() -> Catalog {
    let lang = detect_language_code();
    if lang == "en" {
        return Catalog {
            lang,
            messages: HashMap::new(),
        };
    }

    // Try loading external .po file first (for easy customization), then fall back to embedded catalog
    let disk_candidates = [
        format!("po/{lang}.po"),
        format!("/usr/share/smartcard_login_enrollment/po/{lang}.po"),
    ];

    for candidate in &disk_candidates {
        let p = Path::new(candidate);
        if p.exists() {
            if let Ok(content) = fs::read_to_string(p) {
                return Catalog {
                    lang,
                    messages: parse_po(&content),
                };
            }
        }
    }

    let messages = match lang.as_str() {
        "it" => parse_po(EMBEDDED_IT_PO),
        _ => HashMap::new(),
    };

    Catalog { lang, messages }
}

pub fn parse_po(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut current_msgid: Option<String> = None;
    let mut current_msgstr: Option<String> = None;
    let mut in_msgid = false;
    let mut in_msgstr = false;

    let flush = |map: &mut HashMap<String, String>,
                 id: &mut Option<String>,
                 val: &mut Option<String>| {
        if let (Some(k), Some(v)) = (id.take(), val.take()) {
            if !k.is_empty() && !v.is_empty() {
                map.insert(k, v);
            }
        }
    };

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if trimmed.is_empty() {
                flush(&mut map, &mut current_msgid, &mut current_msgstr);
                in_msgid = false;
                in_msgstr = false;
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("msgid ") {
            flush(&mut map, &mut current_msgid, &mut current_msgstr);
            current_msgid = Some(unquote_po_string(rest));
            current_msgstr = None;
            in_msgid = true;
            in_msgstr = false;
        } else if let Some(rest) = trimmed.strip_prefix("msgstr ") {
            current_msgstr = Some(unquote_po_string(rest));
            in_msgid = false;
            in_msgstr = true;
        } else if trimmed.starts_with('"') && trimmed.ends_with('"') {
            let cont = unquote_po_string(trimmed);
            if in_msgid {
                if let Some(id) = &mut current_msgid {
                    id.push_str(&cont);
                }
            } else if in_msgstr {
                if let Some(val) = &mut current_msgstr {
                    val.push_str(&cont);
                }
            }
        }
    }

    flush(&mut map, &mut current_msgid, &mut current_msgstr);
    map
}

fn unquote_po_string(s: &str) -> String {
    let s = s.trim();
    let inner = s
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .unwrap_or(s);

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}
