// SPDX-License-Identifier: Apache-2.0
//! YAML read the way PyYAML's safe_load reads it (YAML 1.1 scalars: yes/no
//! are booleans, 1.10 is a number, 2024-05-01 is a date), so settings files
//! written for the Python versions of Flashwarden mean the same thing.

use std::collections::HashMap;

use regex::Regex;
use std::sync::LazyLock;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

#[derive(Clone, Debug, PartialEq)]
pub enum Yaml {
    Null,
    Bool(bool),
    Int(i128),
    /// An integer too large for i128, as its decimal digits (PyYAML keeps any size).
    BigInt(String),
    Float(f64),
    Str(String),
    /// A date (YYYY-MM-DD), as Python's date.isoformat() writes it.
    Date(String),
    /// A date and time, as Python's str(datetime) writes it.
    Timestamp(String),
    List(Vec<Yaml>),
    Map(Vec<(Yaml, Yaml)>),
}

impl Yaml {
    /// The value of a key in a mapping (the last one, as PyYAML keeps it).
    pub fn get(&self, key: &str) -> Option<&Yaml> {
        match self {
            Yaml::Map(items) => items.iter().rev().find(|(k, _)| k.key_text() == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Like get, but None for a missing key and for null.
    pub fn value(&self, key: &str) -> Option<&Yaml> {
        self.get(key).filter(|v| !matches!(v, Yaml::Null))
    }

    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn is_map(&self) -> bool {
        matches!(self, Yaml::Map(_))
    }

    /// Keys of a mapping, as text, without repeats.
    pub fn keys(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Yaml::Map(items) = self {
            for (k, _) in items {
                let text = k.key_text();
                if !out.contains(&text) {
                    out.push(text);
                }
            }
        }
        out
    }

    /// Entries of a mapping, last value of each key, in first-seen order.
    pub fn entries(&self) -> Vec<(String, &Yaml)> {
        let mut out: Vec<(String, &Yaml)> = Vec::new();
        if let Yaml::Map(items) = self {
            for (k, v) in items {
                let text = k.key_text();
                if let Some(slot) = out.iter_mut().find(|(t, _)| *t == text) {
                    slot.1 = v;
                } else {
                    out.push((text, v));
                }
            }
        }
        out
    }

    /// A key as Python would print it.
    pub fn key_text(&self) -> String {
        self.py_str()
    }

    /// Python's str() of the value.
    pub fn py_str(&self) -> String {
        match self {
            Yaml::Null => "None".into(),
            Yaml::Bool(true) => "True".into(),
            Yaml::Bool(false) => "False".into(),
            Yaml::Int(i) => i.to_string(),
            Yaml::BigInt(d) => d.clone(),
            Yaml::Float(f) => py_float(*f),
            Yaml::Str(s) | Yaml::Date(s) | Yaml::Timestamp(s) => s.clone(),
            Yaml::List(items) => format!("[{}]", items.iter().map(|i| i.py_repr()).collect::<Vec<_>>().join(", ")),
            Yaml::Map(items) => format!("{{{}}}", items.iter().map(|(k, v)| format!("{}: {}", k.py_repr(), v.py_repr())).collect::<Vec<_>>().join(", ")),
        }
    }

    fn py_repr(&self) -> String {
        match self {
            Yaml::Str(s) => format!("'{s}'"),
            other => other.py_str(),
        }
    }

    /// Python's truth value.
    pub fn truthy(&self) -> bool {
        match self {
            Yaml::Null => false,
            Yaml::Bool(b) => *b,
            Yaml::Int(i) => *i != 0,
            Yaml::BigInt(_) => true,
            Yaml::Float(f) => *f != 0.0,
            Yaml::Str(s) => !s.is_empty(),
            Yaml::Date(_) | Yaml::Timestamp(_) => true,
            Yaml::List(l) => !l.is_empty(),
            Yaml::Map(m) => !m.is_empty(),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Yaml::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&Vec<Yaml>> {
        match self {
            Yaml::List(l) => Some(l),
            _ => None,
        }
    }
}

/// Python's repr of a float.
pub fn py_float(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let text = format!("{f}");
    if text.contains('.') || text.contains('e') {
        text
    } else {
        format!("{text}.0")
    }
}

static NULL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:~|null|Null|NULL|)$").unwrap());
static BOOL_TRUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:yes|Yes|YES|true|True|TRUE|on|On|ON)$").unwrap());
static BOOL_FALSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:no|No|NO|false|False|FALSE|off|Off|OFF)$").unwrap());
static INT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$").unwrap()
});
static FLOAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9_]+(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$").unwrap()
});
static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:([0-9]{4})-([0-9]{2})-([0-9]{2})|([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})(?:[Tt]|[ \t]+)([0-9]{1,2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]*))?(?:[ \t]*(Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$").unwrap()
});

fn parse_int(text: &str) -> Option<i128> {
    let clean = text.replace('_', "");
    let (sign, body) = match clean.strip_prefix('-') {
        Some(rest) => (-1, rest.to_string()),
        None => (1, clean.strip_prefix('+').unwrap_or(&clean).to_string()),
    };
    let value = if body == "0" {
        0
    } else if let Some(b) = body.strip_prefix("0b") {
        i128::from_str_radix(b, 2).ok()?
    } else if let Some(h) = body.strip_prefix("0x") {
        i128::from_str_radix(h, 16).ok()?
    } else if let Some(o) = body.strip_prefix('0') {
        i128::from_str_radix(o, 8).ok()?
    } else if body.contains(':') {
        let mut v = 0i128;
        for part in body.split(':') {
            v = v * 60 + part.parse::<i128>().ok()?;
        }
        v
    } else {
        body.parse().ok()?
    };
    Some(sign * value)
}

fn plain_scalar(text: &str) -> Yaml {
    if NULL.is_match(text) {
        return Yaml::Null;
    }
    if BOOL_TRUE.is_match(text) {
        return Yaml::Bool(true);
    }
    if BOOL_FALSE.is_match(text) {
        return Yaml::Bool(false);
    }
    if INT.is_match(text) {
        if let Some(v) = parse_int(text) {
            return Yaml::Int(v);
        }
        let digits = text.replace('_', "");
        let digits = digits.strip_prefix('+').unwrap_or(&digits);
        if digits.trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) {
            return Yaml::BigInt(digits.to_string());
        }
    }
    if FLOAT.is_match(text) {
        let clean = text.replace('_', "").to_lowercase();
        let value = if clean.ends_with(".inf") {
            if clean.starts_with('-') {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        } else if clean.ends_with(".nan") {
            f64::NAN
        } else if clean.contains(':') {
            let (sign, body) = match clean.strip_prefix('-') {
                Some(rest) => (-1.0, rest),
                None => (1.0, clean.strip_prefix('+').unwrap_or(&clean)),
            };
            let mut v = 0.0;
            for part in body.split(':') {
                v = v * 60.0 + part.parse::<f64>().unwrap_or(0.0);
            }
            sign * v
        } else {
            clean.parse().unwrap_or(0.0)
        };
        return Yaml::Float(value);
    }
    if let Some(c) = TIMESTAMP.captures(text) {
        if let (Some(y), Some(m), Some(d)) = (c.get(1), c.get(2), c.get(3)) {
            let (y, m, d) = (y.as_str().parse().unwrap_or(0), m.as_str().parse().unwrap_or(0), d.as_str().parse().unwrap_or(0));
            if crate::util::valid_date(y, m, d) {
                return Yaml::Date(format!("{y:04}-{m:02}-{d:02}"));
            }
            return Yaml::Str(text.to_string());
        }
        let y: i64 = c.get(4).map_or(0, |v| v.as_str().parse().unwrap_or(0));
        let m: u32 = c.get(5).map_or(0, |v| v.as_str().parse().unwrap_or(0));
        let d: u32 = c.get(6).map_or(0, |v| v.as_str().parse().unwrap_or(0));
        let hh: u32 = c.get(7).map_or(0, |v| v.as_str().parse().unwrap_or(0));
        let mm: u32 = c.get(8).map_or(0, |v| v.as_str().parse().unwrap_or(0));
        let ss: u32 = c.get(9).map_or(0, |v| v.as_str().parse().unwrap_or(0));
        if crate::util::valid_date(y, m, d) {
            return Yaml::Timestamp(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"));
        }
    }
    Yaml::Str(text.to_string())
}

enum Frame {
    List(usize, Vec<Yaml>),
    Map(usize, Vec<(Yaml, Yaml)>, Option<Yaml>),
}

#[derive(Default)]
struct Loader {
    stack: Vec<Frame>,
    docs: Vec<Yaml>,
    anchors: HashMap<usize, Yaml>,
}

impl Loader {
    fn insert(&mut self, value: Yaml, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, value.clone());
        }
        match self.stack.last_mut() {
            None => self.docs.push(value),
            Some(Frame::List(_, items)) => items.push(value),
            Some(Frame::Map(_, items, key)) => match key.take() {
                None => *key = Some(value),
                Some(k) => items.push((k, value)),
            },
        }
    }
}

impl MarkedEventReceiver for Loader {
    fn on_event(&mut self, event: Event, _mark: Marker) {
        match event {
            Event::Scalar(text, style, anchor, tag) => {
                let value = match (style, tag) {
                    (_, Some(tag)) if tag.handle == "!!" || tag.handle == "tag:yaml.org,2002:" => match tag.suffix.as_str() {
                        "str" => Yaml::Str(text),
                        "int" => parse_int(&text).map(Yaml::Int).unwrap_or(Yaml::Str(text)),
                        "float" => text.parse().map(Yaml::Float).unwrap_or(Yaml::Str(text)),
                        "bool" => plain_scalar(&text),
                        "null" => Yaml::Null,
                        _ => Yaml::Str(text),
                    },
                    (TScalarStyle::Plain, _) => plain_scalar(&text),
                    _ => Yaml::Str(text),
                };
                self.insert(value, anchor);
            }
            Event::SequenceStart(anchor, _) => self.stack.push(Frame::List(anchor, Vec::new())),
            Event::SequenceEnd => {
                if let Some(Frame::List(anchor, items)) = self.stack.pop() {
                    self.insert(Yaml::List(items), anchor);
                }
            }
            Event::MappingStart(anchor, _) => self.stack.push(Frame::Map(anchor, Vec::new(), None)),
            Event::MappingEnd => {
                if let Some(Frame::Map(anchor, items, _)) = self.stack.pop() {
                    self.insert(Yaml::Map(items), anchor);
                }
            }
            Event::Alias(id) => {
                let value = self.anchors.get(&id).cloned().unwrap_or(Yaml::Null);
                self.insert(value, 0);
            }
            _ => {}
        }
    }
}

/// The first document of a YAML text; Null for an empty one.
pub fn load(text: &str) -> Result<Yaml, String> {
    let mut loader = Loader::default();
    let mut parser = Parser::new_from_str(text);
    parser.load(&mut loader, false).map_err(|e| e.to_string())?;
    Ok(loader.docs.into_iter().next().unwrap_or(Yaml::Null))
}

// --- writing ------------------------------------------------------------------

/// A plain string unless YAML would read it as something else.
fn scalar(text: &str) -> String {
    let plain_ok = !text.is_empty()
        && matches!(plain_scalar(text), Yaml::Str(_))
        && !text.starts_with([' ', '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`'])
        && !text.ends_with(' ')
        && !text.contains(": ")
        && !text.contains(" #")
        && !text.ends_with(':')
        && !text.chars().any(|c| c.is_control());
    if plain_ok {
        return text.to_string();
    }
    if text.chars().any(|c| c.is_control()) {
        return serde_json::to_string(text).unwrap_or_default();
    }
    format!("'{}'", text.replace('\'', "''"))
}

/// A value to write: text, a list of texts or a mapping of them.
pub enum Out {
    Str(String),
    List(Vec<String>),
    Map(Vec<(String, Out)>),
}

fn write_map(items: &[(String, Out)], indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (key, value) in items {
        match value {
            Out::Str(s) => out.push_str(&format!("{pad}{}: {}\n", scalar(key), scalar(s))),
            Out::List(list) => {
                out.push_str(&format!("{pad}{}:\n", scalar(key)));
                for item in list {
                    out.push_str(&format!("{pad}- {}\n", scalar(item)));
                }
            }
            Out::Map(inner) => {
                out.push_str(&format!("{pad}{}:\n", scalar(key)));
                write_map(inner, indent + 2, out);
            }
        }
    }
}

/// Block-style YAML, as yaml.safe_dump(sort_keys=False) writes a simple mapping.
pub fn dump(items: &[(String, Out)]) -> String {
    let mut out = String::new();
    write_map(items, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalars_as_pyyaml_reads_them() {
        let doc = load("a: 1.10\nb: yes\nc: 2024-05-01\nd: '1.10'\ne: 010\nf:\ng: [x, 2]\nh: 2024-05\n").unwrap();
        assert_eq!(doc.get("a"), Some(&Yaml::Float(1.1)));
        assert_eq!(doc.get("b"), Some(&Yaml::Bool(true)));
        assert_eq!(doc.get("c"), Some(&Yaml::Date("2024-05-01".into())));
        assert_eq!(doc.get("d"), Some(&Yaml::Str("1.10".into())));
        assert_eq!(doc.get("e"), Some(&Yaml::Int(8)));
        assert_eq!(doc.get("f"), Some(&Yaml::Null));
        assert_eq!(doc.get("g"), Some(&Yaml::List(vec![Yaml::Str("x".into()), Yaml::Int(2)])));
        assert_eq!(doc.get("h"), Some(&Yaml::Str("2024-05".into())));
        assert_eq!(load("").unwrap(), Yaml::Null);
    }

    #[test]
    fn written_values_read_back() {
        let text = dump(&[
            ("name".into(), Out::Str("c_lib".into())),
            ("version".into(), Out::Str("1.10".into())),
            ("folders".into(), Out::List(vec!["c_lib".into(), "yes".into()])),
            ("files".into(), Out::Map(vec![("a.c".into(), Out::Str("0123".into()))])),
        ]);
        let back = load(&text).unwrap();
        assert_eq!(back.get("version"), Some(&Yaml::Str("1.10".into())));
        assert_eq!(back.get("folders").unwrap().as_list().unwrap()[1], Yaml::Str("yes".into()));
        assert_eq!(back.get("files").unwrap().get("a.c"), Some(&Yaml::Str("0123".into())));
    }
}
