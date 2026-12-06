//! Reading a client's JSON text (socket frames, HTTP bodies) the way legacy's
//! cheshire / Jackson reader does, so a value round-trips to what legacy
//! would store and show:
//!
//! - an integer token keeps every digit (Jackson reads it as a Long or a
//!   BigInteger; serde_json's `arbitrary_precision` keeps the text), except
//!   `-0`, which a Long reads as `0`;
//! - a float token (one with a fraction or an exponent) is read as a Java
//!   double: `1E2` is `100.0`, `1e-400` is `0.0`,
//!   `0.1000000000000000055511151231257827` is `0.1`. The text this server
//!   then stores gives Postgres the same numeric scale as legacy's
//!   `Double.toString` text, so a read returns the same integer / float
//!   token: Java writes integral doubles from 1e7 up in E-notation
//!   (`1.0E7`, scale 0, read back as the integer `10000000`) and smaller ones
//!   with a fraction (`100.0`). A float token past the double range stays
//!   as written (legacy turns it into the string "Infinity"; see
//!   docs/PARITY.md);
//! - a `\uD800`-`\uDFFF` escape that is not half of a surrogate pair is read
//!   as `?`: Java strings hold lone surrogates, and the JDBC driver's UTF-8
//!   encoder replaces each one with `?` when legacy writes the value.

use serde_json::{Number, Value};

/// Parse a client's JSON text like legacy (see the module docs). The error is
/// serde_json's, e.g. for nesting past its recursion limit.
pub fn parse_client_json(text: &str) -> Result<Value, serde_json::Error> {
    parse_client_json_tracked(text).map(|(v, _)| v)
}

/// [`parse_client_json`], and whether the value differs from a plain
/// `serde_json` parse of the text (a number was rewritten or a lone
/// surrogate replaced).
pub fn parse_client_json_tracked(text: &str) -> Result<(Value, bool), serde_json::Error> {
    let (mut v, mut changed) = match serde_json::from_str::<Value>(text) {
        Ok(v) => (v, false),
        Err(e) => match replace_lone_surrogates(text) {
            Some(fixed) => (serde_json::from_str::<Value>(&fixed)?, true),
            None => return Err(e),
        },
    };
    changed |= normalize_numbers(&mut v);
    Ok((v, changed))
}

/// Whether a parse error is serde_json's nesting limit (128 levels).
pub fn is_recursion_limit(e: &serde_json::Error) -> bool {
    e.to_string().starts_with("recursion limit exceeded")
}

/// Rewrite every number of `v` the way legacy reads it; true when any
/// changed.
pub fn normalize_numbers(v: &mut Value) -> bool {
    match v {
        Value::Number(n) => match legacy_number(n) {
            Some(m) => {
                *n = m;
                true
            }
            None => false,
        },
        Value::Array(a) => a.iter_mut().fold(false, |c, x| normalize_numbers(x) | c),
        Value::Object(o) => o.values_mut().fold(false, |c, x| normalize_numbers(x) | c),
        _ => false,
    }
}

/// The number legacy would store for `n`, when it differs from `n`'s text.
fn legacy_number(n: &Number) -> Option<Number> {
    let text = n.to_string();
    if !text.contains(['.', 'e', 'E']) {
        // an integer token: a Long or BigInteger, exact; a Long has no -0
        return (text == "-0").then(|| Number::from(0u8));
    }
    let f: f64 = text.parse().ok()?;
    if !f.is_finite() {
        return None;
    }
    let out = if f == f.trunc() && f.abs() >= 1e7 {
        // Java's `1.2345678E7`: Postgres keeps it with scale 0
        format!("{f:e}")
    } else {
        Number::from_f64(f)?.to_string()
    };
    if out == text {
        return None;
    }
    serde_json::from_str::<Number>(&out).ok()
}

/// `v` as legacy's cheshire writes it in an error message: a double (any
/// number with a fraction or exponent) in Java's `Double.toString` form
/// (`100.0`, `1.0E20`, `4.9E-324`), integers and everything else as JSON.
pub fn legacy_json_text(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            let text = n.to_string();
            match text.parse::<f64>() {
                Ok(f) if text.contains(['.', 'e', 'E']) => java_double_text(f),
                _ => text,
            }
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(legacy_json_text).collect::<Vec<_>>().join(",")
        ),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, x)| format!("{}:{}", jackson_string(k), legacy_json_text(x)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::String(s) => jackson_string(s),
        _ => v.to_string(),
    }
}

/// A JSON string as Jackson writes it: the escapes serde_json uses, with a
/// control character's `\u00XX` in upper-case hex (`\u001F`, where
/// serde_json writes `\u001f`).
fn jackson_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Java's `Double.toString` (JDK 19+: the shortest digits that read back):
/// plain decimal with at least one fraction digit for 1e-3 <= |f| < 1e7,
/// otherwise `d.dddE<exp>`; `Infinity` / `NaN` for the non-finite.
pub fn java_double_text(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let a = f.abs();
    let sign = if f < 0.0 { "-" } else { "" };
    if (1e-3..1e7).contains(&a) {
        let s = format!("{a}");
        return if s.contains('.') {
            format!("{sign}{s}")
        } else {
            format!("{sign}{s}.0")
        };
    }
    // `{:e}` gives the shortest digits as `d[.ddd]e<exp>`. Java prints at
    // least two significant digits, and when the shortest form has one it
    // takes the two-digit decimal nearest the exact value: 5e-324 (exactly
    // 4.94...E-324) is `4.9E-324`, 1e20 stays `1.0E20`
    let mut e = format!("{a:e}");
    if !e.split_once('e').is_some_and(|(m, _)| m.contains('.')) {
        e = format!("{a:.1e}");
    }
    let (mant, exp) = e.split_once('e').expect("{:e} has an exponent");
    let mant = if mant.contains('.') {
        mant.to_string()
    } else {
        format!("{mant}.0")
    };
    format!("{sign}{mant}E{exp}")
}

/// `text` with each lone surrogate escape (`\uD800`-`\uDFFF` not forming a
/// high + low pair) inside a string replaced by `?`; `None` when it has none.
pub fn replace_lone_surrogates(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let hex = |at: usize| -> Option<u16> {
        let s = text.get(at..at + 4)?;
        u16::from_str_radix(s, 16).ok()
    };
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut in_str = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !in_str {
            in_str = c == b'"';
            out.push(c);
            i += 1;
            continue;
        }
        match c {
            b'"' => {
                in_str = false;
                out.push(c);
                i += 1;
            }
            b'\\' if b.get(i + 1) == Some(&b'u') => match hex(i + 2) {
                Some(0xD800..=0xDBFF) => {
                    let low = (b.get(i + 6) == Some(&b'\\') && b.get(i + 7) == Some(&b'u'))
                        .then(|| hex(i + 8))
                        .flatten()
                        .filter(|l| (0xDC00..=0xDFFF).contains(l));
                    if low.is_some() {
                        out.extend_from_slice(&b[i..i + 12]);
                        i += 12;
                    } else {
                        out.push(b'?');
                        changed = true;
                        i += 6;
                    }
                }
                Some(0xDC00..=0xDFFF) => {
                    out.push(b'?');
                    changed = true;
                    i += 6;
                }
                _ => {
                    out.extend_from_slice(&b[i..(i + 2).min(b.len())]);
                    i += 2;
                }
            },
            b'\\' => {
                // any other escape: copy it whole so an escaped quote or
                // backslash does not end the string here
                out.extend_from_slice(&b[i..(i + 2).min(b.len())]);
                i += 2;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    // only ASCII was replaced, so the bytes are still UTF-8
    changed.then(|| String::from_utf8(out).expect("ASCII-only edits keep UTF-8"))
}

/// `op` and `client-event-id` of a frame serde_json could not read (nested
/// past its limit), for the error reply: the first string value of each key.
pub fn envelope_of_unreadable(text: &str) -> Value {
    let mut m = serde_json::Map::new();
    for key in ["op", "client-event-id"] {
        let pat = format!("\"{key}\"");
        let Some(at) = text.find(&pat) else { continue };
        let rest = text[at + pat.len()..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        if let Ok(Value::String(s)) = serde_json::Deserializer::from_str(rest)
            .into_iter::<Value>()
            .next()
            .unwrap_or(Ok(Value::Null))
        {
            m.insert(key.to_string(), Value::String(s));
        }
    }
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(text: &str) -> String {
        parse_client_json(text).unwrap().to_string()
    }

    #[test]
    fn strings_in_messages_escape_like_jackson() {
        // value-edge battery: `where date $lte "\u0001\u001f"` (legacy's
        // message has `"\u0001\u001F"`)
        assert_eq!(legacy_json_text(&json!("\u{1}\u{1f}")), r#""\u0001\u001F""#);
        assert_eq!(
            legacy_json_text(&json!("a\"b\\c\n\t\r\u{8}\u{c}é😀")),
            r#""a\"b\\c\n\t\r\b\fé😀""#
        );
        assert_eq!(
            legacy_json_text(&json!({"k\u{1f}": ["\u{0}"]})),
            r#"{"k\u001F":["\u0000"]}"#
        );
    }

    #[test]
    fn integer_tokens_keep_every_digit() {
        assert_eq!(read("18446744073709551617"), "18446744073709551617");
        assert_eq!(
            read("123456789012345678901234567890"),
            "123456789012345678901234567890"
        );
        assert_eq!(read("9007199254740993"), "9007199254740993");
        assert_eq!(read("-0"), "0");
        assert_eq!(read("[-0,0,-5]"), "[0,0,-5]");
    }

    #[test]
    fn float_tokens_are_read_as_doubles() {
        assert_eq!(read("1E2"), "100.0");
        assert_eq!(read("1e+2"), "100.0");
        assert_eq!(read("1.5E3"), "1500.0");
        assert_eq!(read("5.0"), "5.0");
        assert_eq!(read("1e-400"), "0.0");
        assert_eq!(read("0.1000000000000000055511151231257827"), "0.1");
        assert_eq!(read("0.30000000000000004"), "0.30000000000000004");
        assert_eq!(read("-0.0"), "-0.0");
        // integral doubles from 1e7 up: E-notation, so Postgres keeps scale 0
        // (serde_json's arbitrary_precision text writes `e+7` for `e7`)
        assert_eq!(read("12345678.0"), "1.2345678e+7");
        assert_eq!(read("1e+21"), "1e+21");
        assert_eq!(read("1.7976931348623157e308"), "1.7976931348623157e+308");
        // past the double range: kept (serde_json's arbitrary_precision text
        // always spells the exponent sign)
        assert_eq!(read("1e400"), "1e+400");
        assert_eq!(read(r#"{"a":[1E2,{"b":-0}]}"#), r#"{"a":[100.0,{"b":0}]}"#);
    }

    #[test]
    fn doubles_print_like_java() {
        assert_eq!(java_double_text(100.0), "100.0");
        assert_eq!(java_double_text(1e20), "1.0E20");
        assert_eq!(java_double_text(1.5e-7), "1.5E-7");
        assert_eq!(java_double_text(5e-324), "4.9E-324");
        assert_eq!(java_double_text(1e-323), "9.9E-324");
        assert_eq!(java_double_text(2e-323), "2.0E-323");
        assert_eq!(java_double_text(0.001), "0.001");
        assert_eq!(java_double_text(12345678.0), "1.2345678E7");
        assert_eq!(java_double_text(-0.5), "-0.5");
        assert_eq!(
            legacy_json_text(&parse_client_json("[1E20,7,-0.0]").unwrap()),
            "[1.0E20,7,-0.0]"
        );
    }

    #[test]
    fn lone_surrogates_read_as_question_marks() {
        assert_eq!(read(r#""\ud800""#), r#""?""#);
        assert_eq!(read(r#""a\udc00b""#), r#""a?b""#);
        assert_eq!(read(r#"{"\ud83d":1}"#), r#"{"?":1}"#);
        assert_eq!(read(r#""\ud800\ud800""#), r#""??""#);
        // a pair is one character
        assert_eq!(read(r#""😀""#), "\"\u{1F600}\"");
        // an escaped backslash before `u` is text, not an escape
        assert_eq!(replace_lone_surrogates(r#""\\ud800""#), None);
        assert_eq!(replace_lone_surrogates(r#"{"a":"x"}"#), None);
    }

    #[test]
    fn tracks_whether_anything_changed() {
        assert!(!parse_client_json_tracked(r#"{"a":[1,2.5,"x"]}"#).unwrap().1);
        assert!(parse_client_json_tracked(r#"{"a":1E2}"#).unwrap().1);
        assert!(parse_client_json_tracked(r#"{"a":"\ud800"}"#).unwrap().1);
    }

    #[test]
    fn deep_frames_are_named_for_the_error_reply() {
        let deep = format!(
            r#"{{"client-event-id":"c1","op":"transact","tx-steps":{}1{}}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        let e = serde_json::from_str::<Value>(&deep).unwrap_err();
        assert!(is_recursion_limit(&e));
        assert_eq!(
            envelope_of_unreadable(&deep),
            serde_json::json!({"op": "transact", "client-event-id": "c1"})
        );
    }
}
