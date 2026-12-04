//! Fujitsu command implementations (maker, finish, nv, raw, version, dbgflg,
//! fs, systemdump).
//!
//! Every submodule follows the workspace convention: a `#[derive(clap::Args,
//! Debug)] pub struct Args` plus `pub fn run(args: Args) -> crate::Result<()>`.
//! The heavy lifting lives in [`crate::protocol::makercmd`]; the command layer
//! only validates CLI values, drives the session and reproduces the reference
//! tool's console/on-disk output.

pub mod dbgflg;
pub mod finish;
pub mod fs;
pub mod maker;
pub mod nv;
pub mod raw;
pub mod systemdump;
pub mod version;

use std::path::Path;

use serde_json::Value;

/// Convert a CLI timeout in seconds to the integer milliseconds used by the
/// USB/MakerCmd layer. Matches Python's `max(1, int(timeout * 1000))`.
pub(crate) fn timeout_ms(seconds: f64) -> u64 {
    ((seconds * 1000.0) as u64).max(1)
}

/// Nanosecond wall-clock value used for default capture directory names,
/// matching Python's `time.time_ns()`.
pub(crate) fn time_ns() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

/// Print an informational line to stderr with the tool's `[OK]` prefix
/// (Python `console(..., file=sys.stderr)`).
pub(crate) fn info_stderr(message: impl AsRef<str>) {
    eprintln!("[OK] {}", message.as_ref());
}

/// Print one `[OK]` console line on stdout. `output::ok` does not append a
/// newline, so command output wraps it here (matching Python's `console`).
pub(crate) fn console(message: impl AsRef<str>) {
    crate::cli::output::ok(message.as_ref());
}

/// Write a report in the reference tool's `common/textlog.py:write_report`
/// format (a flattened `key = python-repr` text file). Used for `result.log`
/// checkpoints and `write_report`-based diagnostics.
pub(crate) fn write_report(path: &Path, value: &Value) -> crate::Result<()> {
    let text = report_text(value, "");
    crate::io_util::atomic_write(path, text.as_bytes())
}

fn report_text(value: &Value, prefix: &str) -> String {
    match value {
        Value::Object(map) if !map.is_empty() => {
            let mut out = String::new();
            for (key, item) in map {
                let child = if is_identifier(key) {
                    if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    }
                } else if prefix.is_empty() {
                    format!("[{}]", python_repr(&Value::String(key.clone())))
                } else {
                    format!("{prefix}[{}]", python_repr(&Value::String(key.clone())))
                };
                out.push_str(&report_text(item, &child));
            }
            out
        }
        Value::Array(items) if !items.is_empty() => {
            let mut out = String::new();
            for (index, item) in items.iter().enumerate() {
                out.push_str(&report_text(item, &format!("{prefix}[{index}]")));
            }
            out
        }
        _ => {
            let name = if prefix.is_empty() { "value" } else { prefix };
            format!("{name} = {}\n", python_repr(value))
        }
    }
}

fn is_identifier(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first == '_' || first.is_alphabetic()) {
        return false;
    }
    chars.all(|character| character == '_' || character.is_alphanumeric())
}

fn python_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(flag) => {
            if *flag {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                integer.to_string()
            } else if let Some(integer) = number.as_u64() {
                integer.to_string()
            } else {
                format!("{:?}", number.as_f64().unwrap_or_default())
            }
        }
        Value::String(text) => python_string_repr(text),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(python_repr).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(key, item)| format!("{}: {}", python_string_repr(key), python_repr(item)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn python_string_repr(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 || character as u32 == 0x7F => {
                out.push_str(&format!("\\x{:02x}", character as u32));
            }
            character => out.push(character),
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn timeout_is_truncated_and_floored() {
        assert_eq!(timeout_ms(5.0), 5000);
        assert_eq!(timeout_ms(0.0001), 1);
        assert_eq!(timeout_ms(1.2345), 1234);
    }

    #[test]
    fn report_matches_python_repr_layout() {
        let value = json!({
            "vendor": "fujitsu",
            "complete": false,
            "vid": 1221,
            "flags": {"usb": true},
        });
        let text = report_text(&value, "");
        assert!(text.contains("vendor = 'fujitsu'\n"));
        assert!(text.contains("complete = False\n"));
        assert!(text.contains("vid = 1221\n"));
        assert!(text.contains("flags.usb = True\n"));
    }

    #[test]
    fn python_repr_quotes_and_escapes() {
        assert_eq!(python_repr(&json!("a'b\n")), "'a\\'b\\n'");
        assert_eq!(python_repr(&Value::Null), "None");
        assert_eq!(python_repr(&json!([1, 2])), "[1, 2]");
    }
}
