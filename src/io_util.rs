//! Shared filesystem/JSON helpers: atomic writes, manifest I/O, SHA-256 and the
//! percent-quoted TSV index used by the resumable Fujitsu system dump.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Characters Python's `urllib.parse.quote` never escapes by default (`~` plus
/// the always-unreserved set) and the caller-provided safe sets.
const VALUE_SAFE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b':')
    .remove(b'/')
    .remove(b' ');

const KEY_SAFE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b' ');

fn temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Write atomically via `<name>.tmp` + fsync + rename.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = temp_path(path);
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    if path.exists() {
        // `rename` does not replace an existing file on Windows.
        std::fs::remove_file(path)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read JSON, tolerating a UTF-8 BOM (`utf-8-sig`).
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let mut data = std::fs::read(path)?;
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        data.drain(..3);
    }
    Ok(serde_json::from_slice(&data)?)
}

/// UTF-8 JSON with two-space indentation, no ASCII escaping and a trailing newline.
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut data = serde_json::to_vec_pretty(value)?;
    data.push(b'\n');
    atomic_write(path, &data)
}

pub fn metadata_exists(path: &Path) -> bool {
    path.exists()
}

pub fn invalidate_metadata(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// `urllib.parse.quote(value, safe='-_.:/ ')`.
pub fn percent_quote(value: &str) -> String {
    utf8_percent_encode(value, VALUE_SAFE).to_string()
}

/// `urllib.parse.quote(key, safe='-_ ')`.
pub fn percent_quote_key(value: &str) -> String {
    utf8_percent_encode(value, KEY_SAFE).to_string()
}

pub fn percent_unquote(value: &str) -> Result<String> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|text| text.into_owned())
        .map_err(|error| Error::failed(format!("invalid percent-encoded value: {error}")))
}

/// Serialize one typed, percent-quoted TSV record (`common/io.py:write_record`).
pub fn write_record<W: Write>(writer: &mut W, value: &Map<String, Value>) -> Result<()> {
    let mut fields = Vec::with_capacity(value.len());
    for (key, item) in value {
        let (kind, content) = match item {
            Value::Null => ("none", String::new()),
            Value::Bool(value) => ("bool", if *value { "1" } else { "0" }.to_string()),
            Value::Number(number) => {
                if let Some(integer) = number.as_i64() {
                    ("int", integer.to_string())
                } else if let Some(integer) = number.as_u64() {
                    ("int", integer.to_string())
                } else {
                    ("float", number.as_f64().unwrap_or_default().to_string())
                }
            }
            Value::String(text) => ("str", percent_quote(text)),
            _ => {
                return Err(Error::failed(
                    "index values must be scalar (string, number, bool or null)",
                ));
            }
        };
        fields.push(format!("{}:{kind}={content}", percent_quote_key(key)));
    }
    let line = format!("{}\n", fields.join("\t"));
    if line.len() > 1024 * 1024 {
        return Err(Error::failed("oversized index record"));
    }
    writer.write_all(line.as_bytes())?;
    Ok(())
}

/// Parse one typed, percent-quoted TSV record.
pub fn read_record<R: BufRead>(reader: &mut R) -> Result<Map<String, Value>> {
    let mut raw = String::new();
    let read = reader.read_line(&mut raw)?;
    if read == 0 || read > 1024 * 1024 || !raw.ends_with('\n') {
        return Err(Error::failed("truncated or oversized index record"));
    }
    let mut result = Map::new();
    for field in raw.trim_end_matches('\n').split('\t') {
        let (name, content) = field
            .split_once('=')
            .ok_or_else(|| Error::failed("invalid index field"))?;
        let (key, kind) = name
            .rsplit_once(':')
            .ok_or_else(|| Error::failed("invalid index field name"))?;
        let key = percent_unquote(key)?;
        if result.contains_key(&key) {
            return Err(Error::failed("duplicate index key"));
        }
        let value =
            match kind {
                "none" if content.is_empty() => Value::Null,
                "bool" if content == "0" || content == "1" => Value::Bool(content == "1"),
                "int" => {
                    Value::from(content.parse::<i64>().map_err(|error| {
                        Error::failed(format!("invalid int index value: {error}"))
                    })?)
                }
                "float" => Value::from(content.parse::<f64>().map_err(|error| {
                    Error::failed(format!("invalid float index value: {error}"))
                })?),
                "str" => Value::String(percent_unquote(content)?),
                _ => return Err(Error::failed("invalid index type")),
            };
        result.insert(key, value);
    }
    Ok(result)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(data);
    hex::encode(digest.finalize())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

/// Windows-safe file-name mapping (`fujitsu_systemdump.py:local_component`).
pub fn sanitize_windows_name(name: &str) -> String {
    let mut result = String::with_capacity(name.len());
    for character in name.chars() {
        let code = character as u32;
        if matches!(character, '%' | '<' | '>' | ':' | '"' | '|' | '?' | '*') || code < 32 {
            result.push_str(&format!("%{code:02X}"));
        } else {
            result.push(character);
        }
    }
    while result.ends_with(['.', ' ']) {
        let last = result.pop().unwrap_or_default();
        result.push_str(&format!("%{:02X}", last as u32));
    }

    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.starts_with("COM")
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
        || (stem.starts_with("LPT")
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    if reserved && !result.is_empty() {
        let first = result.chars().next().unwrap_or_default();
        result = format!("%{:02X}{}", first as u32, &result[first.len_utf8()..]);
    }

    if result.len() > 220 {
        let mut boundary = 180.min(result.len());
        while boundary > 0 && !result.is_char_boundary(boundary) {
            boundary -= 1;
        }
        let digest = sha256_hex(name.as_bytes());
        result = format!("{}~{}", &result[..boundary], &digest[..24]);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_round_trip() {
        let value = "Z:\\Wcdma Mp\\日本語.txt";
        let quoted = percent_quote(value);
        assert_eq!(percent_unquote(&quoted).unwrap(), value);
    }

    #[test]
    fn record_round_trip() {
        let mut value = Map::new();
        value.insert("remote".into(), Value::String("Z:\\a b.txt".into()));
        value.insert("bytes".into(), Value::from(42));
        value.insert("ok".into(), Value::Bool(true));
        let mut buffer = Vec::new();
        write_record(&mut buffer, &value).unwrap();
        let mut reader = std::io::Cursor::new(buffer);
        let parsed = read_record(&mut reader).unwrap();
        assert_eq!(parsed, value);
    }

    #[test]
    fn sanitizes_reserved_and_trailing_dot() {
        assert_eq!(sanitize_windows_name("CON"), "%43ON");
        assert_eq!(sanitize_windows_name("name."), "name%2E");
        assert_eq!(sanitize_windows_name("a:b"), "a%3Ab");
    }
}
