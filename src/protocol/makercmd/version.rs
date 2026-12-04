//! `C2 01 00` version reply decoding.
//!
//! The handset replies with a three byte header (`C2 01 selector`) followed by
//! zero or more fixed 32-byte blocks. Each block may hold plain ASCII,
//! UTF-16LE text, a mix of ASCII and filler, or opaque binary; the Python
//! reference tries those representations in order and this port keeps the same
//! heuristics and display formatting.

use crate::error::{Error, Result};

/// Decoded `C2 01 00` version reply.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub raw: Vec<u8>,
    pub blocks: Vec<String>,
}

impl VersionInfo {
    pub fn summary(&self) -> String {
        self.blocks.join(" | ")
    }
}

/// Request payload for `CGetVersion`.
pub const VERSION_REQUEST: [u8; 3] = [0xC2, 0x01, 0x00];

/// Size of one version block on the wire.
pub const VERSION_BLOCK: usize = 32;

/// Decode a version reply: 3-byte header followed by 32-byte blocks.
pub fn decode_reply(payload: &[u8]) -> Result<VersionInfo> {
    if !payload.starts_with(&VERSION_REQUEST) {
        return Err(Error::failed(format!(
            "CGetVersion rejected, truncated or mismatched: {}",
            hex::encode(payload)
        )));
    }

    let mut blocks = Vec::new();
    let mut start = VERSION_REQUEST.len();
    while start < payload.len() {
        let end = (start + VERSION_BLOCK).min(payload.len());
        blocks.push(format_block(&payload[start..end]));
        start += VERSION_BLOCK;
    }

    Ok(VersionInfo {
        raw: payload.to_vec(),
        blocks,
    })
}

fn is_printable_ascii(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7E)
}

/// `bytes.strip(chars)` for an arbitrary byte set.
fn strip_bytes<'a>(data: &'a [u8], set: &[u8]) -> &'a [u8] {
    let mut start = 0;
    let mut end = data.len();
    while start < end && set.contains(&data[start]) {
        start += 1;
    }
    while end > start && set.contains(&data[end - 1]) {
        end -= 1;
    }
    &data[start..end]
}

fn decode_utf16le_ascii(raw: &[u8]) -> Option<String> {
    if raw.len() < 2 || raw.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();

    let padding = [0x0000u16, 0xFFFF, 0x0020];
    let mut start = 0;
    let mut end = units.len();
    while start < end && padding.contains(&units[start]) {
        start += 1;
    }
    while end > start && padding.contains(&units[end - 1]) {
        end -= 1;
    }
    let trimmed = &units[start..end];
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed
        .iter()
        .all(|unit| (0x20..=0x7E).contains(unit) || matches!(*unit, 0x0000 | 0xFFFF))
    {
        return None;
    }

    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    for &unit in trimmed {
        if matches!(unit, 0x0000 | 0xFFFF) {
            let segment = current.trim();
            if !segment.is_empty() {
                parts.push(segment.to_string());
            }
            current.clear();
        } else {
            current.push(char::from_u32(unit as u32).unwrap_or('\u{FFFD}'));
        }
    }
    let segment = current.trim();
    if !segment.is_empty() {
        parts.push(segment.to_string());
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn has_ascii_run(data: &[u8]) -> bool {
    let mut run_len = 0;
    let mut has_non_space = false;
    for &byte in data {
        if is_printable_ascii(byte) {
            run_len += 1;
            if byte != 0x20 {
                has_non_space = true;
            }
            if run_len >= 2 && has_non_space {
                return true;
            }
        } else {
            run_len = 0;
            has_non_space = false;
        }
    }
    false
}

fn join_ascii_segments(raw: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for &byte in raw {
        if matches!(byte, 0x00 | 0xFF) {
            if !current.is_empty() {
                let segment = String::from_utf8_lossy(&current);
                let segment = segment.trim();
                if !segment.is_empty() {
                    parts.push(segment.to_string());
                }
                current.clear();
            }
        } else {
            current.push(byte);
        }
    }
    if !current.is_empty() {
        let segment = String::from_utf8_lossy(&current);
        let segment = segment.trim();
        if !segment.is_empty() {
            parts.push(segment.to_string());
        }
    }
    parts.join(" ")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Empty,
    Ascii,
    Utf16Le,
    Mixed,
    Binary,
}

fn decode_block(raw: &[u8]) -> (String, Encoding) {
    let trimmed = strip_bytes(raw, b"\x00\xff ");
    if trimmed.is_empty() {
        return (String::new(), Encoding::Empty);
    }
    if trimmed.iter().all(|byte| is_printable_ascii(*byte)) {
        return (
            String::from_utf8_lossy(trimmed).into_owned(),
            Encoding::Ascii,
        );
    }
    if let Some(text) = decode_utf16le_ascii(raw) {
        return (text, Encoding::Utf16Le);
    }
    if raw
        .iter()
        .all(|byte| is_printable_ascii(*byte) || matches!(*byte, 0x00 | 0xFF))
    {
        return (join_ascii_segments(raw), Encoding::Ascii);
    }

    let non_ff: Vec<u8> = raw.iter().copied().filter(|byte| *byte != 0xFF).collect();
    let non_ff = strip_bytes(&non_ff, b"\x00 ");
    if has_ascii_run(non_ff) {
        let rendered: String = non_ff
            .iter()
            .map(|byte| {
                if is_printable_ascii(*byte) {
                    (*byte as char).to_string()
                } else {
                    format!("\\x{byte:02x}")
                }
            })
            .collect();
        return (rendered, Encoding::Mixed);
    }
    (String::new(), Encoding::Binary)
}

/// Python `format_version_block`: prefer displayable text, otherwise hex.
fn format_block(raw: &[u8]) -> String {
    let (text, encoding) = decode_block(raw);
    let text = text.trim();
    if !text.is_empty() && text.chars().all(|character| !character.is_control()) {
        return text.to_string();
    }
    if encoding == Encoding::Empty {
        return String::new();
    }
    let trimmed = strip_bytes(raw, b"\xff");
    if trimmed.is_empty() || strip_bytes(trimmed, b"\x00 ").is_empty() {
        return String::new();
    }
    hex::encode(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn padded(text: &[u8]) -> Vec<u8> {
        let mut block = text.to_vec();
        block.resize(VERSION_BLOCK, 0);
        block
    }

    #[test]
    fn decodes_ascii_blocks_from_traffic_log() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&VERSION_REQUEST);
        payload.extend_from_slice(&padded(b"HOLLYWOOD V35R51A 110406"));
        payload.extend_from_slice(&padded(b"H_D1_009"));

        let version = decode_reply(&payload).unwrap();
        assert_eq!(version.raw, payload);
        assert_eq!(
            version.blocks,
            vec![
                "HOLLYWOOD V35R51A 110406".to_string(),
                "H_D1_009".to_string()
            ]
        );
        assert_eq!(version.summary(), "HOLLYWOOD V35R51A 110406 | H_D1_009");
    }

    #[test]
    fn decodes_utf16le_block() {
        let mut payload = VERSION_REQUEST.to_vec();
        let mut block = Vec::new();
        for unit in "AB".encode_utf16() {
            block.extend_from_slice(&unit.to_le_bytes());
        }
        block.resize(VERSION_BLOCK, 0);
        payload.extend_from_slice(&block);

        let version = decode_reply(&payload).unwrap();
        assert_eq!(version.blocks, vec!["AB".to_string()]);
    }

    #[test]
    fn separators_between_utf16_segments_become_spaces() {
        // Unit sequence: "AB", NUL, "CD" plus padding.
        let mut payload = VERSION_REQUEST.to_vec();
        let mut block = Vec::new();
        for unit in [0x41u16, 0x42, 0x0000, 0x43, 0x44] {
            block.extend_from_slice(&unit.to_le_bytes());
        }
        block.resize(VERSION_BLOCK, 0);
        payload.extend_from_slice(&block);

        let version = decode_reply(&payload).unwrap();
        assert_eq!(version.blocks, vec!["AB CD".to_string()]);
    }

    #[test]
    fn empty_block_renders_empty() {
        let mut payload = VERSION_REQUEST.to_vec();
        payload.extend_from_slice(&[0u8; VERSION_BLOCK]);
        assert_eq!(decode_reply(&payload).unwrap().blocks, vec![String::new()]);
    }

    #[test]
    fn short_trailing_block_is_decoded() {
        let mut payload = VERSION_REQUEST.to_vec();
        payload.extend_from_slice(b"XYZ");
        assert_eq!(
            decode_reply(&payload).unwrap().blocks,
            vec!["XYZ".to_string()]
        );
    }

    #[test]
    fn rejects_bad_header() {
        assert!(decode_reply(b"C2 01 01").is_err());
        assert!(decode_reply(b"C2 01").is_err());
        assert!(decode_reply(b"").is_err());
    }
}
