//! Plaintext Symbian backup archive: CP stream unpacking, manifest I/O,
//! restore planning and `files/` rebuilding.
//!
//! Mirrors `function/symbian_archive.py` and `function/symbian_rebuild.py`:
//!
//! - a capture directory holds `capture.json` and `backup-stream.bin`, a
//!   concatenation of 176-byte-prefixed CP containers;
//! - every CP decrypts to one "native record" (`records/NNNNNN.bin`), either a
//!   32-byte information record (kind 2) or a file/directory record (kind 1);
//! - `files/<drive>/...` reconstructs the edited tree, and `backup.json`
//!   (`SharpSymbianPdtfTool.backup.v1`) records the SHA-256 of every blob;
//! - `prepare-restore` produces `restore-stream.bin` + `restore.json`
//!   (`SharpSymbianPdtfTool.restore.v1`).
//!
//! Native records (little-endian):
//!
//! ```text
//!   0   kind (1 file, 2 information)
//!   4   object id
//!   8   part          (1-based)
//!  12   parts
//!  16   total         (file: content bytes; directory/info: 0)
//!  20   filename length in UTF-16 code units (kind 1 only)
//!  24   filename, UTF-16LE ...
//!       u32 attributes, u64 modified, u32 compression, u32 stored size
//!       stored content (zlib when compression == 1)
//!       u16 CRC-16/XMODEM of the stored bytes
//! ```
//!
//! `binascii.crc_hqx(data, 0)` is CRC-16/XMODEM: poly 0x1021, init 0, no
//! reflection, no final XOR.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::crypto::{MAX_CP, cp_info, cps_decode, cps_encode_with_envelope};
use crate::error::{Error, Result};
use crate::io_util::{metadata_exists, sha256_hex, write_json};

pub const PROTOCOL: &str = "sharp-symbian-pdtf";
pub const BACKUP_FORMAT: &str = "SharpSymbianPdtfTool.backup.v1";
pub const RESTORE_FORMAT: &str = "SharpSymbianPdtfTool.restore.v1";
pub const CAPTURE_FORMAT: &str = "SharpSymbianPdtfTool.capture.v1";

/// Largest native record payload the reference implementation accepts.
pub const MAX_CHUNK: usize = 2_096_610;

const PREFIX_LEN: usize = 176;
const INFO_RECORD_LEN: usize = 32;

pub fn digest(data: &[u8]) -> String {
    sha256_hex(data)
}

// ---------------------------------------------------------------------------
// Manifest types

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Envelope {
    pub header_hex: String,
    pub count_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlobRow {
    pub file: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordRow {
    pub file: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cp_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<Envelope>,
    pub kind: u32,
    pub object_id: u32,
    pub part: u32,
    pub parts: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Summary {
    pub files_and_directories: u64,
    pub content_bytes: u64,
    pub summary_words: Vec<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeRow {
    pub file: String,
    pub before_size: u64,
    pub before_sha256: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub protocol: String,
    pub device: String,
    pub pdtf_id: String,
    pub complete: bool,
    #[serde(default)]
    pub records: Vec<RecordRow>,
    #[serde(default)]
    pub objects: Vec<BlobRow>,
    pub summary: Summary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_stream_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuilt_from_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<Vec<ChangeRow>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Capture {
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default)]
    pub get_complete: bool,
    #[serde(default)]
    pub selection: String,
    #[serde(default)]
    pub selector_file: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlanRecord {
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
    pub plain_size: u64,
    pub plain_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    pub format: String,
    pub protocol: String,
    pub device: String,
    pub pdtf_id: String,
    pub validated: bool,
    pub stream_file: String,
    pub bytes: u64,
    pub sha256: String,
    pub records: Vec<PlanRecord>,
    pub source_backup_sha256: String,
}

// ---------------------------------------------------------------------------
// Native record parsing

/// One parsed native record. `info_words` is set for kind-2 records; `path`,
/// `attributes`, `modified_ttime`, `compression` and `crc16` are meaningful for
/// kind-1 records.
#[derive(Clone, Debug, Default)]
pub struct ParsedRecord {
    pub kind: u32,
    pub id: u32,
    pub part: u32,
    pub parts: u32,
    pub total: u32,
    pub path: Option<String>,
    pub attributes: u32,
    pub modified_ttime: u64,
    pub compression: u32,
    pub crc16: u16,
    pub content: Vec<u8>,
    pub info_words: Option<[u32; 8]>,
}

fn short_record() -> Error {
    Error::failed("short native Symbian record")
}

fn read_slice<'a>(raw: &'a [u8], offset: usize, length: usize) -> Result<&'a [u8]> {
    let end = offset.checked_add(length).ok_or_else(short_record)?;
    raw.get(offset..end).ok_or_else(short_record)
}

fn le_u16(raw: &[u8], offset: usize) -> Result<u16> {
    let bytes = read_slice(raw, offset, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(raw: &[u8], offset: usize) -> Result<u32> {
    let bytes = read_slice(raw, offset, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn le_u64(raw: &[u8], offset: usize) -> Result<u64> {
    let bytes = read_slice(raw, offset, 8)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// CRC-16/XMODEM, equivalent to `binascii.crc_hqx(data, 0)`.
pub fn crc_hqx(data: &[u8]) -> u16 {
    crc::Crc::<u16>::new(&crc::CRC_16_XMODEM).checksum(data)
}

fn decode_utf16le(bytes: &[u8]) -> Result<String> {
    if bytes.len() % 2 != 0 {
        return Err(Error::failed("invalid Symbian filename"));
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16(&units).map_err(|_| Error::failed("invalid Symbian filename"))
}

fn encode_utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Bounded zlib decompression matching `zlib.decompressobj` checks:
/// no error, output <= MAX_CHUNK, stream end reached and no unused input.
fn inflate_bounded(stored: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![0u8; MAX_CHUNK + 1];
    let mut decoder = flate2::Decompress::new(true);
    loop {
        let in_offset = decoder.total_in() as usize;
        let out_offset = decoder.total_out() as usize;
        let status = decoder
            .decompress(
                &stored[in_offset..],
                &mut out[out_offset..],
                flate2::FlushDecompress::Finish,
            )
            .map_err(|_| Error::failed("native Symbian zlib data mismatch"))?;
        let written = decoder.total_out() as usize;
        if written > MAX_CHUNK {
            return Err(Error::failed(
                "native Symbian decompressed data outside bounds",
            ));
        }
        if status == flate2::Status::StreamEnd {
            break;
        }
        let consumed = decoder.total_in() as usize;
        if consumed == in_offset && written == out_offset {
            return Err(Error::failed(
                "native Symbian decompressed data outside bounds",
            ));
        }
        if consumed == stored.len() && written == out.len() {
            return Err(Error::failed(
                "native Symbian decompressed data outside bounds",
            ));
        }
    }
    if decoder.total_in() as usize != stored.len() {
        return Err(Error::failed(
            "native Symbian decompressed data outside bounds",
        ));
    }
    out.truncate(decoder.total_out() as usize);
    Ok(out)
}

/// Parse and validate one native record.
pub fn parse_record(raw: &[u8]) -> Result<ParsedRecord> {
    if raw.len() < 20 {
        return Err(short_record());
    }
    let kind = le_u32(raw, 0)?;
    let ident = le_u32(raw, 4)?;
    let part = le_u32(raw, 8)?;
    let parts = le_u32(raw, 12)?;
    let total = le_u32(raw, 16)?;
    if part < 1 || parts < part {
        return Err(Error::failed("invalid native record part sequence"));
    }
    if kind == 2 {
        if raw.len() != INFO_RECORD_LEN || part != 1 || parts != 1 {
            return Err(Error::failed("invalid Symbian information record"));
        }
        let mut words = [0u32; 8];
        for (index, slot) in words.iter_mut().enumerate() {
            *slot = le_u32(raw, index * 4)?;
        }
        return Ok(ParsedRecord {
            kind,
            id: ident,
            part,
            parts,
            total: words[4],
            info_words: Some(words),
            ..ParsedRecord::default()
        });
    }
    if kind != 1 || raw.len() < 46 {
        return Err(Error::failed("unsupported native Symbian record kind"));
    }
    let chars = le_u32(raw, 20)? as usize;
    if !(1..=256).contains(&chars) {
        return Err(Error::failed("native record filename outside bounds"));
    }
    let meta = 24 + 2 * chars;
    if meta + 22 > raw.len() {
        return Err(Error::failed("native record filename outside bounds"));
    }
    let name = decode_utf16le(&raw[24..meta])?;
    let attributes = le_u32(raw, meta)?;
    let modified = le_u64(raw, meta + 4)?;
    let compression = le_u32(raw, meta + 12)?;
    let size = le_u32(raw, meta + 16)? as usize;
    if compression > 1 || size > MAX_CHUNK || meta + 22 + size != raw.len() {
        return Err(Error::failed(
            "native record content size/compression mismatch",
        ));
    }
    let stored = &raw[meta + 20..raw.len() - 2];
    let crc = le_u16(raw, raw.len() - 2)?;
    if crc_hqx(stored) != crc {
        return Err(Error::failed("native Symbian record CRC16 mismatch"));
    }
    let content = if compression == 1 {
        inflate_bounded(stored)?
    } else {
        stored.to_vec()
    };
    if attributes & 0x10 != 0 && (total != 0 || !content.is_empty() || parts != 1) {
        return Err(Error::failed("directory has unexpected content"));
    }
    Ok(ParsedRecord {
        kind,
        id: ident,
        part,
        parts,
        total,
        path: Some(name),
        attributes,
        modified_ttime: modified,
        compression,
        crc16: crc,
        content,
        info_words: None,
    })
}

/// Map a handset path (`C:\dir\file`) to a backup-relative POSIX path
/// (`c/dir/file`).
pub fn record_path(path: &str) -> Result<String> {
    if path.contains('\0') {
        return Err(Error::failed("unsupported handset drive path"));
    }
    let mut chars = path.chars();
    let drive = chars.next();
    let colon = chars.next();
    let slash = chars.next();
    match (drive, colon, slash) {
        (Some(letter), Some(':'), Some('\\')) if letter.is_ascii_alphabetic() => {
            let mut parts: Vec<String> = Vec::new();
            // `path[3:]` is the remainder after the ASCII drive prefix.
            let rest = &path[letter.len_utf8() + 2..];
            for part in rest.split('\\') {
                if part == "." || part == ".." || part.contains(':') || part.contains('/') {
                    return Err(Error::failed("unsafe handset path in native record"));
                }
                if !part.is_empty() {
                    parts.push(part.to_string());
                }
            }
            let mut name = String::new();
            name.push(letter.to_ascii_lowercase());
            for part in parts {
                name.push('/');
                name.push_str(&part);
            }
            Ok(name)
        }
        _ => Err(Error::failed("unsupported handset drive path")),
    }
}

// ---------------------------------------------------------------------------
// Filesystem helpers

fn absolute_path(path: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(path)?)
}

fn join_name(root: &Path, name: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in name.split('/') {
        if !part.is_empty() {
            out.push(part);
        }
    }
    out
}

/// Validate a manifest-relative POSIX path and split it into components.
fn manifest_parts(file: &str) -> Result<Vec<&str>> {
    if file.is_empty() || file.starts_with('/') || file.contains('\\') {
        return Err(Error::failed("unsafe Symbian manifest path"));
    }
    let mut parts = Vec::new();
    for part in file.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains(':') {
            return Err(Error::failed("unsafe Symbian manifest path"));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(Error::failed("unsafe Symbian manifest path"));
    }
    Ok(parts)
}

/// Read a manifest blob after validating its relative path, size and SHA-256.
pub fn checked_file(root: &Path, file: &str, size: u64, sha256: &str) -> Result<Vec<u8>> {
    let parts = manifest_parts(file)?;
    let mut source = root.to_path_buf();
    for part in parts {
        source.push(part);
    }
    let root_canonical = std::fs::canonicalize(root)?;
    let source_canonical = std::fs::canonicalize(&source)?;
    if !source_canonical.starts_with(&root_canonical) {
        return Err(Error::failed("Symbian manifest escapes backup root"));
    }
    let data = std::fs::read(&source_canonical)?;
    if data.len() as u64 != size || digest(&data) != sha256 {
        return Err(Error::failed(format!(
            "Symbian backup hash mismatch: {file}"
        )));
    }
    Ok(data)
}

pub fn save_blob(root: &Path, name: &str, data: &[u8]) -> Result<BlobRow> {
    let path = join_name(root, name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, data)?;
    Ok(BlobRow {
        file: name.to_string(),
        size: data.len() as u64,
        sha256: digest(data),
    })
}

// ---------------------------------------------------------------------------
// CP stream iteration

/// Split a capture stream into its 176-byte-prefixed CP containers.
fn split_cps(raw: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        if raw.len() - offset < PREFIX_LEN {
            return Err(Error::failed("truncated or invalid CP stream"));
        }
        let prefix = &raw[offset..offset + PREFIX_LEN];
        if !prefix.starts_with(b"CP\x01\x00") {
            return Err(Error::failed("truncated or invalid CP stream"));
        }
        let size =
            u32::from_be_bytes([prefix[172], prefix[173], prefix[174], prefix[175]]) as usize;
        if size < 8 || size % 8 != 0 || size + PREFIX_LEN > MAX_CP {
            return Err(Error::failed("invalid Symbian CP stream length"));
        }
        let end = offset + PREFIX_LEN + size;
        if end > raw.len() {
            return Err(Error::failed("truncated Symbian CP ciphertext"));
        }
        out.push(&raw[offset..end]);
        offset = end;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// files/ export

struct Current {
    meta: GroupMeta,
    content_size: u64,
    last_part: u32,
    name: String,
    hasher: Sha256,
}

#[derive(Clone, PartialEq, Eq)]
struct GroupMeta {
    id: u32,
    parts: u32,
    total: u32,
    path: String,
    attributes: u32,
    modified_ttime: u64,
}

fn meta_of(parsed: &ParsedRecord) -> GroupMeta {
    GroupMeta {
        id: parsed.id,
        parts: parsed.parts,
        total: parsed.total,
        path: parsed.path.clone().unwrap_or_default(),
        attributes: parsed.attributes,
        modified_ttime: parsed.modified_ttime,
    }
}

/// Reconstruct `root/files` from the ordered native records, validating the
/// native file stream and its start/end information records.
pub fn export_files(root: &Path, rows: &[RecordRow]) -> Result<(Summary, Vec<BlobRow>)> {
    let destination = root.join("files");
    if std::fs::symlink_metadata(&destination).is_ok() {
        return Err(Error::failed(format!(
            "plaintext files directory already exists: {}",
            destination.display()
        )));
    }
    let temporary = tempfile::Builder::new()
        .prefix(".files-")
        .tempdir_in(root)?;
    let stage = temporary.path().join("files");
    std::fs::create_dir(&stage)?;

    let mut count: u64 = 0;
    let mut total: u64 = 0;
    let mut current: Option<Current> = None;
    let mut first_info: Option<[u32; 8]> = None;
    let mut last_info: Option<[u32; 8]> = None;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut objects: Vec<BlobRow> = Vec::new();
    let mut stream: Option<File> = None;

    for (index, row) in rows.iter().enumerate() {
        let raw = checked_file(root, &row.file, row.size, &row.sha256)?;
        let parsed = parse_record(&raw)?;
        if parsed.kind == 2 {
            if current.is_some() || !(index == 0 || index == rows.len() - 1) {
                return Err(Error::failed("unexpected information record position"));
            }
            let words = parsed
                .info_words
                .ok_or_else(|| Error::failed("invalid Symbian information record"))?;
            if index == 0 {
                first_info = Some(words);
            } else {
                last_info = Some(words);
            }
            continue;
        }
        if parsed.part == 1 {
            if current.is_some() || parsed.id != (count + 1) as u32 {
                return Err(Error::failed("native file record order mismatch"));
            }
            let name = record_path(
                parsed
                    .path
                    .as_deref()
                    .ok_or_else(|| Error::failed("unsupported native Symbian record kind"))?,
            )?;
            if !seen.insert(name.clone()) {
                return Err(Error::failed(format!("duplicate native file path: {name}")));
            }
            let target = join_name(&stage, &name);
            if parsed.attributes & 0x10 != 0 {
                std::fs::create_dir_all(&target)?;
            } else {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                stream = Some(File::create_new(&target)?);
            }
            current = Some(Current {
                meta: meta_of(&parsed),
                content_size: 0,
                last_part: 0,
                name,
                hasher: Sha256::new(),
            });
        }
        let finish = {
            let entry = current
                .as_mut()
                .ok_or_else(|| Error::failed("native continuation without first part"))?;
            if entry.meta != meta_of(&parsed) || parsed.part != entry.last_part + 1 {
                return Err(Error::failed(
                    "native split file identity/sequence mismatch",
                ));
            }
            if let Some(file) = stream.as_mut() {
                file.write_all(&parsed.content)?;
                entry.hasher.update(&parsed.content);
            }
            entry.content_size += parsed.content.len() as u64;
            entry.last_part = parsed.part;
            if parsed.part == parsed.parts {
                if entry.content_size != entry.meta.total as u64 {
                    return Err(Error::failed(
                        "native file does not match its declared size",
                    ));
                }
                true
            } else {
                false
            }
        };
        if finish {
            let mut entry = current
                .take()
                .ok_or_else(|| Error::failed("native continuation without first part"))?;
            if stream.is_some() {
                stream = None;
                let hasher = std::mem::replace(&mut entry.hasher, Sha256::new());
                objects.push(BlobRow {
                    file: format!("files/{}", entry.name),
                    size: entry.content_size,
                    sha256: hex::encode(hasher.finalize()),
                });
            }
            count += 1;
            total += entry.content_size;
        }
    }

    if current.is_some() {
        return Err(Error::failed("incomplete native file stream"));
    }
    let first = first_info.ok_or_else(|| Error::failed("incomplete native file stream"))?;
    let last = last_info.ok_or_else(|| Error::failed("incomplete native file stream"))?;
    if first[1] != 0
        || last[1] != (count + 1) as u32
        || first[2..] != last[2..]
        || first[4] != rows.len() as u32
        || first[5] != count as u32
    {
        return Err(Error::failed("native start/end summary mismatch"));
    }

    std::fs::rename(&stage, &destination)?;
    Ok((
        Summary {
            files_and_directories: count,
            content_bytes: total,
            summary_words: first.to_vec(),
        },
        objects,
    ))
}

// ---------------------------------------------------------------------------
// Capture unpacking

fn extra_manifest(source: &Path) -> Option<Value> {
    let path = source.join("backup-manifest.json");
    if !path.is_file() {
        return None;
    }
    crate::io_util::read_json::<Value>(&path).ok()
}

/// Decrypt `capture.json` + `backup-stream.bin` into a plaintext backup.
pub fn unpack_capture(
    source: &Path,
    output: &Path,
    identity: Option<&str>,
    device: &str,
) -> Result<Manifest> {
    crate::model::validate_device_name(device)?;
    let capture: Capture = crate::io_util::read_json(&source.join("capture.json"))?;
    let extra = extra_manifest(source);
    if !capture.get_complete {
        return Err(Error::failed(
            "Symbian capture does not have a complete Get",
        ));
    }
    let identity: String = identity
        .map(str::to_string)
        .or_else(|| capture.identity.clone())
        .or_else(|| {
            extra
                .as_ref()
                .and_then(|value| value.get("pdtf_id"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or_else(|| Error::failed("Symbian capture has no transfer ID"))?;
    if let Some(recorded) = capture.device.as_deref() {
        if recorded != device {
            return Err(Error::failed("capture device differs from --device"));
        }
    }
    if let Some(recorded) = extra
        .as_ref()
        .and_then(|value| value.get("device"))
        .and_then(Value::as_str)
    {
        if recorded != device {
            return Err(Error::failed("capture device differs from --device"));
        }
    }
    if absolute_path(output)? == absolute_path(source)? {
        return Err(Error::failed("capture and decrypted backup must differ"));
    }
    let stream_file = capture
        .stream_file
        .clone()
        .ok_or_else(|| Error::failed("Symbian capture has no stream file"))?;
    let stream_size = capture
        .bytes
        .ok_or_else(|| Error::failed("Symbian capture has no byte count"))?;
    let stream_sha256 = capture
        .sha256
        .clone()
        .ok_or_else(|| Error::failed("Symbian capture has no stream hash"))?;
    let raw = checked_file(source, &stream_file, stream_size, &stream_sha256)?;

    std::fs::create_dir_all(output)?;
    if std::fs::symlink_metadata(output.join("files")).is_ok() {
        return Err(Error::failed(format!(
            "plaintext files directory already exists: {}",
            output.join("files").display()
        )));
    }
    crate::io_util::invalidate_metadata(&output.join("backup.json"));

    let mut rows: Vec<RecordRow> = Vec::new();
    for (index, blob) in split_cps(&raw)?.into_iter().enumerate() {
        let info = cp_info(blob)?;
        let plain = cps_decode(blob, device, &identity)?;
        let record = parse_record(&plain)?;
        let blob_row = save_blob(output, &format!("records/{index:06}.bin"), &plain)?;
        rows.push(RecordRow {
            file: blob_row.file,
            size: blob_row.size,
            sha256: blob_row.sha256,
            cp_sha256: Some(digest(blob)),
            envelope: Some(Envelope {
                header_hex: hex::encode(info.header),
                count_hex: hex::encode(info.count),
            }),
            kind: record.kind,
            object_id: record.id,
            part: record.part,
            parts: record.parts,
        });
    }
    let (summary, objects) = export_files(output, &rows)?;
    let manifest = Manifest {
        format: BACKUP_FORMAT.to_string(),
        protocol: PROTOCOL.to_string(),
        device: device.to_string(),
        pdtf_id: identity,
        complete: true,
        records: rows,
        objects,
        summary,
        source_stream_sha256: Some(stream_sha256),
        decrypted: Some(true),
        rebuilt_from_sha256: None,
        changes: None,
    };
    write_json(&output.join("backup.json"), &manifest)?;
    Ok(manifest)
}

// ---------------------------------------------------------------------------
// Backup loading

pub fn load_backup(root: &Path, device: Option<&str>) -> Result<Manifest> {
    load_backup_with(root, device, true)
}

/// Load and validate a plaintext backup manifest.
pub fn load_backup_with(root: &Path, device: Option<&str>, verify_files: bool) -> Result<Manifest> {
    let manifest: Manifest = crate::io_util::read_json(&root.join("backup.json"))?;
    if manifest.format != BACKUP_FORMAT || manifest.protocol != PROTOCOL || !manifest.complete {
        return Err(Error::failed("not a complete decrypted Symbian backup"));
    }
    if let Some(expected) = device {
        if expected != manifest.device {
            return Err(Error::failed("backup device mismatch"));
        }
    }
    for row in &manifest.records {
        let raw = checked_file(root, &row.file, row.size, &row.sha256)?;
        let record = parse_record(&raw)?;
        if (record.kind, record.id, record.part, record.parts)
            != (row.kind, row.object_id, row.part, row.parts)
        {
            return Err(Error::failed(
                "native record metadata differs from backup manifest",
            ));
        }
    }
    if verify_files {
        for row in &manifest.objects {
            checked_file(root, &row.file, row.size, &row.sha256)?;
        }
    }
    Ok(manifest)
}

// ---------------------------------------------------------------------------
// Restore planning

/// Repack every record into a fresh CP stream and write `restore.json`.
pub fn prepare_restore(root: &Path, output: &Path, identity: &str, device: &str) -> Result<Plan> {
    crate::model::validate_device_name(device)?;
    let backup = load_backup(root, Some(device))?;
    if absolute_path(root)? == absolute_path(output)? {
        return Err(Error::failed(
            "backup and restore-plan directories must differ",
        ));
    }
    std::fs::create_dir_all(output)?;
    crate::io_util::invalidate_metadata(&output.join("restore.json"));

    let partial = output.join("restore-stream.partial.bin");
    let final_path = output.join("restore-stream.bin");
    let mut rows: Vec<PlanRecord> = Vec::new();
    let mut hasher = Sha256::new();
    let mut offset: u64 = 0;
    {
        let mut stream = File::create(&partial)?;
        for row in &backup.records {
            let plain = checked_file(root, &row.file, row.size, &row.sha256)?;
            let envelope = row
                .envelope
                .as_ref()
                .ok_or_else(|| Error::failed("backup record is missing its clear CP envelope"))?;
            let header = hex::decode(&envelope.header_hex)
                .map_err(|error| Error::failed(format!("invalid CP envelope: {error}")))?;
            let count = hex::decode(&envelope.count_hex)
                .map_err(|error| Error::failed(format!("invalid CP envelope: {error}")))?;
            let blob = cps_encode_with_envelope(&plain, &backup.device, identity, &header, &count)?;
            if cps_decode(&blob, &backup.device, identity)? != plain {
                return Err(Error::failed("Symbian CP restore roundtrip mismatch"));
            }
            stream.write_all(&blob)?;
            hasher.update(&blob);
            rows.push(PlanRecord {
                offset,
                size: blob.len() as u64,
                sha256: digest(&blob),
                plain_size: plain.len() as u64,
                plain_sha256: digest(&plain),
            });
            offset += blob.len() as u64;
        }
    }
    std::fs::rename(&partial, &final_path)?;
    let stream_bytes = std::fs::metadata(&final_path)?.len();
    let plan = Plan {
        format: RESTORE_FORMAT.to_string(),
        protocol: PROTOCOL.to_string(),
        device: backup.device.clone(),
        pdtf_id: identity.to_string(),
        validated: true,
        stream_file: "restore-stream.bin".to_string(),
        bytes: stream_bytes,
        sha256: hex::encode(hasher.finalize()),
        records: rows,
        source_backup_sha256: digest(&std::fs::read(root.join("backup.json"))?),
    };
    write_json(&output.join("restore.json"), &plan)?;
    Ok(plan)
}

/// Validate a restore plan against its stream, optionally decrypting again.
pub fn validate_plan(root: &Path, device: Option<&str>, decrypt: bool) -> Result<Plan> {
    if let Some(value) = device {
        crate::model::validate_device_name(value)?;
    }
    let plan: Plan = crate::io_util::read_json(&root.join("restore.json"))?;
    if plan.format != RESTORE_FORMAT || plan.protocol != PROTOCOL || !plan.validated {
        return Err(Error::failed("not a Symbian restore plan"));
    }
    if let Some(expected) = device {
        if expected != plan.device {
            return Err(Error::failed("restore-plan device mismatch"));
        }
    }
    let blob = checked_file(root, &plan.stream_file, plan.bytes, &plan.sha256)?;
    let containers = split_cps(&blob)?;
    if containers.len() != plan.records.len() {
        return Err(Error::failed("restore stream index incomplete"));
    }
    let mut offset: u64 = 0;
    for (cp, row) in containers.iter().zip(plan.records.iter()) {
        if offset != row.offset || cp.len() as u64 != row.size || digest(cp) != row.sha256 {
            return Err(Error::failed("restore CP index/hash mismatch"));
        }
        let info = cp_info(cp)?;
        if info.plain_size as u64 != row.plain_size {
            return Err(Error::failed("restore CP plaintext size mismatch"));
        }
        if decrypt {
            let plain = cps_decode(cp, &plan.device, &plan.pdtf_id)?;
            if digest(&plain) != row.plain_sha256 {
                return Err(Error::failed("restore plaintext hash mismatch"));
            }
            parse_record(&plain)?;
        }
        offset += cp.len() as u64;
    }
    if offset != blob.len() as u64 {
        return Err(Error::failed("restore stream index incomplete"));
    }
    Ok(plan)
}

// ---------------------------------------------------------------------------
// Rebuild

struct Group {
    meta: GroupMeta,
    rows: Vec<RecordRow>,
    size: u64,
    sha256: String,
    name: String,
    hasher: Sha256,
}

fn stored_size_of(raw: &[u8], path: &str) -> Result<u32> {
    let offset = 24 + encode_utf16le(path).len() + 16;
    le_u32(raw, offset)
}

/// Re-parse the backup's ordered records into complete file/directory groups.
fn original_objects(root: &Path, backup: &Manifest) -> Result<(Vec<Group>, &'static str)> {
    let mut groups: Vec<Group> = Vec::new();
    let mut current: Option<Group> = None;
    let mut start: Option<[u32; 8]> = None;
    let mut end: Option<[u32; 8]> = None;
    let mut stored_bytes: u64 = 0;
    let mut expanded_bytes: u64 = 0;
    let mut content_bytes: u64 = 0;

    for (index, row) in backup.records.iter().enumerate() {
        let raw = checked_file(root, &row.file, row.size, &row.sha256)?;
        let parsed = parse_record(&raw)?;
        stored_bytes += raw.len() as u64;
        if parsed.kind == 2 {
            expanded_bytes += raw.len() as u64;
            if current.is_some() || !(index == 0 || index == backup.records.len() - 1) {
                return Err(Error::failed("unexpected information record position"));
            }
            let words = parsed
                .info_words
                .ok_or_else(|| Error::failed("invalid Symbian information record"))?;
            if index == 0 {
                start = Some(words);
            } else {
                end = Some(words);
            }
            continue;
        }
        let path = parsed
            .path
            .as_deref()
            .ok_or_else(|| Error::failed("unsupported native Symbian record kind"))?;
        let stored_size = stored_size_of(&raw, path)? as u64;
        expanded_bytes += raw.len() as u64 - stored_size + parsed.content.len() as u64;
        if parsed.part == 1 {
            if current.is_some() || parsed.id != (groups.len() + 1) as u32 {
                return Err(Error::failed("native file record order mismatch"));
            }
            current = Some(Group {
                meta: meta_of(&parsed),
                rows: Vec::new(),
                size: 0,
                sha256: String::new(),
                name: String::new(),
                hasher: Sha256::new(),
            });
        }
        let finish = {
            let group = current
                .as_mut()
                .ok_or_else(|| Error::failed("native continuation without first part"))?;
            if parsed.part != (group.rows.len() + 1) as u32 || group.meta != meta_of(&parsed) {
                return Err(Error::failed(
                    "native split file identity/sequence mismatch",
                ));
            }
            group.rows.push(row.clone());
            group.size += parsed.content.len() as u64;
            group.hasher.update(&parsed.content);
            if parsed.part == parsed.parts {
                if group.size != group.meta.total as u64 {
                    return Err(Error::failed(
                        "native file does not match its declared size",
                    ));
                }
                true
            } else {
                false
            }
        };
        if finish {
            let mut group = current
                .take()
                .ok_or_else(|| Error::failed("native continuation without first part"))?;
            let hasher = std::mem::replace(&mut group.hasher, Sha256::new());
            group.sha256 = hex::encode(hasher.finalize());
            group.name = record_path(&group.meta.path)?;
            content_bytes += group.size;
            groups.push(group);
        }
    }
    if current.is_some() {
        return Err(Error::failed("incomplete native file stream"));
    }
    let start = start.ok_or_else(|| Error::failed("incomplete native file stream"))?;
    let end = end.ok_or_else(|| Error::failed("incomplete native file stream"))?;
    if start[1] != 0
        || end[1] != (groups.len() + 1) as u32
        || start[2..] != end[2..]
        || start[4] != backup.records.len() as u32
        || start[5] != groups.len() as u32
        || start[7] as u64 != content_bytes
    {
        return Err(Error::failed("native start/end summary mismatch"));
    }
    let basis = if start[6] as u64 == stored_bytes {
        "stored"
    } else if start[6] as u64 == expanded_bytes {
        "expanded"
    } else {
        return Err(Error::failed(
            "unsupported native summary byte count; cannot rebuild safely",
        ));
    };

    let mut names: BTreeSet<&str> = BTreeSet::new();
    for group in &groups {
        if !names.insert(&group.name) {
            return Err(Error::failed("duplicate native file path"));
        }
    }
    let mut expected: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for group in &groups {
        if group.meta.attributes & 0x10 == 0 {
            expected.insert(
                format!("files/{}", group.name),
                (group.size, group.sha256.clone()),
            );
        }
    }
    let mut actual: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for row in &backup.objects {
        actual.insert(row.file.clone(), (row.size, row.sha256.clone()));
    }
    if actual != expected || actual.len() != backup.objects.len() {
        return Err(Error::failed(
            "exported file manifest differs from native records",
        ));
    }
    Ok((groups, basis))
}

#[derive(Clone, PartialEq, Eq)]
struct SnapshotEntry {
    size: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
}

fn add_parents(name: &str, set: &mut BTreeSet<String>) {
    let mut parts: Vec<&str> = name.split('/').collect();
    parts.pop();
    while !parts.is_empty() {
        set.insert(parts.join("/"));
        parts.pop();
    }
}

fn walk_snapshot(
    base: &Path,
    directory: &Path,
    snapshot: &mut BTreeMap<String, SnapshotEntry>,
    found_dirs: &mut BTreeSet<String>,
) -> Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path
            .strip_prefix(base)
            .map_err(|_| Error::failed("unsupported filesystem object"))?;
        let name: String = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(Error::failed(format!(
                "symlinks are not accepted in files/: {name}"
            )));
        }
        if file_type.is_dir() {
            found_dirs.insert(name);
            walk_snapshot(base, &path, snapshot, found_dirs)?;
        } else if file_type.is_file() {
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.len() > u64::from(u32::MAX) {
                return Err(Error::failed(format!(
                    "native files are limited to 4 GiB - 1 byte: {name}"
                )));
            }
            snapshot.insert(
                name,
                SnapshotEntry {
                    size: metadata.len(),
                    modified: metadata.modified().ok(),
                    created: metadata.created().ok(),
                },
            );
        } else {
            return Err(Error::failed(format!(
                "unsupported filesystem object: {name}"
            )));
        }
    }
    Ok(())
}

fn file_snapshot(root: &Path, groups: &[Group]) -> Result<BTreeMap<String, SnapshotEntry>> {
    let files = root.join("files");
    if std::fs::symlink_metadata(&files)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
        || !files.is_dir()
    {
        return Err(Error::failed("a regular files directory is required"));
    }
    let mut expected_files: BTreeSet<String> = BTreeSet::new();
    let mut expected_dirs: BTreeSet<String> = BTreeSet::new();
    for group in groups {
        if group.meta.attributes & 0x10 == 0 {
            expected_files.insert(group.name.clone());
        } else {
            expected_dirs.insert(group.name.clone());
        }
    }
    let names: Vec<String> = expected_files
        .iter()
        .chain(expected_dirs.iter())
        .cloned()
        .collect();
    for name in &names {
        add_parents(name, &mut expected_dirs);
    }
    let mut snapshot: BTreeMap<String, SnapshotEntry> = BTreeMap::new();
    let mut found_dirs: BTreeSet<String> = BTreeSet::new();
    walk_snapshot(&files, &files, &mut snapshot, &mut found_dirs)?;
    let keys: BTreeSet<String> = snapshot.keys().cloned().collect();
    if keys != expected_files || found_dirs != expected_dirs {
        return Err(Error::failed(
            "files/ paths differ from the backup; adding, deleting or renaming is not supported",
        ));
    }
    Ok(snapshot)
}

fn append_record(
    rows: &mut Vec<Option<RecordRow>>,
    stage: &Path,
    raw: &[u8],
    envelope: Option<Envelope>,
) -> Result<RecordRow> {
    let blob = save_blob(stage, &format!("records/{:06}.bin", rows.len()), raw)?;
    let record = parse_record(raw)?;
    let row = RecordRow {
        file: blob.file,
        size: blob.size,
        sha256: blob.sha256,
        cp_sha256: None,
        envelope,
        kind: record.kind,
        object_id: record.id,
        part: record.part,
        parts: record.parts,
    };
    rows.push(Some(row.clone()));
    Ok(row)
}

fn encode_record(
    meta: &GroupMeta,
    content: &[u8],
    part: u32,
    parts: u32,
    total: u64,
) -> Result<Vec<u8>> {
    if total > u64::from(u32::MAX) {
        return Err(Error::failed("rebuilt native record exceeds its limits"));
    }
    let path = encode_utf16le(&meta.path);
    let chars = path.len() / 2;
    if !(1..=256).contains(&chars) || content.len() > MAX_CHUNK {
        return Err(Error::failed("rebuilt native record exceeds its limits"));
    }
    let mut raw = Vec::with_capacity(64 + path.len() + content.len());
    for value in [1u32, meta.id, part, parts, total as u32, chars as u32] {
        raw.extend_from_slice(&value.to_le_bytes());
    }
    raw.extend_from_slice(&path);
    raw.extend_from_slice(&meta.attributes.to_le_bytes());
    raw.extend_from_slice(&meta.modified_ttime.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&(content.len() as u32).to_le_bytes());
    raw.extend_from_slice(content);
    raw.extend_from_slice(&crc_hqx(content).to_le_bytes());
    if PREFIX_LEN + (raw.len() / 8 + 1) * 8 > MAX_CP {
        return Err(Error::failed("rebuilt native record exceeds CP size limit"));
    }
    Ok(raw)
}

/// Rebuild a backup from its edited `files/` tree.
pub fn build_backup(root: &Path, output: &Path, device: &str) -> Result<Manifest> {
    crate::model::validate_device_name(device)?;
    let backup = load_backup_with(root, Some(device), false)?;
    if std::fs::symlink_metadata(output).is_ok()
        || absolute_path(output)?.starts_with(absolute_path(root)?)
    {
        return Err(Error::failed(
            "build output must be a new directory outside the source backup",
        ));
    }
    let (groups, basis) = original_objects(root, &backup)?;
    let before = file_snapshot(root, &groups)?;
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".pdtf-build-")
        .tempdir_in(parent)?;
    let stage = temporary.path().join("backup");
    std::fs::create_dir(&stage)?;

    let mut changes: Vec<ChangeRow> = Vec::new();
    let mut rows: Vec<Option<RecordRow>> = vec![None];
    let mut stored_bytes: u64 = 64;
    let mut expanded_bytes: u64 = 64;
    let mut total_content: u64 = 0;

    for group in &groups {
        let meta = &group.meta;
        if meta.attributes & 0x10 != 0 {
            let raw = checked_file(
                root,
                &group.rows[0].file,
                group.rows[0].size,
                &group.rows[0].sha256,
            )?;
            append_record(&mut rows, &stage, &raw, group.rows[0].envelope.clone())?;
            stored_bytes += raw.len() as u64;
            let size = stored_size_of(&raw, &meta.path)? as u64;
            expanded_bytes += raw.len() as u64 - size;
            continue;
        }
        let source = join_name(&root.join("files"), &group.name);
        let size = before
            .get(&group.name)
            .ok_or_else(|| Error::failed("files/ paths differ from the backup; adding, deleting or renaming is not supported"))?
            .size;
        let mut saved = tempfile::tempfile()?;
        let mut hasher = Sha256::new();
        let mut copied: u64 = 0;
        {
            let mut incoming = File::open(&source)?;
            let mut block = vec![0u8; 1024 * 1024];
            loop {
                let read = incoming.read(&mut block)?;
                if read == 0 {
                    break;
                }
                saved.write_all(&block[..read])?;
                copied += read as u64;
                if copied > size {
                    return Err(Error::failed(format!(
                        "file changed during build: {}",
                        group.name
                    )));
                }
                hasher.update(&block[..read]);
            }
        }
        if copied != size {
            return Err(Error::failed(format!(
                "file changed during build: {}",
                group.name
            )));
        }
        let sha256 = hex::encode(hasher.finalize());
        total_content += size;
        if size == group.size && sha256 == group.sha256 {
            for old_row in &group.rows {
                let raw = checked_file(root, &old_row.file, old_row.size, &old_row.sha256)?;
                let parsed = parse_record(&raw)?;
                let stored_size = stored_size_of(&raw, &meta.path)? as u64;
                append_record(&mut rows, &stage, &raw, old_row.envelope.clone())?;
                stored_bytes += raw.len() as u64;
                expanded_bytes += raw.len() as u64 - stored_size + parsed.content.len() as u64;
            }
        } else {
            let header = 46 + encode_utf16le(&meta.path).len() as u64;
            let cp_limit = ((MAX_CP - PREFIX_LEN) / 8 * 8) as u64;
            let limit = MAX_CHUNK.min((cp_limit.saturating_sub(1 + header)) as usize);
            if limit == 0 {
                return Err(Error::failed("rebuilt native record exceeds its limits"));
            }
            let parts = ((size + limit as u64 - 1) / limit as u64).max(1);
            if parts > u64::from(u32::MAX) {
                return Err(Error::failed("rebuilt native record exceeds its limits"));
            }
            saved.seek(std::io::SeekFrom::Start(0))?;
            for part in 1..=parts {
                let mut chunk = vec![0u8; limit];
                let mut filled = 0usize;
                while filled < limit {
                    let read = saved.read(&mut chunk[filled..])?;
                    if read == 0 {
                        break;
                    }
                    filled += read;
                }
                chunk.truncate(filled);
                let raw = encode_record(meta, &chunk, part as u32, parts as u32, size)?;
                append_record(&mut rows, &stage, &raw, group.rows[0].envelope.clone())?;
                stored_bytes += raw.len() as u64;
                expanded_bytes += raw.len() as u64;
            }
            changes.push(ChangeRow {
                file: format!("files/{}", group.name),
                before_size: group.size,
                before_sha256: group.sha256.clone(),
                size,
                sha256,
            });
        }
    }

    let count = rows.len() as u64 + 1;
    let basis_bytes = if basis == "stored" {
        stored_bytes
    } else {
        expanded_bytes
    };
    let info_words: [u64; 8] = [
        2,
        0,
        1,
        1,
        count,
        groups.len() as u64,
        basis_bytes,
        total_content,
    ];
    if info_words.iter().any(|value| *value > u64::from(u32::MAX)) {
        return Err(Error::failed(
            "rebuilt native summary exceeds 32-bit limits",
        ));
    }
    let mut info = Vec::with_capacity(32);
    for value in info_words {
        info.extend_from_slice(&(value as u32).to_le_bytes());
    }
    let first_envelope = backup.records.first().and_then(|row| row.envelope.clone());
    let blob = save_blob(&stage, "records/000000.bin", &info)?;
    let first = RecordRow {
        file: blob.file,
        size: blob.size,
        sha256: blob.sha256,
        cp_sha256: None,
        envelope: first_envelope,
        kind: 2,
        object_id: 0,
        part: 1,
        parts: 1,
    };
    rows[0] = Some(first);

    let mut end_words = info_words;
    end_words[1] = groups.len() as u64 + 1;
    let mut end_info = Vec::with_capacity(32);
    for value in end_words {
        end_info.extend_from_slice(&(value as u32).to_le_bytes());
    }
    let last_envelope = backup.records.last().and_then(|row| row.envelope.clone());
    append_record(&mut rows, &stage, &end_info, last_envelope)?;

    let mut records: Vec<RecordRow> = Vec::with_capacity(rows.len());
    for row in rows {
        records.push(row.ok_or_else(|| Error::failed("incomplete native file stream"))?);
    }
    let (summary, objects) = export_files(&stage, &records)?;
    if file_snapshot(root, &groups)? != before {
        return Err(Error::failed("files/ changed during build"));
    }

    let manifest = Manifest {
        format: backup.format.clone(),
        protocol: backup.protocol.clone(),
        device: device.to_string(),
        pdtf_id: backup.pdtf_id.clone(),
        complete: true,
        records,
        objects,
        summary,
        source_stream_sha256: None,
        decrypted: Some(true),
        rebuilt_from_sha256: Some(digest(&std::fs::read(root.join("backup.json"))?)),
        changes: Some(changes),
    };

    let mut map = Map::new();
    map.insert("format".into(), Value::String(manifest.format.clone()));
    map.insert("protocol".into(), Value::String(manifest.protocol.clone()));
    map.insert("device".into(), Value::String(manifest.device.clone()));
    map.insert("pdtf_id".into(), Value::String(manifest.pdtf_id.clone()));
    map.insert("complete".into(), Value::Bool(true));
    map.insert("decrypted".into(), Value::Bool(true));
    map.insert("records".into(), serde_json::to_value(&manifest.records)?);
    map.insert("objects".into(), serde_json::to_value(&manifest.objects)?);
    map.insert("summary".into(), serde_json::to_value(&manifest.summary)?);
    if let Some(value) = &manifest.rebuilt_from_sha256 {
        map.insert("rebuilt_from_sha256".into(), Value::String(value.clone()));
    }
    map.insert(
        "changes".into(),
        serde_json::to_value(manifest.changes.as_deref().unwrap_or(&[]))?,
    );
    write_json(&stage.join("backup.json"), &Value::Object(map))?;
    load_backup_with(&stage, Some(device), true)?;
    std::fs::rename(&stage, output)?;
    Ok(manifest)
}

/// `metadata_exists` re-export used by the restore command.
pub fn backup_metadata_exists(root: &Path) -> bool {
    metadata_exists(&root.join("backup.json")) && root.join("backup.json").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info_record(words: [u32; 8]) -> Vec<u8> {
        let mut raw = Vec::with_capacity(32);
        for word in words {
            raw.extend_from_slice(&word.to_le_bytes());
        }
        raw
    }

    fn file_record(name: &str, content: &[u8]) -> Vec<u8> {
        let path = encode_utf16le(name);
        let mut raw = Vec::new();
        for value in [1u32, 1, 1, 1, content.len() as u32, (path.len() / 2) as u32] {
            raw.extend_from_slice(&value.to_le_bytes());
        }
        raw.extend_from_slice(&path);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&(content.len() as u32).to_le_bytes());
        raw.extend_from_slice(content);
        raw.extend_from_slice(&crc_hqx(content).to_le_bytes());
        raw
    }

    #[test]
    fn crc_matches_binascii() {
        assert_eq!(crc_hqx(b"123456789"), 0x31C3);
        assert_eq!(crc_hqx(b""), 0);
    }

    #[test]
    fn record_path_cases() {
        assert_eq!(record_path("C:\\a\\b.txt").unwrap(), "c/a/b.txt");
        assert_eq!(record_path("Z:\\Wcdma Mp\\x").unwrap(), "z/Wcdma Mp/x");
        assert!(record_path("C:/x").is_err());
        assert!(record_path("1:\\x").is_err());
        assert!(record_path("C:\\..\\x").is_err());
        assert!(record_path("C:\\a:b").is_err());
    }

    #[test]
    fn parses_information_record() {
        let words = [2u32, 0, 1, 1, 3, 1, 128, 2];
        let parsed = parse_record(&info_record(words)).unwrap();
        assert_eq!(parsed.kind, 2);
        assert_eq!(parsed.info_words.unwrap(), words);
        assert_eq!(parsed.total, words[4]);
        assert!(parse_record(&[0u8; 31]).is_err());
        let mut bad = info_record(words);
        bad[8] = 2;
        assert!(parse_record(&bad).is_err());
    }

    #[test]
    fn parses_file_record() {
        let raw = file_record("C:\\a.txt", b"hello");
        let parsed = parse_record(&raw).unwrap();
        assert_eq!(parsed.kind, 1);
        assert_eq!(parsed.path.as_deref(), Some("C:\\a.txt"));
        assert_eq!(parsed.content, b"hello".to_vec());
        assert_eq!(parsed.total, 5);

        let mut bad = raw.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        assert!(parse_record(&bad).is_err());

        let mut truncated = raw;
        truncated.truncate(truncated.len() - 1);
        assert!(parse_record(&truncated).is_err());
    }

    #[test]
    fn decompresses_zlib_record() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        let content = b"compressed payload";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content).unwrap();
        let stored = encoder.finish().unwrap();
        let name = "C:\\z.bin";
        let path = encode_utf16le(name);
        let mut raw = Vec::new();
        for value in [1u32, 1, 1, 1, content.len() as u32, (path.len() / 2) as u32] {
            raw.extend_from_slice(&value.to_le_bytes());
        }
        raw.extend_from_slice(&path);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        raw.extend_from_slice(&stored);
        raw.extend_from_slice(&crc_hqx(&stored).to_le_bytes());
        let parsed = parse_record(&raw).unwrap();
        assert_eq!(parsed.content, content.to_vec());
        assert_eq!(parsed.compression, 1);
    }

    /// Create a capture for one file `C:\a.txt` and unpack it into
    /// `<base>/plain`, returning that backup root.
    fn make_backup(base: &Path, content: &[u8]) -> PathBuf {
        let model = "TEST";
        let identity = "KEITAIWORLD";
        let file = file_record("C:\\a.txt", content);
        // 32-byte info records at both ends; the file record is 64 bytes.
        let stored = 32 + file.len() as u32 + 32;
        let first = info_record([2, 0, 1, 1, 3, 1, stored, content.len() as u32]);
        let last = info_record([2, 2, 1, 1, 3, 1, stored, content.len() as u32]);

        let mut stream = Vec::new();
        for record in [&first, &file, &last] {
            stream.extend_from_slice(&crate::crypto::cps_encode(record, model, identity).unwrap());
        }

        let capture = base.join("capture");
        std::fs::create_dir_all(&capture).unwrap();
        std::fs::write(capture.join("backup-stream.bin"), &stream).unwrap();
        let capture_row = Capture {
            format: CAPTURE_FORMAT.to_string(),
            protocol: PROTOCOL.to_string(),
            device: Some(model.to_string()),
            identity: Some(identity.to_string()),
            get_complete: true,
            selection: "firmware-default-manifests".to_string(),
            selector_file: false,
            stream_file: Some("backup-stream.bin".to_string()),
            bytes: Some(stream.len() as u64),
            sequence: Some(3),
            sha256: Some(digest(&stream)),
            error: None,
        };
        write_json(&capture.join("capture.json"), &capture_row).unwrap();

        let output = base.join("plain");
        unpack_capture(&capture, &output, Some(identity), model).unwrap();
        output
    }

    #[test]
    fn unpack_capture_end_to_end() {
        let model = "TEST";
        let content = b"hi";
        let temporary = tempfile::tempdir().unwrap();
        let output = make_backup(temporary.path(), content);
        let manifest = load_backup(&output, Some(model)).unwrap();
        assert_eq!(manifest.summary.files_and_directories, 1);
        assert_eq!(manifest.summary.content_bytes, content.len() as u64);
        assert_eq!(manifest.records.len(), 3);
        assert_eq!(
            std::fs::read(output.join("files/c/a.txt")).unwrap(),
            content.to_vec()
        );
        assert!(output.join("records/000001.bin").is_file());
        load_backup(&output, Some(model)).unwrap();
        assert!(load_backup(&output, Some("OTHER")).is_err());
    }

    #[test]
    fn prepare_restore_round_trips_plan() {
        let model = "TEST";
        let identity = "KEITAIWORLD";
        let temporary = tempfile::tempdir().unwrap();
        let root = make_backup(temporary.path(), b"hi");
        let plan_dir = temporary.path().join("plan");
        let plan = prepare_restore(&root, &plan_dir, identity, model).unwrap();
        assert_eq!(plan.format, RESTORE_FORMAT);
        assert_eq!(plan.records.len(), 3);
        assert_eq!(
            std::fs::metadata(plan_dir.join("restore-stream.bin"))
                .unwrap()
                .len(),
            plan.bytes
        );
        let validated = validate_plan(&plan_dir, Some(model), true).unwrap();
        assert_eq!(validated.records.len(), 3);
        assert_eq!(validated.pdtf_id, identity);
        assert!(validate_plan(&plan_dir, Some("OTHER"), true).is_err());
    }

    #[test]
    fn build_backup_copies_unchanged_files() {
        let model = "TEST";
        let temporary = tempfile::tempdir().unwrap();
        let root = make_backup(temporary.path(), b"hi");
        let destination = temporary.path().join("rebuilt");
        let manifest = build_backup(&root, &destination, model).unwrap();
        assert_eq!(manifest.changes.as_ref().unwrap().len(), 0);
        assert_eq!(manifest.summary.content_bytes, 2);
        assert_eq!(
            std::fs::read(destination.join("files/c/a.txt")).unwrap(),
            b"hi".to_vec()
        );
        load_backup(&destination, Some(model)).unwrap();
    }

    #[test]
    fn build_backup_rebuilds_edited_file() {
        let model = "TEST";
        let temporary = tempfile::tempdir().unwrap();
        let root = make_backup(temporary.path(), b"hi");
        std::fs::write(root.join("files/c/a.txt"), b"bye").unwrap();
        let destination = temporary.path().join("rebuilt");
        let manifest = build_backup(&root, &destination, model).unwrap();
        let changes = manifest.changes.as_ref().unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].file, "files/c/a.txt");
        assert_eq!(changes[0].size, 3);
        assert_eq!(manifest.summary.content_bytes, 3);
        assert_eq!(
            std::fs::read(destination.join("files/c/a.txt")).unwrap(),
            b"bye".to_vec()
        );
        load_backup(&destination, Some(model)).unwrap();
    }
}
