//! Fujitsu `C6 13` / `C6 14` filesystem commands.
//!
//! Remote paths are absolute Windows paths (`D:\...` or `Z:\...`). Slashes are
//! normalised to backslashes and paths are encoded as cp932, which is identical
//! to ASCII for plain paths and carries Japanese names for the system dump.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use encoding_rs::SHIFT_JIS;
use serde_json::Value;

use crate::error::{Error, Result};
use crate::io_util;

pub const UPLOAD_CHUNK: usize = 1500;

pub const STATUS_MORE: u8 = 0x90;
pub const STATUS_LAST: u8 = 0x91;
pub const STATUS_INFO: u8 = 0x92;
pub const STATUS_FILE_ERROR: u8 = 0xA1;
pub const STATUS_OK: u8 = 0x00;
pub const STATUS_UPLOAD_MORE: u8 = 0x20;
pub const STATUS_NO_SPACE: u8 = 0x11;
pub const STATUS_FS_ERROR: u8 = 0x12;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub attributes: u8,
    pub size: u32,
    pub year: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileStat {
    pub attributes: u8,
    pub size: u32,
    pub year: u16,
    /// Second timestamp word (`response[9:11]` when the device supplies it).
    pub timestamp: u16,
}

/// Sum of `data` bytes modulo 256, used by download and upload blocks.
pub fn checksum_byte(data: &[u8]) -> u8 {
    data.iter()
        .fold(0u8, |accumulator, byte| accumulator.wrapping_add(*byte))
}

/// Normalise a remote path: `/` becomes `\` and the drive prefix is required.
pub fn normalize_remote_path(path: &str) -> Result<String> {
    let normalized = path.replace('/', "\\");
    let bytes = normalized.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(Error::failed(format!(
            "remote path must be absolute (for example D:\\Data\\file.bin): {path:?}"
        )));
    }
    Ok(normalized)
}

/// Encode an already-normalised remote path as cp932.
pub fn encode_cp932(path: &str) -> Result<Vec<u8>> {
    let (encoded, _, had_errors) = SHIFT_JIS.encode(path);
    if had_errors {
        return Err(Error::failed(format!(
            "MakerCmd path cannot be encoded as cp932: {path:?}"
        )));
    }
    Ok(encoded.into_owned())
}

/// Validate and encode a remote path as cp932 bytes.
pub fn encode_remote_path(path: &str) -> Result<Vec<u8>> {
    encode_cp932(&normalize_remote_path(path)?)
}

pub trait FileAccess {
    fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>>;

    fn list_partitions(&mut self) -> Result<Vec<String>> {
        let response = self.request(&[0xC6, 0x13, 0x30])?;
        if response.len() < 2 || !response.starts_with(&[0xC6, 0x13]) {
            return Err(Error::failed(format!(
                "unexpected partition response: {}",
                hex_spaced(&response)
            )));
        }
        let mut partitions = Vec::new();
        for &value in &response[2..] {
            let character = value as char;
            if character.is_alphabetic() {
                let upper: String = character.to_uppercase().collect();
                partitions.push(format!("{upper}:"));
            }
        }
        Ok(partitions)
    }

    fn check_d_available(&mut self) -> Result<u64> {
        let response = self.request(&[0xC6, 0x13, 0x10])?;
        expect_group(&response, &[0xC6, 0x13])?;
        if response[2] != STATUS_INFO || response.len() < 8 {
            return Err(remote_failure(&response, "space query"));
        }
        Ok(u32::from_be_bytes([response[4], response[5], response[6], response[7]]) as u64)
    }

    fn list_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        let mut normalized = normalize_remote_path(path)?;
        if !normalized.ends_with('\\') {
            normalized.push('\\');
        }
        let mut payload = vec![0xC6, 0x13, 0x31];
        payload.extend_from_slice(&encode_cp932(&normalized)?);

        let mut response = self.request(&payload)?;
        let mut output = Vec::new();
        loop {
            expect_group(&response, &[0xC6, 0x13])?;
            let status = response[2];
            if matches!(status, STATUS_FILE_ERROR | STATUS_FS_ERROR) {
                return Err(remote_failure(
                    &response,
                    &format!("list directory {normalized}"),
                ));
            }
            if !matches!(status, STATUS_MORE | STATUS_LAST) {
                return Err(Error::failed(format!(
                    "unexpected directory status 0x{status:02x}"
                )));
            }
            output.extend_from_slice(&response[3..]);
            if status == STATUS_LAST {
                let (text, _, _) = SHIFT_JIS.decode(&output);
                return Ok(text
                    .split(',')
                    .filter(|entry| !entry.is_empty())
                    .map(|name| DirEntry {
                        name: name.to_string(),
                        ..DirEntry::default()
                    })
                    .collect());
            }
            response = self.request(&[0xC6, 0x13, 0x20])?;
        }
    }

    fn stat(&mut self, path: &str) -> Result<FileStat> {
        let normalized = normalize_remote_path(path)?;
        let mut payload = vec![0xC6, 0x13, 0x32];
        payload.extend_from_slice(&encode_cp932(&normalized)?);

        let response = self.request(&payload)?;
        expect_group(&response, &[0xC6, 0x13])?;
        let attributes = response[2];
        if matches!(attributes, STATUS_FILE_ERROR | STATUS_FS_ERROR) {
            return Err(remote_failure(&response, &format!("stat {normalized}")));
        }
        if response.len() < 10 {
            return Err(Error::failed(format!(
                "short file information response: {}",
                hex_spaced(&response)
            )));
        }
        Ok(FileStat {
            attributes,
            size: u32::from_be_bytes([response[3], response[4], response[5], response[6]]),
            year: u16::from_be_bytes([response[7], response[8]]),
            timestamp: if response.len() >= 11 {
                u16::from_be_bytes([response[9], response[10]])
            } else {
                0
            },
        })
    }

    fn pull(&mut self, remote: &str, local: &Path, resume: bool, overwrite: bool) -> Result<u64> {
        let remote = normalize_remote_path(remote)?;
        let remote_bytes = encode_cp932(&remote)?;
        let local_path = expand_user(local);
        let part_path = append_suffix(&local_path, ".part");
        let meta_path = append_suffix(&local_path, ".part.json");

        if local_path.exists() && !overwrite {
            return Err(Error::failed(format!(
                "local file already exists: {}; pass --overwrite to replace it",
                local_path.display()
            )));
        }
        if let Some(parent) = local_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        if !resume {
            remove_if_exists(&part_path)?;
            remove_if_exists(&meta_path)?;
        } else if io_util::metadata_exists(&meta_path) {
            let meta = io_util::read_json::<Value>(&meta_path).unwrap_or(Value::Null);
            let recorded = meta.get("remote").and_then(Value::as_str);
            if recorded != Some(remote.as_str()) {
                let recorded = match recorded {
                    Some(value) => format!("\"{value}\""),
                    None => "None".to_string(),
                };
                return Err(Error::failed(format!(
                    "partial file belongs to {recorded}, not \"{remote}\": {}",
                    part_path.display()
                )));
            }
        }

        io_util::write_json(&meta_path, &serde_json::json!({ "remote": &remote }))?;

        let old_size = if resume && part_path.exists() {
            std::fs::metadata(&part_path)
                .map(|meta| meta.len())
                .unwrap_or(0)
        } else {
            0
        };
        let mut handle = if part_path.exists() {
            OpenOptions::new().read(true).write(true).open(&part_path)?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&part_path)?
        };

        let mut payload = vec![0xC6, 0x13, 0x00];
        payload.extend_from_slice(&remote_bytes);
        let mut response = self.request(&payload)?;
        let mut verified: u64 = 0;
        loop {
            let (status, data) = validate_download_chunk(&response, &format!("pull {remote}"))?;
            verified = merge_resumed_chunk(&mut handle, &data, verified, old_size)?;
            if status == STATUS_LAST {
                handle.set_len(verified)?;
                handle.flush()?;
                handle.sync_all()?;
                break;
            }
            response = self.request(&[0xC6, 0x13, 0x20])?;
        }
        drop(handle);

        if local_path.exists() {
            std::fs::remove_file(&local_path)?;
        }
        std::fs::rename(&part_path, &local_path)?;
        remove_if_exists(&meta_path)?;
        Ok(verified)
    }

    fn push(&mut self, local: &Path, remote: &str) -> Result<()> {
        let local_path = expand_user(local);
        if !local_path.is_file() {
            return Err(Error::failed(format!(
                "local file does not exist: {}",
                local_path.display()
            )));
        }
        let size = std::fs::metadata(&local_path)?.len();
        if size > u64::from(u32::MAX) {
            return Err(Error::failed(
                "MakerCmd upload size is limited to 4 GiB - 1 byte",
            ));
        }
        let remote = normalize_remote_path(remote)?;
        let remote_bytes = encode_cp932(&remote)?;

        // Mirror the Python existence probe: only a Symbian -1 ("not found")
        // reply allows the upload; any other error is reported.
        let mut probe = vec![0xC6, 0x13, 0x32];
        probe.extend_from_slice(&remote_bytes);
        let response = self.request(&probe)?;
        expect_group(&response, &[0xC6, 0x13])?;
        let status = response[2];
        if matches!(status, STATUS_FILE_ERROR | STATUS_FS_ERROR) {
            let os_error = if response.len() >= 7 {
                Some(i32::from_be_bytes([
                    response[3],
                    response[4],
                    response[5],
                    response[6],
                ]))
            } else {
                None
            };
            if os_error != Some(-1) {
                return Err(remote_failure(&response, &format!("stat {remote}")));
            }
        } else {
            if response.len() < 10 {
                return Err(Error::failed(format!(
                    "short file information response: {}",
                    hex_spaced(&response)
                )));
            }
            let existing = u32::from_be_bytes([response[3], response[4], response[5], response[6]]);
            return Err(Error::failed(format!(
                "push refused: remote file already exists ({existing} bytes): {remote}"
            )));
        }

        let mut begin = vec![0xC6, 0x14, 0x80, 0x00];
        begin.extend_from_slice(&(size as u32).to_be_bytes());
        begin.extend_from_slice(&remote_bytes);
        let response = self.request(&begin)?;
        expect_group(&response, &[0xC6, 0x14])?;
        match response[2] {
            STATUS_UPLOAD_MORE => {}
            STATUS_NO_SPACE => {
                return Err(Error::failed("push failed: insufficient free space on D:"));
            }
            _ => {
                return Err(remote_failure(
                    &response,
                    &format!("open {remote} for upload"),
                ));
            }
        }

        let mut handle = File::open(&local_path)?;
        let mut sent: u64 = 0;
        if size == 0 {
            send_upload_chunk(self, &[], true)?;
        } else {
            let mut buffer = vec![0u8; UPLOAD_CHUNK];
            while sent < size {
                let want = (size - sent).min(UPLOAD_CHUNK as u64) as usize;
                let read = read_some(&mut handle, &mut buffer[..want])?;
                if read == 0 {
                    return Err(Error::failed("local file became shorter during upload"));
                }
                let final_chunk = sent + read as u64 == size;
                send_upload_chunk(self, &buffer[..read], final_chunk)?;
                sent += read as u64;
            }
        }
        Ok(())
    }

    fn mkdir(&mut self, path: &str) -> Result<()> {
        let normalized = normalize_remote_path(path)?;
        let mut payload = vec![0xC6, 0x14, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00];
        payload.extend_from_slice(&encode_cp932(&normalized)?);
        let response = self.request(&payload)?;
        expect_group(&response, &[0xC6, 0x14])?;
        if response[2] != STATUS_OK {
            return Err(remote_failure(&response, &format!("mkdir {normalized}")));
        }
        Ok(())
    }

    fn delete(&mut self, path: &str) -> Result<()> {
        let normalized = normalize_remote_path(path)?;
        let mut payload = vec![0xC6, 0x14, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00];
        payload.extend_from_slice(&encode_cp932(&normalized)?);
        let response = self.request(&payload)?;
        expect_group(&response, &[0xC6, 0x14])?;
        if response[2] != STATUS_OK {
            return Err(remote_failure(&response, &format!("delete {normalized}")));
        }
        Ok(())
    }

    fn set_readonly(&mut self, path: &str, readonly: bool) -> Result<()> {
        let normalized = normalize_remote_path(path)?;
        let flag = if readonly { 0x01 } else { 0x00 };
        let mut payload = vec![0xC6, 0x13, 0x33, flag];
        payload.extend_from_slice(&encode_cp932(&normalized)?);
        let response = self.request(&payload)?;
        expect_group(&response, &[0xC6, 0x13])?;
        if response[2] != STATUS_OK {
            return Err(remote_failure(
                &response,
                &format!("set readonly on {normalized}"),
            ));
        }
        Ok(())
    }
}

fn hex_spaced(data: &[u8]) -> String {
    data.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn expect_group<'a>(response: &'a [u8], group: &[u8]) -> Result<&'a [u8]> {
    if response.len() < 3 || !response.starts_with(group) {
        return Err(Error::failed(format!(
            "unexpected MakerCmd response: {}",
            hex_spaced(response)
        )));
    }
    Ok(response)
}

fn remote_failure(response: &[u8], operation: &str) -> Error {
    let status = response.get(2).copied();
    let os_error = match status {
        Some(STATUS_FILE_ERROR | STATUS_FS_ERROR) if response.len() >= 7 => {
            Some(i32::from_be_bytes([
                response[3],
                response[4],
                response[5],
                response[6],
            ]))
        }
        _ => None,
    };
    let suffix = match os_error {
        Some(value) => format!(", Symbian error {value}"),
        None => String::new(),
    };
    let status_text = match status {
        Some(value) => format!("0x{value:02x}"),
        None => "missing".to_string(),
    };
    Error::failed(format!(
        "{operation} failed: remote status {status_text}{suffix}"
    ))
}

fn validate_download_chunk(response: &[u8], operation: &str) -> Result<(u8, Vec<u8>)> {
    expect_group(response, &[0xC6, 0x13])?;
    let status = response[2];
    if status == STATUS_FILE_ERROR {
        return Err(remote_failure(response, operation));
    }
    if !matches!(status, STATUS_MORE | STATUS_LAST) {
        return Err(Error::failed(format!(
            "unexpected download status 0x{status:02x}"
        )));
    }
    if response.len() < 4 {
        return Err(Error::failed("download response has no checksum"));
    }
    let data = response[4..].to_vec();
    let expected = response[3];
    let actual = checksum_byte(&data);
    if expected != actual {
        return Err(Error::failed(format!(
            "download checksum mismatch: expected 0x{expected:02x}, got 0x{actual:02x}"
        )));
    }
    Ok((status, data))
}

fn merge_resumed_chunk(
    handle: &mut File,
    data: &[u8],
    verified: u64,
    old_size: u64,
) -> Result<u64> {
    let mut overlap = data.len().min(old_size.saturating_sub(verified) as usize);
    if overlap > 0 {
        let mut old = vec![0u8; overlap];
        handle.seek(SeekFrom::Start(verified))?;
        handle.read_exact(&mut old)?;
        if old.as_slice() != &data[..overlap] {
            handle.seek(SeekFrom::Start(verified))?;
            handle.set_len(verified)?;
            overlap = 0;
        }
    }
    if overlap < data.len() {
        handle.seek(SeekFrom::Start(verified + overlap as u64))?;
        handle.write_all(&data[overlap..])?;
    }
    Ok(verified + data.len() as u64)
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    name.push(suffix);
    path.with_file_name(name)
}

fn expand_user(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    let text: &str = &text;
    if text == "~" || text.starts_with("~/") || text.starts_with("~\\") {
        let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
        if let Some(home) = home {
            let mut expanded = PathBuf::from(home);
            if text.len() > 1 {
                expanded.push(&text[2..]);
            }
            return expanded;
        }
    }
    path.to_path_buf()
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn read_some(handle: &mut File, buffer: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buffer.len() {
        let read = handle.read(&mut buffer[total..])?;
        if read == 0 {
            break;
        }
        total += read;
    }
    Ok(total)
}

fn send_upload_chunk<C: FileAccess + ?Sized>(
    client: &mut C,
    data: &[u8],
    final_chunk: bool,
) -> Result<()> {
    let opcode = if final_chunk { 0x91 } else { 0x90 };
    let mut payload = vec![0xC6, 0x14, opcode, checksum_byte(data)];
    payload.extend_from_slice(data);
    let response = client.request(&payload)?;
    expect_group(&response, &[0xC6, 0x14])?;
    let expected = if final_chunk {
        STATUS_OK
    } else {
        STATUS_UPLOAD_MORE
    };
    if response[2] != expected {
        return Err(remote_failure(&response, "upload block"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Error, Result};

    #[test]
    fn checksum_wraps_modulo_256() {
        assert_eq!(checksum_byte(&[]), 0);
        assert_eq!(checksum_byte(&[1, 2, 3]), 6);
        assert_eq!(checksum_byte(&[0xFF, 0x02]), 1);
        assert_eq!(checksum_byte(&[0x80, 0x80]), 0);
    }

    #[test]
    fn normalises_remote_paths() {
        assert_eq!(
            normalize_remote_path("D:/Data/file.bin").unwrap(),
            "D:\\Data\\file.bin"
        );
        assert!(normalize_remote_path("Data/file.bin").is_err());
        assert!(normalize_remote_path("D:").is_err());
        assert!(normalize_remote_path("1:\\x").is_err());
    }

    #[test]
    fn encodes_ascii_paths_byte_exactly() {
        assert_eq!(
            encode_remote_path("D:\\Data\\file.bin").unwrap(),
            b"D:\\Data\\file.bin".to_vec()
        );
    }

    #[test]
    fn validates_download_checksum_and_status() {
        // C6 13, status LAST 0x91, checksum 0x03, data 01 02.
        let good = [0xC6, 0x13, STATUS_LAST, 0x03, 0x01, 0x02];
        let (status, data) = validate_download_chunk(&good, "pull Z:\\a").unwrap();
        assert_eq!(status, STATUS_LAST);
        assert_eq!(data, vec![0x01u8, 0x02]);

        let bad = [0xC6, 0x13, STATUS_MORE, 0x09, 0x01, 0x02];
        let error = validate_download_chunk(&bad, "pull Z:\\a").unwrap_err();
        assert!(error.to_string().contains("download checksum mismatch"));

        let unexpected = [0xC6, 0x13, STATUS_INFO, 0x00];
        let error = validate_download_chunk(&unexpected, "pull Z:\\a").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unexpected download status 0x92")
        );
    }

    #[test]
    fn reports_remote_status_and_signed_os_error() {
        let response = [0xC6, 0x13, STATUS_FS_ERROR, 0xFF, 0xFF, 0xFF, 0xFF];
        let error = remote_failure(&response, "stat Z:\\x");
        assert_eq!(
            error.to_string(),
            "stat Z:\\x failed: remote status 0x12, Symbian error -1"
        );

        let missing = [0xC6, 0x13];
        let error = remote_failure(&missing, "space query");
        assert_eq!(
            error.to_string(),
            "space query failed: remote status missing"
        );
    }

    #[test]
    fn upload_chunk_checksum_matches_wire_format() {
        // Final chunk: C6 14 91 <sum> data.
        let data = [0xDE, 0xAD, 0xBE, 0xEF];
        assert_eq!(checksum_byte(&data), 0x38);
    }

    struct Mock {
        replies: Vec<Vec<u8>>,
        requests: Vec<Vec<u8>>,
    }

    impl Mock {
        fn new(replies: Vec<Vec<u8>>) -> Self {
            Self {
                replies,
                requests: Vec::new(),
            }
        }
    }

    impl FileAccess for Mock {
        fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
            self.requests.push(payload.to_vec());
            if self.replies.is_empty() {
                return Err(Error::failed("mock has no reply"));
            }
            Ok(self.replies.remove(0))
        }
    }

    #[test]
    fn upload_chunk_frames_opcode_checksum_and_status() {
        let mut more = Mock::new(vec![vec![0xC6, 0x14, STATUS_UPLOAD_MORE]]);
        send_upload_chunk(&mut more, &[0x01, 0x02], false).unwrap();
        assert_eq!(more.requests[0], vec![0xC6u8, 0x14, 0x90, 0x03, 0x01, 0x02]);

        let mut last = Mock::new(vec![vec![0xC6, 0x14, STATUS_OK]]);
        send_upload_chunk(&mut last, &[], true).unwrap();
        assert_eq!(last.requests[0], vec![0xC6u8, 0x14, 0x91, 0x00]);

        let mut rejected = Mock::new(vec![vec![0xC6, 0x14, STATUS_NO_SPACE]]);
        let error = send_upload_chunk(&mut rejected, &[0xFF], true).unwrap_err();
        assert!(error.to_string().contains("remote status 0x11"));
    }

    #[test]
    fn check_d_available_parses_info_status() {
        let mut mock = Mock::new(vec![vec![
            0xC6,
            0x13,
            STATUS_INFO,
            0x00,
            0x00,
            0x00,
            0x10,
            0x00,
        ]]);
        assert_eq!(mock.check_d_available().unwrap(), 0x1000);

        let mut bad = Mock::new(vec![vec![
            0xC6,
            0x13,
            STATUS_FILE_ERROR,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
        ]]);
        assert!(bad.check_d_available().is_err());
    }
}
