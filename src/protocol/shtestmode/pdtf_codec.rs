//! Symbian PDTF application codec (`C6 8x` / `C6 86` / `C6 87`).
//!
//! Every checked request (`C6 xx`) is followed by a one-byte checksum equal to
//! `sum(tail) & 0xFF`, where `tail` is every byte after the operation code.
//! Device replies are parsed by [`decode_device`].

use crate::error::{Error, Result};

pub const MAX_PACKET: usize = 2048;
pub const MAX_DATA: usize = MAX_PACKET - 10;
pub const MAX_SELECTOR_LINE: usize = 256;
pub const G3_MAX_ID: usize = 32;

/// One-byte packet checksum: the wrapping sum of every byte after the
/// operation code.
pub fn checksum(tail: &[u8]) -> u8 {
    tail.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
}

/// Build a checked packet: `C6 <command> <operation> <checksum> <tail>`.
fn checked(command: u8, operation: u8, tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + tail.len());
    out.extend_from_slice(&[0xC6, command, operation, checksum(tail)]);
    out.extend_from_slice(tail);
    out
}

pub fn host_wire(payload: &[u8]) -> Result<Vec<u8>> {
    crate::protocol::mcpc::frame(
        crate::protocol::mcpc::HOST_ROUTE,
        payload,
        crate::protocol::mcpc::LengthEndian::Big,
    )
}

pub fn mode_info() -> Vec<u8> {
    vec![0xC6, 0x81]
}

/// `C6 82 <len> <ASCII ID>`; the Symbian identity is limited to 255 bytes.
pub fn set_transfer_id(identity: &str) -> Result<Vec<u8>> {
    set_transfer_id_max(identity, 255)
}

/// `C6 82 <len> <ASCII ID>` with an explicit alphanumeric limit (32 for
/// G1..G4, 255 for G5).
pub fn set_transfer_id_max(identity: &str, max_len: usize) -> Result<Vec<u8>> {
    if !(1..=255).contains(&max_len) {
        return Err(Error::failed("max_len must be in 1..255"));
    }
    let raw = identity.as_bytes();
    if !identity.is_ascii() || raw.is_empty() || raw.len() > max_len {
        return Err(Error::failed(format!(
            "ID requires 1..{max_len} ASCII alphanumeric bytes"
        )));
    }
    if !raw.iter().all(u8::is_ascii_alphanumeric) {
        return Err(Error::failed(format!(
            "ID requires 1..{max_len} ASCII alphanumeric bytes"
        )));
    }
    let mut out = vec![0xC6, 0x82, raw.len() as u8];
    out.extend_from_slice(raw);
    Ok(out)
}

/// `C6 86 <00 inline | 01 file> <checksum> <ack> <window> <be16 len> <selector>`.
pub fn get_request(
    inline: bool,
    ack_interval: u8,
    extra_window: u8,
    selector: &[u8],
) -> Result<Vec<u8>> {
    if selector.is_empty() || selector.len() > MAX_PACKET - 8 {
        return Err(Error::failed("selector must fit the 2048-byte packet"));
    }
    if ack_interval == 0 {
        return Err(Error::failed("ack_interval must be in 1..255"));
    }
    let mut tail = Vec::with_capacity(4 + selector.len());
    tail.push(ack_interval);
    tail.push(extra_window);
    tail.extend_from_slice(&(selector.len() as u16).to_be_bytes());
    tail.extend_from_slice(selector);
    Ok(checked(0x86, if inline { 0x00 } else { 0x01 }, &tail))
}

/// `C6 86 20 <seq>` acknowledgement (or `21` for a retransmit request).
pub fn get_ack(sequence: u32, retransmit: bool) -> Vec<u8> {
    let operation = if retransmit { 0x21 } else { 0x20 };
    checked(0x86, operation, &sequence.to_be_bytes())
}

pub fn get_abort() -> Vec<u8> {
    vec![0xC6, 0x86, 0x40]
}

pub fn put_abort() -> Vec<u8> {
    vec![0xC6, 0x87, 0x40]
}

/// `C6 87 80 <checksum> <ack> <window>`.
pub fn put_begin(ack_interval: u8, extra_window: u8) -> Vec<u8> {
    checked(0x87, 0x80, &[ack_interval, extra_window])
}

/// `C6 87 <90 data | 91 final> <checksum> <be16 len> <be32 seq> <data>`.
pub fn put_data(sequence: u32, data: &[u8], final_chunk: bool) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_DATA {
        return Err(Error::failed(format!("data requires 1..{MAX_DATA} bytes")));
    }
    let mut tail = Vec::with_capacity(6 + data.len());
    tail.extend_from_slice(&(data.len() as u16).to_be_bytes());
    tail.extend_from_slice(&sequence.to_be_bytes());
    tail.extend_from_slice(data);
    Ok(checked(0x87, if final_chunk { 0x91 } else { 0x90 }, &tail))
}

pub fn reset_for_restore() -> Vec<u8> {
    vec![0xC6, 0x84]
}

pub fn mm_info_get() -> Vec<u8> {
    vec![0xC6, 0x83]
}

/// `C6 89 <00 inline | 10 file> <be16 len> <selector>` (no checksum).
pub fn size_query(inline: bool, selector: &[u8]) -> Result<Vec<u8>> {
    if selector.is_empty() || selector.len() > MAX_PACKET - 5 {
        return Err(Error::failed("selector must fit the 2048-byte packet"));
    }
    let operation = if inline { 0x00 } else { 0x10 };
    let mut out = Vec::with_capacity(5 + selector.len());
    out.extend_from_slice(&[0xC6, 0x89, operation]);
    out.extend_from_slice(&(selector.len() as u16).to_be_bytes());
    out.extend_from_slice(selector);
    Ok(out)
}

pub fn mode_change_zero() -> Vec<u8> {
    vec![0xC1, 0x01, 0x00]
}

pub fn exit_payload() -> Vec<u8> {
    mode_change_zero()
}

/// Decoded device-to-host application packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceReply {
    ModeChangeZero,
    MakerStatus,
    ModeInfo {
        mode: u8,
    },
    ModeError {
        detail: u8,
    },
    IdAccepted,
    IdError {
        operation_code: u8,
        detail: u8,
    },
    MmInfo {
        ready: bool,
    },
    MmInfoError {
        detail: u8,
    },
    ResetAccepted,
    ResetError {
        detail: u8,
    },
    UsbStatus {
        status: u8,
    },
    SizeInfo {
        bytes: u32,
    },
    SizeError {
        detail: u8,
    },
    GetData {
        sequence: u32,
        final_chunk: bool,
        data: Vec<u8>,
    },
    PutAck {
        sequence: u32,
    },
    PutGap {
        sequence: u32,
    },
    GetEnd,
    PutEnd,
    PackageError {
        operation_code: u8,
        error_code: u8,
        detail: u8,
        terminal_raw: u8,
    },
}

impl DeviceReply {
    pub fn is_error(&self) -> bool {
        matches!(
            self,
            Self::ModeError { .. }
                | Self::IdError { .. }
                | Self::MmInfoError { .. }
                | Self::ResetError { .. }
                | Self::SizeError { .. }
                | Self::PackageError { .. }
                | Self::PutGap { .. }
        )
    }
}

fn verify_checksum(payload: &[u8]) -> Result<()> {
    if payload.len() < 4 || payload[3] != checksum(&payload[4..]) {
        return Err(Error::failed("packet checksum mismatch"));
    }
    Ok(())
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Decode one device payload, mirroring `pdtf_codec.decode_device`.
pub fn decode_device(payload: &[u8]) -> Result<DeviceReply> {
    if payload == [0xC1, 0x01, 0x00] {
        return Ok(DeviceReply::ModeChangeZero);
    }
    if payload == [0xC1, 0x0E, 0x00] || payload == [0xC1, 0x0F, 0x00] {
        return Ok(DeviceReply::MakerStatus);
    }
    if payload.len() < 3 || payload[0] != 0xC6 {
        return Err(Error::failed("not a supported C6 device packet"));
    }
    let command = payload[1];
    let operation = payload[2];
    match command {
        0x81 => {
            if payload.len() == 3 && operation != 0x11 {
                return Ok(DeviceReply::ModeInfo { mode: operation });
            }
            if payload.len() == 6 && payload[2..5] == [0x11, 0x03, 0xFF] {
                return Ok(DeviceReply::ModeError { detail: payload[5] });
            }
        }
        0x82 => {
            if payload == [0xC6, 0x82, 0x00] {
                return Ok(DeviceReply::IdAccepted);
            }
            if payload.len() == 6 && operation == 0x11 && payload[4] == 0xFF {
                return Ok(DeviceReply::IdError {
                    operation_code: payload[3],
                    detail: payload[5],
                });
            }
        }
        0x83 => {
            if payload.len() == 3 && matches!(operation, 0x00 | 0x01) {
                return Ok(DeviceReply::MmInfo {
                    ready: operation == 0x01,
                });
            }
            if payload.len() == 6 && payload[2..5] == [0x11, 0x04, 0xFF] {
                return Ok(DeviceReply::MmInfoError { detail: payload[5] });
            }
        }
        0x84 => {
            if payload == [0xC6, 0x84, 0x00] {
                return Ok(DeviceReply::ResetAccepted);
            }
            if payload.len() == 6 && payload[2..5] == [0x11, 0x07, 0x46] {
                return Ok(DeviceReply::ResetError { detail: payload[5] });
            }
        }
        0x85 => {
            if payload.len() == 3 && matches!(operation, 0x00 | 0x01) {
                return Ok(DeviceReply::UsbStatus { status: operation });
            }
        }
        0x89 => {
            if payload.len() == 7 && operation == 0x00 {
                return Ok(DeviceReply::SizeInfo {
                    bytes: be32(&payload[3..7]),
                });
            }
            if payload.len() == 6 && payload[2..5] == [0x11, 0x06, 0xFF] {
                return Ok(DeviceReply::SizeError { detail: payload[5] });
            }
        }
        0x86 if matches!(operation, 0x90 | 0x91) => {
            if payload.len() < 10 {
                return Err(Error::failed("short GET data header"));
            }
            let length = be16(&payload[4..6]) as usize;
            if length > MAX_DATA
                || (length == 0 && operation != 0x91)
                || payload.len() != length + 10
            {
                return Err(Error::failed("GET data length mismatch"));
            }
            verify_checksum(payload)?;
            return Ok(DeviceReply::GetData {
                sequence: be32(&payload[6..10]),
                final_chunk: operation == 0x91,
                data: payload[10..].to_vec(),
            });
        }
        0x87 if matches!(operation, 0x20 | 0x21) => {
            if payload.len() != 8 {
                return Err(Error::failed("PUT acknowledgement length mismatch"));
            }
            verify_checksum(payload)?;
            let sequence = be32(&payload[4..8]);
            return Ok(if operation == 0x20 {
                DeviceReply::PutAck { sequence }
            } else {
                DeviceReply::PutGap { sequence }
            });
        }
        0x86 if operation == 0x92 && payload.len() == 3 => {
            return Ok(DeviceReply::GetEnd);
        }
        0x87 if operation == 0x22 && payload.len() == 3 => {
            return Ok(DeviceReply::PutEnd);
        }
        _ => {}
    }
    if matches!(command, 0x86 | 0x87) && operation == 0x12 && payload.len() == 8 {
        verify_checksum(payload)?;
        return Ok(DeviceReply::PackageError {
            operation_code: payload[4],
            error_code: payload[5],
            detail: payload[6],
            terminal_raw: payload[7],
        });
    }
    Err(Error::failed("unrecognized or malformed device packet"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_info_is_c681() {
        assert_eq!(mode_info(), vec![0xC6, 0x81]);
        assert_eq!(reset_for_restore(), vec![0xC6, 0x84]);
        assert_eq!(exit_payload(), vec![0xC1, 0x01, 0x00]);
    }

    #[test]
    fn set_transfer_id_encodes_ascii_id() {
        assert_eq!(
            set_transfer_id("AB").unwrap(),
            vec![0xC6, 0x82, 0x02, b'A', b'B']
        );
        assert!(set_transfer_id("").is_err());
        assert!(set_transfer_id("A-B").is_err());
        assert!(set_transfer_id_max("KEITAIWORLD", 32).is_ok());
        assert!(set_transfer_id_max("KEITAIWORLD", 4).is_err());
    }

    #[test]
    fn put_begin_has_tail_checksum() {
        // C6 87 80 <sum(01 00)> 01 00
        assert_eq!(put_begin(1, 0), vec![0xC6, 0x87, 0x80, 0x01, 0x01, 0x00]);
    }

    #[test]
    fn get_request_checksum_and_layout() {
        // tail = 01 00 00 01 41 -> sum = 0x43
        assert_eq!(
            get_request(true, 1, 0, b"A").unwrap(),
            vec![0xC6, 0x86, 0x00, 0x43, 0x01, 0x00, 0x00, 0x01, b'A']
        );
        // A selector file flips the operation byte to 01.
        assert_eq!(get_request(false, 1, 0, b"A").unwrap()[2], 0x01);
        assert!(get_request(true, 1, 0, b"").is_err());
        assert!(get_request(true, 0, 0, b"A").is_err());
    }

    #[test]
    fn put_data_checksum_and_layout() {
        // tail = 00 03 00 00 00 01 01 02 03 -> sum = 0x0A
        assert_eq!(
            put_data(1, &[1, 2, 3], true).unwrap(),
            vec![
                0xC6, 0x87, 0x91, 0x0A, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 1, 2, 3
            ]
        );
        // Non-final uses operation 0x90 with the same checksum.
        let wire = put_data(1, &[1, 2, 3], false).unwrap();
        assert_eq!(wire[2], 0x90);
        assert_eq!(wire[3], 0x0A);
        assert!(put_data(0, &[], false).is_err());
        assert!(put_data(0, &vec![0u8; MAX_DATA + 1], false).is_err());
    }

    #[test]
    fn size_query_layout() {
        assert_eq!(
            size_query(true, b"A").unwrap(),
            vec![0xC6, 0x89, 0x00, 0x00, 0x01, b'A']
        );
        assert_eq!(size_query(false, b"A").unwrap()[2], 0x10);
    }

    #[test]
    fn get_ack_has_sequence_checksum() {
        // tail = 00 00 00 07 -> sum = 7
        assert_eq!(
            get_ack(7, false),
            vec![0xC6, 0x86, 0x20, 0x07, 0x00, 0x00, 0x00, 0x07]
        );
        assert_eq!(get_ack(7, true)[2], 0x21);
    }

    #[test]
    fn decodes_get_data_with_checksum() {
        let data = [0xDE, 0xAD];
        let mut payload = vec![0xC6, 0x86, 0x91, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05];
        payload.extend_from_slice(&data);
        payload[3] = checksum(&payload[4..]);
        let reply = decode_device(&payload).unwrap();
        assert_eq!(
            reply,
            DeviceReply::GetData {
                sequence: 5,
                final_chunk: true,
                data: data.to_vec()
            }
        );
    }

    #[test]
    fn rejects_bad_get_data_checksum() {
        let payload = vec![
            0xC6, 0x86, 0x91, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x42,
        ];
        assert!(decode_device(&payload).is_err());
    }

    #[test]
    fn decodes_put_ack_and_end() {
        let mut payload = vec![0xC6, 0x87, 0x20, 0x00, 0x00, 0x00, 0x00, 0x02];
        payload[3] = checksum(&payload[4..]);
        assert_eq!(
            decode_device(&payload).unwrap(),
            DeviceReply::PutAck { sequence: 2 }
        );
        assert_eq!(
            decode_device(&[0xC6, 0x86, 0x92]).unwrap(),
            DeviceReply::GetEnd
        );
        assert_eq!(
            decode_device(&[0xC6, 0x87, 0x22]).unwrap(),
            DeviceReply::PutEnd
        );
        assert_eq!(
            decode_device(&[0xC6, 0x84, 0x00]).unwrap(),
            DeviceReply::ResetAccepted
        );
        assert_eq!(
            decode_device(&[0xC1, 0x01, 0x00]).unwrap(),
            DeviceReply::ModeChangeZero
        );
    }
}
