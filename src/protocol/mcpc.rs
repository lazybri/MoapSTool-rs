//! MCPC framing used by the Fujitsu MakerCmd protocol and Symbian PDTF.
//!
//! On the wire a frame is:
//!
//! ```text
//! FF <escaped(route[3] || length[2] || payload[N])> FE
//! ```
//!
//! The body bytes `FD`, `FE` and `FF` are escaped as `FD` followed by the byte
//! XOR `0x10`. The length is big-endian by default; the Sharp normal-mode entry
//! path can request little-endian.

use crate::error::{Error, Result};

pub const HOST_ROUTE: [u8; 3] = [0x55, 0x56, 0x42]; // "UVB"
pub const DEVICE_ROUTE: [u8; 3] = [0x56, 0x55, 0x42]; // "VUB"
pub const NORMAL_ROUTE: [u8; 3] = [0xFF, 0xFE, 0x6D];

/// Maximum decoded body size: 3 route + 2 length + 65535 payload.
pub const MAX_DECODED: usize = 65_540;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LengthEndian {
    Big,
    Little,
}

impl Default for LengthEndian {
    fn default() -> Self {
        Self::Big
    }
}

/// Escape a decoded body and wrap it with the `FF`/`FE` delimiters.
pub fn escape_packet(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 2);
    out.push(0xFF);
    for &byte in packet {
        if matches!(byte, 0xFD | 0xFE | 0xFF) {
            out.push(0xFD);
            out.push(byte ^ 0x10);
        } else {
            out.push(byte);
        }
    }
    out.push(0xFE);
    out
}

/// Build a complete wire frame for `route` and `payload`.
pub fn frame(route: [u8; 3], payload: &[u8], endian: LengthEndian) -> Result<Vec<u8>> {
    if payload.is_empty() || payload.len() > 65_535 {
        return Err(Error::usage(
            "MCPC frame payload must contain 1..=65535 bytes",
        ));
    }
    let mut body = Vec::with_capacity(5 + payload.len());
    body.extend_from_slice(&route);
    let length = payload.len() as u16;
    match endian {
        LengthEndian::Big => body.extend_from_slice(&length.to_be_bytes()),
        LengthEndian::Little => body.extend_from_slice(&length.to_le_bytes()),
    }
    body.extend_from_slice(payload);
    Ok(escape_packet(&body))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub route: [u8; 3],
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn route_hex(&self) -> String {
        hex::encode_upper(self.route)
    }
}

/// Stateful stream decoder. It mirrors the Python `Decoder`: invalid frames are
/// reported through `errors()` and never emitted.
#[derive(Debug)]
pub struct Decoder {
    endian: LengthEndian,
    buffer: Vec<u8>,
    active: bool,
    escaped: bool,
    errors: Vec<String>,
}

impl Decoder {
    pub fn new(endian: LengthEndian) -> Self {
        Self {
            endian,
            buffer: Vec::new(),
            active: false,
            escaped: false,
            errors: Vec::new(),
        }
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    pub fn take_errors(&mut self) -> Vec<String> {
        std::mem::take(&mut self.errors)
    }

    pub fn feed(&mut self, raw: &[u8]) -> Vec<Packet> {
        let mut packets = Vec::new();
        for &byte in raw {
            if !self.active {
                if byte == 0xFF {
                    self.active = true;
                }
                continue;
            }

            if self.escaped {
                self.escaped = false;
                if matches!(byte, 0xED | 0xEE | 0xEF) {
                    self.buffer.push(byte + 16);
                } else {
                    self.errors.push("invalid escape".to_string());
                    self.buffer.clear();
                    self.active = byte == 0xFF;
                }
            } else if byte == 0xFD {
                self.escaped = true;
            } else if byte == 0xFF {
                self.errors.push("unexpected start".to_string());
                self.buffer.clear();
            } else if byte == 0xFE {
                let decoded = std::mem::take(&mut self.buffer);
                self.active = false;
                if decoded.len() < 5 {
                    self.errors.push("short header".to_string());
                } else {
                    let declared = match self.endian {
                        LengthEndian::Big => u16::from_be_bytes([decoded[3], decoded[4]]),
                        LengthEndian::Little => u16::from_le_bytes([decoded[3], decoded[4]]),
                    } as usize;
                    if declared != decoded.len() - 5 {
                        self.errors.push("length mismatch".to_string());
                    } else {
                        let mut route = [0u8; 3];
                        route.copy_from_slice(&decoded[..3]);
                        packets.push(Packet {
                            route,
                            payload: decoded[5..].to_vec(),
                        });
                    }
                }
            } else {
                self.buffer.push(byte);
            }

            if self.buffer.len() > MAX_DECODED {
                self.errors.push("oversize frame".to_string());
                self.buffer.clear();
                self.active = false;
                self.escaped = false;
            }
        }
        packets
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModeInfo {
    /// `C6 81 <mode>` with a mode other than `0x11`.
    Ready { mode: u8 },
    /// `C6 81 11 03 FF <error>`.
    Error { error: u8 },
}

/// Interpret a mode-info reply, matching `framing.mode_info_reply` in Python.
pub fn mode_info(packet: &Packet) -> Option<ModeInfo> {
    if packet.route != DEVICE_ROUTE {
        return None;
    }
    let body = &packet.payload;
    if body.len() < 2 || body[0] != 0xC6 || body[1] != 0x81 {
        return None;
    }
    if body.len() == 3 && body[2] != 0x11 {
        return Some(ModeInfo::Ready { mode: body[2] });
    }
    if body.len() == 6 && body[2..5] == [0x11, 0x03, 0xFF] {
        return Some(ModeInfo::Error { error: body[5] });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_version_request() {
        let wire = frame(HOST_ROUTE, &[0xC2, 0x01, 0x00], LengthEndian::Big).unwrap();
        assert_eq!(hex::encode_upper(wire), "FF5556420003C20100FE");
    }

    #[test]
    fn escapes_delimiters() {
        let wire = frame(HOST_ROUTE, &[0xFD, 0xFE, 0xFF], LengthEndian::Big).unwrap();
        assert_eq!(
            wire,
            vec![
                0xFF, 0x55, 0x56, 0x42, 0x00, 0x03, 0xFD, 0xED, 0xFD, 0xEE, 0xFD, 0xEF, 0xFE
            ]
        );
    }

    #[test]
    fn decodes_version_reply_from_traffic_log() {
        let mut payload = vec![0xC2, 0x01, 0x00];
        let mut block1 = b"HOLLYWOOD V35R51A 110406".to_vec();
        block1.resize(32, 0);
        let mut block2 = b"H_D1_009".to_vec();
        block2.resize(32, 0);
        payload.extend_from_slice(&block1);
        payload.extend_from_slice(&block2);

        let wire = frame(DEVICE_ROUTE, &payload, LengthEndian::Big).unwrap();
        let mut decoder = Decoder::new(LengthEndian::Big);
        let packets = decoder.feed(&wire);
        assert_eq!(packets.len(), 1, "errors: {:?}", decoder.errors());
        assert_eq!(packets[0].route, DEVICE_ROUTE);
        assert_eq!(packets[0].payload, payload);
    }

    #[test]
    fn rejects_length_mismatch() {
        // FF UVB 00 04 C2 01 00 FE -> declared 4, actual payload 3.
        let raw = [0xFF, 0x55, 0x56, 0x42, 0x00, 0x04, 0xC2, 0x01, 0x00, 0xFE];
        let mut decoder = Decoder::new(LengthEndian::Big);
        assert!(decoder.feed(&raw).is_empty());
        assert!(decoder.errors().contains(&"length mismatch".to_string()));
    }

    #[test]
    fn tolerates_bytewise_streaming() {
        let wire = frame(
            HOST_ROUTE,
            &[0xC4, 0x04, 0x01, 0x12, 0x00, 0x11, 0, 0, 0, 1],
            LengthEndian::Big,
        )
        .unwrap();
        let mut decoder = Decoder::new(LengthEndian::Big);
        let mut packets = Vec::new();
        for byte in wire {
            packets.extend(decoder.feed(&[byte]));
        }
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].route, HOST_ROUTE);
        assert_eq!(packets[0].payload.len(), 10);
    }

    #[test]
    fn parses_mode_info() {
        let packet = Packet {
            route: DEVICE_ROUTE,
            payload: vec![0xC6, 0x81, 0x01],
        };
        assert_eq!(mode_info(&packet), Some(ModeInfo::Ready { mode: 1 }));

        let error = Packet {
            route: DEVICE_ROUTE,
            payload: vec![0xC6, 0x81, 0x11, 0x03, 0xFF, 0x04],
        };
        assert_eq!(mode_info(&error), Some(ModeInfo::Error { error: 4 }));
    }
}
