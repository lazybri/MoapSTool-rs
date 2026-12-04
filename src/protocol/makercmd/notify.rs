//! Maker USB interrupt-notification de-framing (`C1 31` / `A1 ..`).
//!
//! Notifications arrive on the notification endpoint as records of the form
//! `header[6] || length[2 little-endian]`, where the total record length is
//! `8 + length`. Only records starting with `C1` or `A1` are recognised; any
//! other byte is skipped so the stream can resynchronise.

/// Maximum accepted notification record length, matching the Python parser.
pub const MAX_NOTIFICATION: usize = 4096;

/// Size of the fixed notification header.
pub const NOTIFICATION_HEADER: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct NotificationDecoder {
    buffer: Vec<u8>,
}

impl NotificationDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.buffer.clear();
    }

    /// Feed raw endpoint bytes and return every complete notification record.
    pub fn feed(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        let mut packets = Vec::new();
        while self.buffer.len() >= NOTIFICATION_HEADER {
            if !matches!(self.buffer[0], 0xA1 | 0xC1) {
                self.buffer.remove(0);
                continue;
            }
            let length =
                NOTIFICATION_HEADER + u16::from_le_bytes([self.buffer[6], self.buffer[7]]) as usize;
            if length > MAX_NOTIFICATION {
                self.buffer.remove(0);
                continue;
            }
            if self.buffer.len() < length {
                break;
            }
            packets.push(self.buffer[..length].to_vec());
            self.buffer.drain(..length);
        }
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(result: u8, mode: u8, interface: u8) -> Vec<u8> {
        vec![0xC1, 0x31, result, mode, interface, 0x00, 0x00, 0x00]
    }

    #[test]
    fn parses_mode_ack_notification() {
        let mut decoder = NotificationDecoder::new();
        let packets = decoder.feed(&record(1, 0xC0, 0));
        assert_eq!(packets, vec![record(1, 0xC0, 0)]);
    }

    #[test]
    fn resynchronises_after_junk() {
        let mut decoder = NotificationDecoder::new();
        let mut raw = vec![0x00, 0x42];
        raw.extend_from_slice(&record(1, 0x60, 2));
        let packets = decoder.feed(&raw);
        assert_eq!(packets, vec![record(1, 0x60, 2)]);
    }

    #[test]
    fn handles_partial_and_multiple_records() {
        let first = record(1, 0x01, 0);
        let second = record(0, 0xFF, 1);
        let mut decoder = NotificationDecoder::new();
        assert!(decoder.feed(&first[..3]).is_empty());
        assert_eq!(decoder.feed(&first[3..]), vec![first.clone()]);

        let mut both = first.clone();
        both.extend_from_slice(&second);
        assert_eq!(decoder.feed(&both), vec![first, second]);
    }

    #[test]
    fn skips_oversized_declared_length() {
        let mut decoder = NotificationDecoder::new();
        let mut raw = vec![0xC1, 0x31, 0, 0, 0, 0, 0xFF, 0xFF, 0x01, 0x02];
        let good = record(1, 0x00, 0);
        raw.extend_from_slice(&good);
        assert_eq!(decoder.feed(&raw), vec![good]);
    }
}
