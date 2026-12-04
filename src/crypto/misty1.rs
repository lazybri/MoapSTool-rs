//! MISTY1 block cipher (RFC 2994), 16-byte key, 8-byte block.
//!
//! Big-endian 32-bit halves inside an 8-byte block, matching the Python
//! reference (`crypto/misty1.py`). CBC is used without padding; callers must
//! pass a whole number of 8-byte blocks.

use crate::crypto::constants::{S7, S9};
use crate::error::{Error, Result};

/// The MISTY1 FI function: 16-bit input, 16-bit output.
#[inline]
fn fi(value: u16, key: u16) -> u16 {
    let mut a = value >> 7;
    let mut b = value & 0x7f;
    a = S9[a as usize] ^ b;
    b = (S7[b as usize] as u16) ^ (a & 0x7f) ^ (key >> 9);
    a = S9[(a ^ (key & 0x1ff)) as usize] ^ b;
    (b << 9) | a
}

/// Expanded key: eight 16-bit subkeys plus the eight FI-derived subkeys.
#[derive(Clone, Copy)]
struct Misty1 {
    k: [u16; 8],
    ek: [u16; 8],
}

impl Misty1 {
    fn new(key: &[u8; 16]) -> Self {
        let mut k = [0u16; 8];
        for (slot, chunk) in k.iter_mut().zip(key.chunks_exact(2)) {
            *slot = u16::from_be_bytes([chunk[0], chunk[1]]);
        }
        let mut ek = [0u16; 8];
        for i in 0..8 {
            ek[i] = fi(k[i], k[(i + 1) & 7]);
        }
        Self { k, ek }
    }

    fn fo(&self, x: u32, i: usize) -> u32 {
        let mut a = (x >> 16) as u16;
        let mut b = (x & 0xffff) as u16;
        a = fi(a ^ self.k[i & 7], self.ek[(i + 5) & 7]) ^ b;
        b = fi(b ^ self.k[(i + 2) & 7], self.ek[(i + 1) & 7]) ^ a;
        a = fi(a ^ self.k[(i + 7) & 7], self.ek[(i + 3) & 7]) ^ b;
        b ^= self.k[(i + 4) & 7];
        (u32::from(b) << 16) | u32::from(a)
    }

    fn fl(&self, x: u32, i: usize, inverse: bool) -> u32 {
        let mut a = (x >> 16) as u16;
        let mut b = (x & 0xffff) as u16;
        let (ka, kb) = if i % 2 == 0 {
            (self.k[(i / 2) & 7], self.ek[(i / 2 + 6) & 7])
        } else {
            (
                self.ek[((i - 1) / 2 + 2) & 7],
                self.k[((i - 1) / 2 + 4) & 7],
            )
        };
        if inverse {
            a ^= b | kb;
            b ^= a & ka;
        } else {
            b ^= a & ka;
            a ^= b | kb;
        }
        (u32::from(a) << 16) | u32::from(b)
    }

    fn encrypt(&self, block: &mut [u8; 8]) {
        let mut a = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
        let mut b = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
        for i in [0usize, 2, 4, 6] {
            a = self.fl(a, i, false);
            b = self.fl(b, i + 1, false);
            b ^= self.fo(a, i);
            a ^= self.fo(b, i + 1);
        }
        let first = self.fl(b, 9, false);
        let second = self.fl(a, 8, false);
        block[0..4].copy_from_slice(&first.to_be_bytes());
        block[4..8].copy_from_slice(&second.to_be_bytes());
    }

    fn decrypt(&self, block: &mut [u8; 8]) {
        let mut b = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
        let mut a = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
        a = self.fl(a, 8, true);
        b = self.fl(b, 9, true);
        for i in [6usize, 4, 2, 0] {
            a ^= self.fo(b, i + 1);
            b ^= self.fo(a, i);
            a = self.fl(a, i, true);
            b = self.fl(b, i + 1, true);
        }
        block[0..4].copy_from_slice(&a.to_be_bytes());
        block[4..8].copy_from_slice(&b.to_be_bytes());
    }
}

/// Encrypt one block in place.
pub fn encrypt_block(key: &[u8; 16], block: &mut [u8; 8]) {
    Misty1::new(key).encrypt(block);
}

/// Decrypt one block in place.
pub fn decrypt_block(key: &[u8; 16], block: &mut [u8; 8]) {
    Misty1::new(key).decrypt(block);
}

fn check_blocks(data: &[u8]) -> Result<()> {
    if data.len() % 8 != 0 {
        return Err(Error::failed(
            "CBC requires an 8-byte IV and complete 8-byte blocks",
        ));
    }
    Ok(())
}

/// CBC without padding; `data.len()` must be a multiple of 8.
pub fn cbc_encrypt(key: &[u8; 16], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>> {
    check_blocks(data)?;
    let cipher = Misty1::new(key);
    let mut previous = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(8) {
        let mut block = [0u8; 8];
        for i in 0..8 {
            block[i] = chunk[i] ^ previous[i];
        }
        cipher.encrypt(&mut block);
        out.extend_from_slice(&block);
        previous = block;
    }
    Ok(out)
}

/// CBC without padding; `data.len()` must be a multiple of 8.
pub fn cbc_decrypt(key: &[u8; 16], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>> {
    check_blocks(data)?;
    let cipher = Misty1::new(key);
    let mut previous = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(8) {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        cipher.decrypt(&mut block);
        for i in 0..8 {
            block[i] ^= previous[i];
        }
        out.extend_from_slice(&block);
        previous.copy_from_slice(chunk);
    }
    Ok(out)
}

#[cfg(test)]
fn expanded_key(key: &[u8; 16]) -> [u16; 8] {
    Misty1::new(key).ek
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "00112233445566778899aabbccddeeff";

    fn key_bytes() -> [u8; 16] {
        hex::decode(KEY).unwrap().try_into().unwrap()
    }

    #[test]
    fn key_schedule_matches_reference() {
        let ek = expanded_key(&key_bytes());
        let bytes: Vec<u8> = ek.iter().flat_map(|value| value.to_be_bytes()).collect();
        assert_eq!(hex::encode(bytes), "cf518e7f5e29673acdbc07d6bf355e11");
    }

    #[test]
    fn single_block_vector() {
        let key = key_bytes();
        let mut block: [u8; 8] = hex::decode("0123456789abcdef").unwrap().try_into().unwrap();
        encrypt_block(&key, &mut block);
        assert_eq!(hex::encode(block), "8b1da5f56ab3d07c");

        decrypt_block(&key, &mut block);
        assert_eq!(hex::encode(block), "0123456789abcdef");
    }

    #[test]
    fn two_block_vector() {
        let key = key_bytes();
        let plain = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let mut encrypted = Vec::new();
        for chunk in plain.chunks_exact(8) {
            let mut block: [u8; 8] = chunk.try_into().unwrap();
            encrypt_block(&key, &mut block);
            encrypted.extend_from_slice(&block);
        }
        assert_eq!(hex::encode(&encrypted), "8b1da5f56ab3d07c04b68240b13be95d");

        let mut decrypted = Vec::new();
        for chunk in encrypted.chunks_exact(8) {
            let mut block: [u8; 8] = chunk.try_into().unwrap();
            decrypt_block(&key, &mut block);
            decrypted.extend_from_slice(&block);
        }
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn cbc_vector_and_round_trip() {
        let key = key_bytes();
        let iv: [u8; 8] = hex::decode("0102030405060708").unwrap().try_into().unwrap();
        let plain = hex::decode("0123456789abcdeffedcba9876543210").unwrap();

        let cipher = cbc_encrypt(&key, &iv, &plain).unwrap();
        assert_eq!(hex::encode(&cipher), "461c1e879c18c27fb9adf2d80c89031f");

        let restored = cbc_decrypt(&key, &iv, &cipher).unwrap();
        assert_eq!(restored, plain);
    }

    #[test]
    fn cbc_empty_input_is_empty() {
        let key = key_bytes();
        let iv = [0u8; 8];
        assert!(cbc_encrypt(&key, &iv, &[]).unwrap().is_empty());
        assert!(cbc_decrypt(&key, &iv, &[]).unwrap().is_empty());
    }

    #[test]
    fn cbc_rejects_partial_blocks() {
        let key = key_bytes();
        let iv = [0u8; 8];
        assert!(cbc_encrypt(&key, &iv, &[0u8; 9]).is_err());
        assert!(cbc_decrypt(&key, &iv, &[0u8; 7]).is_err());
    }

    #[test]
    fn cbc_round_trip_multiple_blocks() {
        let key = key_bytes();
        let iv = [0x10u8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17];
        let plain: Vec<u8> = (0u8..64).collect();
        let cipher = cbc_encrypt(&key, &iv, &plain).unwrap();
        assert_eq!(cipher.len(), plain.len());
        assert_ne!(cipher, plain);
        assert_eq!(cbc_decrypt(&key, &iv, &cipher).unwrap(), plain);
    }
}
