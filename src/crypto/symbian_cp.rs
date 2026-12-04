//! Symbian CP container encode/decode.
//!
//! Layout (all integers big-endian):
//!
//! ```text
//!   0..44    clear header  ("CP\x01\x00", sizes, layout constants)
//!  44..64    clear count record (20 bytes; plaintext size at 50, zeros at 58/60/62)
//!  64..80    cipher metadata block (0x101, iv offset, ...)
//!  80..100   key metadata block (index, wrapped-key/hash offsets)
//! 100..108   IV used to wrap the content key
//! 108..136   wrapped content key (16-byte key padded to 24, CBC)
//! 136..160   SHA-1 of the content key
//! 160..176   IV used for the content ciphertext
//! 176..      content ciphertext (CBC, zero padding with 1..=8 pad bytes)
//! ```
//!
//! The content key is wrapped with a key derived from the model name, the PDTF
//! transfer ID and a random identity-table index, so encoding is intentionally
//! non-deterministic; decoding validates the whole envelope before returning
//! plaintext.

use crate::crypto::constants::SYMBIAN_IDENTITY_TABLE;
use crate::crypto::misty1::{cbc_decrypt, cbc_encrypt};
use crate::error::{Error, Result};
use crate::model::{validate_device_name, validate_identity};
use sha1::{Digest, Sha1};

pub const DEFAULT_ID: &str = crate::model::DEFAULT_ID;

/// Largest container the reference implementation accepts.
pub const MAX_CP: usize = 0x2000c0;

const MIN_CP: usize = 184;
const HEADER_LEN: usize = 176;

/// Metadata recovered from a CP container without decrypting it.
#[derive(Debug, Clone)]
pub struct CpInfo {
    /// Plaintext length recorded in the header.
    pub plain_size: usize,
    /// Identity-table index used by the wrapping-key KDF.
    pub identity_index: u8,
    /// IV for the content ciphertext.
    pub iv: [u8; 8],
    /// IV that wrapped the content key.
    pub key_iv: [u8; 8],
    /// Wrapped content key (24 bytes: 16-byte key plus one padding block).
    pub wrapped_key: [u8; 24],
    /// SHA-1 of the unwrapped content key.
    pub key_hash: [u8; 20],
    /// Content ciphertext.
    pub ciphertext: Vec<u8>,
    /// Clear 44-byte header as found in the container.
    pub header: [u8; 44],
    /// Clear 20-byte count record as found in the container.
    pub count: [u8; 20],
    /// Total container size in bytes.
    pub size: usize,
}

fn offset_error() -> Error {
    Error::failed("Symbian CP offset outside container")
}

fn metadata_error() -> Error {
    Error::failed("Symbian CP metadata size mismatch")
}

fn read_u16(blob: &[u8], offset: usize) -> Result<u16> {
    let end = offset.checked_add(2).ok_or_else(offset_error)?;
    let bytes = blob.get(offset..end).ok_or_else(offset_error)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(blob: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).ok_or_else(offset_error)?;
    let bytes = blob.get(offset..end).ok_or_else(offset_error)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read a size-prefixed sub-record: a 32-bit length equal to `expected`
/// followed by exactly that many bytes.
fn sub(blob: &[u8], offset: usize, expected: usize) -> Result<&[u8]> {
    if read_u32(blob, offset)? as usize != expected {
        return Err(metadata_error());
    }
    let start = offset.checked_add(4).ok_or_else(metadata_error)?;
    let end = start.checked_add(expected).ok_or_else(metadata_error)?;
    blob.get(start..end).ok_or_else(metadata_error)
}

fn to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| metadata_error())
}

/// Parse and validate the clear metadata of a CP container.
pub fn cp_info(blob: &[u8]) -> Result<CpInfo> {
    if !(MIN_CP..=MAX_CP).contains(&blob.len())
        || !blob.starts_with(b"CP\x01\x00")
        || read_u16(blob, 14)? != 0x101
        || read_u16(blob, 32)? != 4
    {
        return Err(Error::failed("unsupported Symbian CP header"));
    }

    let count = read_u32(blob, 20)? as usize;
    let crypto = read_u32(blob, 34)? as usize;
    let ident = read_u32(blob, 38)? as usize;
    if (count, crypto, ident) != (44, 64, 74)
        || read_u16(blob, count + 14)? != 0
        || read_u16(blob, count + 16)? != 0
        || read_u16(blob, count + 18)? != 0
    {
        return Err(Error::failed("unsupported Symbian CP metadata layout"));
    }

    let size = read_u32(blob, count + 6)?;
    let content = read_u32(blob, crypto + 6)? as usize;
    let index = read_u16(blob, ident)?;
    let key = read_u32(blob, ident + 2)? as usize;
    if read_u16(blob, crypto)? != 0x101
        || index >= 192
        || key != 80
        || read_u16(blob, key)? != 0x101
        || read_u16(blob, key + 10)? != 1
    {
        return Err(Error::failed("unsupported Symbian CP key/cipher metadata"));
    }

    if content != 172 || size < 1 {
        return Err(Error::failed("Symbian CP content size mismatch"));
    }
    let cipher_len = read_u32(blob, content)?;
    let expected_cipher = (u64::from(size) / 8 + 1) * 8;
    if u64::from(cipher_len) != expected_cipher
        || (content as u64) + 4 + u64::from(cipher_len) != blob.len() as u64
    {
        return Err(Error::failed("Symbian CP content size mismatch"));
    }

    let iv_offset = read_u32(blob, crypto + 2)? as usize;
    let key_iv_offset = read_u32(blob, key + 2)? as usize;
    let wrapped_offset = read_u32(blob, key + 6)? as usize;
    let hash_offset = read_u32(blob, key + 12)? as usize;

    Ok(CpInfo {
        plain_size: size as usize,
        identity_index: index as u8,
        iv: to_array(sub(blob, iv_offset, 8)?)?,
        key_iv: to_array(sub(blob, key_iv_offset, 8)?)?,
        wrapped_key: to_array(sub(blob, wrapped_offset, 24)?)?,
        key_hash: to_array(sub(blob, hash_offset, 20)?)?,
        ciphertext: blob[content + 4..].to_vec(),
        header: to_array(&blob[..44])?,
        count: to_array(&blob[44..64])?,
        size: blob.len(),
    })
}

/// Derive the content-key wrapping key.
///
/// `SHA1(identity_table[index..index+64])[:16] XOR
///  SHA1((model || id) repeated to a 64-byte multiple)[:16]`
fn wrapping_key(model: &str, id: &str, index: usize) -> Result<[u8; 16]> {
    validate_device_name(model)?;
    validate_identity(id)?;
    if index >= SYMBIAN_IDENTITY_TABLE.len() {
        return Err(Error::failed("Symbian identity index outside table"));
    }

    let mut name = Vec::with_capacity(model.len() + id.len());
    name.extend_from_slice(model.as_bytes());
    name.extend_from_slice(id.as_bytes());

    let size = (name.len() + 63) / 64 * 64;
    let mut repeated = Vec::with_capacity(size);
    while repeated.len() < size {
        let take = (size - repeated.len()).min(name.len());
        repeated.extend_from_slice(&name[..take]);
    }

    let mut fixed = [0u8; 64];
    for (i, slot) in fixed.iter_mut().enumerate() {
        *slot = SYMBIAN_IDENTITY_TABLE[(index + i) % SYMBIAN_IDENTITY_TABLE.len()];
    }

    let fixed_hash = Sha1::digest(fixed);
    let repeated_hash = Sha1::digest(&repeated);
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = fixed_hash[i] ^ repeated_hash[i];
    }
    Ok(out)
}

/// Pad to the next 8-byte boundary with 1..=8 bytes whose value is the count.
fn padded(data: &[u8]) -> Vec<u8> {
    let pad = 8 - data.len() % 8;
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(out.len() + pad, pad as u8);
    out
}

fn unpad(data: &[u8]) -> Result<&[u8]> {
    let Some(&last) = data.last() else {
        return Err(Error::failed("Symbian CP padding mismatch"));
    };
    if !(1..=8).contains(&last) {
        return Err(Error::failed("Symbian CP padding mismatch"));
    }
    let count = last as usize;
    if data.len() < count || data[data.len() - count..].iter().any(|&byte| byte != last) {
        return Err(Error::failed("Symbian CP padding mismatch"));
    }
    Ok(&data[..data.len() - count])
}

/// Unwrap and verify the content key; fails for a wrong ID/model or a damaged CP.
fn unwrap_key(info: &CpInfo, model: &str, id: &str) -> Result<[u8; 16]> {
    let wrapping = wrapping_key(model, id, usize::from(info.identity_index))?;
    let wrapped = cbc_decrypt(&wrapping, &info.key_iv, &info.wrapped_key)?;
    let key = unpad(&wrapped)?;
    if key.len() != 16 || Sha1::digest(key).as_slice() != info.key_hash.as_slice() {
        return Err(Error::failed(
            "Symbian CP content key hash mismatch: ID/model or damaged CP",
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(key);
    Ok(out)
}

/// Decode a Symbian CP container back to plaintext.
pub fn cps_decode(cp: &[u8], model: &str, id: &str) -> Result<Vec<u8>> {
    let info = cp_info(cp)?;
    let key = unwrap_key(&info, model, id)?;
    let plain = cbc_decrypt(&key, &info.iv, &info.ciphertext)?;
    let plain = unpad(&plain)?;
    if plain.len() != info.plain_size {
        return Err(Error::failed("Symbian CP decoded length mismatch"));
    }
    Ok(plain.to_vec())
}

fn check_plain_size(plain: &[u8]) -> Result<()> {
    if plain.is_empty() || HEADER_LEN + (plain.len() / 8 + 1) * 8 > MAX_CP {
        return Err(Error::failed(
            "Symbian CP plaintext outside container limit",
        ));
    }
    Ok(())
}

fn write_u16(buffer: &mut [u8], offset: usize, value: u16) {
    buffer[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn write_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buffer = [0u8; N];
    getrandom::fill(&mut buffer)
        .map_err(|_| Error::failed("failed to gather randomness for Symbian CP container"))?;
    Ok(buffer)
}

/// Uniform random identity-table index in 0..192 (rejection sampling).
fn random_index() -> Result<u8> {
    loop {
        let [candidate] = random_bytes::<1>()?;
        if candidate < SYMBIAN_IDENTITY_TABLE.len() as u8 {
            return Ok(candidate);
        }
    }
}

fn encode_container(
    plain: &[u8],
    model: &str,
    id: &str,
    index: u8,
    key: &[u8; 16],
    iv: &[u8; 8],
    key_iv: &[u8; 8],
    envelope: Option<(&[u8], &[u8])>,
) -> Result<Vec<u8>> {
    check_plain_size(plain)?;

    let cipher = cbc_encrypt(key, iv, &padded(plain))?;
    let mut out = vec![0u8; HEADER_LEN + cipher.len()];

    if let Some((header, count)) = envelope {
        if header.len() != 44 || count.len() != 20 {
            return Err(Error::failed("invalid retained clear CP envelope"));
        }
        out[..44].copy_from_slice(header);
        out[44..64].copy_from_slice(count);
    }

    out[..4].copy_from_slice(b"CP\x01\x00");
    for (offset, value) in [
        (14usize, 0x0101u16),
        (32, 4),
        (64, 0x0101),
        (74, u16::from(index)),
        (80, 0x0101),
        (90, 1),
    ] {
        write_u16(&mut out, offset, value);
    }
    for (offset, value) in [
        (20usize, 44u32),
        (34, 64),
        (38, 74),
        (50, plain.len() as u32),
        (66, 160),
        (70, 172),
        (76, 80),
        (82, 96),
        (86, 108),
        (92, 136),
        (96, 8),
        (108, 24),
        (136, 20),
        (160, 8),
        (172, cipher.len() as u32),
    ] {
        write_u32(&mut out, offset, value);
    }

    out[100..108].copy_from_slice(key_iv);
    let wrapped = cbc_encrypt(
        &wrapping_key(model, id, usize::from(index))?,
        key_iv,
        &padded(key),
    )?;
    out[112..136].copy_from_slice(&wrapped);
    out[140..160].copy_from_slice(Sha1::digest(key).as_slice());
    out[164..172].copy_from_slice(iv);
    out[176..].copy_from_slice(&cipher);

    cp_info(&out)?;
    Ok(out)
}

/// Encode plaintext into a Symbian CP container.
pub fn cps_encode(plain: &[u8], model: &str, id: &str) -> Result<Vec<u8>> {
    check_plain_size(plain)?;
    let index = random_index()?;
    let key = random_bytes::<16>()?;
    let iv = random_bytes::<8>()?;
    let key_iv = random_bytes::<8>()?;
    encode_container(plain, model, id, index, &key, &iv, &key_iv, None)
}

/// Encode while retaining the clear 44-byte header and 20-byte count record of
/// an existing container (the Python reference's `envelope=` option).
pub fn cps_encode_with_envelope(
    plain: &[u8],
    model: &str,
    id: &str,
    header: &[u8],
    count: &[u8],
) -> Result<Vec<u8>> {
    check_plain_size(plain)?;
    if header.len() != 44 || count.len() != 20 {
        return Err(Error::failed("invalid retained clear CP envelope"));
    }
    let index = random_index()?;
    let key = random_bytes::<16>()?;
    let iv = random_bytes::<8>()?;
    let key_iv = random_bytes::<8>()?;
    encode_container(
        plain,
        model,
        id,
        index,
        &key,
        &iv,
        &key_iv,
        Some((header, count)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODEL: &str = "CA01C";
    const ID: &str = "KEITAIWORLD";

    /// Deterministic container produced by the Python reference with
    /// index=42, key=000102..0f, iv=1011121314151617, key_iv=2021222324252627.
    fn reference_container() -> Vec<u8> {
        hex::decode(
            "43500100000000000000000000000101000000000000002c0000000000000000\
             0004000000400000004a00000000000000000000000f00000000000000000000\
             0101000000a0000000ac002a000000500101000000600000006c000100000088\
             000000082021222324252627000000182314a26dd3f8f9a73bd858a338c7a7c0\
             e127ffa56e1a89f70000001456178b86a57fac22899a9964185c2cc96e7da589\
             000000081011121314151617000000101f5c7c7fc903543bff9e42125fc04ec2",
        )
        .unwrap()
    }

    fn fixed_params() -> ([u8; 16], [u8; 8], [u8; 8]) {
        let key: [u8; 16] = (0u8..16).collect::<Vec<u8>>().try_into().unwrap();
        let iv: [u8; 8] = hex::decode("1011121314151617").unwrap().try_into().unwrap();
        let key_iv: [u8; 8] = hex::decode("2021222324252627").unwrap().try_into().unwrap();
        (key, iv, key_iv)
    }

    fn to_hex(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    #[test]
    fn max_cp_matches_reference() {
        assert_eq!(MAX_CP, 0x2000c0);
    }

    #[test]
    fn wrapping_key_vectors() {
        let vectors = [
            (0, MODEL, ID, "b390d9ae8c45deccc5991ab6219fbe7b"),
            (1, MODEL, ID, "a1fb2e0160b7f34466eca018a3cc7c5f"),
            (42, MODEL, ID, "23c280d9875729c89e35613eb38579bb"),
            (190, MODEL, ID, "8e049ffe259133e1c5ad7896a1fe5563"),
            (191, MODEL, ID, "628cb3a0be04d0c555a49015398d8276"),
            (42, "P902i", "TESTID", "24ab2f42056478f79a0477bff495978b"),
            (0, "A", "B", "f275c63ba49a48382314d55dc9011157"),
        ];
        for (index, model, id, expected) in vectors {
            let key = wrapping_key(model, id, index).unwrap();
            assert_eq!(to_hex(&key), expected, "index {index}");
        }
        assert!(wrapping_key(MODEL, ID, 192).is_err());
        assert!(wrapping_key("", ID, 0).is_err());
        assert!(wrapping_key(MODEL, "", 0).is_err());
        assert!(wrapping_key(MODEL, "not alnum", 0).is_err());
    }

    #[test]
    fn wrapping_key_handles_long_names() {
        let model = "A".repeat(16);
        let cases = [
            ("B".repeat(255), "7ed2a7c4a41cc509cd5f1165e110dfee"),
            ("C".repeat(48), "ac103f58d81e02f5b79853f7ef95a62c"),
            ("D".repeat(49), "613892517e59b602a218394a60f81502"),
        ];
        for (id, expected) in cases {
            assert_eq!(to_hex(&wrapping_key(&model, &id, 7).unwrap()), expected);
        }
        assert_eq!(
            to_hex(&wrapping_key("Z", "ab129", 7).unwrap()),
            "623b12ac2b3c35209b82505a2036b858"
        );
    }

    #[test]
    fn deterministic_encode_matches_reference() {
        let (key, iv, key_iv) = fixed_params();
        let encoded =
            encode_container(b"Symbian CP test", MODEL, ID, 42, &key, &iv, &key_iv, None).unwrap();
        let expected = reference_container();
        assert_eq!(encoded.len(), 192);
        assert_eq!(encoded, expected);
    }

    #[test]
    fn decodes_reference_container() {
        let blob = reference_container();
        assert_eq!(
            cps_decode(&blob, MODEL, ID).unwrap(),
            b"Symbian CP test".to_vec()
        );
    }

    #[test]
    fn cp_info_reference_container() {
        let blob = reference_container();
        let info = cp_info(&blob).unwrap();
        assert_eq!(info.plain_size, 15);
        assert_eq!(info.identity_index, 42);
        assert_eq!(to_hex(&info.iv), "1011121314151617");
        assert_eq!(to_hex(&info.key_iv), "2021222324252627");
        assert_eq!(
            to_hex(&info.wrapped_key),
            "2314a26dd3f8f9a73bd858a338c7a7c0e127ffa56e1a89f7"
        );
        assert_eq!(
            to_hex(&info.key_hash),
            "56178b86a57fac22899a9964185c2cc96e7da589"
        );
        assert_eq!(to_hex(&info.ciphertext), "1f5c7c7fc903543bff9e42125fc04ec2");
        assert_eq!(info.size, 192);
        assert_eq!(
            to_hex(&info.header),
            "43500100000000000000000000000101000000000000002c0000000000000000\
             0004000000400000004a0000"
        );
        assert_eq!(
            to_hex(&info.count),
            "0000000000000000000f00000000000000000000"
        );
    }

    #[test]
    fn round_trip_public_api() {
        for length in [1usize, 2, 7, 8, 9, 15, 16, 17, 64, 1000] {
            let plain: Vec<u8> = (0..length).map(|i| (i * 7 + 3) as u8).collect();
            let encoded = cps_encode(&plain, MODEL, ID).unwrap();
            assert_eq!(encoded.len(), HEADER_LEN + (length / 8 + 1) * 8);
            let decoded = cps_decode(&encoded, MODEL, ID).unwrap();
            assert_eq!(decoded, plain, "length {length}");
        }
    }

    #[test]
    fn round_trip_envelope_preserved() {
        let original = cps_encode(b"envelope test", MODEL, ID).unwrap();
        let info = cp_info(&original).unwrap();
        let encoded =
            cps_encode_with_envelope(b"envelope test", MODEL, ID, &info.header, &info.count)
                .unwrap();
        let rebuilt = cp_info(&encoded).unwrap();
        assert_eq!(rebuilt.header, info.header);
        assert_eq!(rebuilt.count, info.count);
        assert_eq!(&rebuilt.header[..4], &b"CP\x01\x00"[..]);
        assert_eq!(cps_decode(&encoded, MODEL, ID).unwrap(), b"envelope test");
    }

    #[test]
    fn rejects_wrong_identity_or_model() {
        let blob = reference_container();
        assert!(cps_decode(&blob, MODEL, "WRONGID").is_err());
        assert!(cps_decode(&blob, "CA01D", ID).is_err());
    }

    #[test]
    fn rejects_tampered_container() {
        let blob = reference_container();

        let mut bad_magic = blob.clone();
        bad_magic[0] = b'X';
        assert!(cp_info(&bad_magic).is_err());

        let mut bad_hash = blob.clone();
        bad_hash[140] ^= 0xff;
        assert!(cp_info(&bad_hash).is_ok());
        assert!(cps_decode(&bad_hash, MODEL, ID).is_err());

        let mut bad_length = blob.clone();
        bad_length[172..176].copy_from_slice(&8u32.to_be_bytes());
        assert!(cp_info(&bad_length).is_err());

        assert!(cp_info(&blob[..191]).is_err());
        assert!(cp_info(&[]).is_err());
    }

    #[test]
    fn rejects_bad_plaintext_sizes() {
        assert!(cps_encode(&[], MODEL, ID).is_err());
        let oversize = vec![0u8; MAX_CP];
        assert!(cps_encode(&oversize, MODEL, ID).is_err());
    }

    #[test]
    fn padding_round_trip() {
        for length in 0usize..=32 {
            let data: Vec<u8> = (0..length).map(|i| i as u8).collect();
            let pad = padded(&data);
            assert_eq!(pad.len(), length + 8 - length % 8);
            assert_eq!(unpad(&pad).unwrap(), &data[..]);
        }
    }

    #[test]
    fn unpad_rejects_invalid_padding() {
        assert!(unpad(&[]).is_err());
        assert!(unpad(&[0]).is_err());
        assert!(unpad(&[9]).is_err());
        assert!(unpad(&[1, 2]).is_err());
        assert_eq!(unpad(&[1]).unwrap(), &[] as &[u8]);
        assert_eq!(unpad(&[7, 2, 2]).unwrap(), &[7u8][..]);
    }

    #[test]
    fn decoded_length_mismatch_is_rejected() {
        // Force a header plaintext size that the padding cannot produce.
        let mut blob = reference_container();
        blob[50..54].copy_from_slice(&14u32.to_be_bytes());
        assert!(cps_decode(&blob, MODEL, ID).is_err());
    }
}
