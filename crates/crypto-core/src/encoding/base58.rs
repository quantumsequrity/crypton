//! Base58 encoding and decoding

use crate::{CryptoError, CryptoResult};
use serde::{Deserialize, Serialize};

/// Base58 alphabet variants
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Base58Alphabet {
    /// Bitcoin alphabet (no 0, O, I, l)
    Bitcoin,
    /// Ripple alphabet
    Ripple,
    /// Flickr alphabet
    Flickr,
}

impl Default for Base58Alphabet {
    fn default() -> Self {
        Base58Alphabet::Bitcoin
    }
}

/// Encode bytes to Base58
///
/// # Arguments
/// * `data` - The data to encode
/// * `alphabet` - The Base58 alphabet variant to use
pub fn base58_encode(data: &[u8], alphabet: Base58Alphabet) -> CryptoResult<String> {
    match alphabet {
        Base58Alphabet::Bitcoin => Ok(bs58::encode(data).into_string()),
        Base58Alphabet::Ripple => Ok(bs58::encode(data)
            .with_alphabet(bs58::Alphabet::RIPPLE)
            .into_string()),
        Base58Alphabet::Flickr => Ok(bs58::encode(data)
            .with_alphabet(bs58::Alphabet::FLICKR)
            .into_string()),
    }
}

/// Encode bytes to Base58Check (Bitcoin-style with checksum)
pub fn base58check_encode(data: &[u8], version: u8) -> CryptoResult<String> {
    use sha2::{Digest, Sha256};

    let mut payload = vec![version];
    payload.extend_from_slice(data);

    // Double SHA256 for checksum
    let hash1 = Sha256::digest(&payload);
    let hash2 = Sha256::digest(&hash1);
    let checksum = &hash2[..4];

    payload.extend_from_slice(checksum);

    Ok(bs58::encode(payload).into_string())
}

/// Decode Base58 to bytes
///
/// # Arguments
/// * `input` - The Base58 string to decode
/// * `alphabet` - The Base58 alphabet variant expected
pub fn base58_decode(input: &str, alphabet: Base58Alphabet) -> CryptoResult<Vec<u8>> {
    let input = input.trim();

    match alphabet {
        Base58Alphabet::Bitcoin => bs58::decode(input)
            .into_vec()
            .map_err(|e| CryptoError::DecodingError(format!("Invalid Base58: {}", e))),
        Base58Alphabet::Ripple => bs58::decode(input)
            .with_alphabet(bs58::Alphabet::RIPPLE)
            .into_vec()
            .map_err(|e| CryptoError::DecodingError(format!("Invalid Base58 (Ripple): {}", e))),
        Base58Alphabet::Flickr => bs58::decode(input)
            .with_alphabet(bs58::Alphabet::FLICKR)
            .into_vec()
            .map_err(|e| CryptoError::DecodingError(format!("Invalid Base58 (Flickr): {}", e))),
    }
}

/// Decode Base58Check (verifies checksum)
pub fn base58check_decode(input: &str) -> CryptoResult<(u8, Vec<u8>)> {
    use sha2::{Digest, Sha256};

    let decoded = base58_decode(input, Base58Alphabet::Bitcoin)?;

    if decoded.len() < 5 {
        return Err(CryptoError::DecodingError(
            "Base58Check input too short".to_string(),
        ));
    }

    let (payload, checksum) = decoded.split_at(decoded.len() - 4);

    // Verify checksum
    let hash1 = Sha256::digest(payload);
    let hash2 = Sha256::digest(&hash1);

    if &hash2[..4] != checksum {
        return Err(CryptoError::DecodingError(
            "Base58Check checksum mismatch".to_string(),
        ));
    }

    let version = payload[0];
    let data = payload[1..].to_vec();

    Ok((version, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base58_roundtrip() {
        let original = b"Hello, World!";
        let encoded = base58_encode(original, Base58Alphabet::Bitcoin).unwrap();
        let decoded = base58_decode(&encoded, Base58Alphabet::Bitcoin).unwrap();
        assert_eq!(original.to_vec(), decoded);
    }

    #[test]
    fn test_base58check_roundtrip() {
        let original = b"Hello";
        let version = 0x00;
        let encoded = base58check_encode(original, version).unwrap();
        let (decoded_version, decoded_data) = base58check_decode(&encoded).unwrap();
        assert_eq!(version, decoded_version);
        assert_eq!(original.to_vec(), decoded_data);
    }
}
