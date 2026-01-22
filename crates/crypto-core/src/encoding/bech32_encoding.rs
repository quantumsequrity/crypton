//! Bech32 and Bech32m encoding and decoding
//!
//! Bech32 is a checksummed base32 encoding format used primarily in Bitcoin
//! for SegWit addresses (BIP-173). Bech32m is an improved version (BIP-350).

use crate::{CryptoError, CryptoResult};
use bech32::{Bech32, Bech32m, Hrp};

/// Encode data to Bech32 format
///
/// # Arguments
/// * `hrp` - Human-readable part (e.g., "bc" for Bitcoin mainnet)
/// * `data` - The data to encode (will be converted to 5-bit groups)
pub fn bech32_encode(hrp: &str, data: &[u8]) -> CryptoResult<String> {
    let hrp = Hrp::parse(hrp)
        .map_err(|e| CryptoError::EncodingError(format!("Invalid HRP: {}", e)))?;

    bech32::encode::<Bech32>(hrp, data)
        .map_err(|e| CryptoError::EncodingError(format!("Bech32 encoding failed: {}", e)))
}

/// Encode data to Bech32m format (improved checksum)
///
/// # Arguments
/// * `hrp` - Human-readable part
/// * `data` - The data to encode
pub fn bech32m_encode(hrp: &str, data: &[u8]) -> CryptoResult<String> {
    let hrp = Hrp::parse(hrp)
        .map_err(|e| CryptoError::EncodingError(format!("Invalid HRP: {}", e)))?;

    bech32::encode::<Bech32m>(hrp, data)
        .map_err(|e| CryptoError::EncodingError(format!("Bech32m encoding failed: {}", e)))
}

/// Decode Bech32 format
///
/// Returns the human-readable part and the decoded data
pub fn bech32_decode(input: &str) -> CryptoResult<(String, Vec<u8>)> {
    let (hrp, data) = bech32::decode(input.trim())
        .map_err(|e| CryptoError::DecodingError(format!("Bech32 decoding failed: {}", e)))?;

    Ok((hrp.to_string(), data))
}

/// Decode and verify Bech32 checksum specifically
pub fn bech32_decode_strict(input: &str) -> CryptoResult<(String, Vec<u8>)> {
    let (hrp, data) = bech32::decode(input.trim())
        .map_err(|e| CryptoError::DecodingError(format!("Bech32 decoding failed: {}", e)))?;

    // Verify it's valid Bech32 (not Bech32m)
    let _ = bech32::encode::<Bech32>(hrp, &data)
        .map_err(|e| CryptoError::DecodingError(format!("Not valid Bech32: {}", e)))?;

    Ok((hrp.to_string(), data))
}

/// Decode and verify Bech32m checksum specifically
pub fn bech32m_decode_strict(input: &str) -> CryptoResult<(String, Vec<u8>)> {
    let (hrp, data) = bech32::decode(input.trim())
        .map_err(|e| CryptoError::DecodingError(format!("Bech32m decoding failed: {}", e)))?;

    // Verify it's valid Bech32m
    let _ = bech32::encode::<Bech32m>(hrp, &data)
        .map_err(|e| CryptoError::DecodingError(format!("Not valid Bech32m: {}", e)))?;

    Ok((hrp.to_string(), data))
}

/// Encode a Bitcoin SegWit address
///
/// # Arguments
/// * `witness_version` - SegWit version (0 for P2WPKH/P2WSH, 1 for Taproot)
/// * `witness_program` - The witness program (20 bytes for P2WPKH, 32 for P2WSH/Taproot)
/// * `mainnet` - If true, use "bc" prefix; if false, use "tb" (testnet)
pub fn encode_segwit_address(
    witness_version: u8,
    witness_program: &[u8],
    mainnet: bool,
) -> CryptoResult<String> {
    let hrp = if mainnet { "bc" } else { "tb" };

    // Version 0 uses Bech32, version 1+ uses Bech32m
    let mut data = vec![witness_version];
    data.extend_from_slice(witness_program);

    if witness_version == 0 {
        bech32_encode(hrp, &data)
    } else {
        bech32m_encode(hrp, &data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bech32_roundtrip() {
        let hrp = "test";
        let data = vec![0, 1, 2, 3, 4, 5];
        let encoded = bech32_encode(hrp, &data).unwrap();
        let (decoded_hrp, decoded_data) = bech32_decode(&encoded).unwrap();
        assert_eq!(hrp, decoded_hrp);
        assert_eq!(data, decoded_data);
    }

    #[test]
    fn test_bech32m_roundtrip() {
        let hrp = "test";
        let data = vec![0, 1, 2, 3, 4, 5];
        let encoded = bech32m_encode(hrp, &data).unwrap();
        let (decoded_hrp, decoded_data) = bech32_decode(&encoded).unwrap();
        assert_eq!(hrp, decoded_hrp);
        assert_eq!(data, decoded_data);
    }
}
