//! Base64 encoding and decoding

use crate::{CryptoError, CryptoResult};
use base64::Engine;

/// Encode bytes to Base64
///
/// # Arguments
/// * `data` - The data to encode
/// * `url_safe` - If true, use URL-safe alphabet (no padding)
pub fn base64_encode(data: &[u8], url_safe: bool) -> CryptoResult<String> {
    if url_safe {
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data))
    } else {
        Ok(base64::engine::general_purpose::STANDARD.encode(data))
    }
}

/// Decode Base64 to bytes
///
/// # Arguments
/// * `input` - The Base64 string to decode
/// * `url_safe` - If true, expect URL-safe alphabet
pub fn base64_decode(input: &str, url_safe: bool) -> CryptoResult<Vec<u8>> {
    let input = input.trim();

    if url_safe {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(input)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
            .map_err(|e| CryptoError::DecodingError(format!("Invalid URL-safe Base64: {}", e)))
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(input)
            .map_err(|e| CryptoError::DecodingError(format!("Invalid Base64: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_roundtrip() {
        let original = b"Hello, World!";
        let encoded = base64_encode(original, false).unwrap();
        let decoded = base64_decode(&encoded, false).unwrap();
        assert_eq!(original.to_vec(), decoded);
    }

    #[test]
    fn test_base64_url_safe_roundtrip() {
        let original = b"Hello, World!";
        let encoded = base64_encode(original, true).unwrap();
        let decoded = base64_decode(&encoded, true).unwrap();
        assert_eq!(original.to_vec(), decoded);
    }

    #[test]
    fn test_base64_known_values() {
        assert_eq!(base64_encode(b"Hello", false).unwrap(), "SGVsbG8=");
        assert_eq!(base64_decode("SGVsbG8=", false).unwrap(), b"Hello".to_vec());
    }
}
