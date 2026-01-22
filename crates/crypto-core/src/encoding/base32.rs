//! Base32 encoding and decoding

use crate::{CryptoError, CryptoResult};
use data_encoding::{BASE32, BASE32HEX, BASE32HEX_NOPAD, BASE32_NOPAD};

/// Encode bytes to Base32
///
/// # Arguments
/// * `data` - The data to encode
/// * `hex_variant` - If true, use extended hex alphabet (0-9, A-V)
pub fn base32_encode(data: &[u8], hex_variant: bool) -> CryptoResult<String> {
    if hex_variant {
        Ok(BASE32HEX.encode(data))
    } else {
        Ok(BASE32.encode(data))
    }
}

/// Encode bytes to Base32 without padding
pub fn base32_encode_nopad(data: &[u8], hex_variant: bool) -> CryptoResult<String> {
    if hex_variant {
        Ok(BASE32HEX_NOPAD.encode(data))
    } else {
        Ok(BASE32_NOPAD.encode(data))
    }
}

/// Decode Base32 to bytes
///
/// # Arguments
/// * `input` - The Base32 string to decode
/// * `hex_variant` - If true, expect extended hex alphabet
pub fn base32_decode(input: &str, hex_variant: bool) -> CryptoResult<Vec<u8>> {
    let input = input.trim().to_uppercase();

    if hex_variant {
        BASE32HEX
            .decode(input.as_bytes())
            .or_else(|_| BASE32HEX_NOPAD.decode(input.as_bytes()))
            .map_err(|e| CryptoError::DecodingError(format!("Invalid Base32Hex: {}", e)))
    } else {
        BASE32
            .decode(input.as_bytes())
            .or_else(|_| BASE32_NOPAD.decode(input.as_bytes()))
            .map_err(|e| CryptoError::DecodingError(format!("Invalid Base32: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base32_roundtrip() {
        let original = b"Hello, World!";
        let encoded = base32_encode(original, false).unwrap();
        let decoded = base32_decode(&encoded, false).unwrap();
        assert_eq!(original.to_vec(), decoded);
    }

    #[test]
    fn test_base32_known_values() {
        // RFC 4648 test vectors
        assert_eq!(base32_encode(b"", false).unwrap(), "");
        assert_eq!(base32_encode(b"f", false).unwrap(), "MY======");
        assert_eq!(base32_encode(b"fo", false).unwrap(), "MZXQ====");
        assert_eq!(base32_encode(b"foo", false).unwrap(), "MZXW6===");
        assert_eq!(base32_encode(b"foob", false).unwrap(), "MZXW6YQ=");
        assert_eq!(base32_encode(b"fooba", false).unwrap(), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar", false).unwrap(), "MZXW6YTBOI======");
    }
}
