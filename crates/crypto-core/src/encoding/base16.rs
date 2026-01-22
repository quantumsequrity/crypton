//! Hexadecimal (Base16) encoding and decoding

use crate::{CryptoError, CryptoResult};

/// Encode bytes to hexadecimal
///
/// # Arguments
/// * `data` - The data to encode
/// * `uppercase` - If true, use uppercase letters (A-F)
pub fn hex_encode(data: &[u8], uppercase: bool) -> CryptoResult<String> {
    if uppercase {
        Ok(hex::encode_upper(data))
    } else {
        Ok(hex::encode(data))
    }
}

/// Encode bytes to hexadecimal with optional prefix
pub fn hex_encode_prefixed(data: &[u8], prefix: &str, uppercase: bool) -> CryptoResult<String> {
    let encoded = if uppercase {
        hex::encode_upper(data)
    } else {
        hex::encode(data)
    };
    Ok(format!("{}{}", prefix, encoded))
}

/// Decode hexadecimal to bytes
///
/// # Arguments
/// * `input` - The hex string to decode (with or without 0x prefix)
pub fn hex_decode(input: &str) -> CryptoResult<Vec<u8>> {
    let input = input.trim();

    // Handle 0x prefix
    let input = input.strip_prefix("0x").unwrap_or(input);
    let input = input.strip_prefix("0X").unwrap_or(input);

    // Remove any spaces or common separators
    let cleaned: String = input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();

    hex::decode(&cleaned).map_err(|e| CryptoError::DecodingError(format!("Invalid hex: {}", e)))
}

/// Format hex string with separators
pub fn hex_format(data: &[u8], separator: &str, group_size: usize, uppercase: bool) -> String {
    let hex = if uppercase {
        hex::encode_upper(data)
    } else {
        hex::encode(data)
    };

    if group_size == 0 || separator.is_empty() {
        return hex;
    }

    hex.as_bytes()
        .chunks(group_size)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join(separator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_roundtrip() {
        let original = b"Hello, World!";
        let encoded = hex_encode(original, false).unwrap();
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(original.to_vec(), decoded);
    }

    #[test]
    fn test_hex_with_prefix() {
        let data = b"\xde\xad\xbe\xef";
        let encoded = hex_encode_prefixed(data, "0x", false).unwrap();
        assert_eq!(encoded, "0xdeadbeef");

        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data.to_vec());
    }

    #[test]
    fn test_hex_uppercase() {
        let data = b"\xde\xad\xbe\xef";
        let encoded = hex_encode(data, true).unwrap();
        assert_eq!(encoded, "DEADBEEF");
    }

    #[test]
    fn test_hex_format() {
        let data = b"\xde\xad\xbe\xef";
        let formatted = hex_format(data, " ", 2, false);
        assert_eq!(formatted, "de ad be ef");
    }
}
