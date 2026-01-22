//! Binary and Octal encoding/decoding

use crate::{CryptoError, CryptoResult};

/// Encode bytes to binary string (8 bits per byte, space separated)
pub fn binary_encode(data: &[u8]) -> CryptoResult<String> {
    Ok(data
        .iter()
        .map(|b| format!("{:08b}", b))
        .collect::<Vec<_>>()
        .join(" "))
}

/// Encode bytes to binary string without spaces
pub fn binary_encode_compact(data: &[u8]) -> CryptoResult<String> {
    Ok(data.iter().map(|b| format!("{:08b}", b)).collect())
}

/// Decode binary string to bytes
pub fn binary_decode(input: &str) -> CryptoResult<Vec<u8>> {
    // Remove spaces and other separators
    let cleaned: String = input.chars().filter(|c| *c == '0' || *c == '1').collect();

    if cleaned.len() % 8 != 0 {
        return Err(CryptoError::DecodingError(format!(
            "Binary string length ({}) is not a multiple of 8",
            cleaned.len()
        )));
    }

    cleaned
        .as_bytes()
        .chunks(8)
        .map(|chunk| {
            let s = std::str::from_utf8(chunk).unwrap();
            u8::from_str_radix(s, 2)
                .map_err(|e| CryptoError::DecodingError(format!("Invalid binary: {}", e)))
        })
        .collect()
}

/// Encode bytes to octal string (3 digits per byte, space separated)
pub fn octal_encode(data: &[u8]) -> CryptoResult<String> {
    Ok(data
        .iter()
        .map(|b| format!("{:03o}", b))
        .collect::<Vec<_>>()
        .join(" "))
}

/// Decode octal string to bytes
pub fn octal_decode(input: &str) -> CryptoResult<Vec<u8>> {
    // Split by spaces or handle continuous string
    if input.contains(' ') || input.contains('\t') {
        input
            .split_whitespace()
            .map(|s| {
                let value = u16::from_str_radix(s.trim(), 8)
                    .map_err(|e| CryptoError::DecodingError(format!("Invalid octal '{}': {}", s, e)))?;
                if value > 255 {
                    return Err(CryptoError::DecodingError(format!(
                        "Octal value {} exceeds byte range",
                        s
                    )));
                }
                Ok(value as u8)
            })
            .collect()
    } else {
        // Assume 3 digits per byte
        let cleaned: String = input.chars().filter(|c| c.is_ascii_digit()).collect();
        if cleaned.len() % 3 != 0 {
            return Err(CryptoError::DecodingError(
                "Octal string length is not a multiple of 3".to_string(),
            ));
        }
        cleaned
            .as_bytes()
            .chunks(3)
            .map(|chunk| {
                let s = std::str::from_utf8(chunk).unwrap();
                let value = u16::from_str_radix(s, 8)
                    .map_err(|e| CryptoError::DecodingError(format!("Invalid octal '{}': {}", s, e)))?;
                if value > 255 {
                    return Err(CryptoError::DecodingError(format!(
                        "Octal value {} exceeds byte range",
                        s
                    )));
                }
                Ok(value as u8)
            })
            .collect()
    }
}

/// Convert integer to binary string
pub fn int_to_binary(value: u64, bits: Option<usize>) -> String {
    match bits {
        Some(b) => format!("{:0width$b}", value, width = b),
        None => format!("{:b}", value),
    }
}

/// Convert integer to octal string
pub fn int_to_octal(value: u64) -> String {
    format!("{:o}", value)
}

/// Parse binary string to integer
pub fn binary_to_int(input: &str) -> CryptoResult<u64> {
    let cleaned: String = input.chars().filter(|c| *c == '0' || *c == '1').collect();

    u64::from_str_radix(&cleaned, 2)
        .map_err(|e| CryptoError::DecodingError(format!("Invalid binary integer: {}", e)))
}

/// Parse octal string to integer
pub fn octal_to_int(input: &str) -> CryptoResult<u64> {
    let cleaned: String = input
        .trim()
        .strip_prefix("0o")
        .unwrap_or(input.trim())
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();

    u64::from_str_radix(&cleaned, 8)
        .map_err(|e| CryptoError::DecodingError(format!("Invalid octal integer: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_binary_roundtrip() {
        let original = b"Hello";
        let encoded = binary_encode(original).unwrap();
        let decoded = binary_decode(&encoded).unwrap();
        assert_eq!(original.to_vec(), decoded);
    }

    #[test]
    fn test_binary_known_values() {
        let data = b"A";
        let encoded = binary_encode(data).unwrap();
        assert_eq!(encoded, "01000001");
    }

    #[test]
    fn test_octal_roundtrip() {
        let original = b"Hello";
        let encoded = octal_encode(original).unwrap();
        let decoded = octal_decode(&encoded).unwrap();
        assert_eq!(original.to_vec(), decoded);
    }

    #[test]
    fn test_int_conversions() {
        assert_eq!(int_to_binary(255, Some(8)), "11111111");
        assert_eq!(int_to_octal(255), "377");
        assert_eq!(binary_to_int("11111111").unwrap(), 255);
        assert_eq!(octal_to_int("377").unwrap(), 255);
    }
}
