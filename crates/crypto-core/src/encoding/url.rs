//! URL (Percent) encoding and decoding
//!
//! RFC 3986 compliant percent-encoding for URLs.

use crate::{CryptoError, CryptoResult};

/// Characters that don't need encoding in URLs (unreserved characters)
const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";

/// URL encode a string
///
/// Encodes all characters except unreserved characters (RFC 3986)
pub fn url_encode(input: &str) -> String {
    let mut result = String::with_capacity(input.len() * 3);

    for byte in input.bytes() {
        if UNRESERVED.contains(&byte) {
            result.push(byte as char);
        } else {
            result.push_str(&format!("%{:02X}", byte));
        }
    }

    result
}

/// URL encode with space as + (application/x-www-form-urlencoded)
pub fn url_encode_form(input: &str) -> String {
    let mut result = String::with_capacity(input.len() * 3);

    for byte in input.bytes() {
        if UNRESERVED.contains(&byte) {
            result.push(byte as char);
        } else if byte == b' ' {
            result.push('+');
        } else {
            result.push_str(&format!("%{:02X}", byte));
        }
    }

    result
}

/// URL encode bytes
pub fn url_encode_bytes(data: &[u8]) -> CryptoResult<String> {
    let mut result = String::with_capacity(data.len() * 3);

    for &byte in data {
        if UNRESERVED.contains(&byte) {
            result.push(byte as char);
        } else {
            result.push_str(&format!("%{:02X}", byte));
        }
    }

    Ok(result)
}

/// URL decode a string
pub fn url_decode(input: &str) -> CryptoResult<String> {
    let bytes = url_decode_to_bytes(input)?;
    String::from_utf8(bytes)
        .map_err(|e| CryptoError::DecodingError(format!("Invalid UTF-8 in URL: {}", e)))
}

/// URL decode to bytes
pub fn url_decode_to_bytes(input: &str) -> CryptoResult<Vec<u8>> {
    let mut result = Vec::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() != 2 {
                return Err(CryptoError::DecodingError(
                    "Invalid percent encoding: incomplete sequence".to_string(),
                ));
            }
            let byte = u8::from_str_radix(&hex, 16).map_err(|_| {
                CryptoError::DecodingError(format!("Invalid hex in percent encoding: {}", hex))
            })?;
            result.push(byte);
        } else if c == '+' {
            // Handle + as space (form encoding)
            result.push(b' ');
        } else {
            result.push(c as u8);
        }
    }

    Ok(result)
}

/// Encode URL component (more aggressive encoding)
pub fn url_encode_component(input: &str) -> String {
    // Encode everything except alphanumeric and -_.!~*'()
    let safe: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()";
    let mut result = String::with_capacity(input.len() * 3);

    for byte in input.bytes() {
        if safe.contains(&byte) {
            result.push(byte as char);
        } else {
            result.push_str(&format!("%{:02X}", byte));
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_encode_decode() {
        let original = "Hello World!";
        let encoded = url_encode(original);
        assert_eq!(encoded, "Hello%20World%21");

        let decoded = url_decode(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_url_encode_form() {
        let original = "Hello World";
        let encoded = url_encode_form(original);
        assert_eq!(encoded, "Hello+World");

        let decoded = url_decode(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_url_encode_unicode() {
        let original = "Hello, ";
        let encoded = url_encode(original);
        let decoded = url_decode(&encoded).unwrap();
        assert_eq!(decoded, original);
    }
}
