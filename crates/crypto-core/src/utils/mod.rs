//! Cryptographic utilities
//!
//! Random byte generation, UUID, TOTP/HOTP, and other helpers.

mod random;
mod uuid_gen;
mod otp;

pub use random::*;
pub use uuid_gen::*;
pub use otp::*;

use crate::CryptoResult;

/// Convert bytes to a readable hex dump format
pub fn hex_dump(data: &[u8], bytes_per_line: usize) -> String {
    let mut result = String::new();
    let hex_width = bytes_per_line * 3 - 1;

    for (i, chunk) in data.chunks(bytes_per_line).enumerate() {
        let offset = i * bytes_per_line;

        // Offset
        result.push_str(&format!("{:08x}  ", offset));

        // Hex bytes
        let hex: String = chunk
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");
        result.push_str(&format!("{:width$}  ", hex, width = hex_width));

        // ASCII representation
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        result.push_str(&format!("|{}|", ascii));

        result.push('\n');
    }

    result
}

/// Compare two byte slices in constant time
pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }

    diff == 0
}

/// Zero out a byte slice (for sensitive data)
pub fn secure_zero(data: &mut [u8]) {
    for byte in data.iter_mut() {
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
}

/// XOR two byte slices (returns error if lengths differ)
pub fn xor_bytes(a: &[u8], b: &[u8]) -> CryptoResult<Vec<u8>> {
    if a.len() != b.len() {
        return Err(crate::CryptoError::InvalidInput(
            "XOR operands must have same length".to_string(),
        ));
    }

    Ok(a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect())
}

/// Pad data to a multiple of block_size using PKCS#7
pub fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
    let padding_len = block_size - (data.len() % block_size);
    let mut padded = data.to_vec();
    padded.extend(vec![padding_len as u8; padding_len]);
    padded
}

/// Remove PKCS#7 padding
pub fn pkcs7_unpad(data: &[u8]) -> CryptoResult<Vec<u8>> {
    if data.is_empty() {
        return Err(crate::CryptoError::InvalidInput(
            "Cannot unpad empty data".to_string(),
        ));
    }

    let padding_len = data[data.len() - 1] as usize;
    if padding_len == 0 || padding_len > data.len() {
        return Err(crate::CryptoError::InvalidInput("Invalid padding".to_string()));
    }

    // Verify all padding bytes
    for &byte in &data[data.len() - padding_len..] {
        if byte != padding_len as u8 {
            return Err(crate::CryptoError::InvalidInput("Invalid padding".to_string()));
        }
    }

    Ok(data[..data.len() - padding_len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_dump() {
        let data = b"Hello, World!";
        let dump = hex_dump(data, 8);
        assert!(dump.contains("48 65 6c 6c 6f 2c 20 57"));
    }

    #[test]
    fn test_constant_time_compare() {
        assert!(constant_time_compare(b"hello", b"hello"));
        assert!(!constant_time_compare(b"hello", b"world"));
        assert!(!constant_time_compare(b"hello", b"helloX"));
    }

    #[test]
    fn test_xor_bytes() {
        let a = [0x00, 0xFF, 0xAA];
        let b = [0xFF, 0xFF, 0x55];
        let result = xor_bytes(&a, &b).unwrap();
        assert_eq!(result, vec![0xFF, 0x00, 0xFF]);
    }

    #[test]
    fn test_pkcs7_pad_unpad() {
        let data = b"Hello";
        let padded = pkcs7_pad(data, 8);
        assert_eq!(padded.len(), 8);
        assert_eq!(padded[5..], [3, 3, 3]); // 3 bytes of padding with value 3

        let unpadded = pkcs7_unpad(&padded).unwrap();
        assert_eq!(unpadded, data);
    }
}
