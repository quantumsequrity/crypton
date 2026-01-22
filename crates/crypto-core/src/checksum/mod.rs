//! Checksum algorithms
//!
//! Non-cryptographic checksums for data integrity verification.
//! These should NOT be used for security purposes.

use crate::CryptoResult;
use serde::{Deserialize, Serialize};

/// Supported checksum algorithms
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChecksumAlgorithm {
    Crc32,
    Crc32c,
    Adler32,
}

/// Compute CRC32 checksum (IEEE polynomial)
pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Compute CRC32 checksum and return as hex string
pub fn crc32_hex(data: &[u8]) -> String {
    format!("{:08x}", crc32(data))
}

/// Compute Adler-32 checksum
pub fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;

    const MOD_ADLER: u32 = 65521;

    for byte in data {
        a = (a + *byte as u32) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }

    (b << 16) | a
}

/// Compute Adler-32 checksum and return as hex string
pub fn adler32_hex(data: &[u8]) -> String {
    format!("{:08x}", adler32(data))
}

/// Compute checksum using specified algorithm
pub fn compute_checksum(data: &[u8], algorithm: ChecksumAlgorithm) -> CryptoResult<u32> {
    Ok(match algorithm {
        ChecksumAlgorithm::Crc32 | ChecksumAlgorithm::Crc32c => crc32(data),
        ChecksumAlgorithm::Adler32 => adler32(data),
    })
}

/// Verify checksum
pub fn verify_checksum(data: &[u8], expected: u32, algorithm: ChecksumAlgorithm) -> bool {
    match compute_checksum(data, algorithm) {
        Ok(computed) => computed == expected,
        Err(_) => false,
    }
}

/// Luhn algorithm for credit card validation
pub fn luhn_check(number: &str) -> bool {
    let digits: Vec<u32> = number
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();

    if digits.is_empty() {
        return false;
    }

    let mut sum = 0u32;
    let mut double = false;

    for digit in digits.iter().rev() {
        let mut d = *digit;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }

    sum % 10 == 0
}

/// Generate Luhn check digit
pub fn luhn_generate(number: &str) -> Option<u32> {
    let digits: Vec<u32> = number
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();

    if digits.is_empty() {
        return None;
    }

    let mut sum = 0u32;
    let mut double = true; // Start doubling from rightmost (which will be check digit)

    for digit in digits.iter().rev() {
        let mut d = *digit;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }

    Some((10 - (sum % 10)) % 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_known_vectors() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(crc32_hex(b"123456789"), "cbf43926");
    }

    #[test]
    fn test_adler32_known_vectors() {
        assert_eq!(adler32(b"Wikipedia"), 0x11e60398);
    }

    #[test]
    fn test_luhn_check() {
        // Valid credit card numbers (test numbers)
        assert!(luhn_check("4532015112830366"));
        assert!(luhn_check("79927398713"));

        // Invalid
        assert!(!luhn_check("1234567890"));
    }

    #[test]
    fn test_luhn_generate() {
        assert_eq!(luhn_generate("7992739871"), Some(3));
    }
}
