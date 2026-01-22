//! Cryptographically secure random number generation

use crate::{CryptoError, CryptoResult};

/// Generate cryptographically secure random bytes
pub fn random_bytes(length: usize) -> CryptoResult<Vec<u8>> {
    let mut buffer = vec![0u8; length];
    getrandom::getrandom(&mut buffer)
        .map_err(|e| CryptoError::RandomError(format!("Failed to generate random bytes: {}", e)))?;
    Ok(buffer)
}

/// Generate random bytes as hex string
pub fn random_hex(byte_length: usize) -> CryptoResult<String> {
    let bytes = random_bytes(byte_length)?;
    Ok(hex::encode(bytes))
}

/// Generate random bytes as base64 string
pub fn random_base64(byte_length: usize) -> CryptoResult<String> {
    use base64::Engine;
    let bytes = random_bytes(byte_length)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// Generate random bytes as URL-safe base64 string
pub fn random_base64_url(byte_length: usize) -> CryptoResult<String> {
    use base64::Engine;
    let bytes = random_bytes(byte_length)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Generate a random integer in range [min, max]
pub fn random_int(min: u64, max: u64) -> CryptoResult<u64> {
    if min > max {
        return Err(CryptoError::InvalidInput(
            "min must be <= max".to_string(),
        ));
    }

    if min == max {
        return Ok(min);
    }

    let range = max - min + 1;

    // Generate random bytes and convert to u64
    let bytes = random_bytes(8)?;
    let value = u64::from_le_bytes(bytes.try_into().unwrap());

    // Reduce to range (note: this has slight bias for non-power-of-2 ranges)
    Ok(min + (value % range))
}

/// Generate a random alphanumeric string
pub fn random_alphanumeric(length: usize) -> CryptoResult<String> {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    let bytes = random_bytes(length)?;
    let result: String = bytes
        .iter()
        .map(|&b| CHARSET[(b as usize) % CHARSET.len()] as char)
        .collect();

    Ok(result)
}

/// Generate a random password with specific character requirements
pub fn random_password(
    length: usize,
    include_uppercase: bool,
    include_lowercase: bool,
    include_digits: bool,
    include_symbols: bool,
) -> CryptoResult<String> {
    let mut charset: Vec<u8> = Vec::new();

    if include_uppercase {
        charset.extend(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }
    if include_lowercase {
        charset.extend(b"abcdefghijklmnopqrstuvwxyz");
    }
    if include_digits {
        charset.extend(b"0123456789");
    }
    if include_symbols {
        charset.extend(b"!@#$%^&*()-_=+[]{}|;:,.<>?");
    }

    if charset.is_empty() {
        return Err(CryptoError::InvalidInput(
            "At least one character type must be included".to_string(),
        ));
    }

    let bytes = random_bytes(length)?;
    let result: String = bytes
        .iter()
        .map(|&b| charset[(b as usize) % charset.len()] as char)
        .collect();

    Ok(result)
}

/// Shuffle a vector randomly (Fisher-Yates shuffle)
pub fn random_shuffle<T: Clone>(items: &mut [T]) -> CryptoResult<()> {
    let n = items.len();
    if n <= 1 {
        return Ok(());
    }

    for i in (1..n).rev() {
        let j = random_int(0, i as u64)? as usize;
        items.swap(i, j);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_bytes() {
        let bytes = random_bytes(32).unwrap();
        assert_eq!(bytes.len(), 32);

        // Ensure not all zeros (astronomically unlikely for random)
        assert!(bytes.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_random_hex() {
        let hex = random_hex(16).unwrap();
        assert_eq!(hex.len(), 32); // 16 bytes = 32 hex chars

        // Verify it's valid hex
        hex::decode(&hex).unwrap();
    }

    #[test]
    fn test_random_int() {
        for _ in 0..100 {
            let value = random_int(10, 20).unwrap();
            assert!(value >= 10 && value <= 20);
        }
    }

    #[test]
    fn test_random_alphanumeric() {
        let s = random_alphanumeric(20).unwrap();
        assert_eq!(s.len(), 20);
        assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn test_random_password() {
        let password = random_password(16, true, true, true, true).unwrap();
        assert_eq!(password.len(), 16);
    }

    #[test]
    fn test_random_shuffle() {
        let mut items: Vec<i32> = (0..10).collect();
        let original = items.clone();

        random_shuffle(&mut items).unwrap();

        // Check same elements (just reordered)
        let mut sorted = items.clone();
        sorted.sort();
        assert_eq!(sorted, original);
    }
}
