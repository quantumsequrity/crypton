//! BLAKE3 hash function
//!
//! BLAKE3 is a cryptographic hash function that is much faster than
//! MD5, SHA-1, SHA-2, SHA-3, and even BLAKE2, while being at least
//! as secure as SHA-3.

/// Compute BLAKE3 hash of data (default 256-bit output)
pub fn blake3_hash(data: &[u8]) -> Vec<u8> {
    blake3::hash(data).as_bytes().to_vec()
}

/// Compute BLAKE3 hash and return as hex string
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Compute BLAKE3 hash with custom output length
pub fn blake3_hash_xof(data: &[u8], output_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data);
    let mut output = vec![0u8; output_len];
    hasher.finalize_xof().fill(&mut output);
    output
}

/// Compute keyed BLAKE3 hash (MAC mode)
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    blake3::keyed_hash(key, data).as_bytes().to_vec()
}

/// Derive key using BLAKE3 KDF
pub fn blake3_derive_key(context: &str, key_material: &[u8], output_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(key_material);
    let mut output = vec![0u8; output_len];
    hasher.finalize_xof().fill(&mut output);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake3_known_vectors() {
        // BLAKE3 test vectors from official test suite
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn test_blake3_xof() {
        let output = blake3_hash_xof(b"test", 64);
        assert_eq!(output.len(), 64);
    }

    #[test]
    fn test_blake3_keyed() {
        let key = [0u8; 32];
        let output = blake3_keyed(&key, b"test");
        assert_eq!(output.len(), 32);
    }
}
