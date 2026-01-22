//! SHA-2 family hash functions
//!
//! Includes SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, and SHA-512/256.
//! Standardized in FIPS 180-4.

use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

/// Compute SHA-224 hash of data
pub fn sha224_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha224::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA-224 hash and return as hex string
pub fn sha224_hex(data: &[u8]) -> String {
    hex::encode(sha224_hash(data))
}

/// Compute SHA-256 hash of data
pub fn sha256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA-256 hash and return as hex string
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_hash(data))
}

/// Compute SHA-384 hash of data
pub fn sha384_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha384::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA-384 hash and return as hex string
pub fn sha384_hex(data: &[u8]) -> String {
    hex::encode(sha384_hash(data))
}

/// Compute SHA-512 hash of data
pub fn sha512_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA-512 hash and return as hex string
pub fn sha512_hex(data: &[u8]) -> String {
    hex::encode(sha512_hash(data))
}

/// Compute SHA-512/224 hash of data
pub fn sha512_224_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha512_224::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA-512/224 hash and return as hex string
pub fn sha512_224_hex(data: &[u8]) -> String {
    hex::encode(sha512_224_hash(data))
}

/// Compute SHA-512/256 hash of data
pub fn sha512_256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha512_256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA-512/256 hash and return as hex string
pub fn sha512_256_hex(data: &[u8]) -> String {
    hex::encode(sha512_256_hash(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_known_vectors() {
        // FIPS 180-4 test vectors
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_sha512_known_vectors() {
        assert_eq!(
            sha512_hex(b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn test_sha224_known_vectors() {
        assert_eq!(
            sha224_hex(b"abc"),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
    }

    #[test]
    fn test_sha384_known_vectors() {
        assert_eq!(
            sha384_hex(b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }
}
