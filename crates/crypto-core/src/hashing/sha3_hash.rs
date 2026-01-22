//! SHA-3 family hash functions
//!
//! Includes SHA3-224, SHA3-256, SHA3-384, SHA3-512, and Keccak variants.
//! Standardized in FIPS 202.

use sha3::{Digest, Keccak256, Keccak512, Sha3_224, Sha3_256, Sha3_384, Sha3_512};

/// Compute SHA3-224 hash of data
pub fn sha3_224_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha3_224::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA3-224 hash and return as hex string
pub fn sha3_224_hex(data: &[u8]) -> String {
    hex::encode(sha3_224_hash(data))
}

/// Compute SHA3-256 hash of data
pub fn sha3_256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA3-256 hash and return as hex string
pub fn sha3_256_hex(data: &[u8]) -> String {
    hex::encode(sha3_256_hash(data))
}

/// Compute SHA3-384 hash of data
pub fn sha3_384_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha3_384::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA3-384 hash and return as hex string
pub fn sha3_384_hex(data: &[u8]) -> String {
    hex::encode(sha3_384_hash(data))
}

/// Compute SHA3-512 hash of data
pub fn sha3_512_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha3_512::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA3-512 hash and return as hex string
pub fn sha3_512_hex(data: &[u8]) -> String {
    hex::encode(sha3_512_hash(data))
}

/// Compute Keccak-256 hash of data (Ethereum-style, pre-FIPS padding)
pub fn keccak256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute Keccak-256 hash and return as hex string
pub fn keccak256_hex(data: &[u8]) -> String {
    hex::encode(keccak256_hash(data))
}

/// Compute Keccak-512 hash of data
pub fn keccak512_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Keccak512::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute Keccak-512 hash and return as hex string
pub fn keccak512_hex(data: &[u8]) -> String {
    hex::encode(keccak512_hash(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha3_256_known_vectors() {
        // NIST test vectors
        assert_eq!(
            sha3_256_hex(b"abc"),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            sha3_256_hex(b""),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn test_sha3_512_known_vectors() {
        assert_eq!(
            sha3_512_hex(b"abc"),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn test_keccak256_known_vectors() {
        // Ethereum uses Keccak-256 (pre-FIPS)
        assert_eq!(
            keccak256_hex(b""),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }
}
