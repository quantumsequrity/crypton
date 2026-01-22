//! SHA-1 hash function
//!
//! WARNING: SHA-1 is cryptographically broken and should NOT be used for security.
//! It is included only for legacy compatibility.

use sha1::{Digest, Sha1};

/// Compute SHA-1 hash of data
///
/// # Warning
/// SHA-1 is broken and should not be used for cryptographic purposes.
/// Use SHA-256 or better for security applications.
pub fn sha1_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute SHA-1 hash and return as hex string
pub fn sha1_hex(data: &[u8]) -> String {
    hex::encode(sha1_hash(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha1_known_vectors() {
        // FIPS 180-4 test vectors
        assert_eq!(
            sha1_hex(b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            sha1_hex(b""),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }
}
