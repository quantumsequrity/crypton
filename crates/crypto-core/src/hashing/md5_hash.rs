//! MD5 hash function
//!
//! WARNING: MD5 is cryptographically broken and should NOT be used for security.
//! It is included only for legacy compatibility and checksum purposes.

use md5::{Digest, Md5};

/// Compute MD5 hash of data
///
/// # Warning
/// MD5 is broken and should not be used for cryptographic purposes.
/// Use SHA-256 or better for security applications.
pub fn md5_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute MD5 hash and return as hex string
pub fn md5_hex(data: &[u8]) -> String {
    hex::encode(md5_hash(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_md5_known_vectors() {
        // RFC 1321 test vectors
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }
}
