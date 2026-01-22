//! BLAKE2 hash functions
//!
//! BLAKE2 is a cryptographic hash function faster than MD5 and SHA-1,
//! and as secure as SHA-3. Standardized in RFC 7693.

use blake2::{Blake2b512, Blake2s256, Digest};

/// Compute BLAKE2s-256 hash of data
///
/// BLAKE2s is optimized for 8-32 bit platforms
pub fn blake2s256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Blake2s256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute BLAKE2s-256 hash and return as hex string
pub fn blake2s256_hex(data: &[u8]) -> String {
    hex::encode(blake2s256_hash(data))
}

/// Compute BLAKE2b-256 hash of data (truncated)
pub fn blake2b256_hash(data: &[u8]) -> Vec<u8> {
    use blake2::digest::consts::U32;
    use blake2::Blake2b;

    let mut hasher = Blake2b::<U32>::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute BLAKE2b-256 hash and return as hex string
pub fn blake2b256_hex(data: &[u8]) -> String {
    hex::encode(blake2b256_hash(data))
}

/// Compute BLAKE2b-384 hash of data (truncated)
pub fn blake2b384_hash(data: &[u8]) -> Vec<u8> {
    use blake2::digest::consts::U48;
    use blake2::Blake2b;

    let mut hasher = Blake2b::<U48>::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute BLAKE2b-384 hash and return as hex string
pub fn blake2b384_hex(data: &[u8]) -> String {
    hex::encode(blake2b384_hash(data))
}

/// Compute BLAKE2b-512 hash of data
///
/// BLAKE2b is optimized for 64-bit platforms
pub fn blake2b512_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Blake2b512::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute BLAKE2b-512 hash and return as hex string
pub fn blake2b512_hex(data: &[u8]) -> String {
    hex::encode(blake2b512_hash(data))
}

/// Compute keyed BLAKE2b-512 hash (MAC mode)
pub fn blake2b512_keyed(key: &[u8], data: &[u8]) -> Vec<u8> {
    use blake2::Blake2bMac512;
    use blake2::digest::Mac;

    let mut hasher = Blake2bMac512::new_from_slice(key).expect("Invalid key length");
    hasher.update(data);
    hasher.finalize().into_bytes().to_vec()
}

/// Compute keyed BLAKE2s-256 hash (MAC mode)
pub fn blake2s256_keyed(key: &[u8], data: &[u8]) -> Vec<u8> {
    use blake2::Blake2sMac256;
    use blake2::digest::Mac;

    let mut hasher = Blake2sMac256::new_from_slice(key).expect("Invalid key length");
    hasher.update(data);
    hasher.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake2b512_known_vectors() {
        // RFC 7693 test vectors
        assert_eq!(
            blake2b512_hex(b"abc"),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn test_blake2s256_known_vectors() {
        assert_eq!(
            blake2s256_hex(b"abc"),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }
}
