//! RIPEMD-160 hash function
//!
//! RIPEMD-160 is a 160-bit cryptographic hash function developed in
//! Europe as part of the RIPE project. It's commonly used in Bitcoin
//! addresses (as part of Hash160 = RIPEMD160(SHA256(x))).

use ripemd::{Digest, Ripemd160};

/// Compute RIPEMD-160 hash of data
pub fn ripemd160_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Ripemd160::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Compute RIPEMD-160 hash and return as hex string
pub fn ripemd160_hex(data: &[u8]) -> String {
    hex::encode(ripemd160_hash(data))
}

/// Compute Bitcoin-style Hash160 (RIPEMD160(SHA256(x)))
pub fn hash160(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest as Sha2Digest, Sha256};

    let sha256_result = Sha256::digest(data);
    ripemd160_hash(&sha256_result)
}

/// Compute Hash160 and return as hex string
pub fn hash160_hex(data: &[u8]) -> String {
    hex::encode(hash160(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ripemd160_known_vectors() {
        // Official RIPEMD-160 test vectors
        assert_eq!(
            ripemd160_hex(b""),
            "9c1185a5c5e9fc54612808977ee8f548b2258d31"
        );
        assert_eq!(
            ripemd160_hex(b"a"),
            "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"
        );
        assert_eq!(
            ripemd160_hex(b"abc"),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        assert_eq!(
            ripemd160_hex(b"message digest"),
            "5d0689ef49d2fae572b881b123a85ffa21595f36"
        );
    }

    #[test]
    fn test_hash160() {
        // Bitcoin-style Hash160
        let pubkey = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        let hash = hash160_hex(&pubkey);
        assert_eq!(hash, "751e76e8199196d454941c45d1b3a323f1433bd6");
    }
}
