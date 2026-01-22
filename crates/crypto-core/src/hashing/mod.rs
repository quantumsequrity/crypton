//! Cryptographic hash functions
//!
//! Supports MD5, SHA-1, SHA-2, SHA-3, BLAKE2, BLAKE3, RIPEMD-160, and Keccak.

mod md5_hash;
mod sha1_hash;
mod sha2_hash;
mod sha3_hash;
mod blake2_hash;
mod blake3_hash;
mod ripemd_hash;

pub use md5_hash::*;
pub use sha1_hash::*;
pub use sha2_hash::*;
pub use sha3_hash::*;
pub use blake2_hash::*;
pub use blake3_hash::*;
pub use ripemd_hash::*;

use crate::{CryptoError, CryptoResult};
use serde::{Deserialize, Serialize};

/// Supported hash algorithms
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HashAlgorithm {
    // Legacy (insecure for cryptographic use)
    Md5,
    Sha1,

    // SHA-2 family
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,

    // SHA-3 family
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Keccak256,
    Keccak512,

    // BLAKE family
    Blake2s256,
    Blake2b256,
    Blake2b384,
    Blake2b512,
    Blake3,

    // RIPEMD
    Ripemd160,
}

impl HashAlgorithm {
    /// Get the output size in bytes for this algorithm
    pub fn output_size(&self) -> usize {
        match self {
            HashAlgorithm::Md5 => 16,
            HashAlgorithm::Sha1 => 20,
            HashAlgorithm::Sha224 => 28,
            HashAlgorithm::Sha256 => 32,
            HashAlgorithm::Sha384 => 48,
            HashAlgorithm::Sha512 => 64,
            HashAlgorithm::Sha512_224 => 28,
            HashAlgorithm::Sha512_256 => 32,
            HashAlgorithm::Sha3_224 => 28,
            HashAlgorithm::Sha3_256 => 32,
            HashAlgorithm::Sha3_384 => 48,
            HashAlgorithm::Sha3_512 => 64,
            HashAlgorithm::Keccak256 => 32,
            HashAlgorithm::Keccak512 => 64,
            HashAlgorithm::Blake2s256 => 32,
            HashAlgorithm::Blake2b256 => 32,
            HashAlgorithm::Blake2b384 => 48,
            HashAlgorithm::Blake2b512 => 64,
            HashAlgorithm::Blake3 => 32,
            HashAlgorithm::Ripemd160 => 20,
        }
    }

    /// Get the block size in bytes for this algorithm
    pub fn block_size(&self) -> usize {
        match self {
            HashAlgorithm::Md5 => 64,
            HashAlgorithm::Sha1 => 64,
            HashAlgorithm::Sha224 | HashAlgorithm::Sha256 => 64,
            HashAlgorithm::Sha384 | HashAlgorithm::Sha512 => 128,
            HashAlgorithm::Sha512_224 | HashAlgorithm::Sha512_256 => 128,
            HashAlgorithm::Sha3_224 => 144,
            HashAlgorithm::Sha3_256 => 136,
            HashAlgorithm::Sha3_384 => 104,
            HashAlgorithm::Sha3_512 => 72,
            HashAlgorithm::Keccak256 => 136,
            HashAlgorithm::Keccak512 => 72,
            HashAlgorithm::Blake2s256 => 64,
            HashAlgorithm::Blake2b256 | HashAlgorithm::Blake2b384 | HashAlgorithm::Blake2b512 => {
                128
            }
            HashAlgorithm::Blake3 => 64,
            HashAlgorithm::Ripemd160 => 64,
        }
    }

    /// Check if this algorithm is considered cryptographically broken
    pub fn is_deprecated(&self) -> bool {
        matches!(self, HashAlgorithm::Md5 | HashAlgorithm::Sha1)
    }
}

/// Compute hash of data using the specified algorithm
pub fn hash(data: &[u8], algorithm: HashAlgorithm) -> CryptoResult<Vec<u8>> {
    match algorithm {
        HashAlgorithm::Md5 => Ok(md5_hash(data)),
        HashAlgorithm::Sha1 => Ok(sha1_hash(data)),
        HashAlgorithm::Sha224 => Ok(sha224_hash(data)),
        HashAlgorithm::Sha256 => Ok(sha256_hash(data)),
        HashAlgorithm::Sha384 => Ok(sha384_hash(data)),
        HashAlgorithm::Sha512 => Ok(sha512_hash(data)),
        HashAlgorithm::Sha512_224 => Ok(sha512_224_hash(data)),
        HashAlgorithm::Sha512_256 => Ok(sha512_256_hash(data)),
        HashAlgorithm::Sha3_224 => Ok(sha3_224_hash(data)),
        HashAlgorithm::Sha3_256 => Ok(sha3_256_hash(data)),
        HashAlgorithm::Sha3_384 => Ok(sha3_384_hash(data)),
        HashAlgorithm::Sha3_512 => Ok(sha3_512_hash(data)),
        HashAlgorithm::Keccak256 => Ok(keccak256_hash(data)),
        HashAlgorithm::Keccak512 => Ok(keccak512_hash(data)),
        HashAlgorithm::Blake2s256 => Ok(blake2s256_hash(data)),
        HashAlgorithm::Blake2b256 => Ok(blake2b256_hash(data)),
        HashAlgorithm::Blake2b384 => Ok(blake2b384_hash(data)),
        HashAlgorithm::Blake2b512 => Ok(blake2b512_hash(data)),
        HashAlgorithm::Blake3 => Ok(blake3_hash(data)),
        HashAlgorithm::Ripemd160 => Ok(ripemd160_hash(data)),
    }
}

/// Compute hash and return as hex string
pub fn hash_hex(data: &[u8], algorithm: HashAlgorithm) -> CryptoResult<String> {
    let result = hash(data, algorithm)?;
    Ok(hex::encode(result))
}
