//! Message Authentication Codes (MAC)
//!
//! Includes HMAC with various hash algorithms.

mod hmac_impl;

pub use hmac_impl::*;

use crate::{hashing::HashAlgorithm, CryptoError, CryptoResult};
use serde::{Deserialize, Serialize};

/// Supported MAC algorithms
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MacAlgorithm {
    HmacMd5,
    HmacSha1,
    HmacSha224,
    HmacSha256,
    HmacSha384,
    HmacSha512,
    HmacSha3_256,
    HmacSha3_512,
    HmacBlake2b512,
    HmacBlake2s256,
    HmacBlake3,
}

impl MacAlgorithm {
    /// Get the underlying hash algorithm
    pub fn hash_algorithm(&self) -> HashAlgorithm {
        match self {
            MacAlgorithm::HmacMd5 => HashAlgorithm::Md5,
            MacAlgorithm::HmacSha1 => HashAlgorithm::Sha1,
            MacAlgorithm::HmacSha224 => HashAlgorithm::Sha224,
            MacAlgorithm::HmacSha256 => HashAlgorithm::Sha256,
            MacAlgorithm::HmacSha384 => HashAlgorithm::Sha384,
            MacAlgorithm::HmacSha512 => HashAlgorithm::Sha512,
            MacAlgorithm::HmacSha3_256 => HashAlgorithm::Sha3_256,
            MacAlgorithm::HmacSha3_512 => HashAlgorithm::Sha3_512,
            MacAlgorithm::HmacBlake2b512 => HashAlgorithm::Blake2b512,
            MacAlgorithm::HmacBlake2s256 => HashAlgorithm::Blake2s256,
            MacAlgorithm::HmacBlake3 => HashAlgorithm::Blake3,
        }
    }

    /// Get the output size in bytes
    pub fn output_size(&self) -> usize {
        self.hash_algorithm().output_size()
    }
}

/// Compute MAC using specified algorithm
pub fn compute_mac(key: &[u8], data: &[u8], algorithm: MacAlgorithm) -> CryptoResult<Vec<u8>> {
    match algorithm {
        MacAlgorithm::HmacMd5 => hmac_md5(key, data),
        MacAlgorithm::HmacSha1 => hmac_sha1(key, data),
        MacAlgorithm::HmacSha224 => hmac_sha224(key, data),
        MacAlgorithm::HmacSha256 => hmac_sha256(key, data),
        MacAlgorithm::HmacSha384 => hmac_sha384(key, data),
        MacAlgorithm::HmacSha512 => hmac_sha512(key, data),
        MacAlgorithm::HmacSha3_256 => hmac_sha3_256(key, data),
        MacAlgorithm::HmacSha3_512 => hmac_sha3_512(key, data),
        MacAlgorithm::HmacBlake2b512 => {
            Ok(crate::hashing::blake2b512_keyed(key, data))
        }
        MacAlgorithm::HmacBlake2s256 => {
            Ok(crate::hashing::blake2s256_keyed(key, data))
        }
        MacAlgorithm::HmacBlake3 => {
            if key.len() != 32 {
                return Err(CryptoError::InvalidKey(
                    "BLAKE3 keyed mode requires exactly 32 bytes".to_string(),
                ));
            }
            let key_array: [u8; 32] = key.try_into().unwrap();
            Ok(crate::hashing::blake3_keyed(&key_array, data))
        }
    }
}

/// Verify MAC
pub fn verify_mac(
    key: &[u8],
    data: &[u8],
    expected_mac: &[u8],
    algorithm: MacAlgorithm,
) -> CryptoResult<bool> {
    let computed = compute_mac(key, data, algorithm)?;

    // Constant-time comparison
    if computed.len() != expected_mac.len() {
        return Ok(false);
    }

    let mut diff = 0u8;
    for (a, b) in computed.iter().zip(expected_mac.iter()) {
        diff |= a ^ b;
    }

    Ok(diff == 0)
}
