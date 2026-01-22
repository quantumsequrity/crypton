//! Symmetric encryption algorithms
//!
//! Includes AES (ECB, CBC, CTR, GCM) and ChaCha20-Poly1305.

mod aes_modes;
mod chacha;

pub use aes_modes::*;
pub use chacha::*;

use crate::{CryptoError, CryptoResult};
use serde::{Deserialize, Serialize};

/// AES key sizes
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AesKeySize {
    Aes128,
    Aes192,
    Aes256,
}

impl AesKeySize {
    pub fn bytes(&self) -> usize {
        match self {
            AesKeySize::Aes128 => 16,
            AesKeySize::Aes192 => 24,
            AesKeySize::Aes256 => 32,
        }
    }
}

/// AES operation modes
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AesMode {
    /// Electronic Codebook - NOT recommended for most uses
    Ecb,
    /// Cipher Block Chaining - requires IV
    Cbc,
    /// Counter mode - requires nonce
    Ctr,
    /// Galois/Counter Mode - authenticated encryption
    Gcm,
}

/// Symmetric encryption algorithms
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SymmetricAlgorithm {
    Aes128Ecb,
    Aes128Cbc,
    Aes128Ctr,
    Aes128Gcm,
    Aes256Ecb,
    Aes256Cbc,
    Aes256Ctr,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl SymmetricAlgorithm {
    /// Get the required key size in bytes
    pub fn key_size(&self) -> usize {
        match self {
            SymmetricAlgorithm::Aes128Ecb
            | SymmetricAlgorithm::Aes128Cbc
            | SymmetricAlgorithm::Aes128Ctr
            | SymmetricAlgorithm::Aes128Gcm => 16,
            SymmetricAlgorithm::Aes256Ecb
            | SymmetricAlgorithm::Aes256Cbc
            | SymmetricAlgorithm::Aes256Ctr
            | SymmetricAlgorithm::Aes256Gcm
            | SymmetricAlgorithm::ChaCha20Poly1305
            | SymmetricAlgorithm::XChaCha20Poly1305 => 32,
        }
    }

    /// Get the required IV/nonce size in bytes
    pub fn iv_size(&self) -> usize {
        match self {
            SymmetricAlgorithm::Aes128Ecb | SymmetricAlgorithm::Aes256Ecb => 0,
            SymmetricAlgorithm::Aes128Cbc
            | SymmetricAlgorithm::Aes128Ctr
            | SymmetricAlgorithm::Aes256Cbc
            | SymmetricAlgorithm::Aes256Ctr => 16,
            SymmetricAlgorithm::Aes128Gcm | SymmetricAlgorithm::Aes256Gcm => 12,
            SymmetricAlgorithm::ChaCha20Poly1305 => 12,
            SymmetricAlgorithm::XChaCha20Poly1305 => 24,
        }
    }

    /// Check if this is an authenticated encryption mode
    pub fn is_authenticated(&self) -> bool {
        matches!(
            self,
            SymmetricAlgorithm::Aes128Gcm
                | SymmetricAlgorithm::Aes256Gcm
                | SymmetricAlgorithm::ChaCha20Poly1305
                | SymmetricAlgorithm::XChaCha20Poly1305
        )
    }
}

/// Encryption options
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptOptions {
    pub algorithm: SymmetricAlgorithm,
    pub key: Vec<u8>,
    pub iv: Option<Vec<u8>>,
    pub aad: Option<Vec<u8>>, // Additional Authenticated Data for AEAD modes
}

/// Encrypt data using the specified algorithm
pub fn encrypt(plaintext: &[u8], options: &EncryptOptions) -> CryptoResult<Vec<u8>> {
    validate_key_size(&options.key, options.algorithm)?;

    match options.algorithm {
        SymmetricAlgorithm::Aes128Ecb | SymmetricAlgorithm::Aes256Ecb => {
            aes_ecb_encrypt(plaintext, &options.key)
        }
        SymmetricAlgorithm::Aes128Cbc | SymmetricAlgorithm::Aes256Cbc => {
            let iv = get_iv(options, 16)?;
            aes_cbc_encrypt(plaintext, &options.key, &iv)
        }
        SymmetricAlgorithm::Aes128Ctr | SymmetricAlgorithm::Aes256Ctr => {
            let iv = get_iv(options, 16)?;
            aes_ctr_encrypt(plaintext, &options.key, &iv)
        }
        SymmetricAlgorithm::Aes128Gcm | SymmetricAlgorithm::Aes256Gcm => {
            let nonce = get_iv(options, 12)?;
            let aad = options.aad.as_deref().unwrap_or(&[]);
            aes_gcm_encrypt(plaintext, &options.key, &nonce, aad)
        }
        SymmetricAlgorithm::ChaCha20Poly1305 => {
            let nonce = get_iv(options, 12)?;
            let aad = options.aad.as_deref().unwrap_or(&[]);
            chacha20_poly1305_encrypt(plaintext, &options.key, &nonce, aad)
        }
        SymmetricAlgorithm::XChaCha20Poly1305 => {
            let nonce = get_iv(options, 24)?;
            let aad = options.aad.as_deref().unwrap_or(&[]);
            xchacha20_poly1305_encrypt(plaintext, &options.key, &nonce, aad)
        }
    }
}

/// Decrypt data using the specified algorithm
pub fn decrypt(ciphertext: &[u8], options: &EncryptOptions) -> CryptoResult<Vec<u8>> {
    validate_key_size(&options.key, options.algorithm)?;

    match options.algorithm {
        SymmetricAlgorithm::Aes128Ecb | SymmetricAlgorithm::Aes256Ecb => {
            aes_ecb_decrypt(ciphertext, &options.key)
        }
        SymmetricAlgorithm::Aes128Cbc | SymmetricAlgorithm::Aes256Cbc => {
            let iv = get_iv(options, 16)?;
            aes_cbc_decrypt(ciphertext, &options.key, &iv)
        }
        SymmetricAlgorithm::Aes128Ctr | SymmetricAlgorithm::Aes256Ctr => {
            let iv = get_iv(options, 16)?;
            aes_ctr_decrypt(ciphertext, &options.key, &iv)
        }
        SymmetricAlgorithm::Aes128Gcm | SymmetricAlgorithm::Aes256Gcm => {
            let nonce = get_iv(options, 12)?;
            let aad = options.aad.as_deref().unwrap_or(&[]);
            aes_gcm_decrypt(ciphertext, &options.key, &nonce, aad)
        }
        SymmetricAlgorithm::ChaCha20Poly1305 => {
            let nonce = get_iv(options, 12)?;
            let aad = options.aad.as_deref().unwrap_or(&[]);
            chacha20_poly1305_decrypt(ciphertext, &options.key, &nonce, aad)
        }
        SymmetricAlgorithm::XChaCha20Poly1305 => {
            let nonce = get_iv(options, 24)?;
            let aad = options.aad.as_deref().unwrap_or(&[]);
            xchacha20_poly1305_decrypt(ciphertext, &options.key, &nonce, aad)
        }
    }
}

fn validate_key_size(key: &[u8], algorithm: SymmetricAlgorithm) -> CryptoResult<()> {
    let expected = algorithm.key_size();
    if key.len() != expected {
        return Err(CryptoError::InvalidKey(format!(
            "Expected {} bytes, got {}",
            expected,
            key.len()
        )));
    }
    Ok(())
}

fn get_iv(options: &EncryptOptions, expected_size: usize) -> CryptoResult<Vec<u8>> {
    match &options.iv {
        Some(iv) if iv.len() == expected_size => Ok(iv.clone()),
        Some(iv) => Err(CryptoError::InvalidIv(format!(
            "Expected {} bytes, got {}",
            expected_size,
            iv.len()
        ))),
        None => Err(CryptoError::InvalidIv(format!(
            "IV/nonce required ({} bytes)",
            expected_size
        ))),
    }
}

/// Generate a random key for the specified algorithm
pub fn generate_key(algorithm: SymmetricAlgorithm) -> CryptoResult<Vec<u8>> {
    let mut key = vec![0u8; algorithm.key_size()];
    getrandom::getrandom(&mut key)
        .map_err(|e| CryptoError::RandomError(format!("Failed to generate key: {}", e)))?;
    Ok(key)
}

/// Generate a random IV/nonce for the specified algorithm
pub fn generate_iv(algorithm: SymmetricAlgorithm) -> CryptoResult<Vec<u8>> {
    let size = algorithm.iv_size();
    if size == 0 {
        return Ok(vec![]);
    }
    let mut iv = vec![0u8; size];
    getrandom::getrandom(&mut iv)
        .map_err(|e| CryptoError::RandomError(format!("Failed to generate IV: {}", e)))?;
    Ok(iv)
}
