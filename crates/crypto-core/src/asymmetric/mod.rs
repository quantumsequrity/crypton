//! Asymmetric cryptography
//!
//! Includes RSA, ECDSA (P-256, secp256k1), and Ed25519.

mod rsa_impl;
mod ecdsa_impl;
mod ed25519_impl;

pub use rsa_impl::*;
pub use ecdsa_impl::*;
pub use ed25519_impl::*;

use crate::{CryptoError, CryptoResult};
use serde::{Deserialize, Serialize};

/// Asymmetric algorithm types
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AsymmetricAlgorithm {
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaSecp256k1,
    Ed25519,
}

impl AsymmetricAlgorithm {
    /// Check if this algorithm supports encryption
    pub fn supports_encryption(&self) -> bool {
        matches!(
            self,
            AsymmetricAlgorithm::Rsa2048
                | AsymmetricAlgorithm::Rsa3072
                | AsymmetricAlgorithm::Rsa4096
        )
    }

    /// Check if this algorithm supports signing
    pub fn supports_signing(&self) -> bool {
        true // All algorithms support signing
    }
}

/// Key pair structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPair {
    pub algorithm: AsymmetricAlgorithm,
    pub private_key_pem: String,
    pub public_key_pem: String,
}

/// Signature result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signature {
    pub algorithm: AsymmetricAlgorithm,
    pub signature: Vec<u8>,
}

/// Generate a key pair for the specified algorithm
pub fn generate_keypair(algorithm: AsymmetricAlgorithm) -> CryptoResult<KeyPair> {
    match algorithm {
        AsymmetricAlgorithm::Rsa2048 => rsa_generate_keypair(2048),
        AsymmetricAlgorithm::Rsa3072 => rsa_generate_keypair(3072),
        AsymmetricAlgorithm::Rsa4096 => rsa_generate_keypair(4096),
        AsymmetricAlgorithm::EcdsaP256 => ecdsa_p256_generate_keypair(),
        AsymmetricAlgorithm::EcdsaSecp256k1 => ecdsa_secp256k1_generate_keypair(),
        AsymmetricAlgorithm::Ed25519 => ed25519_generate_keypair(),
    }
}

/// Sign data with the specified algorithm
pub fn sign(
    data: &[u8],
    private_key_pem: &str,
    algorithm: AsymmetricAlgorithm,
) -> CryptoResult<Signature> {
    let signature = match algorithm {
        AsymmetricAlgorithm::Rsa2048
        | AsymmetricAlgorithm::Rsa3072
        | AsymmetricAlgorithm::Rsa4096 => rsa_sign(data, private_key_pem)?,
        AsymmetricAlgorithm::EcdsaP256 => ecdsa_p256_sign(data, private_key_pem)?,
        AsymmetricAlgorithm::EcdsaSecp256k1 => ecdsa_secp256k1_sign(data, private_key_pem)?,
        AsymmetricAlgorithm::Ed25519 => ed25519_sign(data, private_key_pem)?,
    };

    Ok(Signature { algorithm, signature })
}

/// Verify a signature
pub fn verify(
    data: &[u8],
    signature: &[u8],
    public_key_pem: &str,
    algorithm: AsymmetricAlgorithm,
) -> CryptoResult<bool> {
    match algorithm {
        AsymmetricAlgorithm::Rsa2048
        | AsymmetricAlgorithm::Rsa3072
        | AsymmetricAlgorithm::Rsa4096 => rsa_verify(data, signature, public_key_pem),
        AsymmetricAlgorithm::EcdsaP256 => ecdsa_p256_verify(data, signature, public_key_pem),
        AsymmetricAlgorithm::EcdsaSecp256k1 => {
            ecdsa_secp256k1_verify(data, signature, public_key_pem)
        }
        AsymmetricAlgorithm::Ed25519 => ed25519_verify(data, signature, public_key_pem),
    }
}

/// Encrypt data (RSA only)
pub fn asymmetric_encrypt(
    plaintext: &[u8],
    public_key_pem: &str,
    algorithm: AsymmetricAlgorithm,
) -> CryptoResult<Vec<u8>> {
    match algorithm {
        AsymmetricAlgorithm::Rsa2048
        | AsymmetricAlgorithm::Rsa3072
        | AsymmetricAlgorithm::Rsa4096 => rsa_encrypt(plaintext, public_key_pem),
        _ => Err(CryptoError::UnsupportedOperation(
            "This algorithm does not support encryption".to_string(),
        )),
    }
}

/// Decrypt data (RSA only)
pub fn asymmetric_decrypt(
    ciphertext: &[u8],
    private_key_pem: &str,
    algorithm: AsymmetricAlgorithm,
) -> CryptoResult<Vec<u8>> {
    match algorithm {
        AsymmetricAlgorithm::Rsa2048
        | AsymmetricAlgorithm::Rsa3072
        | AsymmetricAlgorithm::Rsa4096 => rsa_decrypt(ciphertext, private_key_pem),
        _ => Err(CryptoError::UnsupportedOperation(
            "This algorithm does not support decryption".to_string(),
        )),
    }
}
