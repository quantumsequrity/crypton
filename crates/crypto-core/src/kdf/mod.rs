//! Key Derivation Functions (KDF)
//!
//! Includes PBKDF2, HKDF, scrypt, and Argon2id.

mod pbkdf2_impl;
mod hkdf_impl;
mod scrypt_impl;
mod argon2_impl;

pub use pbkdf2_impl::*;
pub use hkdf_impl::*;
pub use scrypt_impl::*;
pub use argon2_impl::*;

use crate::{CryptoError, CryptoResult};
use serde::{Deserialize, Serialize};

/// KDF algorithm types
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum KdfAlgorithm {
    Pbkdf2Sha256,
    Pbkdf2Sha512,
    HkdfSha256,
    HkdfSha512,
    Scrypt,
    Argon2id,
    Argon2i,
    Argon2d,
}

/// KDF parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: KdfAlgorithm,
    pub password: Vec<u8>,
    pub salt: Vec<u8>,
    pub output_length: usize,

    // PBKDF2 specific
    pub iterations: Option<u32>,

    // scrypt specific
    pub scrypt_n: Option<u32>,  // CPU/memory cost (must be power of 2)
    pub scrypt_r: Option<u32>,  // Block size
    pub scrypt_p: Option<u32>,  // Parallelization

    // Argon2 specific
    pub argon2_memory: Option<u32>,     // Memory in KiB
    pub argon2_iterations: Option<u32>, // Time cost
    pub argon2_parallelism: Option<u32>, // Parallelism

    // HKDF specific
    pub hkdf_info: Option<Vec<u8>>,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            algorithm: KdfAlgorithm::Pbkdf2Sha256,
            password: vec![],
            salt: vec![],
            output_length: 32,
            iterations: Some(100_000),
            scrypt_n: Some(16384),
            scrypt_r: Some(8),
            scrypt_p: Some(1),
            argon2_memory: Some(65536),
            argon2_iterations: Some(3),
            argon2_parallelism: Some(4),
            hkdf_info: None,
        }
    }
}

/// Derive key using specified parameters
pub fn derive_key(params: &KdfParams) -> CryptoResult<Vec<u8>> {
    match params.algorithm {
        KdfAlgorithm::Pbkdf2Sha256 => {
            let iterations = params.iterations.unwrap_or(100_000);
            pbkdf2_sha256(&params.password, &params.salt, iterations, params.output_length)
        }
        KdfAlgorithm::Pbkdf2Sha512 => {
            let iterations = params.iterations.unwrap_or(100_000);
            pbkdf2_sha512(&params.password, &params.salt, iterations, params.output_length)
        }
        KdfAlgorithm::HkdfSha256 => {
            let info = params.hkdf_info.as_deref().unwrap_or(&[]);
            hkdf_sha256(&params.password, &params.salt, info, params.output_length)
        }
        KdfAlgorithm::HkdfSha512 => {
            let info = params.hkdf_info.as_deref().unwrap_or(&[]);
            hkdf_sha512(&params.password, &params.salt, info, params.output_length)
        }
        KdfAlgorithm::Scrypt => {
            let n = params.scrypt_n.unwrap_or(16384);
            let r = params.scrypt_r.unwrap_or(8);
            let p = params.scrypt_p.unwrap_or(1);
            scrypt_derive(&params.password, &params.salt, n, r, p, params.output_length)
        }
        KdfAlgorithm::Argon2id => {
            let memory = params.argon2_memory.unwrap_or(65536);
            let iterations = params.argon2_iterations.unwrap_or(3);
            let parallelism = params.argon2_parallelism.unwrap_or(4);
            argon2id_derive(
                &params.password,
                &params.salt,
                memory,
                iterations,
                parallelism,
                params.output_length,
            )
        }
        KdfAlgorithm::Argon2i => {
            let memory = params.argon2_memory.unwrap_or(65536);
            let iterations = params.argon2_iterations.unwrap_or(3);
            let parallelism = params.argon2_parallelism.unwrap_or(4);
            argon2i_derive(
                &params.password,
                &params.salt,
                memory,
                iterations,
                parallelism,
                params.output_length,
            )
        }
        KdfAlgorithm::Argon2d => {
            let memory = params.argon2_memory.unwrap_or(65536);
            let iterations = params.argon2_iterations.unwrap_or(3);
            let parallelism = params.argon2_parallelism.unwrap_or(4);
            argon2d_derive(
                &params.password,
                &params.salt,
                memory,
                iterations,
                parallelism,
                params.output_length,
            )
        }
    }
}

/// Generate a random salt
pub fn generate_salt(length: usize) -> CryptoResult<Vec<u8>> {
    let mut salt = vec![0u8; length];
    getrandom::getrandom(&mut salt)
        .map_err(|e| CryptoError::RandomError(format!("Failed to generate salt: {}", e)))?;
    Ok(salt)
}
