//! CryptoCore - Pure Rust cryptographic library
//!
//! This library provides a comprehensive set of cryptographic operations
//! for encoding, hashing, encryption, and more.

pub mod encoding;
pub mod hashing;
pub mod mac;
pub mod symmetric;
pub mod asymmetric;
pub mod kdf;
pub mod checksum;
pub mod utils;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Result type alias for crypto operations
pub type CryptoResult<T> = Result<T, CryptoError>;

/// Unified error type for all crypto operations
#[derive(Error, Debug, Serialize, Deserialize, Clone)]
pub enum CryptoError {
    #[error("Encoding error: {0}")]
    EncodingError(String),

    #[error("Decoding error: {0}")]
    DecodingError(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Invalid key: {0}")]
    InvalidKey(String),

    #[error("Invalid IV/nonce: {0}")]
    InvalidIv(String),

    #[error("Encryption error: {0}")]
    EncryptionError(String),

    #[error("Decryption error: {0}")]
    DecryptionError(String),

    #[error("Signature error: {0}")]
    SignatureError(String),

    #[error("Key generation error: {0}")]
    KeyGenError(String),

    #[error("Hash error: {0}")]
    HashError(String),

    #[error("KDF error: {0}")]
    KdfError(String),

    #[error("Random generation error: {0}")]
    RandomError(String),

    #[error("Unsupported operation: {0}")]
    UnsupportedOperation(String),
}

/// Output format for crypto operations
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum OutputFormat {
    Hex,
    Base64,
    Raw,
    Utf8,
}

impl Default for OutputFormat {
    fn default() -> Self {
        OutputFormat::Hex
    }
}

/// Input format specification
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum InputFormat {
    Hex,
    Base64,
    Raw,
    Utf8,
}

impl Default for InputFormat {
    fn default() -> Self {
        InputFormat::Utf8
    }
}

/// Parse input bytes based on format specification
pub fn parse_input(input: &str, format: InputFormat) -> CryptoResult<Vec<u8>> {
    match format {
        InputFormat::Utf8 | InputFormat::Raw => Ok(input.as_bytes().to_vec()),
        InputFormat::Hex => hex::decode(input.trim())
            .map_err(|e| CryptoError::DecodingError(format!("Invalid hex: {}", e))),
        InputFormat::Base64 => base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            input.trim(),
        )
        .map_err(|e| CryptoError::DecodingError(format!("Invalid base64: {}", e))),
    }
}

/// Format output bytes based on format specification
pub fn format_output(data: &[u8], format: OutputFormat) -> CryptoResult<String> {
    match format {
        OutputFormat::Hex => Ok(hex::encode(data)),
        OutputFormat::Base64 => Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            data,
        )),
        OutputFormat::Raw => String::from_utf8(data.to_vec())
            .map_err(|e| CryptoError::EncodingError(format!("Invalid UTF-8: {}", e))),
        OutputFormat::Utf8 => String::from_utf8(data.to_vec())
            .map_err(|e| CryptoError::EncodingError(format!("Invalid UTF-8: {}", e))),
    }
}
