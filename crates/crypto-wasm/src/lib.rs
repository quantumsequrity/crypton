//! WebAssembly bindings for CryptoPlayground
//!
//! This crate provides JavaScript-callable functions for all cryptographic
//! operations in crypto-core.

use wasm_bindgen::prelude::*;
use crypto_core::*;

mod encoding_bindings;
mod hashing_bindings;
mod mac_bindings;
mod symmetric_bindings;
mod asymmetric_bindings;
mod kdf_bindings;
mod checksum_bindings;
mod utils_bindings;

pub use encoding_bindings::*;
pub use hashing_bindings::*;
pub use mac_bindings::*;
pub use symmetric_bindings::*;
pub use asymmetric_bindings::*;
pub use kdf_bindings::*;
pub use checksum_bindings::*;
pub use utils_bindings::*;

// Initialize panic hook for better error messages in browser console
#[wasm_bindgen(start)]
pub fn init() {
    #[cfg(feature = "console_error_panic_hook")]
    console_error_panic_hook::set_once();
}

/// Result type for WASM operations
#[wasm_bindgen]
#[derive(Debug)]
pub struct CryptoOpResult {
    success: bool,
    data: Option<String>,
    error: Option<String>,
}

#[wasm_bindgen]
impl CryptoOpResult {
    #[wasm_bindgen(getter)]
    pub fn success(&self) -> bool {
        self.success
    }

    #[wasm_bindgen(getter)]
    pub fn data(&self) -> Option<String> {
        self.data.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn error(&self) -> Option<String> {
        self.error.clone()
    }
}

impl CryptoOpResult {
    pub fn ok(data: String) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(error: String) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(error),
        }
    }
}

impl<T: ToString, E: ToString> From<Result<T, E>> for CryptoOpResult {
    fn from(result: Result<T, E>) -> Self {
        match result {
            Ok(data) => Self::ok(data.to_string()),
            Err(e) => Self::err(e.to_string()),
        }
    }
}

/// Convert Result<Vec<u8>> to CryptoOpResult with hex encoding
fn result_to_hex<E: ToString>(result: Result<Vec<u8>, E>) -> CryptoOpResult {
    match result {
        Ok(data) => CryptoOpResult::ok(hex::encode(data)),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

/// Convert Result<Vec<u8>> to CryptoOpResult with base64 encoding
fn result_to_base64<E: ToString>(result: Result<Vec<u8>, E>) -> CryptoOpResult {
    use base64::Engine;
    match result {
        Ok(data) => CryptoOpResult::ok(base64::engine::general_purpose::STANDARD.encode(data)),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

/// Parse input based on format (hex, base64, or raw text)
fn parse_input(input: &str, format: &str) -> Result<Vec<u8>, String> {
    match format {
        "hex" => hex::decode(input.trim().replace(" ", ""))
            .map_err(|e| format!("Invalid hex: {}", e)),
        "base64" => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(input.trim())
                .map_err(|e| format!("Invalid base64: {}", e))
        }
        "utf8" | "text" | _ => Ok(input.as_bytes().to_vec()),
    }
}

/// Get library version
#[wasm_bindgen]
pub fn get_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Check if the WASM module is loaded
#[wasm_bindgen]
pub fn is_ready() -> bool {
    true
}
