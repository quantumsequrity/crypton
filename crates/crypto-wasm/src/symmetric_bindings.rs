//! Symmetric encryption WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::symmetric::*;
use crate::{CryptoOpResult, parse_input};

fn parse_algorithm(algorithm: &str) -> Result<SymmetricAlgorithm, String> {
    match algorithm.to_lowercase().as_str() {
        "aes-128-ecb" => Ok(SymmetricAlgorithm::Aes128Ecb),
        "aes-128-cbc" => Ok(SymmetricAlgorithm::Aes128Cbc),
        "aes-128-ctr" => Ok(SymmetricAlgorithm::Aes128Ctr),
        "aes-128-gcm" => Ok(SymmetricAlgorithm::Aes128Gcm),
        "aes-256-ecb" => Ok(SymmetricAlgorithm::Aes256Ecb),
        "aes-256-cbc" => Ok(SymmetricAlgorithm::Aes256Cbc),
        "aes-256-ctr" => Ok(SymmetricAlgorithm::Aes256Ctr),
        "aes-256-gcm" => Ok(SymmetricAlgorithm::Aes256Gcm),
        "chacha20-poly1305" => Ok(SymmetricAlgorithm::ChaCha20Poly1305),
        "xchacha20-poly1305" => Ok(SymmetricAlgorithm::XChaCha20Poly1305),
        _ => Err(format!("Unknown algorithm: {}", algorithm)),
    }
}

#[wasm_bindgen]
pub fn symmetric_encrypt_wasm(
    plaintext: &str,
    plaintext_format: &str,
    key: &str,
    key_format: &str,
    iv: &str,
    iv_format: &str,
    algorithm: &str,
    aad: Option<String>,
    aad_format: Option<String>,
) -> CryptoOpResult {
    let algo = match parse_algorithm(algorithm) {
        Ok(a) => a,
        Err(e) => return CryptoOpResult::err(e),
    };

    let plaintext_bytes = match parse_input(plaintext, plaintext_format) {
        Ok(p) => p,
        Err(e) => return CryptoOpResult::err(format!("Plaintext error: {}", e)),
    };

    let key_bytes = match parse_input(key, key_format) {
        Ok(k) => k,
        Err(e) => return CryptoOpResult::err(format!("Key error: {}", e)),
    };

    let iv_bytes = if iv.is_empty() {
        None
    } else {
        match parse_input(iv, iv_format) {
            Ok(i) => Some(i),
            Err(e) => return CryptoOpResult::err(format!("IV error: {}", e)),
        }
    };

    let aad_bytes = if let Some(aad_str) = aad {
        let fmt = aad_format.as_deref().unwrap_or("utf8");
        match parse_input(&aad_str, fmt) {
            Ok(a) => Some(a),
            Err(e) => return CryptoOpResult::err(format!("AAD error: {}", e)),
        }
    } else {
        None
    };

    let options = EncryptOptions {
        algorithm: algo,
        key: key_bytes,
        iv: iv_bytes,
        aad: aad_bytes,
    };

    match encrypt(&plaintext_bytes, &options) {
        Ok(ciphertext) => CryptoOpResult::ok(hex::encode(&ciphertext)),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn symmetric_decrypt_wasm(
    ciphertext: &str,
    ciphertext_format: &str,
    key: &str,
    key_format: &str,
    iv: &str,
    iv_format: &str,
    algorithm: &str,
    aad: Option<String>,
    aad_format: Option<String>,
    output_format: &str,
) -> CryptoOpResult {
    let algo = match parse_algorithm(algorithm) {
        Ok(a) => a,
        Err(e) => return CryptoOpResult::err(e),
    };

    let ciphertext_bytes = match parse_input(ciphertext, ciphertext_format) {
        Ok(c) => c,
        Err(e) => return CryptoOpResult::err(format!("Ciphertext error: {}", e)),
    };

    let key_bytes = match parse_input(key, key_format) {
        Ok(k) => k,
        Err(e) => return CryptoOpResult::err(format!("Key error: {}", e)),
    };

    let iv_bytes = if iv.is_empty() {
        None
    } else {
        match parse_input(iv, iv_format) {
            Ok(i) => Some(i),
            Err(e) => return CryptoOpResult::err(format!("IV error: {}", e)),
        }
    };

    let aad_bytes = if let Some(aad_str) = aad {
        let fmt = aad_format.as_deref().unwrap_or("utf8");
        match parse_input(&aad_str, fmt) {
            Ok(a) => Some(a),
            Err(e) => return CryptoOpResult::err(format!("AAD error: {}", e)),
        }
    } else {
        None
    };

    let options = EncryptOptions {
        algorithm: algo,
        key: key_bytes,
        iv: iv_bytes,
        aad: aad_bytes,
    };

    match decrypt(&ciphertext_bytes, &options) {
        Ok(plaintext) => {
            let output = match output_format {
                "utf8" | "text" => match String::from_utf8(plaintext) {
                    Ok(s) => s,
                    Err(e) => return CryptoOpResult::err(format!("Invalid UTF-8: {}", e)),
                },
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&plaintext)
                },
                _ => hex::encode(&plaintext),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn generate_symmetric_key_wasm(algorithm: &str) -> CryptoOpResult {
    let algo = match parse_algorithm(algorithm) {
        Ok(a) => a,
        Err(e) => return CryptoOpResult::err(e),
    };

    match generate_key(algo) {
        Ok(key) => CryptoOpResult::ok(hex::encode(&key)),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn generate_iv_wasm(algorithm: &str) -> CryptoOpResult {
    let algo = match parse_algorithm(algorithm) {
        Ok(a) => a,
        Err(e) => return CryptoOpResult::err(e),
    };

    match generate_iv(algo) {
        Ok(iv) => CryptoOpResult::ok(hex::encode(&iv)),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn list_symmetric_algorithms() -> JsValue {
    let algorithms = vec![
        ("AES-128-ECB", "aes-128-ecb", 16, 0, false),
        ("AES-128-CBC", "aes-128-cbc", 16, 16, false),
        ("AES-128-CTR", "aes-128-ctr", 16, 16, false),
        ("AES-128-GCM", "aes-128-gcm", 16, 12, true),
        ("AES-256-ECB", "aes-256-ecb", 32, 0, false),
        ("AES-256-CBC", "aes-256-cbc", 32, 16, false),
        ("AES-256-CTR", "aes-256-ctr", 32, 16, false),
        ("AES-256-GCM", "aes-256-gcm", 32, 12, true),
        ("ChaCha20-Poly1305", "chacha20-poly1305", 32, 12, true),
        ("XChaCha20-Poly1305", "xchacha20-poly1305", 32, 24, true),
    ];

    let info: Vec<_> = algorithms.iter().map(|(name, id, key_size, iv_size, authenticated)| {
        serde_json::json!({
            "name": name,
            "id": id,
            "key_size": key_size,
            "iv_size": iv_size,
            "authenticated": authenticated,
        })
    }).collect();

    serde_wasm_bindgen::to_value(&info).unwrap_or(JsValue::NULL)
}
