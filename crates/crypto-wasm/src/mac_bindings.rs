//! MAC (HMAC) WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::mac::*;
use crate::{CryptoOpResult, parse_input};

#[wasm_bindgen]
pub fn hmac_wasm(
    key: &str,
    key_format: &str,
    data: &str,
    data_format: &str,
    algorithm: &str,
    output_format: &str,
) -> CryptoOpResult {
    let algo = match algorithm.to_lowercase().as_str() {
        "hmac-md5" | "md5" => MacAlgorithm::HmacMd5,
        "hmac-sha1" | "sha1" => MacAlgorithm::HmacSha1,
        "hmac-sha224" | "sha224" => MacAlgorithm::HmacSha224,
        "hmac-sha256" | "sha256" => MacAlgorithm::HmacSha256,
        "hmac-sha384" | "sha384" => MacAlgorithm::HmacSha384,
        "hmac-sha512" | "sha512" => MacAlgorithm::HmacSha512,
        "hmac-sha3-256" | "sha3-256" => MacAlgorithm::HmacSha3_256,
        "hmac-sha3-512" | "sha3-512" => MacAlgorithm::HmacSha3_512,
        "hmac-blake2b" | "blake2b" => MacAlgorithm::HmacBlake2b512,
        "hmac-blake2s" | "blake2s" => MacAlgorithm::HmacBlake2s256,
        "hmac-blake3" | "blake3" => MacAlgorithm::HmacBlake3,
        _ => return CryptoOpResult::err(format!("Unknown algorithm: {}", algorithm)),
    };

    let key_bytes = match parse_input(key, key_format) {
        Ok(k) => k,
        Err(e) => return CryptoOpResult::err(format!("Key error: {}", e)),
    };

    let data_bytes = match parse_input(data, data_format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(format!("Data error: {}", e)),
    };

    match compute_mac(&key_bytes, &data_bytes, algo) {
        Ok(result) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&result)
                },
                _ => hex::encode(&result),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn hmac_verify_wasm(
    key: &str,
    key_format: &str,
    data: &str,
    data_format: &str,
    expected_mac: &str,
    mac_format: &str,
    algorithm: &str,
) -> CryptoOpResult {
    let algo = match algorithm.to_lowercase().as_str() {
        "hmac-md5" | "md5" => MacAlgorithm::HmacMd5,
        "hmac-sha1" | "sha1" => MacAlgorithm::HmacSha1,
        "hmac-sha224" | "sha224" => MacAlgorithm::HmacSha224,
        "hmac-sha256" | "sha256" => MacAlgorithm::HmacSha256,
        "hmac-sha384" | "sha384" => MacAlgorithm::HmacSha384,
        "hmac-sha512" | "sha512" => MacAlgorithm::HmacSha512,
        "hmac-sha3-256" | "sha3-256" => MacAlgorithm::HmacSha3_256,
        "hmac-sha3-512" | "sha3-512" => MacAlgorithm::HmacSha3_512,
        _ => return CryptoOpResult::err(format!("Unknown algorithm: {}", algorithm)),
    };

    let key_bytes = match parse_input(key, key_format) {
        Ok(k) => k,
        Err(e) => return CryptoOpResult::err(format!("Key error: {}", e)),
    };

    let data_bytes = match parse_input(data, data_format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(format!("Data error: {}", e)),
    };

    let mac_bytes = match parse_input(expected_mac, mac_format) {
        Ok(m) => m,
        Err(e) => return CryptoOpResult::err(format!("MAC error: {}", e)),
    };

    match verify_mac(&key_bytes, &data_bytes, &mac_bytes, algo) {
        Ok(valid) => CryptoOpResult::ok(valid.to_string()),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn list_mac_algorithms() -> JsValue {
    let algorithms = vec![
        ("HMAC-MD5", "hmac-md5", 16),
        ("HMAC-SHA1", "hmac-sha1", 20),
        ("HMAC-SHA224", "hmac-sha224", 28),
        ("HMAC-SHA256", "hmac-sha256", 32),
        ("HMAC-SHA384", "hmac-sha384", 48),
        ("HMAC-SHA512", "hmac-sha512", 64),
        ("HMAC-SHA3-256", "hmac-sha3-256", 32),
        ("HMAC-SHA3-512", "hmac-sha3-512", 64),
        ("HMAC-BLAKE2b", "hmac-blake2b", 64),
        ("HMAC-BLAKE2s", "hmac-blake2s", 32),
        ("HMAC-BLAKE3", "hmac-blake3", 32),
    ];

    let info: Vec<_> = algorithms.iter().map(|(name, id, size)| {
        serde_json::json!({
            "name": name,
            "id": id,
            "output_size": size,
        })
    }).collect();

    serde_wasm_bindgen::to_value(&info).unwrap_or(JsValue::NULL)
}
