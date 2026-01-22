//! Checksum WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::checksum::*;
use crate::{CryptoOpResult, parse_input};

#[wasm_bindgen]
pub fn crc32_wasm(input: &str, input_format: &str) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => CryptoOpResult::ok(crc32_hex(&data)),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn adler32_wasm(input: &str, input_format: &str) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => CryptoOpResult::ok(adler32_hex(&data)),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn luhn_check_wasm(number: &str) -> CryptoOpResult {
    CryptoOpResult::ok(luhn_check(number).to_string())
}

#[wasm_bindgen]
pub fn luhn_generate_wasm(number: &str) -> CryptoOpResult {
    match luhn_generate(number) {
        Some(digit) => CryptoOpResult::ok(digit.to_string()),
        None => CryptoOpResult::err("Invalid input".to_string()),
    }
}

#[wasm_bindgen]
pub fn checksum_wasm(input: &str, input_format: &str, algorithm: &str) -> CryptoOpResult {
    let data = match parse_input(input, input_format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(e),
    };

    let algo = match algorithm.to_lowercase().as_str() {
        "crc32" => ChecksumAlgorithm::Crc32,
        "crc32c" => ChecksumAlgorithm::Crc32c,
        "adler32" => ChecksumAlgorithm::Adler32,
        _ => return CryptoOpResult::err(format!("Unknown algorithm: {}", algorithm)),
    };

    match compute_checksum(&data, algo) {
        Ok(checksum) => CryptoOpResult::ok(format!("{:08x}", checksum)),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn list_checksum_algorithms() -> JsValue {
    let algorithms = vec![
        serde_json::json!({
            "name": "CRC32",
            "id": "crc32",
            "output_size": 4,
        }),
        serde_json::json!({
            "name": "CRC32C",
            "id": "crc32c",
            "output_size": 4,
        }),
        serde_json::json!({
            "name": "Adler-32",
            "id": "adler32",
            "output_size": 4,
        }),
        serde_json::json!({
            "name": "Luhn",
            "id": "luhn",
            "output_size": 1,
            "note": "Credit card checksum validation",
        }),
    ];

    serde_wasm_bindgen::to_value(&algorithms).unwrap_or(JsValue::NULL)
}
