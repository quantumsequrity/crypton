//! Utility WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::utils::*;
use crate::CryptoOpResult;

// ============ Random Generation ============

#[wasm_bindgen]
pub fn random_bytes_wasm(length: usize, output_format: &str) -> CryptoOpResult {
    match random_bytes(length) {
        Ok(bytes) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&bytes)
                },
                "base64url" => {
                    use base64::Engine;
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes)
                },
                _ => hex::encode(&bytes),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn random_int_wasm(min: u64, max: u64) -> CryptoOpResult {
    match random_int(min, max) {
        Ok(value) => CryptoOpResult::ok(value.to_string()),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn random_password_wasm(
    length: usize,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
) -> CryptoOpResult {
    match random_password(length, uppercase, lowercase, digits, symbols) {
        Ok(password) => CryptoOpResult::ok(password),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn random_alphanumeric_wasm(length: usize) -> CryptoOpResult {
    match random_alphanumeric(length) {
        Ok(s) => CryptoOpResult::ok(s),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

// ============ UUID ============

#[wasm_bindgen]
pub fn uuid_v4_wasm() -> CryptoOpResult {
    match uuid_v4() {
        Ok(uuid) => CryptoOpResult::ok(uuid),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn uuid_v4_batch_wasm(count: usize) -> JsValue {
    match uuid_v4_batch(count) {
        Ok(uuids) => serde_wasm_bindgen::to_value(&uuids).unwrap_or(JsValue::NULL),
        Err(_) => JsValue::NULL,
    }
}

#[wasm_bindgen]
pub fn uuid_validate_wasm(input: &str) -> bool {
    uuid_validate(input)
}

#[wasm_bindgen]
pub fn uuid_parse_wasm(input: &str) -> JsValue {
    match uuid_parse(input) {
        Ok(info) => {
            serde_wasm_bindgen::to_value(&serde_json::json!({
                "version": info.version,
                "variant": info.variant,
                "hyphenated": info.hyphenated,
                "simple": info.simple,
                "urn": info.urn,
                "bytes": hex::encode(&info.bytes),
            })).unwrap_or(JsValue::NULL)
        },
        Err(e) => {
            serde_wasm_bindgen::to_value(&serde_json::json!({
                "error": e.to_string(),
            })).unwrap_or(JsValue::NULL)
        }
    }
}

// ============ TOTP/HOTP ============

#[wasm_bindgen]
pub fn totp_generate_wasm(
    secret: &str,
    time_step: u64,
    digits: u32,
    algorithm: &str,
) -> CryptoOpResult {
    let algo = match algorithm.to_lowercase().as_str() {
        "sha256" | "sha-256" => TotpAlgorithm::Sha256,
        "sha512" | "sha-512" => TotpAlgorithm::Sha512,
        _ => TotpAlgorithm::Sha1,
    };

    let secret_bytes = match totp_decode_secret(secret) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(e.to_string()),
    };

    match totp_generate(&secret_bytes, time_step, digits, algo) {
        Ok(code) => CryptoOpResult::ok(code),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn totp_verify_wasm(
    secret: &str,
    code: &str,
    time_step: u64,
    digits: u32,
    algorithm: &str,
    window: u64,
) -> CryptoOpResult {
    let algo = match algorithm.to_lowercase().as_str() {
        "sha256" | "sha-256" => TotpAlgorithm::Sha256,
        "sha512" | "sha-512" => TotpAlgorithm::Sha512,
        _ => TotpAlgorithm::Sha1,
    };

    let secret_bytes = match totp_decode_secret(secret) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(e.to_string()),
    };

    match totp_verify(&secret_bytes, code, time_step, digits, algo, window) {
        Ok(valid) => CryptoOpResult::ok(valid.to_string()),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn totp_generate_secret_wasm(length: usize) -> CryptoOpResult {
    match totp_generate_secret(length) {
        Ok(secret) => CryptoOpResult::ok(secret),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn totp_uri_wasm(
    secret: &str,
    account: &str,
    issuer: &str,
    algorithm: &str,
    digits: u32,
    period: u64,
) -> String {
    let algo = match algorithm.to_lowercase().as_str() {
        "sha256" | "sha-256" => TotpAlgorithm::Sha256,
        "sha512" | "sha-512" => TotpAlgorithm::Sha512,
        _ => TotpAlgorithm::Sha1,
    };

    totp_uri(secret, account, issuer, algo, digits, period)
}

#[wasm_bindgen]
pub fn hotp_generate_wasm(secret: &str, counter: u64, digits: u32) -> CryptoOpResult {
    let secret_bytes = match totp_decode_secret(secret) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(e.to_string()),
    };

    match hotp_generate(&secret_bytes, counter, digits) {
        Ok(code) => CryptoOpResult::ok(code),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

// ============ Utilities ============

#[wasm_bindgen]
pub fn hex_dump_wasm(input: &str, input_format: &str, bytes_per_line: usize) -> CryptoOpResult {
    let data = match crate::parse_input(input, input_format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(e),
    };

    CryptoOpResult::ok(hex_dump(&data, bytes_per_line))
}

#[wasm_bindgen]
pub fn xor_wasm(a: &str, b: &str, format: &str) -> CryptoOpResult {
    let a_bytes = match crate::parse_input(a, format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(format!("First operand error: {}", e)),
    };

    let b_bytes = match crate::parse_input(b, format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(format!("Second operand error: {}", e)),
    };

    match xor_bytes(&a_bytes, &b_bytes) {
        Ok(result) => CryptoOpResult::ok(hex::encode(&result)),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}
