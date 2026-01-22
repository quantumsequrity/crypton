//! Key Derivation Function WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::kdf::*;
use crate::{CryptoOpResult, parse_input};

#[wasm_bindgen]
pub fn pbkdf2_wasm(
    password: &str,
    password_format: &str,
    salt: &str,
    salt_format: &str,
    iterations: u32,
    output_length: usize,
    algorithm: &str,
    output_format: &str,
) -> CryptoOpResult {
    let password_bytes = match parse_input(password, password_format) {
        Ok(p) => p,
        Err(e) => return CryptoOpResult::err(format!("Password error: {}", e)),
    };

    let salt_bytes = match parse_input(salt, salt_format) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(format!("Salt error: {}", e)),
    };

    let result = match algorithm.to_lowercase().as_str() {
        "sha256" | "sha-256" => pbkdf2_sha256(&password_bytes, &salt_bytes, iterations, output_length),
        "sha512" | "sha-512" => pbkdf2_sha512(&password_bytes, &salt_bytes, iterations, output_length),
        "sha1" | "sha-1" => pbkdf2_sha1(&password_bytes, &salt_bytes, iterations, output_length),
        _ => return CryptoOpResult::err(format!("Unknown algorithm: {}", algorithm)),
    };

    match result {
        Ok(key) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&key)
                },
                _ => hex::encode(&key),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn hkdf_wasm(
    ikm: &str,
    ikm_format: &str,
    salt: &str,
    salt_format: &str,
    info: &str,
    info_format: &str,
    output_length: usize,
    algorithm: &str,
    output_format: &str,
) -> CryptoOpResult {
    let ikm_bytes = match parse_input(ikm, ikm_format) {
        Ok(i) => i,
        Err(e) => return CryptoOpResult::err(format!("IKM error: {}", e)),
    };

    let salt_bytes = match parse_input(salt, salt_format) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(format!("Salt error: {}", e)),
    };

    let info_bytes = match parse_input(info, info_format) {
        Ok(i) => i,
        Err(e) => return CryptoOpResult::err(format!("Info error: {}", e)),
    };

    let result = match algorithm.to_lowercase().as_str() {
        "sha256" | "sha-256" => hkdf_sha256(&ikm_bytes, &salt_bytes, &info_bytes, output_length),
        "sha512" | "sha-512" => hkdf_sha512(&ikm_bytes, &salt_bytes, &info_bytes, output_length),
        _ => return CryptoOpResult::err(format!("Unknown algorithm: {}", algorithm)),
    };

    match result {
        Ok(key) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&key)
                },
                _ => hex::encode(&key),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn scrypt_wasm(
    password: &str,
    password_format: &str,
    salt: &str,
    salt_format: &str,
    n: u32,
    r: u32,
    p: u32,
    output_length: usize,
    output_format: &str,
) -> CryptoOpResult {
    let password_bytes = match parse_input(password, password_format) {
        Ok(p) => p,
        Err(e) => return CryptoOpResult::err(format!("Password error: {}", e)),
    };

    let salt_bytes = match parse_input(salt, salt_format) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(format!("Salt error: {}", e)),
    };

    match scrypt_derive(&password_bytes, &salt_bytes, n, r, p, output_length) {
        Ok(key) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&key)
                },
                _ => hex::encode(&key),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn argon2_wasm(
    password: &str,
    password_format: &str,
    salt: &str,
    salt_format: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_length: usize,
    variant: &str,
    output_format: &str,
) -> CryptoOpResult {
    let password_bytes = match parse_input(password, password_format) {
        Ok(p) => p,
        Err(e) => return CryptoOpResult::err(format!("Password error: {}", e)),
    };

    let salt_bytes = match parse_input(salt, salt_format) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(format!("Salt error: {}", e)),
    };

    let result = match variant.to_lowercase().as_str() {
        "argon2id" | "id" => argon2id_derive(&password_bytes, &salt_bytes, memory_kib, iterations, parallelism, output_length),
        "argon2i" | "i" => argon2i_derive(&password_bytes, &salt_bytes, memory_kib, iterations, parallelism, output_length),
        "argon2d" | "d" => argon2d_derive(&password_bytes, &salt_bytes, memory_kib, iterations, parallelism, output_length),
        _ => return CryptoOpResult::err(format!("Unknown variant: {}", variant)),
    };

    match result {
        Ok(key) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&key)
                },
                _ => hex::encode(&key),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn generate_salt_wasm(length: usize, output_format: &str) -> CryptoOpResult {
    match generate_salt(length) {
        Ok(salt) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&salt)
                },
                _ => hex::encode(&salt),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn list_kdf_algorithms() -> JsValue {
    let algorithms = vec![
        serde_json::json!({
            "name": "PBKDF2-SHA256",
            "id": "pbkdf2-sha256",
            "params": ["iterations"],
            "recommended_iterations": 100000,
        }),
        serde_json::json!({
            "name": "PBKDF2-SHA512",
            "id": "pbkdf2-sha512",
            "params": ["iterations"],
            "recommended_iterations": 100000,
        }),
        serde_json::json!({
            "name": "HKDF-SHA256",
            "id": "hkdf-sha256",
            "params": ["info"],
        }),
        serde_json::json!({
            "name": "HKDF-SHA512",
            "id": "hkdf-sha512",
            "params": ["info"],
        }),
        serde_json::json!({
            "name": "scrypt",
            "id": "scrypt",
            "params": ["N", "r", "p"],
            "recommended": {"N": 16384, "r": 8, "p": 1},
        }),
        serde_json::json!({
            "name": "Argon2id",
            "id": "argon2id",
            "params": ["memory", "iterations", "parallelism"],
            "recommended": {"memory": 65536, "iterations": 3, "parallelism": 4},
        }),
        serde_json::json!({
            "name": "Argon2i",
            "id": "argon2i",
            "params": ["memory", "iterations", "parallelism"],
        }),
        serde_json::json!({
            "name": "Argon2d",
            "id": "argon2d",
            "params": ["memory", "iterations", "parallelism"],
        }),
    ];

    serde_wasm_bindgen::to_value(&algorithms).unwrap_or(JsValue::NULL)
}
