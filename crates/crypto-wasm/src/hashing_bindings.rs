//! Hashing WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::hashing::*;
use crate::{CryptoOpResult, parse_input};

#[wasm_bindgen]
pub fn hash_wasm(input: &str, input_format: &str, algorithm: &str, output_format: &str) -> CryptoOpResult {
    let algo = match algorithm.to_lowercase().as_str() {
        "md5" => HashAlgorithm::Md5,
        "sha1" | "sha-1" => HashAlgorithm::Sha1,
        "sha224" | "sha-224" => HashAlgorithm::Sha224,
        "sha256" | "sha-256" => HashAlgorithm::Sha256,
        "sha384" | "sha-384" => HashAlgorithm::Sha384,
        "sha512" | "sha-512" => HashAlgorithm::Sha512,
        "sha512/224" | "sha512_224" => HashAlgorithm::Sha512_224,
        "sha512/256" | "sha512_256" => HashAlgorithm::Sha512_256,
        "sha3-224" | "sha3_224" => HashAlgorithm::Sha3_224,
        "sha3-256" | "sha3_256" => HashAlgorithm::Sha3_256,
        "sha3-384" | "sha3_384" => HashAlgorithm::Sha3_384,
        "sha3-512" | "sha3_512" => HashAlgorithm::Sha3_512,
        "keccak256" | "keccak-256" => HashAlgorithm::Keccak256,
        "keccak512" | "keccak-512" => HashAlgorithm::Keccak512,
        "blake2s256" | "blake2s-256" | "blake2s" => HashAlgorithm::Blake2s256,
        "blake2b256" | "blake2b-256" => HashAlgorithm::Blake2b256,
        "blake2b384" | "blake2b-384" => HashAlgorithm::Blake2b384,
        "blake2b512" | "blake2b-512" | "blake2b" => HashAlgorithm::Blake2b512,
        "blake3" => HashAlgorithm::Blake3,
        "ripemd160" | "ripemd-160" => HashAlgorithm::Ripemd160,
        _ => return CryptoOpResult::err(format!("Unknown algorithm: {}", algorithm)),
    };

    match parse_input(input, input_format) {
        Ok(data) => {
            match hash(&data, algo) {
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
        },
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn hash160_wasm(input: &str, input_format: &str) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => CryptoOpResult::ok(hash160_hex(&data)),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn get_hash_info(algorithm: &str) -> JsValue {
    let algo = match algorithm.to_lowercase().as_str() {
        "md5" => HashAlgorithm::Md5,
        "sha1" | "sha-1" => HashAlgorithm::Sha1,
        "sha256" | "sha-256" => HashAlgorithm::Sha256,
        "sha384" | "sha-384" => HashAlgorithm::Sha384,
        "sha512" | "sha-512" => HashAlgorithm::Sha512,
        "sha3-256" | "sha3_256" => HashAlgorithm::Sha3_256,
        "sha3-512" | "sha3_512" => HashAlgorithm::Sha3_512,
        "keccak256" => HashAlgorithm::Keccak256,
        "blake2b512" | "blake2b" => HashAlgorithm::Blake2b512,
        "blake2s256" | "blake2s" => HashAlgorithm::Blake2s256,
        "blake3" => HashAlgorithm::Blake3,
        "ripemd160" => HashAlgorithm::Ripemd160,
        _ => return JsValue::NULL,
    };

    let info = serde_json::json!({
        "output_size": algo.output_size(),
        "block_size": algo.block_size(),
        "is_deprecated": algo.is_deprecated(),
    });

    serde_wasm_bindgen::to_value(&info).unwrap_or(JsValue::NULL)
}

#[wasm_bindgen]
pub fn list_hash_algorithms() -> JsValue {
    let algorithms = vec![
        ("MD5", "md5", 16, true),
        ("SHA-1", "sha1", 20, true),
        ("SHA-224", "sha224", 28, false),
        ("SHA-256", "sha256", 32, false),
        ("SHA-384", "sha384", 48, false),
        ("SHA-512", "sha512", 64, false),
        ("SHA3-224", "sha3_224", 28, false),
        ("SHA3-256", "sha3_256", 32, false),
        ("SHA3-384", "sha3_384", 48, false),
        ("SHA3-512", "sha3_512", 64, false),
        ("Keccak-256", "keccak256", 32, false),
        ("BLAKE2s-256", "blake2s256", 32, false),
        ("BLAKE2b-512", "blake2b512", 64, false),
        ("BLAKE3", "blake3", 32, false),
        ("RIPEMD-160", "ripemd160", 20, false),
    ];

    let info: Vec<_> = algorithms.iter().map(|(name, id, size, deprecated)| {
        serde_json::json!({
            "name": name,
            "id": id,
            "output_size": size,
            "deprecated": deprecated,
        })
    }).collect();

    serde_wasm_bindgen::to_value(&info).unwrap_or(JsValue::NULL)
}
