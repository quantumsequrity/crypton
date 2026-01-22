//! Asymmetric cryptography WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::asymmetric::*;
use crate::{CryptoOpResult, parse_input};

fn parse_algorithm(algorithm: &str) -> Result<AsymmetricAlgorithm, String> {
    match algorithm.to_lowercase().as_str() {
        "rsa-2048" | "rsa2048" => Ok(AsymmetricAlgorithm::Rsa2048),
        "rsa-3072" | "rsa3072" => Ok(AsymmetricAlgorithm::Rsa3072),
        "rsa-4096" | "rsa4096" => Ok(AsymmetricAlgorithm::Rsa4096),
        "ecdsa-p256" | "p256" | "secp256r1" => Ok(AsymmetricAlgorithm::EcdsaP256),
        "ecdsa-secp256k1" | "secp256k1" => Ok(AsymmetricAlgorithm::EcdsaSecp256k1),
        "ed25519" => Ok(AsymmetricAlgorithm::Ed25519),
        _ => Err(format!("Unknown algorithm: {}", algorithm)),
    }
}

#[wasm_bindgen]
pub fn generate_keypair_wasm(algorithm: &str) -> JsValue {
    let algo = match parse_algorithm(algorithm) {
        Ok(a) => a,
        Err(e) => {
            return serde_wasm_bindgen::to_value(&serde_json::json!({
                "success": false,
                "error": e,
            })).unwrap_or(JsValue::NULL);
        }
    };

    match generate_keypair(algo) {
        Ok(keypair) => {
            serde_wasm_bindgen::to_value(&serde_json::json!({
                "success": true,
                "algorithm": format!("{:?}", keypair.algorithm),
                "private_key": keypair.private_key_pem,
                "public_key": keypair.public_key_pem,
            })).unwrap_or(JsValue::NULL)
        },
        Err(e) => {
            serde_wasm_bindgen::to_value(&serde_json::json!({
                "success": false,
                "error": e.to_string(),
            })).unwrap_or(JsValue::NULL)
        }
    }
}

#[wasm_bindgen]
pub fn sign_wasm(
    data: &str,
    data_format: &str,
    private_key_pem: &str,
    algorithm: &str,
    output_format: &str,
) -> CryptoOpResult {
    let algo = match parse_algorithm(algorithm) {
        Ok(a) => a,
        Err(e) => return CryptoOpResult::err(e),
    };

    let data_bytes = match parse_input(data, data_format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(format!("Data error: {}", e)),
    };

    match sign(&data_bytes, private_key_pem, algo) {
        Ok(sig) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&sig.signature)
                },
                _ => hex::encode(&sig.signature),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn verify_wasm(
    data: &str,
    data_format: &str,
    signature: &str,
    signature_format: &str,
    public_key_pem: &str,
    algorithm: &str,
) -> CryptoOpResult {
    let algo = match parse_algorithm(algorithm) {
        Ok(a) => a,
        Err(e) => return CryptoOpResult::err(e),
    };

    let data_bytes = match parse_input(data, data_format) {
        Ok(d) => d,
        Err(e) => return CryptoOpResult::err(format!("Data error: {}", e)),
    };

    let sig_bytes = match parse_input(signature, signature_format) {
        Ok(s) => s,
        Err(e) => return CryptoOpResult::err(format!("Signature error: {}", e)),
    };

    match verify(&data_bytes, &sig_bytes, public_key_pem, algo) {
        Ok(valid) => CryptoOpResult::ok(valid.to_string()),
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn rsa_encrypt_wasm(
    plaintext: &str,
    plaintext_format: &str,
    public_key_pem: &str,
    output_format: &str,
) -> CryptoOpResult {
    let plaintext_bytes = match parse_input(plaintext, plaintext_format) {
        Ok(p) => p,
        Err(e) => return CryptoOpResult::err(format!("Plaintext error: {}", e)),
    };

    match rsa_encrypt(&plaintext_bytes, public_key_pem) {
        Ok(ciphertext) => {
            let output = match output_format {
                "base64" => {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&ciphertext)
                },
                _ => hex::encode(&ciphertext),
            };
            CryptoOpResult::ok(output)
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn rsa_decrypt_wasm(
    ciphertext: &str,
    ciphertext_format: &str,
    private_key_pem: &str,
    output_format: &str,
) -> CryptoOpResult {
    let ciphertext_bytes = match parse_input(ciphertext, ciphertext_format) {
        Ok(c) => c,
        Err(e) => return CryptoOpResult::err(format!("Ciphertext error: {}", e)),
    };

    match rsa_decrypt(&ciphertext_bytes, private_key_pem) {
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
pub fn list_asymmetric_algorithms() -> JsValue {
    let algorithms = vec![
        ("RSA-2048", "rsa-2048", true, true),
        ("RSA-3072", "rsa-3072", true, true),
        ("RSA-4096", "rsa-4096", true, true),
        ("ECDSA P-256", "ecdsa-p256", false, true),
        ("ECDSA secp256k1", "ecdsa-secp256k1", false, true),
        ("Ed25519", "ed25519", false, true),
    ];

    let info: Vec<_> = algorithms.iter().map(|(name, id, encrypt, sign)| {
        serde_json::json!({
            "name": name,
            "id": id,
            "supports_encryption": encrypt,
            "supports_signing": sign,
        })
    }).collect();

    serde_wasm_bindgen::to_value(&info).unwrap_or(JsValue::NULL)
}
