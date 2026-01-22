//! Encoding/Decoding WASM bindings

use wasm_bindgen::prelude::*;
use crypto_core::encoding::*;
use crate::{CryptoOpResult, parse_input};

// ============ Base64 ============

#[wasm_bindgen]
pub fn base64_encode_wasm(input: &str, input_format: &str, url_safe: bool) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => base64_encode(&data, url_safe).into(),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn base64_decode_wasm(input: &str, url_safe: bool, output_format: &str) -> CryptoOpResult {
    match base64_decode(input, url_safe) {
        Ok(data) => match output_format {
            "hex" => CryptoOpResult::ok(hex::encode(&data)),
            "utf8" | "text" => match String::from_utf8(data) {
                Ok(s) => CryptoOpResult::ok(s),
                Err(e) => CryptoOpResult::err(format!("Invalid UTF-8: {}", e)),
            },
            _ => CryptoOpResult::ok(hex::encode(&data)),
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

// ============ Base32 ============

#[wasm_bindgen]
pub fn base32_encode_wasm(input: &str, input_format: &str, hex_variant: bool) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => base32_encode(&data, hex_variant).into(),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn base32_decode_wasm(input: &str, hex_variant: bool, output_format: &str) -> CryptoOpResult {
    match base32_decode(input, hex_variant) {
        Ok(data) => match output_format {
            "hex" => CryptoOpResult::ok(hex::encode(&data)),
            "utf8" | "text" => match String::from_utf8(data) {
                Ok(s) => CryptoOpResult::ok(s),
                Err(e) => CryptoOpResult::err(format!("Invalid UTF-8: {}", e)),
            },
            _ => CryptoOpResult::ok(hex::encode(&data)),
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

// ============ Base58 ============

#[wasm_bindgen]
pub fn base58_encode_wasm(input: &str, input_format: &str, alphabet: &str) -> CryptoOpResult {
    let alph = match alphabet {
        "ripple" => Base58Alphabet::Ripple,
        "flickr" => Base58Alphabet::Flickr,
        _ => Base58Alphabet::Bitcoin,
    };

    match parse_input(input, input_format) {
        Ok(data) => base58_encode(&data, alph).into(),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn base58_decode_wasm(input: &str, alphabet: &str, output_format: &str) -> CryptoOpResult {
    let alph = match alphabet {
        "ripple" => Base58Alphabet::Ripple,
        "flickr" => Base58Alphabet::Flickr,
        _ => Base58Alphabet::Bitcoin,
    };

    match base58_decode(input, alph) {
        Ok(data) => match output_format {
            "hex" => CryptoOpResult::ok(hex::encode(&data)),
            "utf8" | "text" => match String::from_utf8(data) {
                Ok(s) => CryptoOpResult::ok(s),
                Err(e) => CryptoOpResult::err(format!("Invalid UTF-8: {}", e)),
            },
            _ => CryptoOpResult::ok(hex::encode(&data)),
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

// ============ Hex ============

#[wasm_bindgen]
pub fn hex_encode_wasm(input: &str, input_format: &str, uppercase: bool) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => hex_encode(&data, uppercase).into(),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn hex_decode_wasm(input: &str, output_format: &str) -> CryptoOpResult {
    match hex_decode(input) {
        Ok(data) => match output_format {
            "utf8" | "text" => match String::from_utf8(data) {
                Ok(s) => CryptoOpResult::ok(s),
                Err(e) => CryptoOpResult::err(format!("Invalid UTF-8: {}", e)),
            },
            "base64" => {
                use base64::Engine;
                CryptoOpResult::ok(base64::engine::general_purpose::STANDARD.encode(&data))
            },
            _ => CryptoOpResult::ok(hex::encode(&data)),
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

// ============ Bech32 ============

#[wasm_bindgen]
pub fn bech32_encode_wasm(hrp: &str, input: &str, input_format: &str, use_bech32m: bool) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => {
            let result = if use_bech32m {
                bech32m_encode(hrp, &data)
            } else {
                bech32_encode(hrp, &data)
            };
            result.into()
        },
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn bech32_decode_wasm(input: &str, output_format: &str) -> CryptoOpResult {
    match bech32_decode(input) {
        Ok((hrp, data)) => {
            let data_str = match output_format {
                "hex" => hex::encode(&data),
                "utf8" | "text" => match String::from_utf8(data.clone()) {
                    Ok(s) => s,
                    Err(_) => hex::encode(&data),
                },
                _ => hex::encode(&data),
            };
            CryptoOpResult::ok(format!("HRP: {}\nData: {}", hrp, data_str))
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

// ============ URL Encoding ============

#[wasm_bindgen]
pub fn url_encode_wasm(input: &str, form_encoding: bool) -> CryptoOpResult {
    let result = if form_encoding {
        url_encode_form(input)
    } else {
        url_encode(input)
    };
    CryptoOpResult::ok(result)
}

#[wasm_bindgen]
pub fn url_decode_wasm(input: &str) -> CryptoOpResult {
    url_decode(input).into()
}

// ============ HTML Entities ============

#[wasm_bindgen]
pub fn html_encode_wasm(input: &str, encode_all: bool) -> CryptoOpResult {
    let result = if encode_all {
        html_encode_all(input)
    } else {
        html_encode(input)
    };
    CryptoOpResult::ok(result)
}

#[wasm_bindgen]
pub fn html_decode_wasm(input: &str) -> CryptoOpResult {
    CryptoOpResult::ok(html_decode(input))
}

// ============ Binary/Octal ============

#[wasm_bindgen]
pub fn binary_encode_wasm(input: &str, input_format: &str) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => binary_encode(&data).into(),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn binary_decode_wasm(input: &str, output_format: &str) -> CryptoOpResult {
    match binary_decode(input) {
        Ok(data) => match output_format {
            "hex" => CryptoOpResult::ok(hex::encode(&data)),
            "utf8" | "text" => match String::from_utf8(data) {
                Ok(s) => CryptoOpResult::ok(s),
                Err(e) => CryptoOpResult::err(format!("Invalid UTF-8: {}", e)),
            },
            _ => CryptoOpResult::ok(hex::encode(&data)),
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}

#[wasm_bindgen]
pub fn octal_encode_wasm(input: &str, input_format: &str) -> CryptoOpResult {
    match parse_input(input, input_format) {
        Ok(data) => octal_encode(&data).into(),
        Err(e) => CryptoOpResult::err(e),
    }
}

#[wasm_bindgen]
pub fn octal_decode_wasm(input: &str, output_format: &str) -> CryptoOpResult {
    match octal_decode(input) {
        Ok(data) => match output_format {
            "hex" => CryptoOpResult::ok(hex::encode(&data)),
            "utf8" | "text" => match String::from_utf8(data) {
                Ok(s) => CryptoOpResult::ok(s),
                Err(e) => CryptoOpResult::err(format!("Invalid UTF-8: {}", e)),
            },
            _ => CryptoOpResult::ok(hex::encode(&data)),
        },
        Err(e) => CryptoOpResult::err(e.to_string()),
    }
}
