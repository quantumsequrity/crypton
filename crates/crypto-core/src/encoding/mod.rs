//! Encoding and decoding operations
//!
//! Supports Base64, Base32, Base58, Hex, Bech32, URL encoding, and HTML entities.

mod base64_encoding;
mod base32;
mod base58;
mod base16;
mod bech32_encoding;
mod url;
mod html;
mod binary;

pub use base64_encoding::*;
pub use base32::*;
pub use base58::*;
pub use base16::*;
pub use bech32_encoding::*;
pub use url::*;
pub use html::*;
pub use binary::*;

use crate::CryptoResult;
use serde::{Deserialize, Serialize};

/// Supported encoding types
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum EncodingType {
    Base64Standard,
    Base64UrlSafe,
    Base32,
    Base32Hex,
    Base58Bitcoin,
    Base58Ripple,
    Hex,
    HexUppercase,
    Bech32,
    Bech32m,
    UrlEncode,
    HtmlEntities,
    Binary,
    Octal,
}

/// Encode data using the specified encoding type
pub fn encode(data: &[u8], encoding: EncodingType) -> CryptoResult<String> {
    match encoding {
        EncodingType::Base64Standard => base64_encode(data, false),
        EncodingType::Base64UrlSafe => base64_encode(data, true),
        EncodingType::Base32 => base32_encode(data, false),
        EncodingType::Base32Hex => base32_encode(data, true),
        EncodingType::Base58Bitcoin => base58_encode(data, Base58Alphabet::Bitcoin),
        EncodingType::Base58Ripple => base58_encode(data, Base58Alphabet::Ripple),
        EncodingType::Hex => hex_encode(data, false),
        EncodingType::HexUppercase => hex_encode(data, true),
        EncodingType::Bech32 => Err(crate::CryptoError::InvalidInput(
            "Bech32 requires HRP parameter, use bech32_encode directly".to_string(),
        )),
        EncodingType::Bech32m => Err(crate::CryptoError::InvalidInput(
            "Bech32m requires HRP parameter, use bech32m_encode directly".to_string(),
        )),
        EncodingType::UrlEncode => url_encode_bytes(data),
        EncodingType::HtmlEntities => {
            let s = String::from_utf8_lossy(data);
            Ok(html_encode(&s))
        }
        EncodingType::Binary => binary_encode(data),
        EncodingType::Octal => octal_encode(data),
    }
}

/// Decode data using the specified encoding type
pub fn decode(input: &str, encoding: EncodingType) -> CryptoResult<Vec<u8>> {
    match encoding {
        EncodingType::Base64Standard => base64_decode(input, false),
        EncodingType::Base64UrlSafe => base64_decode(input, true),
        EncodingType::Base32 => base32_decode(input, false),
        EncodingType::Base32Hex => base32_decode(input, true),
        EncodingType::Base58Bitcoin => base58_decode(input, Base58Alphabet::Bitcoin),
        EncodingType::Base58Ripple => base58_decode(input, Base58Alphabet::Ripple),
        EncodingType::Hex | EncodingType::HexUppercase => hex_decode(input),
        EncodingType::Bech32 | EncodingType::Bech32m => Err(crate::CryptoError::InvalidInput(
            "Bech32 decoding requires use of bech32_decode directly".to_string(),
        )),
        EncodingType::UrlEncode => url_decode_to_bytes(input),
        EncodingType::HtmlEntities => Ok(html_decode(input).into_bytes()),
        EncodingType::Binary => binary_decode(input),
        EncodingType::Octal => octal_decode(input),
    }
}
