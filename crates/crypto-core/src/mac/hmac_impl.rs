//! HMAC implementations
//!
//! HMAC (Hash-based Message Authentication Code) as defined in RFC 2104.

use crate::{CryptoError, CryptoResult};
use hmac::{Hmac, Mac};

/// Compute HMAC-MD5
pub fn hmac_md5(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacMd5 = Hmac<md5::Md5>;
    let mut mac = HmacMd5::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compute HMAC-SHA1
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacSha1 = Hmac<sha1::Sha1>;
    let mut mac = HmacSha1::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compute HMAC-SHA224
pub fn hmac_sha224(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacSha224 = Hmac<sha2::Sha224>;
    let mut mac = HmacSha224::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compute HMAC-SHA256
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacSha256 = Hmac<sha2::Sha256>;
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compute HMAC-SHA384
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacSha384 = Hmac<sha2::Sha384>;
    let mut mac = HmacSha384::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compute HMAC-SHA512
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacSha512 = Hmac<sha2::Sha512>;
    let mut mac = HmacSha512::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compute HMAC-SHA3-256
pub fn hmac_sha3_256(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacSha3_256 = Hmac<sha3::Sha3_256>;
    let mut mac = HmacSha3_256::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compute HMAC-SHA3-512
pub fn hmac_sha3_512(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    type HmacSha3_512 = Hmac<sha3::Sha3_512>;
    let mut mac = HmacSha3_512::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha256_known_vectors() {
        // RFC 4231 test vectors
        let key = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let data = b"Hi There";
        let expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

        let result = hmac_sha256(&key, data).unwrap();
        assert_eq!(hex::encode(result), expected);
    }

    #[test]
    fn test_hmac_sha512_known_vectors() {
        // RFC 4231 test vector 1
        let key = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let data = b"Hi There";
        let expected = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854";

        let result = hmac_sha512(&key, data).unwrap();
        assert_eq!(hex::encode(result), expected);
    }
}
