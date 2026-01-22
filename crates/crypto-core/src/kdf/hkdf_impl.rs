//! HKDF (HMAC-based Key Derivation Function)
//!
//! Defined in RFC 5869

use crate::{CryptoError, CryptoResult};
use hkdf::Hkdf;
use sha2::{Sha256, Sha512};

/// HKDF with SHA-256
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha256>::new(salt_opt, ikm);

    let mut output = vec![0u8; output_length];
    hk.expand(info, &mut output)
        .map_err(|e| CryptoError::KdfError(format!("HKDF expansion failed: {}", e)))?;

    Ok(output)
}

/// HKDF with SHA-512
pub fn hkdf_sha512(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha512>::new(salt_opt, ikm);

    let mut output = vec![0u8; output_length];
    hk.expand(info, &mut output)
        .map_err(|e| CryptoError::KdfError(format!("HKDF expansion failed: {}", e)))?;

    Ok(output)
}

/// HKDF Extract (first phase - produce PRK)
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let (prk, _) = Hkdf::<Sha256>::extract(salt_opt, ikm);
    prk.to_vec()
}

/// HKDF Expand (second phase - produce OKM from PRK)
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], output_length: usize) -> CryptoResult<Vec<u8>> {
    let hk = Hkdf::<Sha256>::from_prk(prk)
        .map_err(|e| CryptoError::KdfError(format!("Invalid PRK: {}", e)))?;

    let mut output = vec![0u8; output_length];
    hk.expand(info, &mut output)
        .map_err(|e| CryptoError::KdfError(format!("HKDF expansion failed: {}", e)))?;

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hkdf_sha256_rfc5869() {
        // RFC 5869 Test Case 1
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();

        let okm = hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
        let expected = hex::decode(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        ).unwrap();

        assert_eq!(okm, expected);
    }

    #[test]
    fn test_hkdf_sha256_extract_expand() {
        let ikm = b"input key material";
        let salt = b"salt";
        let info = b"info";

        let prk = hkdf_extract_sha256(salt, ikm);
        assert_eq!(prk.len(), 32); // SHA-256 output

        let okm = hkdf_expand_sha256(&prk, info, 64).unwrap();
        assert_eq!(okm.len(), 64);

        // Should match combined operation
        let okm2 = hkdf_sha256(ikm, salt, info, 64).unwrap();
        assert_eq!(okm, okm2);
    }
}
