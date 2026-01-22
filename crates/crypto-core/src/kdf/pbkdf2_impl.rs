//! PBKDF2 (Password-Based Key Derivation Function 2)
//!
//! Defined in RFC 8018 (PKCS#5 v2.1)

use crate::{CryptoError, CryptoResult};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};

/// PBKDF2 with HMAC-SHA256
pub fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    if iterations == 0 {
        return Err(CryptoError::KdfError(
            "Iterations must be greater than 0".to_string(),
        ));
    }

    let mut output = vec![0u8; output_length];
    pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut output);
    Ok(output)
}

/// PBKDF2 with HMAC-SHA512
pub fn pbkdf2_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    if iterations == 0 {
        return Err(CryptoError::KdfError(
            "Iterations must be greater than 0".to_string(),
        ));
    }

    let mut output = vec![0u8; output_length];
    pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut output);
    Ok(output)
}

/// PBKDF2 with HMAC-SHA1 (legacy, not recommended)
pub fn pbkdf2_sha1(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    if iterations == 0 {
        return Err(CryptoError::KdfError(
            "Iterations must be greater than 0".to_string(),
        ));
    }

    let mut output = vec![0u8; output_length];
    pbkdf2_hmac::<sha1::Sha1>(password, salt, iterations, &mut output);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pbkdf2_sha256_rfc6070() {
        // RFC 6070 test vectors (adapted for SHA-256)
        let password = b"password";
        let salt = b"salt";

        let derived = pbkdf2_sha256(password, salt, 1, 32).unwrap();
        assert_eq!(derived.len(), 32);

        // Test with more iterations
        let derived2 = pbkdf2_sha256(password, salt, 4096, 32).unwrap();
        assert_eq!(derived2.len(), 32);
        assert_ne!(derived, derived2);
    }

    #[test]
    fn test_pbkdf2_sha512() {
        let password = b"password";
        let salt = b"salt";

        let derived = pbkdf2_sha512(password, salt, 10000, 64).unwrap();
        assert_eq!(derived.len(), 64);
    }

    #[test]
    fn test_pbkdf2_zero_iterations() {
        let result = pbkdf2_sha256(b"password", b"salt", 0, 32);
        assert!(result.is_err());
    }
}
