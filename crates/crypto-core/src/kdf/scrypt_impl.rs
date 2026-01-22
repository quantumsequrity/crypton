//! scrypt Key Derivation Function
//!
//! Defined in RFC 7914

use crate::{CryptoError, CryptoResult};
use scrypt::{scrypt, Params};

/// Derive key using scrypt
///
/// # Parameters
/// * `password` - The password
/// * `salt` - The salt (should be random and unique)
/// * `n` - CPU/memory cost parameter (must be power of 2, e.g., 16384)
/// * `r` - Block size (8 is common)
/// * `p` - Parallelization parameter (1 is common)
/// * `output_length` - Desired output length in bytes
pub fn scrypt_derive(
    password: &[u8],
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    // Validate n is power of 2
    if n == 0 || (n & (n - 1)) != 0 {
        return Err(CryptoError::KdfError(
            "scrypt N parameter must be a power of 2".to_string(),
        ));
    }

    // Calculate log2(n)
    let log_n = (32 - n.leading_zeros() - 1) as u8;

    let params = Params::new(log_n, r, p, output_length)
        .map_err(|e| CryptoError::KdfError(format!("Invalid scrypt parameters: {}", e)))?;

    let mut output = vec![0u8; output_length];
    scrypt(password, salt, &params, &mut output)
        .map_err(|e| CryptoError::KdfError(format!("scrypt derivation failed: {}", e)))?;

    Ok(output)
}

/// Derive key using scrypt with recommended parameters
///
/// Uses N=16384, r=8, p=1 which is suitable for interactive logins
pub fn scrypt_interactive(
    password: &[u8],
    salt: &[u8],
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    scrypt_derive(password, salt, 16384, 8, 1, output_length)
}

/// Derive key using scrypt with sensitive parameters
///
/// Uses N=1048576, r=8, p=1 which is suitable for sensitive data
pub fn scrypt_sensitive(
    password: &[u8],
    salt: &[u8],
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    scrypt_derive(password, salt, 1048576, 8, 1, output_length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrypt_rfc7914() {
        // RFC 7914 test vector 1 (with smaller N for speed)
        let password = b"";
        let salt = b"";

        let derived = scrypt_derive(password, salt, 16, 1, 1, 64).unwrap();
        let expected = hex::decode(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        ).unwrap();

        assert_eq!(derived, expected);
    }

    #[test]
    fn test_scrypt_interactive() {
        let password = b"password";
        let salt = b"saltsalt";

        let derived = scrypt_interactive(password, salt, 32).unwrap();
        assert_eq!(derived.len(), 32);
    }

    #[test]
    fn test_scrypt_invalid_n() {
        // N must be power of 2
        let result = scrypt_derive(b"password", b"salt", 15, 8, 1, 32);
        assert!(result.is_err());
    }
}
