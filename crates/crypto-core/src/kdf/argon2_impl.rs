//! Argon2 Key Derivation Function
//!
//! Winner of the Password Hashing Competition (PHC).
//! Defined in RFC 9106.

use crate::{CryptoError, CryptoResult};
use argon2::{Algorithm, Argon2, Params, Version};

/// Derive key using Argon2id (recommended variant)
///
/// # Parameters
/// * `password` - The password
/// * `salt` - The salt (should be at least 16 bytes)
/// * `memory_kib` - Memory cost in KiB (e.g., 65536 for 64 MiB)
/// * `iterations` - Time cost / iterations (e.g., 3)
/// * `parallelism` - Parallelism factor (e.g., 4)
/// * `output_length` - Desired output length in bytes
pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(output_length))
        .map_err(|e| CryptoError::KdfError(format!("Invalid Argon2 parameters: {}", e)))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = vec![0u8; output_length];
    argon2
        .hash_password_into(password, salt, &mut output)
        .map_err(|e| CryptoError::KdfError(format!("Argon2id derivation failed: {}", e)))?;

    Ok(output)
}

/// Derive key using Argon2i (data-independent)
pub fn argon2i_derive(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(output_length))
        .map_err(|e| CryptoError::KdfError(format!("Invalid Argon2 parameters: {}", e)))?;

    let argon2 = Argon2::new(Algorithm::Argon2i, Version::V0x13, params);

    let mut output = vec![0u8; output_length];
    argon2
        .hash_password_into(password, salt, &mut output)
        .map_err(|e| CryptoError::KdfError(format!("Argon2i derivation failed: {}", e)))?;

    Ok(output)
}

/// Derive key using Argon2d (data-dependent, faster but vulnerable to side-channel attacks)
pub fn argon2d_derive(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(output_length))
        .map_err(|e| CryptoError::KdfError(format!("Invalid Argon2 parameters: {}", e)))?;

    let argon2 = Argon2::new(Algorithm::Argon2d, Version::V0x13, params);

    let mut output = vec![0u8; output_length];
    argon2
        .hash_password_into(password, salt, &mut output)
        .map_err(|e| CryptoError::KdfError(format!("Argon2d derivation failed: {}", e)))?;

    Ok(output)
}

/// Argon2id with OWASP recommended parameters for password storage
///
/// Memory: 19 MiB, Iterations: 2, Parallelism: 1
pub fn argon2id_owasp_default(
    password: &[u8],
    salt: &[u8],
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    argon2id_derive(password, salt, 19456, 2, 1, output_length)
}

/// Argon2id with higher security parameters
///
/// Memory: 64 MiB, Iterations: 3, Parallelism: 4
pub fn argon2id_high_security(
    password: &[u8],
    salt: &[u8],
    output_length: usize,
) -> CryptoResult<Vec<u8>> {
    argon2id_derive(password, salt, 65536, 3, 4, output_length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2id_basic() {
        let password = b"password";
        let salt = b"somesalt12345678"; // 16 bytes

        let derived = argon2id_derive(password, salt, 4096, 3, 1, 32).unwrap();
        assert_eq!(derived.len(), 32);

        // Same input should produce same output
        let derived2 = argon2id_derive(password, salt, 4096, 3, 1, 32).unwrap();
        assert_eq!(derived, derived2);

        // Different password should produce different output
        let derived3 = argon2id_derive(b"different", salt, 4096, 3, 1, 32).unwrap();
        assert_ne!(derived, derived3);
    }

    #[test]
    fn test_argon2i_basic() {
        let password = b"password";
        let salt = b"somesalt12345678";

        let derived = argon2i_derive(password, salt, 4096, 3, 1, 32).unwrap();
        assert_eq!(derived.len(), 32);
    }

    #[test]
    fn test_argon2d_basic() {
        let password = b"password";
        let salt = b"somesalt12345678";

        let derived = argon2d_derive(password, salt, 4096, 3, 1, 32).unwrap();
        assert_eq!(derived.len(), 32);
    }

    #[test]
    fn test_argon2_variants_differ() {
        let password = b"password";
        let salt = b"somesalt12345678";

        let id = argon2id_derive(password, salt, 4096, 3, 1, 32).unwrap();
        let i = argon2i_derive(password, salt, 4096, 3, 1, 32).unwrap();
        let d = argon2d_derive(password, salt, 4096, 3, 1, 32).unwrap();

        // All variants should produce different outputs
        assert_ne!(id, i);
        assert_ne!(id, d);
        assert_ne!(i, d);
    }
}
