//! ChaCha20-Poly1305 authenticated encryption

use crate::{CryptoError, CryptoResult};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};

/// ChaCha20-Poly1305 encryption
///
/// Uses a 32-byte key and 12-byte nonce
pub fn chacha20_poly1305_encrypt(
    plaintext: &[u8],
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKey("Key must be 32 bytes".to_string()));
    }
    if nonce.len() != 12 {
        return Err(CryptoError::InvalidIv("Nonce must be 12 bytes".to_string()));
    }

    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

    let nonce = chacha20poly1305::Nonce::from_slice(nonce);
    let payload = chacha20poly1305::aead::Payload { msg: plaintext, aad };

    cipher
        .encrypt(nonce, payload)
        .map_err(|e| CryptoError::EncryptionError(e.to_string()))
}

/// ChaCha20-Poly1305 decryption
pub fn chacha20_poly1305_decrypt(
    ciphertext: &[u8],
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKey("Key must be 32 bytes".to_string()));
    }
    if nonce.len() != 12 {
        return Err(CryptoError::InvalidIv("Nonce must be 12 bytes".to_string()));
    }

    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

    let nonce = chacha20poly1305::Nonce::from_slice(nonce);
    let payload = chacha20poly1305::aead::Payload { msg: ciphertext, aad };

    cipher
        .decrypt(nonce, payload)
        .map_err(|_| CryptoError::DecryptionError("Authentication failed".to_string()))
}

/// XChaCha20-Poly1305 encryption (extended nonce)
///
/// Uses a 32-byte key and 24-byte nonce (safer for random nonces)
pub fn xchacha20_poly1305_encrypt(
    plaintext: &[u8],
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKey("Key must be 32 bytes".to_string()));
    }
    if nonce.len() != 24 {
        return Err(CryptoError::InvalidIv("Nonce must be 24 bytes".to_string()));
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

    let nonce = chacha20poly1305::XNonce::from_slice(nonce);
    let payload = chacha20poly1305::aead::Payload { msg: plaintext, aad };

    cipher
        .encrypt(nonce, payload)
        .map_err(|e| CryptoError::EncryptionError(e.to_string()))
}

/// XChaCha20-Poly1305 decryption
pub fn xchacha20_poly1305_decrypt(
    ciphertext: &[u8],
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    if key.len() != 32 {
        return Err(CryptoError::InvalidKey("Key must be 32 bytes".to_string()));
    }
    if nonce.len() != 24 {
        return Err(CryptoError::InvalidIv("Nonce must be 24 bytes".to_string()));
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

    let nonce = chacha20poly1305::XNonce::from_slice(nonce);
    let payload = chacha20poly1305::aead::Payload { msg: ciphertext, aad };

    cipher
        .decrypt(nonce, payload)
        .map_err(|_| CryptoError::DecryptionError("Authentication failed".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha20_poly1305_roundtrip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, ChaCha20!";
        let aad = b"additional data";

        let ciphertext = chacha20_poly1305_encrypt(plaintext, &key, &nonce, aad).unwrap();
        let decrypted = chacha20_poly1305_decrypt(&ciphertext, &key, &nonce, aad).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_xchacha20_poly1305_roundtrip() {
        let key = [0u8; 32];
        let nonce = [0u8; 24];
        let plaintext = b"Hello, XChaCha20!";
        let aad = b"additional data";

        let ciphertext = xchacha20_poly1305_encrypt(plaintext, &key, &nonce, aad).unwrap();
        let decrypted = xchacha20_poly1305_decrypt(&ciphertext, &key, &nonce, aad).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_chacha20_auth_failure() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, ChaCha20!";
        let aad = b"additional data";

        let ciphertext = chacha20_poly1305_encrypt(plaintext, &key, &nonce, aad).unwrap();

        // Try with wrong AAD
        let result = chacha20_poly1305_decrypt(&ciphertext, &key, &nonce, b"wrong aad");
        assert!(result.is_err());
    }
}
