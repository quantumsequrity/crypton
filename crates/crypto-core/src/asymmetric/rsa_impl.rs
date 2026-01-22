//! RSA implementation

use crate::asymmetric::{AsymmetricAlgorithm, KeyPair};
use crate::{CryptoError, CryptoResult};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::{Oaep, Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

/// Generate RSA key pair
pub fn rsa_generate_keypair(bits: usize) -> CryptoResult<KeyPair> {
    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, bits)
        .map_err(|e| CryptoError::KeyGenError(format!("RSA key generation failed: {}", e)))?;

    let public_key = RsaPublicKey::from(&private_key);

    let private_key_pem = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| CryptoError::KeyGenError(format!("Failed to encode private key: {}", e)))?
        .to_string();

    let public_key_pem = public_key
        .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| CryptoError::KeyGenError(format!("Failed to encode public key: {}", e)))?;

    let algorithm = match bits {
        2048 => AsymmetricAlgorithm::Rsa2048,
        3072 => AsymmetricAlgorithm::Rsa3072,
        4096 => AsymmetricAlgorithm::Rsa4096,
        _ => AsymmetricAlgorithm::Rsa2048,
    };

    Ok(KeyPair {
        algorithm,
        private_key_pem,
        public_key_pem,
    })
}

/// Parse private key from PEM (supports PKCS#1 and PKCS#8)
fn parse_private_key(pem: &str) -> CryptoResult<RsaPrivateKey> {
    // Try PKCS#8 first, then PKCS#1
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse private key: {}", e)))
}

/// Parse public key from PEM (supports PKCS#1 and SPKI)
fn parse_public_key(pem: &str) -> CryptoResult<RsaPublicKey> {
    // Try SPKI (PKCS#8 style) first, then PKCS#1
    RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse public key: {}", e)))
}

/// RSA-OAEP encryption with SHA-256
pub fn rsa_encrypt(plaintext: &[u8], public_key_pem: &str) -> CryptoResult<Vec<u8>> {
    let public_key = parse_public_key(public_key_pem)?;
    let mut rng = rand::thread_rng();

    let padding = Oaep::new::<Sha256>();
    public_key
        .encrypt(&mut rng, padding, plaintext)
        .map_err(|e| CryptoError::EncryptionError(format!("RSA encryption failed: {}", e)))
}

/// RSA-OAEP decryption with SHA-256
pub fn rsa_decrypt(ciphertext: &[u8], private_key_pem: &str) -> CryptoResult<Vec<u8>> {
    let private_key = parse_private_key(private_key_pem)?;

    let padding = Oaep::new::<Sha256>();
    private_key
        .decrypt(padding, ciphertext)
        .map_err(|e| CryptoError::DecryptionError(format!("RSA decryption failed: {}", e)))
}

/// RSA-PKCS1v15 encryption (legacy)
pub fn rsa_encrypt_pkcs1(plaintext: &[u8], public_key_pem: &str) -> CryptoResult<Vec<u8>> {
    let public_key = parse_public_key(public_key_pem)?;
    let mut rng = rand::thread_rng();

    public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, plaintext)
        .map_err(|e| CryptoError::EncryptionError(format!("RSA encryption failed: {}", e)))
}

/// RSA-PKCS1v15 decryption (legacy)
pub fn rsa_decrypt_pkcs1(ciphertext: &[u8], private_key_pem: &str) -> CryptoResult<Vec<u8>> {
    let private_key = parse_private_key(private_key_pem)?;

    private_key
        .decrypt(Pkcs1v15Encrypt, ciphertext)
        .map_err(|e| CryptoError::DecryptionError(format!("RSA decryption failed: {}", e)))
}

/// RSA-PKCS1v15 signing with SHA-256
pub fn rsa_sign(data: &[u8], private_key_pem: &str) -> CryptoResult<Vec<u8>> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};

    let private_key = parse_private_key(private_key_pem)?;
    let signing_key = SigningKey::<Sha256>::new_unprefixed(private_key);
    let signature = signing_key.sign(data);

    Ok(signature.to_vec())
}

/// RSA-PKCS1v15 signature verification with SHA-256
pub fn rsa_verify(data: &[u8], signature: &[u8], public_key_pem: &str) -> CryptoResult<bool> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;

    let public_key = parse_public_key(public_key_pem)?;
    let verifying_key = VerifyingKey::<Sha256>::new_unprefixed(public_key);

    let sig = Signature::try_from(signature)
        .map_err(|e| CryptoError::SignatureError(format!("Invalid signature format: {}", e)))?;

    match verifying_key.verify(data, &sig) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rsa_keypair_generation() {
        let keypair = rsa_generate_keypair(2048).unwrap();
        assert!(keypair.private_key_pem.contains("PRIVATE KEY"));
        assert!(keypair.public_key_pem.contains("PUBLIC KEY"));
    }

    #[test]
    fn test_rsa_encrypt_decrypt() {
        let keypair = rsa_generate_keypair(2048).unwrap();
        let plaintext = b"Hello, RSA!";

        let ciphertext = rsa_encrypt(plaintext, &keypair.public_key_pem).unwrap();
        let decrypted = rsa_decrypt(&ciphertext, &keypair.private_key_pem).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_rsa_sign_verify() {
        let keypair = rsa_generate_keypair(2048).unwrap();
        let data = b"Sign this message";

        let signature = rsa_sign(data, &keypair.private_key_pem).unwrap();
        let valid = rsa_verify(data, &signature, &keypair.public_key_pem).unwrap();

        assert!(valid);

        // Verify with wrong data fails
        let invalid = rsa_verify(b"wrong data", &signature, &keypair.public_key_pem).unwrap();
        assert!(!invalid);
    }
}
