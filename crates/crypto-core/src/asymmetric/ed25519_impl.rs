//! Ed25519 implementation

use crate::asymmetric::{AsymmetricAlgorithm, KeyPair};
use crate::{CryptoError, CryptoResult};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Generate Ed25519 key pair
pub fn ed25519_generate_keypair() -> CryptoResult<KeyPair> {
    let mut csprng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    // Ed25519 keys are typically represented as raw bytes
    // We'll use a simple PEM-like format for consistency
    let private_key_bytes = signing_key.to_bytes();
    let public_key_bytes = verifying_key.to_bytes();

    let private_key_pem = format!(
        "-----BEGIN ED25519 PRIVATE KEY-----\n{}\n-----END ED25519 PRIVATE KEY-----",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, private_key_bytes)
    );

    let public_key_pem = format!(
        "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, public_key_bytes)
    );

    Ok(KeyPair {
        algorithm: AsymmetricAlgorithm::Ed25519,
        private_key_pem,
        public_key_pem,
    })
}

/// Parse Ed25519 private key from PEM
fn parse_private_key(pem: &str) -> CryptoResult<SigningKey> {
    // Extract base64 content from PEM
    let base64_content = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();

    let key_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &base64_content)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid base64 in private key: {}", e)))?;

    if key_bytes.len() != 32 {
        return Err(CryptoError::InvalidKey(format!(
            "Ed25519 private key must be 32 bytes, got {}",
            key_bytes.len()
        )));
    }

    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("Invalid key length".to_string()))?;

    Ok(SigningKey::from_bytes(&key_array))
}

/// Parse Ed25519 public key from PEM
fn parse_public_key(pem: &str) -> CryptoResult<VerifyingKey> {
    // Extract base64 content from PEM
    let base64_content = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();

    let key_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &base64_content)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid base64 in public key: {}", e)))?;

    if key_bytes.len() != 32 {
        return Err(CryptoError::InvalidKey(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            key_bytes.len()
        )));
    }

    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("Invalid key length".to_string()))?;

    VerifyingKey::from_bytes(&key_array)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid Ed25519 public key: {}", e)))
}

/// Ed25519 signing
pub fn ed25519_sign(data: &[u8], private_key_pem: &str) -> CryptoResult<Vec<u8>> {
    let signing_key = parse_private_key(private_key_pem)?;
    let signature = signing_key.sign(data);
    Ok(signature.to_bytes().to_vec())
}

/// Ed25519 signature verification
pub fn ed25519_verify(data: &[u8], signature: &[u8], public_key_pem: &str) -> CryptoResult<bool> {
    let verifying_key = parse_public_key(public_key_pem)?;

    if signature.len() != 64 {
        return Err(CryptoError::SignatureError(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            signature.len()
        )));
    }

    let sig_array: [u8; 64] = signature
        .try_into()
        .map_err(|_| CryptoError::SignatureError("Invalid signature length".to_string()))?;

    let sig = Signature::from_bytes(&sig_array);

    match verifying_key.verify(data, &sig) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Get raw private key bytes (32 bytes)
pub fn ed25519_private_key_bytes(private_key_pem: &str) -> CryptoResult<Vec<u8>> {
    let signing_key = parse_private_key(private_key_pem)?;
    Ok(signing_key.to_bytes().to_vec())
}

/// Get raw public key bytes (32 bytes)
pub fn ed25519_public_key_bytes(public_key_pem: &str) -> CryptoResult<Vec<u8>> {
    let verifying_key = parse_public_key(public_key_pem)?;
    Ok(verifying_key.to_bytes().to_vec())
}

/// Create key pair from raw private key bytes
pub fn ed25519_from_private_bytes(private_key: &[u8]) -> CryptoResult<KeyPair> {
    if private_key.len() != 32 {
        return Err(CryptoError::InvalidKey(format!(
            "Ed25519 private key must be 32 bytes, got {}",
            private_key.len()
        )));
    }

    let key_array: [u8; 32] = private_key
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("Invalid key length".to_string()))?;

    let signing_key = SigningKey::from_bytes(&key_array);
    let verifying_key = signing_key.verifying_key();

    let private_key_pem = format!(
        "-----BEGIN ED25519 PRIVATE KEY-----\n{}\n-----END ED25519 PRIVATE KEY-----",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, signing_key.to_bytes())
    );

    let public_key_pem = format!(
        "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, verifying_key.to_bytes())
    );

    Ok(KeyPair {
        algorithm: AsymmetricAlgorithm::Ed25519,
        private_key_pem,
        public_key_pem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ed25519_keypair_generation() {
        let keypair = ed25519_generate_keypair().unwrap();
        assert!(keypair.private_key_pem.contains("ED25519 PRIVATE KEY"));
        assert!(keypair.public_key_pem.contains("ED25519 PUBLIC KEY"));
    }

    #[test]
    fn test_ed25519_sign_verify() {
        let keypair = ed25519_generate_keypair().unwrap();
        let data = b"Sign this message";

        let signature = ed25519_sign(data, &keypair.private_key_pem).unwrap();
        assert_eq!(signature.len(), 64);

        let valid = ed25519_verify(data, &signature, &keypair.public_key_pem).unwrap();
        assert!(valid);

        // Verify with wrong data fails
        let invalid = ed25519_verify(b"wrong data", &signature, &keypair.public_key_pem).unwrap();
        assert!(!invalid);
    }

    #[test]
    fn test_ed25519_key_bytes() {
        let keypair = ed25519_generate_keypair().unwrap();

        let private_bytes = ed25519_private_key_bytes(&keypair.private_key_pem).unwrap();
        assert_eq!(private_bytes.len(), 32);

        let public_bytes = ed25519_public_key_bytes(&keypair.public_key_pem).unwrap();
        assert_eq!(public_bytes.len(), 32);

        // Reconstruct keypair from bytes
        let reconstructed = ed25519_from_private_bytes(&private_bytes).unwrap();
        let reconstructed_public =
            ed25519_public_key_bytes(&reconstructed.public_key_pem).unwrap();
        assert_eq!(public_bytes, reconstructed_public);
    }
}
