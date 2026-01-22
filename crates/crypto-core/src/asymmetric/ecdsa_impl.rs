//! ECDSA implementation (P-256 and secp256k1)

use crate::asymmetric::{AsymmetricAlgorithm, KeyPair};
use crate::{CryptoError, CryptoResult};

// ============ P-256 (NIST curve) ============

/// Generate ECDSA P-256 key pair
pub fn ecdsa_p256_generate_keypair() -> CryptoResult<KeyPair> {
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use p256::PublicKey;

    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let verifying_key = signing_key.verifying_key();

    let private_key_pem = signing_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| CryptoError::KeyGenError(format!("Failed to encode private key: {}", e)))?
        .to_string();

    // Convert to public key PEM
    let public_key = PublicKey::from(verifying_key);
    let public_key_pem = public_key
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| CryptoError::KeyGenError(format!("Failed to encode public key: {}", e)))?;

    Ok(KeyPair {
        algorithm: AsymmetricAlgorithm::EcdsaP256,
        private_key_pem,
        public_key_pem,
    })
}

/// ECDSA P-256 signing
pub fn ecdsa_p256_sign(data: &[u8], private_key_pem: &str) -> CryptoResult<Vec<u8>> {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use p256::pkcs8::DecodePrivateKey;

    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse private key: {}", e)))?;

    let signature: Signature = signing_key.sign(data);
    Ok(signature.to_vec())
}

/// ECDSA P-256 signature verification
pub fn ecdsa_p256_verify(data: &[u8], signature: &[u8], public_key_pem: &str) -> CryptoResult<bool> {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use p256::PublicKey;

    let public_key = PublicKey::from_public_key_pem(public_key_pem)
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse public key: {}", e)))?;

    let verifying_key = VerifyingKey::from(&public_key);

    let sig = Signature::try_from(signature)
        .map_err(|e| CryptoError::SignatureError(format!("Invalid signature: {}", e)))?;

    match verifying_key.verify(data, &sig) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

// ============ secp256k1 (Bitcoin curve) ============

/// Generate ECDSA secp256k1 key pair
pub fn ecdsa_secp256k1_generate_keypair() -> CryptoResult<KeyPair> {
    use k256::ecdsa::SigningKey;
    use k256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use k256::PublicKey;

    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let verifying_key = signing_key.verifying_key();

    let private_key_pem = signing_key
        .to_pkcs8_pem(k256::pkcs8::LineEnding::LF)
        .map_err(|e| CryptoError::KeyGenError(format!("Failed to encode private key: {}", e)))?
        .to_string();

    let public_key = PublicKey::from(verifying_key);
    let public_key_pem = public_key
        .to_public_key_pem(k256::pkcs8::LineEnding::LF)
        .map_err(|e| CryptoError::KeyGenError(format!("Failed to encode public key: {}", e)))?;

    Ok(KeyPair {
        algorithm: AsymmetricAlgorithm::EcdsaSecp256k1,
        private_key_pem,
        public_key_pem,
    })
}

/// ECDSA secp256k1 signing
pub fn ecdsa_secp256k1_sign(data: &[u8], private_key_pem: &str) -> CryptoResult<Vec<u8>> {
    use k256::ecdsa::{signature::Signer, Signature, SigningKey};
    use k256::pkcs8::DecodePrivateKey;

    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse private key: {}", e)))?;

    let signature: Signature = signing_key.sign(data);
    Ok(signature.to_vec())
}

/// ECDSA secp256k1 signature verification
pub fn ecdsa_secp256k1_verify(
    data: &[u8],
    signature: &[u8],
    public_key_pem: &str,
) -> CryptoResult<bool> {
    use k256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use k256::pkcs8::DecodePublicKey;
    use k256::PublicKey;

    let public_key = PublicKey::from_public_key_pem(public_key_pem)
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse public key: {}", e)))?;

    let verifying_key = VerifyingKey::from(&public_key);

    let sig = Signature::try_from(signature)
        .map_err(|e| CryptoError::SignatureError(format!("Invalid signature: {}", e)))?;

    match verifying_key.verify(data, &sig) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Get compressed public key bytes (33 bytes for secp256k1)
pub fn ecdsa_secp256k1_public_key_compressed(public_key_pem: &str) -> CryptoResult<Vec<u8>> {
    use k256::pkcs8::DecodePublicKey;
    use k256::PublicKey;

    let public_key = PublicKey::from_public_key_pem(public_key_pem)
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse public key: {}", e)))?;

    Ok(public_key.to_sec1_bytes().to_vec())
}

/// Get uncompressed public key bytes (65 bytes for secp256k1)
pub fn ecdsa_secp256k1_public_key_uncompressed(public_key_pem: &str) -> CryptoResult<Vec<u8>> {
    use k256::pkcs8::DecodePublicKey;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use k256::PublicKey;

    let public_key = PublicKey::from_public_key_pem(public_key_pem)
        .map_err(|e| CryptoError::InvalidKey(format!("Failed to parse public key: {}", e)))?;

    let point = public_key.to_encoded_point(false);
    Ok(point.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p256_keypair_generation() {
        let keypair = ecdsa_p256_generate_keypair().unwrap();
        assert!(keypair.private_key_pem.contains("PRIVATE KEY"));
        assert!(keypair.public_key_pem.contains("PUBLIC KEY"));
    }

    #[test]
    fn test_p256_sign_verify() {
        let keypair = ecdsa_p256_generate_keypair().unwrap();
        let data = b"Sign this message";

        let signature = ecdsa_p256_sign(data, &keypair.private_key_pem).unwrap();
        let valid = ecdsa_p256_verify(data, &signature, &keypair.public_key_pem).unwrap();

        assert!(valid);
    }

    #[test]
    fn test_secp256k1_keypair_generation() {
        let keypair = ecdsa_secp256k1_generate_keypair().unwrap();
        assert!(keypair.private_key_pem.contains("PRIVATE KEY"));
        assert!(keypair.public_key_pem.contains("PUBLIC KEY"));
    }

    #[test]
    fn test_secp256k1_sign_verify() {
        let keypair = ecdsa_secp256k1_generate_keypair().unwrap();
        let data = b"Sign this message";

        let signature = ecdsa_secp256k1_sign(data, &keypair.private_key_pem).unwrap();
        let valid = ecdsa_secp256k1_verify(data, &signature, &keypair.public_key_pem).unwrap();

        assert!(valid);
    }

    #[test]
    fn test_secp256k1_public_key_formats() {
        let keypair = ecdsa_secp256k1_generate_keypair().unwrap();

        let compressed = ecdsa_secp256k1_public_key_compressed(&keypair.public_key_pem).unwrap();
        assert_eq!(compressed.len(), 33);

        let uncompressed =
            ecdsa_secp256k1_public_key_uncompressed(&keypair.public_key_pem).unwrap();
        assert_eq!(uncompressed.len(), 65);
    }
}
