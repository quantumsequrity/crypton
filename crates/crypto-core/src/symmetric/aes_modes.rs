//! AES encryption modes implementation

use crate::{CryptoError, CryptoResult};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};

const AES_BLOCK_SIZE: usize = 16;

/// PKCS7 padding
fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
    let padding_len = block_size - (data.len() % block_size);
    let mut padded = data.to_vec();
    padded.extend(vec![padding_len as u8; padding_len]);
    padded
}

/// PKCS7 unpadding
fn pkcs7_unpad(data: &[u8]) -> CryptoResult<Vec<u8>> {
    if data.is_empty() {
        return Err(CryptoError::DecryptionError("Empty data".to_string()));
    }

    let padding_len = data[data.len() - 1] as usize;
    if padding_len == 0 || padding_len > AES_BLOCK_SIZE {
        return Err(CryptoError::DecryptionError("Invalid padding".to_string()));
    }

    if data.len() < padding_len {
        return Err(CryptoError::DecryptionError("Invalid padding".to_string()));
    }

    // Verify padding bytes
    for &byte in &data[data.len() - padding_len..] {
        if byte != padding_len as u8 {
            return Err(CryptoError::DecryptionError("Invalid padding".to_string()));
        }
    }

    Ok(data[..data.len() - padding_len].to_vec())
}

/// XOR two blocks
fn xor_blocks(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

// ============ ECB Mode ============

/// AES-ECB encryption (WARNING: Not secure for most uses)
pub fn aes_ecb_encrypt(plaintext: &[u8], key: &[u8]) -> CryptoResult<Vec<u8>> {
    let padded = pkcs7_pad(plaintext, AES_BLOCK_SIZE);
    let mut ciphertext = padded.clone();

    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in ciphertext.chunks_exact_mut(AES_BLOCK_SIZE) {
                cipher.encrypt_block(chunk.into());
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in ciphertext.chunks_exact_mut(AES_BLOCK_SIZE) {
                cipher.encrypt_block(chunk.into());
            }
        }
        _ => {
            return Err(CryptoError::InvalidKey(
                "Key must be 16 or 32 bytes".to_string(),
            ))
        }
    }

    Ok(ciphertext)
}

/// AES-ECB decryption
pub fn aes_ecb_decrypt(ciphertext: &[u8], key: &[u8]) -> CryptoResult<Vec<u8>> {
    if ciphertext.len() % AES_BLOCK_SIZE != 0 {
        return Err(CryptoError::DecryptionError(
            "Ciphertext must be multiple of block size".to_string(),
        ));
    }

    let mut plaintext = ciphertext.to_vec();

    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in plaintext.chunks_exact_mut(AES_BLOCK_SIZE) {
                cipher.decrypt_block(chunk.into());
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in plaintext.chunks_exact_mut(AES_BLOCK_SIZE) {
                cipher.decrypt_block(chunk.into());
            }
        }
        _ => {
            return Err(CryptoError::InvalidKey(
                "Key must be 16 or 32 bytes".to_string(),
            ))
        }
    }

    pkcs7_unpad(&plaintext)
}

// ============ CBC Mode ============

/// AES-CBC encryption
pub fn aes_cbc_encrypt(plaintext: &[u8], key: &[u8], iv: &[u8]) -> CryptoResult<Vec<u8>> {
    if iv.len() != AES_BLOCK_SIZE {
        return Err(CryptoError::InvalidIv("IV must be 16 bytes".to_string()));
    }

    let padded = pkcs7_pad(plaintext, AES_BLOCK_SIZE);
    let mut ciphertext = Vec::with_capacity(padded.len());
    let mut prev_block = iv.to_vec();

    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in padded.chunks(AES_BLOCK_SIZE) {
                let xored = xor_blocks(chunk, &prev_block);
                let mut block: [u8; 16] = xored.try_into().unwrap();
                cipher.encrypt_block((&mut block).into());
                ciphertext.extend_from_slice(&block);
                prev_block = block.to_vec();
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in padded.chunks(AES_BLOCK_SIZE) {
                let xored = xor_blocks(chunk, &prev_block);
                let mut block: [u8; 16] = xored.try_into().unwrap();
                cipher.encrypt_block((&mut block).into());
                ciphertext.extend_from_slice(&block);
                prev_block = block.to_vec();
            }
        }
        _ => {
            return Err(CryptoError::InvalidKey(
                "Key must be 16 or 32 bytes".to_string(),
            ))
        }
    }

    Ok(ciphertext)
}

/// AES-CBC decryption
pub fn aes_cbc_decrypt(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> CryptoResult<Vec<u8>> {
    if iv.len() != AES_BLOCK_SIZE {
        return Err(CryptoError::InvalidIv("IV must be 16 bytes".to_string()));
    }

    if ciphertext.len() % AES_BLOCK_SIZE != 0 {
        return Err(CryptoError::DecryptionError(
            "Ciphertext must be multiple of block size".to_string(),
        ));
    }

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut prev_block = iv.to_vec();

    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in ciphertext.chunks(AES_BLOCK_SIZE) {
                let mut block: [u8; 16] = chunk.try_into().unwrap();
                cipher.decrypt_block((&mut block).into());
                let decrypted = xor_blocks(&block, &prev_block);
                plaintext.extend_from_slice(&decrypted);
                prev_block = chunk.to_vec();
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in ciphertext.chunks(AES_BLOCK_SIZE) {
                let mut block: [u8; 16] = chunk.try_into().unwrap();
                cipher.decrypt_block((&mut block).into());
                let decrypted = xor_blocks(&block, &prev_block);
                plaintext.extend_from_slice(&decrypted);
                prev_block = chunk.to_vec();
            }
        }
        _ => {
            return Err(CryptoError::InvalidKey(
                "Key must be 16 or 32 bytes".to_string(),
            ))
        }
    }

    pkcs7_unpad(&plaintext)
}

// ============ CTR Mode ============

/// AES-CTR encryption (same as decryption due to XOR)
pub fn aes_ctr_encrypt(plaintext: &[u8], key: &[u8], nonce: &[u8]) -> CryptoResult<Vec<u8>> {
    if nonce.len() != 16 {
        return Err(CryptoError::InvalidIv("Nonce must be 16 bytes".to_string()));
    }

    let mut output = Vec::with_capacity(plaintext.len());
    let mut counter = nonce.to_vec();

    fn increment_counter(counter: &mut [u8]) {
        for byte in counter.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in plaintext.chunks(AES_BLOCK_SIZE) {
                let mut keystream: [u8; 16] = counter.clone().try_into().unwrap();
                cipher.encrypt_block((&mut keystream).into());
                let encrypted: Vec<u8> = chunk
                    .iter()
                    .zip(keystream.iter())
                    .map(|(p, k)| p ^ k)
                    .collect();
                output.extend_from_slice(&encrypted);
                increment_counter(&mut counter);
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            for chunk in plaintext.chunks(AES_BLOCK_SIZE) {
                let mut keystream: [u8; 16] = counter.clone().try_into().unwrap();
                cipher.encrypt_block((&mut keystream).into());
                let encrypted: Vec<u8> = chunk
                    .iter()
                    .zip(keystream.iter())
                    .map(|(p, k)| p ^ k)
                    .collect();
                output.extend_from_slice(&encrypted);
                increment_counter(&mut counter);
            }
        }
        _ => {
            return Err(CryptoError::InvalidKey(
                "Key must be 16 or 32 bytes".to_string(),
            ))
        }
    }

    Ok(output)
}

/// AES-CTR decryption (same as encryption)
pub fn aes_ctr_decrypt(ciphertext: &[u8], key: &[u8], nonce: &[u8]) -> CryptoResult<Vec<u8>> {
    aes_ctr_encrypt(ciphertext, key, nonce)
}

// ============ GCM Mode ============

/// AES-GCM encryption (authenticated)
pub fn aes_gcm_encrypt(
    plaintext: &[u8],
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};

    if nonce.len() != 12 {
        return Err(CryptoError::InvalidIv("Nonce must be 12 bytes".to_string()));
    }

    let nonce = Nonce::from_slice(nonce);

    match key.len() {
        16 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            let payload = aes_gcm::aead::Payload { msg: plaintext, aad };
            cipher
                .encrypt(nonce, payload)
                .map_err(|e| CryptoError::EncryptionError(e.to_string()))
        }
        32 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            let payload = aes_gcm::aead::Payload { msg: plaintext, aad };
            cipher
                .encrypt(nonce, payload)
                .map_err(|e| CryptoError::EncryptionError(e.to_string()))
        }
        _ => Err(CryptoError::InvalidKey(
            "Key must be 16 or 32 bytes".to_string(),
        )),
    }
}

/// AES-GCM decryption (authenticated)
pub fn aes_gcm_decrypt(
    ciphertext: &[u8],
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};

    if nonce.len() != 12 {
        return Err(CryptoError::InvalidIv("Nonce must be 12 bytes".to_string()));
    }

    let nonce = Nonce::from_slice(nonce);

    match key.len() {
        16 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            let payload = aes_gcm::aead::Payload { msg: ciphertext, aad };
            cipher
                .decrypt(nonce, payload)
                .map_err(|_| CryptoError::DecryptionError("Authentication failed".to_string()))
        }
        32 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            let payload = aes_gcm::aead::Payload { msg: ciphertext, aad };
            cipher
                .decrypt(nonce, payload)
                .map_err(|_| CryptoError::DecryptionError("Authentication failed".to_string()))
        }
        _ => Err(CryptoError::InvalidKey(
            "Key must be 16 or 32 bytes".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_ecb_roundtrip() {
        let key = [0u8; 16];
        let plaintext = b"Hello, World!!!";
        let ciphertext = aes_ecb_encrypt(plaintext, &key).unwrap();
        let decrypted = aes_ecb_decrypt(&ciphertext, &key).unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_aes_cbc_roundtrip() {
        let key = [0u8; 32];
        let iv = [0u8; 16];
        let plaintext = b"Hello, World!";
        let ciphertext = aes_cbc_encrypt(plaintext, &key, &iv).unwrap();
        let decrypted = aes_cbc_decrypt(&ciphertext, &key, &iv).unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_aes_ctr_roundtrip() {
        let key = [0u8; 32];
        let nonce = [0u8; 16];
        let plaintext = b"Hello, World!";
        let ciphertext = aes_ctr_encrypt(plaintext, &key, &nonce).unwrap();
        let decrypted = aes_ctr_decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_aes_gcm_roundtrip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, World!";
        let aad = b"additional data";
        let ciphertext = aes_gcm_encrypt(plaintext, &key, &nonce, aad).unwrap();
        let decrypted = aes_gcm_decrypt(&ciphertext, &key, &nonce, aad).unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_aes_gcm_auth_failure() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, World!";
        let aad = b"additional data";
        let ciphertext = aes_gcm_encrypt(plaintext, &key, &nonce, aad).unwrap();

        let result = aes_gcm_decrypt(&ciphertext, &key, &nonce, b"wrong aad");
        assert!(result.is_err());
    }
}
