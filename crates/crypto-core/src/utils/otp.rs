//! One-Time Password (OTP) generation
//!
//! HOTP (RFC 4226) and TOTP (RFC 6238)

use crate::{CryptoError, CryptoResult};
use totp_lite::{totp_custom, Sha1, Sha256, Sha512};

/// TOTP (Time-based One-Time Password) generation
pub fn totp_generate(
    secret: &[u8],
    time_step: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> CryptoResult<String> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| CryptoError::InvalidInput(format!("Time error: {}", e)))?
        .as_secs();

    totp_at_time(secret, timestamp, time_step, digits, algorithm)
}

/// TOTP at specific timestamp
pub fn totp_at_time(
    secret: &[u8],
    timestamp: u64,
    time_step: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> CryptoResult<String> {
    if digits < 6 || digits > 8 {
        return Err(CryptoError::InvalidInput(
            "TOTP digits must be between 6 and 8".to_string(),
        ));
    }

    let code = match algorithm {
        TotpAlgorithm::Sha1 => totp_custom::<Sha1>(time_step, digits, secret, timestamp),
        TotpAlgorithm::Sha256 => totp_custom::<Sha256>(time_step, digits, secret, timestamp),
        TotpAlgorithm::Sha512 => totp_custom::<Sha512>(time_step, digits, secret, timestamp),
    };

    Ok(format!("{:0width$}", code, width = digits as usize))
}

/// HOTP (HMAC-based One-Time Password) generation
pub fn hotp_generate(secret: &[u8], counter: u64, digits: u32) -> CryptoResult<String> {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;

    if digits < 6 || digits > 8 {
        return Err(CryptoError::InvalidInput(
            "HOTP digits must be between 6 and 8".to_string(),
        ));
    }

    // HMAC-SHA1 of the counter
    let mut mac = Hmac::<Sha1>::new_from_slice(secret)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid key: {}", e)))?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();

    // Dynamic truncation
    let offset = (result[19] & 0x0f) as usize;
    let binary = ((result[offset] & 0x7f) as u32) << 24
        | (result[offset + 1] as u32) << 16
        | (result[offset + 2] as u32) << 8
        | (result[offset + 3] as u32);

    let modulo = 10u32.pow(digits);
    let code = binary % modulo;

    Ok(format!("{:0width$}", code, width = digits as usize))
}

/// TOTP algorithm variants
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Default for TotpAlgorithm {
    fn default() -> Self {
        TotpAlgorithm::Sha1
    }
}

/// Verify TOTP code with time window
pub fn totp_verify(
    secret: &[u8],
    code: &str,
    time_step: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
    window: u64,
) -> CryptoResult<bool> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| CryptoError::InvalidInput(format!("Time error: {}", e)))?
        .as_secs();

    // Check current and surrounding time steps
    for offset in 0..=window {
        // Check forward
        let ts = timestamp + offset * time_step;
        if totp_at_time(secret, ts, time_step, digits, algorithm)? == code {
            return Ok(true);
        }

        // Check backward (except for offset 0)
        if offset > 0 && timestamp >= offset * time_step {
            let ts = timestamp - offset * time_step;
            if totp_at_time(secret, ts, time_step, digits, algorithm)? == code {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

/// Generate a random secret for TOTP (base32 encoded)
pub fn totp_generate_secret(length: usize) -> CryptoResult<String> {
    let bytes = crate::utils::random_bytes(length)?;
    Ok(data_encoding::BASE32.encode(&bytes))
}

/// Decode base32 secret for TOTP
pub fn totp_decode_secret(secret: &str) -> CryptoResult<Vec<u8>> {
    // Remove spaces and convert to uppercase
    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_uppercase();

    data_encoding::BASE32
        .decode(cleaned.as_bytes())
        .map_err(|e| CryptoError::DecodingError(format!("Invalid base32 secret: {}", e)))
}

/// Generate TOTP URI for QR code
pub fn totp_uri(
    secret: &str,
    account: &str,
    issuer: &str,
    algorithm: TotpAlgorithm,
    digits: u32,
    period: u64,
) -> String {
    let algo = match algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    };

    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
        issuer, account, secret, issuer, algo, digits, period
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hotp_rfc4226() {
        // RFC 4226 test vectors
        let secret = b"12345678901234567890";
        let expected = ["755224", "287082", "359152", "969429", "338314"];

        for (counter, expected_code) in expected.iter().enumerate() {
            let code = hotp_generate(secret, counter as u64, 6).unwrap();
            assert_eq!(&code, *expected_code);
        }
    }

    #[test]
    fn test_totp_rfc6238() {
        // RFC 6238 test vector (SHA1)
        let secret = b"12345678901234567890";

        // Test at time 59 (step 1)
        let code = totp_at_time(secret, 59, 30, 8, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(code, "94287082");
    }

    #[test]
    fn test_totp_generate_secret() {
        let secret = totp_generate_secret(20).unwrap();
        assert!(secret.len() >= 32); // Base32 encoded

        // Should be decodable
        let decoded = totp_decode_secret(&secret).unwrap();
        assert_eq!(decoded.len(), 20);
    }

    #[test]
    fn test_totp_uri() {
        let uri = totp_uri(
            "JBSWY3DPEHPK3PXP",
            "user@example.com",
            "Example",
            TotpAlgorithm::Sha1,
            6,
            30,
        );

        assert!(uri.starts_with("otpauth://totp/"));
        assert!(uri.contains("secret=JBSWY3DPEHPK3PXP"));
        assert!(uri.contains("issuer=Example"));
    }
}
