//! UUID generation

use crate::{CryptoError, CryptoResult};

/// Generate a UUID v4 (random)
pub fn uuid_v4() -> CryptoResult<String> {
    Ok(uuid::Uuid::new_v4().to_string())
}

/// Generate a UUID v4 without hyphens
pub fn uuid_v4_simple() -> CryptoResult<String> {
    Ok(uuid::Uuid::new_v4().simple().to_string())
}

/// Generate a UUID v4 in uppercase
pub fn uuid_v4_upper() -> CryptoResult<String> {
    Ok(uuid::Uuid::new_v4().to_string().to_uppercase())
}

/// Generate multiple UUIDs
pub fn uuid_v4_batch(count: usize) -> CryptoResult<Vec<String>> {
    (0..count).map(|_| uuid_v4()).collect()
}

/// Validate a UUID string
pub fn uuid_validate(input: &str) -> bool {
    uuid::Uuid::parse_str(input).is_ok()
}

/// Parse a UUID and return its components
pub fn uuid_parse(input: &str) -> CryptoResult<UuidInfo> {
    let parsed = uuid::Uuid::parse_str(input)
        .map_err(|e| CryptoError::InvalidInput(format!("Invalid UUID: {}", e)))?;

    Ok(UuidInfo {
        version: parsed.get_version_num(),
        variant: format!("{:?}", parsed.get_variant()),
        hyphenated: parsed.hyphenated().to_string(),
        simple: parsed.simple().to_string(),
        urn: parsed.urn().to_string(),
        bytes: parsed.as_bytes().to_vec(),
    })
}

/// UUID information structure
#[derive(Debug, Clone)]
pub struct UuidInfo {
    pub version: usize,
    pub variant: String,
    pub hyphenated: String,
    pub simple: String,
    pub urn: String,
    pub bytes: Vec<u8>,
}

/// Create UUID from bytes (must be exactly 16 bytes)
pub fn uuid_from_bytes(bytes: &[u8]) -> CryptoResult<String> {
    if bytes.len() != 16 {
        return Err(CryptoError::InvalidInput(
            "UUID must be exactly 16 bytes".to_string(),
        ));
    }

    let bytes_array: [u8; 16] = bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("Invalid byte array".to_string()))?;

    Ok(uuid::Uuid::from_bytes(bytes_array).to_string())
}

/// Create a nil UUID (all zeros)
pub fn uuid_nil() -> String {
    uuid::Uuid::nil().to_string()
}

/// Create a max UUID (all ones)
pub fn uuid_max() -> String {
    uuid::Uuid::max().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uuid_v4() {
        let uuid = uuid_v4().unwrap();
        assert!(uuid_validate(&uuid));
        assert_eq!(uuid.len(), 36); // Standard format with hyphens
    }

    #[test]
    fn test_uuid_v4_simple() {
        let uuid = uuid_v4_simple().unwrap();
        assert_eq!(uuid.len(), 32); // Without hyphens
        assert!(uuid.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_uuid_batch() {
        let uuids = uuid_v4_batch(10).unwrap();
        assert_eq!(uuids.len(), 10);

        // All should be unique
        let unique: std::collections::HashSet<_> = uuids.iter().collect();
        assert_eq!(unique.len(), 10);
    }

    #[test]
    fn test_uuid_parse() {
        let uuid = uuid_v4().unwrap();
        let info = uuid_parse(&uuid).unwrap();

        assert_eq!(info.version, 4);
        assert!(!info.bytes.is_empty());
    }

    #[test]
    fn test_uuid_validate() {
        assert!(uuid_validate("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!uuid_validate("not-a-uuid"));
        assert!(!uuid_validate("550e8400-e29b-41d4-a716")); // Too short
    }

    #[test]
    fn test_uuid_nil_max() {
        assert_eq!(uuid_nil(), "00000000-0000-0000-0000-000000000000");
        assert_eq!(uuid_max(), "ffffffff-ffff-ffff-ffff-ffffffffffff");
    }
}
