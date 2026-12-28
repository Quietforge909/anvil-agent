use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

const SHA256_BYTES: usize = 32;
const SHA256_HEX_CHARS: usize = SHA256_BYTES * 2;

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256Digest([u8; SHA256_BYTES]);

impl JsonSchema for Sha256Digest {
    fn schema_name() -> Cow<'static, str> {
        "Sha256Digest".into()
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": SHA256_HEX_CHARS,
            "maxLength": SHA256_HEX_CHARS,
            "pattern": "^[0-9A-Fa-f]{64}$"
        })
    }
}

impl Sha256Digest {
    #[must_use]
    pub fn hash(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        Self(digest.into())
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA256_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA256_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        let mut encoded = String::with_capacity(SHA256_HEX_CHARS);
        for byte in self.0 {
            use fmt::Write as _;
            write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
        }
        encoded
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Sha256Digest")
            .field(&self.to_hex())
            .finish()
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl FromStr for Sha256Digest {
    type Err = DigestParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != SHA256_HEX_CHARS {
            return Err(DigestParseError::WrongLength {
                actual: value.len(),
            });
        }
        let mut bytes = [0_u8; SHA256_BYTES];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            let high =
                decode_nibble(pair[0]).ok_or(DigestParseError::InvalidHex { index: index * 2 })?;
            let low = decode_nibble(pair[1]).ok_or(DigestParseError::InvalidHex {
                index: index * 2 + 1,
            })?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }
}

const fn decode_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DigestParseError {
    #[error("SHA-256 digest must contain 64 hexadecimal characters, got {actual}")]
    WrongLength { actual: usize },
    #[error("SHA-256 digest contains a non-hexadecimal character at byte {index}")]
    InvalidHex { index: usize },
}

#[cfg(test)]
mod tests {
    use super::{DigestParseError, Sha256Digest};
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn known_vector_matches() {
        assert_eq!(
            Sha256Digest::hash(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn rejects_wrong_length_and_invalid_hex() {
        assert_eq!(
            "00".parse::<Sha256Digest>(),
            Err(DigestParseError::WrongLength { actual: 2 })
        );
        let invalid = format!("{}z", "0".repeat(63));
        assert_eq!(
            invalid.parse::<Sha256Digest>(),
            Err(DigestParseError::InvalidHex { index: 63 })
        );
    }

    #[test]
    fn generated_schema_matches_digest_deserialization_contract() {
        let schema = serde_json::to_value(schemars::schema_for!(Sha256Digest)).unwrap();
        let validator = jsonschema::draft202012::new(&schema).unwrap();

        assert!(validator.is_valid(&json!("0".repeat(64))));
        assert!(validator.is_valid(&json!("A".repeat(64))));
        assert!(!validator.is_valid(&json!("null")));
        assert!(!validator.is_valid(&json!(null)));
        assert!(!validator.is_valid(&json!(format!("{}z", "0".repeat(63)))));
    }

    proptest! {
        #[test]
        fn hex_and_json_round_trip(bytes in any::<[u8; 32]>()) {
            let digest = Sha256Digest::from_bytes(bytes);
            prop_assert_eq!(digest.to_hex().parse::<Sha256Digest>(), Ok(digest));
            let json = serde_json::to_string(&digest).expect("serialize digest");
            let decoded = serde_json::from_str::<Sha256Digest>(&json).expect("deserialize digest");
            prop_assert_eq!(decoded, digest);
        }
    }
}
