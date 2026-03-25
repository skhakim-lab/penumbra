//! Custom serde for u128 amounts — serializes as strings in JSON.
//!
//! JSON doesn't natively support u128 (numbers > 2^53 lose precision).
//! This module serializes u128 as strings for wire format and
//! deserializes them back.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Serialize u128 as a string.
pub fn serialize<S: Serializer>(val: &u128, serializer: S) -> Result<S::Ok, S::Error> {
    val.to_string().serialize(serializer)
}

/// Deserialize u128 from either a string or a number.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNum {
        Str(String),
        Num(u64), // JSON numbers fit in u64
    }

    match StringOrNum::deserialize(deserializer)? {
        StringOrNum::Str(s) => s.parse::<u128>().map_err(serde::de::Error::custom),
        StringOrNum::Num(n) => Ok(n as u128),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct TestAmount {
        #[serde(with = "super")]
        value: u128,
    }

    #[test]
    fn serialize_as_string() {
        let a = TestAmount { value: 1_000_000_000_000_000 };
        let json = serde_json::to_string(&a).unwrap();
        assert!(json.contains("\"1000000000000000\""));
    }

    #[test]
    fn deserialize_from_string() {
        let json = r#"{"value": "1000000000000000"}"#;
        let a: TestAmount = serde_json::from_str(json).unwrap();
        assert_eq!(a.value, 1_000_000_000_000_000);
    }

    #[test]
    fn deserialize_from_number() {
        let json = r#"{"value": 1000000}"#;
        let a: TestAmount = serde_json::from_str(json).unwrap();
        assert_eq!(a.value, 1_000_000);
    }

    #[test]
    fn roundtrip() {
        let a = TestAmount { value: 18_446_744_073_709_551_615 }; // u64::MAX
        let json = serde_json::to_string(&a).unwrap();
        let b: TestAmount = serde_json::from_str(&json).unwrap();
        assert_eq!(a, b);
    }
}
