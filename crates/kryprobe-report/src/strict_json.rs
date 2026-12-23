// SPDX-License-Identifier: GPL-3.0-or-later
//! JSON parsing for stored evidence: `serde_json::Value`, except that an
//! object naming one key twice is an error instead of last-value-wins.
//! Two readers of such a file could report different verdicts.

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Why [`from_slice`] refuses a repeated key (never echoes the key).
pub(crate) const REPEATED_KEY: &str = "an object names one key twice";

/// Parses one JSON document.
pub(crate) fn from_slice(bytes: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice::<Strict>(bytes).map(|Strict(value)| value)
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some((key, Strict(value))) = entries.next_entry::<String, _>()? {
            if object.insert(key, value).is_some() {
                return Err(A::Error::custom(REPEATED_KEY));
            }
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::from_slice;
    use serde_json::Value;

    #[test]
    fn agrees_with_serde_json_on_documents_without_repeated_keys() {
        let deep = format!("{}1{}", "[".repeat(127), "]".repeat(127));
        for text in [
            r#"{"a":[null,true,-1,18446744073709551615,1.5,1e400,"\u202e\n"],"b":{"a":{}}}"#,
            "0",
            " \"x\" ",
            deep.as_str(),
            "{\"a\":1} trailing",
            "\u{feff}{}",
            "{\"a\":1,}",
            "",
            &"[".repeat(100_000),
        ] {
            let strict = from_slice(text.as_bytes());
            match serde_json::from_slice::<Value>(text.as_bytes()) {
                Ok(value) => assert_eq!(strict.expect("accepted"), value),
                Err(_) => assert!(strict.is_err()),
            }
        }
    }

    #[test]
    fn refuses_a_repeated_key_at_any_depth() {
        for text in [
            r#"{"a":1,"a":1}"#,
            r#"[{"b":{"a":1,"c":2,"a":3}}]"#,
            r#"{"a":1,"\u0061":2}"#,
        ] {
            let err = from_slice(text.as_bytes()).expect_err(text);
            assert!(err.to_string().contains("names one key twice"), "{err}");
        }
    }
}
