use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, map::Entry};
use std::fmt;

/// As deep as `serde_json` reads by itself.
const DEFAULT_DEPTH: usize = 127;

/// Parses one complete JSON value and rejects duplicate object keys.
///
/// # Errors
///
/// Returns an error for invalid JSON, trailing data, a duplicate object key, or more than 127
/// nested arrays and objects.
pub fn from_slice(input: &[u8]) -> Result<Value, serde_json::Error> {
    from_slice_nested(input, DEFAULT_DEPTH)
}

/// Parses like [`from_slice`], with up to `depth` nested arrays and objects.
///
/// # Errors
///
/// Returns an error for invalid JSON, trailing data, a duplicate object key or deeper nesting.
pub fn from_slice_nested(input: &[u8], depth: usize) -> Result<Value, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    // `StrictValue` counts the nesting, so the parser never goes deeper than it allows.
    deserializer.disable_recursion_limit();
    let value = StrictValue { depth }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// One value, which may hold `depth` nested arrays and objects.
#[derive(Clone, Copy)]
struct StrictValue {
    depth: usize,
}

impl StrictValue {
    /// What an element of this array or object may hold.
    fn element<E: de::Error>(self) -> Result<Self, E> {
        let depth = self.depth.checked_sub(1);
        depth
            .map(|depth| Self { depth })
            .ok_or_else(|| E::custom("JSON nests too deeply"))
    }
}

impl<'de> DeserializeSeed<'de> for StrictValue {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let element = self.element()?;
        let mut output = Vec::with_capacity(sequence.size_hint().unwrap_or(0).min(1024));
        while let Some(value) = sequence.next_element_seed(element)? {
            output.push(value);
        }
        Ok(Value::Array(output))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let element = self.element()?;
        let mut output = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            match output.entry(key) {
                Entry::Occupied(entry) => {
                    let key = entry.key();
                    return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
                }
                Entry::Vacant(entry) => {
                    entry.insert(object.next_value_seed(element)?);
                }
            }
        }
        Ok(Value::Object(output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nests_as_deep_as_serde_json_or_as_the_caller_says() {
        let arrays = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let objects = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        for nested in [arrays, objects] {
            for (depth, fits) in [(1, true), (127, true), (128, false), (100_000, false)] {
                let text = nested(depth);
                assert_eq!(from_slice(text.as_bytes()).is_ok(), fits, "{depth}");
                assert_eq!(serde_json::from_str::<Value>(&text).is_ok(), fits);
            }
            assert!(from_slice_nested(nested(300).as_bytes(), 300).is_ok());
            assert!(from_slice_nested(nested(301).as_bytes(), 300).is_err());
        }
        assert!(from_slice_nested(b"1", 0).is_ok());
        assert!(from_slice_nested(b"[]", 0).is_err());
    }

    #[test]
    fn refuses_a_repeated_key_at_any_depth_and_whatever_follows_the_value() {
        for (text, reason) in [
            (r#"{"a":1,"b":2,"a":3}"#, "duplicate JSON key: a"),
            (r#"{"a":1,"\u0061":1}"#, "duplicate JSON key: a"),
            (r#"[{"b":[{"é":{},"é":null}]}]"#, "duplicate JSON key: é"),
            (r#"{"a":1} {}"#, "trailing characters"),
            (r#"{"a":1"#, "EOF while parsing"),
        ] {
            let error = from_slice(text.as_bytes()).unwrap_err().to_string();
            assert!(error.contains(reason), "{text}: {error}");
        }
        assert_eq!(
            from_slice(br#"{"a":{"a":1},"b":{"a":1}}"#).unwrap(),
            serde_json::json!({"a": {"a": 1}, "b": {"a": 1}})
        );
    }
}
