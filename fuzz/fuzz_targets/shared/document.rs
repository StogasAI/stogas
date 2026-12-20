//! Edits to the strings of JSON files, which hold the certificates, timestamps, keys and log
//! entries of Sigstore's formats.

use crate::edit::apply;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;

/// A file of one or more JSON values, such as JSON Lines, and where each of its strings is.
pub struct Document {
    values: Vec<Value>,
    strings: Vec<(usize, String)>,
}

impl Document {
    pub fn new(json: &[u8]) -> Self {
        let values: Vec<Value> = serde_json::Deserializer::from_slice(json)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut strings = Vec::new();
        for (index, value) in values.iter().enumerate() {
            collect(value, index, String::new(), &mut strings);
        }
        Self { values, strings }
    }

    /// The first byte of `data` chooses one string, and the rest edits it: the bytes that it
    /// encodes when it is base64, so that edits reach the certificate, timestamp, key or log
    /// parser behind it, or else its text. One more choice edits the whole file.
    pub fn edited(&self, data: &[u8]) -> Vec<u8> {
        let Some((&choice, edits)) = data.split_first() else {
            return lines(&self.values);
        };
        let choice = usize::from(choice) % (self.strings.len() + 1);
        let Some((index, pointer)) = self.strings.get(choice) else {
            let mut file = lines(&self.values);
            apply(&mut file, edits);
            return file;
        };
        let mut values = self.values.clone();
        let string = values[*index].pointer_mut(pointer).unwrap();
        let text = string.as_str().unwrap();
        *string = Value::String(match STANDARD.decode(text) {
            Ok(mut bytes) => {
                apply(&mut bytes, edits);
                STANDARD.encode(bytes)
            }
            Err(_) => {
                let mut bytes = text.as_bytes().to_vec();
                apply(&mut bytes, edits);
                String::from_utf8_lossy(&bytes).into_owned()
            }
        });
        lines(&values)
    }
}

fn lines(values: &[Value]) -> Vec<u8> {
    let mut file = Vec::new();
    for value in values {
        serde_json::to_writer(&mut file, value).unwrap();
        file.push(b'\n');
    }
    file
}

fn collect(value: &Value, index: usize, pointer: String, strings: &mut Vec<(usize, String)>) {
    match value {
        Value::String(_) => strings.push((index, pointer)),
        Value::Array(items) => {
            for (position, item) in items.iter().enumerate() {
                collect(item, index, format!("{pointer}/{position}"), strings);
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields {
                let key = key.replace('~', "~0").replace('/', "~1");
                collect(field, index, format!("{pointer}/{key}"), strings);
            }
        }
        _ => {}
    }
}
