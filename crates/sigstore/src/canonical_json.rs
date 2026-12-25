//! The canonical form of a JSON value (RFC 8785), which signatures and digests cover.
//!
//! Members stand in the order of their names' UTF-16 code units, numbers are written as ECMAScript
//! writes doubles, strings hold only the escapes that JSON needs, and nothing stands between
//! tokens.

use serde_json::Value;
use std::io::{self, Write};

/// Writes a value piece by piece, so a caller can hash a large one without a copy of its text.
///
/// # Errors
/// Fails when the output does, or on a number that is no finite double.
pub fn write(output: &mut impl Write, value: &Value) -> io::Result<()> {
    match value {
        // serde_json writes these as RFC 8785 does, with the short escapes and lowercase hex.
        Value::Null | Value::Bool(_) | Value::String(_) => {
            serde_json::to_writer(output, value).map_err(Into::into)
        }
        Value::Number(number) => {
            let double = number
                .as_f64()
                .filter(|double| double.is_finite())
                .ok_or(io::ErrorKind::InvalidData)?;
            output.write_all(ryu_js::Buffer::new().format_finite(double).as_bytes())
        }
        Value::Array(items) => {
            output.write_all(b"[")?;
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.write_all(b",")?;
                }
                write(output, item)?;
            }
            output.write_all(b"]")
        }
        Value::Object(members) => {
            let mut members: Vec<_> = members.iter().collect();
            members.sort_unstable_by(|(one, _), (other, _)| {
                one.encode_utf16().cmp(other.encode_utf16())
            });
            output.write_all(b"{")?;
            for (index, (name, member)) in members.into_iter().enumerate() {
                if index > 0 {
                    output.write_all(b",")?;
                }
                serde_json::to_writer(&mut *output, name)?;
                output.write_all(b":")?;
                write(output, member)?;
            }
            output.write_all(b"}")
        }
    }
}

/// # Errors
/// Fails on a number that is no finite double.
pub fn to_vec(value: &Value) -> io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(128);
    write(&mut output, value)?;
    Ok(output)
}

/// # Errors
/// Fails on a number that is no finite double.
pub fn to_string(value: &Value) -> io::Result<String> {
    String::from_utf8(to_vec(value)?).map_err(io::Error::other)
}
