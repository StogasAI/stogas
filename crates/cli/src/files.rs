//! Files and standard input that a command reads whole, each up to a limit.

use anyhow::{Context as _, Result, bail};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt as _};

/// Reads a file, or standard input for `-`.
pub async fn read_bounded_input(path: &Path, maximum: usize, label: &str) -> Result<Vec<u8>> {
    if path.as_os_str() == "-" {
        return read_bounded(tokio::io::stdin(), maximum, label).await;
    }
    read_bounded_file(path, maximum, label).await
}

pub async fn read_bounded_file(path: &Path, maximum: usize, label: &str) -> Result<Vec<u8>> {
    let unreadable = || format!("could not read {}", path.display());
    let file = tokio::fs::File::open(path).await.with_context(unreadable)?;
    read_bounded(file, maximum, label)
        .await
        .with_context(unreadable)
}

/// Reads a JSON file or a saved stream as UTF-8. Windows PowerShell writes UTF-16, and other Windows
/// tools start UTF-8 with a byte order mark, which JSON does not allow.
pub async fn read_bounded_text(path: &Path, maximum: usize, label: &str) -> Result<Vec<u8>> {
    read_bounded_file(path, maximum, label).await.map(utf8)
}

fn utf8(bytes: Vec<u8>) -> Vec<u8> {
    let wide = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let (units, []) = rest.as_chunks() else {
            return None;
        };
        let units: Vec<u16> = units.iter().map(|bytes| unit(*bytes)).collect();
        String::from_utf16(&units).ok().map(String::into_bytes)
    };
    let text = match bytes.as_slice() {
        [0xEF, 0xBB, 0xBF, rest @ ..] => Some(rest.to_vec()),
        [0xFF, 0xFE, rest @ ..] => wide(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => wide(rest, u16::from_be_bytes),
        _ => None,
    };
    text.unwrap_or(bytes)
}

async fn read_bounded(
    source: impl AsyncRead + Unpin,
    maximum: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source
        .take(u64::try_from(maximum + 1)?)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > maximum {
        bail!("{label} exceeds {maximum} bytes");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_utf8_whatever_wrote_it() {
        let text = "{\"a\": \"Gr\u{fc}\u{df}e \u{1f30d}\"}\r\n";
        let wide = |mark: [u8; 2], unit: fn(u16) -> [u8; 2]| {
            let units: Vec<_> = text.encode_utf16().flat_map(unit).collect();
            [&mark[..], &units].concat()
        };
        for bytes in [
            text.into(),
            format!("\u{feff}{text}").into_bytes(),
            wide([0xFF, 0xFE], u16::to_le_bytes),
            wide([0xFE, 0xFF], u16::to_be_bytes),
        ] {
            assert_eq!(utf8(bytes), text.as_bytes());
        }
        // Anything else stays as it is, for the reader to refuse.
        for bytes in [&b"\xFF\xFEa"[..], b"\xFF\xFE\x00\xD8", b"\xFF", b""] {
            assert_eq!(utf8(bytes.into()), bytes);
        }
    }
}
