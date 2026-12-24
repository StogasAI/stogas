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
