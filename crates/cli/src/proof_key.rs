//! `stogas proof-key`: a key that requests send as `Stogas-Proof-Key`. The gateway derives each
//! request's salts from it, so the commitments in a request's record prove its content without
//! the receipt.

use crate::customer_encryption::{read_private, write_new};
use anyhow::{Context as _, Result, bail};
use std::{
    io::{self, IsTerminal as _, Write as _},
    path::{Path, PathBuf},
};
use stogas::ProofKey;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Generate a proof key on this machine.
    ///
    /// Send it with requests as `Stogas-Proof-Key`, or give its file to `stogas serve
    /// --proof-key-file`. Keep it for as long as you may need to prove a request.
    Create {
        /// A new file for the key, readable only by you, or `-` for a pipe.
        ///
        /// The CLI never overwrites a file. With `-`, the key goes to the program that standard
        /// output is piped to, such as your secret manager, and never to a terminal.
        #[arg(long)]
        output: PathBuf,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Create { output } => {
            let key = ProofKey::generate().context("could not generate a proof key")?;
            if output == Path::new("-") {
                let mut stdout = io::stdout();
                if stdout.is_terminal() {
                    bail!(
                        "the key would show on the screen; pipe it to the program that keeps it, \
                         or name a file with --output"
                    );
                }
                stdout.write_all(key.encode().as_bytes())?;
                stdout.flush()?;
            } else {
                write_new(&output, key.encode().as_bytes())?;
            }
        }
    }
    Ok(())
}

/// Reads a proof key from its file, ignoring surrounding whitespace.
pub fn read(path: &Path) -> Result<ProofKey> {
    let text = read_private(path, 128)?;
    std::str::from_utf8(&text)
        .ok()
        .and_then(|text| ProofKey::parse(text.trim()))
        .with_context(|| {
            format!(
                "{} holds no proof key, which is 32 bytes in unpadded base64url",
                path.display()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_created_key_is_private_reads_back_and_never_overwrites() {
        let mut suffix = [0_u8; 16];
        getrandom::fill(&mut suffix).unwrap();
        let directory =
            std::env::temp_dir().join(format!("stogas-proof-key-test-{}", hex::encode(suffix)));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("proof.key");
        run(Command::Create {
            output: path.clone(),
        })
        .unwrap();
        let key = read(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let error = run(Command::Create {
            output: path.clone(),
        })
        .unwrap_err();
        assert!(error.to_string().contains("never overwrites"), "{error}");
        assert_eq!(read(&path).unwrap().encode(), key.encode());
        // A key that a person pasted with a line break reads as the same key.
        let pasted = directory.join("pasted.key");
        std::fs::write(&pasted, format!("{}\n", *key.encode())).unwrap();
        assert_eq!(read(&pasted).unwrap().encode(), key.encode());
        let other = directory.join("other.key");
        std::fs::write(&other, "not a key").unwrap();
        assert!(read(&other).is_err());
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
