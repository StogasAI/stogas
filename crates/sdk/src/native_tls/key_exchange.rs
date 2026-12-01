//! `SecP384r1MLKEM1024` (RFC 10024), for which rustls has no group: its P-384 and
//! ML-KEM-1024 groups joined in the RFC's order, P-384 first.

use rustls::{
    Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
    crypto::{
        ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup,
        aws_lc_rs::kx_group::{MLKEM1024, SECP384R1},
    },
};

pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &SecP384r1MlKem1024;

const CODE_POINT: u16 = 0x11ED;
const P384_SHARE_BYTES: usize = 97;
// An ML-KEM-1024 encapsulation key and its ciphertext have the same length.
const MLKEM1024_SHARE_BYTES: usize = 1568;

pub fn name() -> NamedGroup {
    NamedGroup::from(CODE_POINT)
}

fn split(share: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if share.len() != P384_SHARE_BYTES + MLKEM1024_SHARE_BYTES {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    Ok(share.split_at(P384_SHARE_BYTES))
}

fn secret(classical: &SharedSecret, post_quantum: &SharedSecret) -> SharedSecret {
    // The secret moves into its erasing owner without another copy.
    SharedSecret::from([classical.secret_bytes(), post_quantum.secret_bytes()].concat())
}

#[derive(Debug)]
struct SecP384r1MlKem1024;

impl SupportedKxGroup for SecP384r1MlKem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = SECP384R1.start()?;
        let post_quantum = MLKEM1024.start()?;
        let share = [classical.pub_key(), post_quantum.pub_key()].concat();
        Ok(Box::new(Active {
            classical,
            post_quantum,
            share,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (classical, post_quantum) = split(client_share)?;
        let classical = SECP384R1.start_and_complete(classical)?;
        let post_quantum = MLKEM1024.start_and_complete(post_quantum)?;
        Ok(CompletedKeyExchange {
            group: name(),
            pub_key: [classical.pub_key, post_quantum.pub_key].concat(),
            secret: secret(&classical.secret, &post_quantum.secret),
        })
    }

    fn name(&self) -> NamedGroup {
        name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (classical, post_quantum) = split(server_share)?;
        Ok(secret(
            &self.classical.complete(classical)?,
            &self.post_quantum.complete(post_quantum)?,
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        name()
    }
}
