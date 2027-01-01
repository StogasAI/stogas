//! The delivery of a boot's secrets. Whoever keeps them verifies the gateway's hardware report and
//! seals them to the keys in it, and only the gateway that holds the private halves opens them.
//!
//! It is the first step of an encrypted session and nothing after it: the sender's fresh keys, and
//! its ciphertexts for the gateway's keys, give the one key that encrypts the one message. It uses
//! the key exchange with the widest margin, as sessions do by default, because whoever could open a
//! recording of this delivery later would have every secret of the gateway.

#[cfg(any(feature = "gateway", test))]
use crate::channel::ratchet::{KeyPair, seeded};
use crate::channel::{
    KeyExchange,
    cipher::SoftwareCipher,
    ratchet::{Fresh, PublicKeys, Random, system},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use thiserror::Error;
#[cfg(any(feature = "gateway", test))]
use zeroize::Zeroizing;

pub const PROVISIONING_SCHEMA: &str = "stogas.boot-provisioning.v1";
const EXCHANGE: KeyExchange = KeyExchange::MlKem1024X448Sntrup1277;
/// The gateway's public keys: ML-KEM-1024, X448 and sntrup1277.
pub const PUBLIC_KEY_BYTES: usize = EXCHANGE.public_key_bytes();
const MAX_SECRET_BYTES: usize = 64 * 1024;
/// Each key encrypts one message.
const NONCE: [u8; 12] = [0; 12];

/// One delivery, bound to an exact boot document digest.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Provisioning {
    pub schema: String,
    pub boot_sha512: String,
    /// Unpadded base64url of the sender's fresh public keys, then the ciphertexts for the gateway's.
    pub encapsulated_key: String,
    /// Unpadded base64url AES-256-GCM ciphertext and tag.
    pub ciphertext: String,
}

/// Provisioning failure. Messages contain no key or plaintext material.
#[derive(Debug, Error)]
pub enum Error {
    /// The recipient key, envelope or secret is invalid.
    #[error("invalid boot provisioning: {0}")]
    InvalidInput(&'static str),
    /// The system's random generator or the encryption failed.
    #[error("boot provisioning encryption failed")]
    Crypto,
    /// The envelope does not authenticate for this recipient and boot.
    #[error("boot provisioning authentication failed")]
    Authentication,
}

/// Read the public keys of a gateway, and refuse any that could fix or leak a part of the secret.
pub(crate) fn public_keys(bytes: &[u8]) -> Result<PublicKeys, Error> {
    PublicKeys::new(EXCHANGE, bytes)
        .and_then(|keys| keys.validate().map(|()| keys))
        .map_err(|_| Error::InvalidInput("provisioning public key"))
}

/// The encryption key derives from the boot too, so a delivery opens for no other one.
fn label(boot_sha512: &[u8; 64]) -> Vec<u8> {
    [b":BootSecrets".as_slice(), boot_sha512].concat()
}

/// Seal one boot's secrets.
///
/// # Errors
/// Rejects an invalid public key or an empty or oversized secret, and reports
/// cryptographic failure.
pub fn seal_provisioning(
    public_key: &[u8],
    boot_sha512: &[u8; 64],
    plaintext: &[u8],
) -> Result<Provisioning, Error> {
    seal_provisioning_with(public_key, boot_sha512, plaintext, &mut system)
}

fn seal_provisioning_with(
    public_key: &[u8],
    boot_sha512: &[u8; 64],
    plaintext: &[u8],
    random: &mut impl Random,
) -> Result<Provisioning, Error> {
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET_BYTES {
        return Err(Error::InvalidInput("secret size"));
    }
    let recipient = public_keys(public_key)?;
    let (keys, ciphertexts, step) = Fresh::new(&recipient, random)
        .map_err(|_| Error::Crypto)?
        .send(None, &label(boot_sha512));
    let mut sealed = plaintext.to_vec();
    let tag = SoftwareCipher::new(step.secret.as_slice())
        .and_then(|cipher| cipher.encrypt_now(NONCE, &[], &mut sealed))
        .map_err(|_| Error::Crypto)?;
    sealed.extend_from_slice(&tag);
    Ok(Provisioning {
        schema: PROVISIONING_SCHEMA.into(),
        boot_sha512: hex::encode(boot_sha512),
        encapsulated_key: URL_SAFE_NO_PAD
            .encode([keys.public.as_bytes(), ciphertexts.as_ref()].concat()),
        ciphertext: URL_SAFE_NO_PAD.encode(sealed),
    })
}

/// The private keys that open one boot's delivery.
#[cfg(any(feature = "gateway", test))]
pub(crate) struct Recipient(KeyPair);

#[cfg(any(feature = "gateway", test))]
impl Recipient {
    /// Derive the keys from a fresh random seed, which the caller erases.
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Result<Self, Error> {
        KeyPair::generate(EXCHANGE, &mut seeded(seed))
            .map(Self)
            .map_err(|_| Error::Crypto)
    }

    /// The public keys, as a boot document holds them.
    pub(crate) fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.public.as_bytes())
    }

    /// Open the envelope for this boot. The caller validates the plaintext's contents.
    pub(crate) fn open(
        &self,
        boot_sha512: &[u8; 64],
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if envelope.len() > 2 * MAX_SECRET_BYTES {
            return Err(Error::InvalidInput("envelope size"));
        }
        let envelope: Provisioning = serde_json::from_value(
            crate::strict_json::from_slice(envelope)
                .map_err(|_| Error::InvalidInput("envelope encoding"))?,
        )
        .map_err(|_| Error::InvalidInput("envelope fields"))?;
        if envelope.schema != PROVISIONING_SCHEMA
            || envelope.boot_sha512 != hex::encode(boot_sha512)
        {
            return Err(Error::InvalidInput("envelope belongs to another boot"));
        }
        let decode = |field: &str| {
            URL_SAFE_NO_PAD
                .decode(field)
                .map_err(|_| Error::InvalidInput("envelope field encoding"))
        };
        let encapsulated_key = decode(&envelope.encapsulated_key)?;
        let mut sealed = Zeroizing::new(decode(&envelope.ciphertext)?);
        let (sender, ciphertexts) = encapsulated_key
            .split_at_checked(PUBLIC_KEY_BYTES)
            .ok_or(Error::InvalidInput("encapsulated key size"))?;
        PublicKeys::new(EXCHANGE, sender)
            .and_then(|sender| {
                self.0
                    .receive(None, &sender, ciphertexts, &label(boot_sha512))
            })
            .and_then(|step| SoftwareCipher::new(step.secret.as_slice()))
            .and_then(|cipher| cipher.decrypt_now(NONCE, &[], &mut sealed))
            .map_err(|_| Error::Authentication)?;
        let length = sealed.len() - 16;
        sealed.truncate(length);
        Ok(sealed)
    }
}

#[cfg(test)]
mod tests;
