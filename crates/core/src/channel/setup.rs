//! The two messages that open a session, before any application data.
//!
//! The client sends fresh public keys. The server answers with fresh keys of its own, ciphertexts
//! for the client's, and hardware evidence of both messages. This is the first step of the
//! session's ratchet, and the server's keys also serve its first turn.

use super::{
    ClientSession, Error, KeyExchange, ServerSession,
    exchange::{CLIENT_MESSAGE, HEADER_BYTES, SERVER_MESSAGE},
    ratchet::{Fresh, KeyPair, PublicKeys, Random, system},
};
use crate::{
    attestation::{Binding, Channel, evidence::SessionEvidence},
    authority::Environment,
    evidence::ChannelEvidence,
};
use sha2::{Digest as _, Sha512};
use std::sync::Arc;
use subtle::ConstantTimeEq as _;
use thiserror::Error as ThisError;

const TRANSCRIPT_DOMAIN: &[u8] = b"stogas.e2ee.transcript.v1\0";

/// The hash of everything that both sides sent. The hardware evidence signs it and the session's
/// keys derive from it, so a client accepts only the server that answered this exact hello. Its
/// fresh public keys make each hello unique. Every part has a fixed size, which the first header
/// names.
fn transcript_hash(hello: &[u8], prefix: &[u8], boot_hash: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(TRANSCRIPT_DOMAIN);
    hash.update(hello);
    hash.update(prefix);
    hash.update(boot_hash);
    hash.finalize().into()
}

/// The label of the setup's step holds the transcript, as TLS 1.3 puts its own into the derivation
/// of each secret.
fn label(transcript: &[u8; 64]) -> Vec<u8> {
    [b":Setup".as_slice(), transcript].concat()
}

/// A locally prepared exchange with one opaque secret owner.
///
/// Quote `transcript` together with the environment and boot-document hash before
/// publishing the session or response. Drop this value if that fails.
pub struct PreparedServerSetup {
    pub session: ServerSession,
    pub session_id: [u8; 32],
    pub transcript: [u8; 64],
    /// Server prefix and possession confirmation, before the evidence length/body.
    pub response_prefix: Vec<u8>,
}

/// Prepare the server's side without exporting secrets to an embedding
/// runtime. This performs no attestation or I/O; the caller owns those steps.
///
/// # Errors
/// Rejects a malformed hello, mismatched environment, a zero idle time, or failure of the
/// random generator or cryptographic operations.
pub fn prepare_server_setup(
    environment: Environment,
    hello: &[u8],
    idle_seconds: u32,
    boot_hash: &[u8; 64],
) -> Result<PreparedServerSetup, Error> {
    prepare_server_setup_with(environment, hello, idle_seconds, boot_hash, &mut system)
}

fn prepare_server_setup_with(
    environment: Environment,
    hello: &[u8],
    idle_seconds: u32,
    boot_hash: &[u8; 64],
    random: &mut impl Random,
) -> Result<PreparedServerSetup, Error> {
    let exchange = KeyExchange::of_hello(hello).ok_or(Error::Record)?;
    let (&byte, client) = hello[HEADER_BYTES..].split_first().ok_or(Error::Record)?;
    if byte != crate::attestation::environment_byte(environment) || idle_seconds == 0 {
        return Err(Error::Record);
    }
    let client = PublicKeys::new(exchange, client)?;
    // Nothing authenticates a hello, so a key that fails validation is a malformed one.
    client.validate().map_err(|_| Error::Record)?;
    let mut session_id = [0; 32];
    random(&mut session_id)?;
    let fresh = Fresh::new(&client, random)?;
    let mut response_prefix = Vec::with_capacity(exchange.server_prefix_bytes() + 32);
    for part in [
        &exchange.header(SERVER_MESSAGE),
        session_id.as_slice(),
        &idle_seconds.to_be_bytes(),
        fresh.keys.public.as_bytes(),
        &fresh.ciphertexts,
    ] {
        response_prefix.extend_from_slice(part);
    }
    let transcript = transcript_hash(hello, &response_prefix, boot_hash);
    let (keys, _, step) = fresh.send(None, &label(&transcript));
    response_prefix.extend_from_slice(step.secret.as_slice());
    Ok(PreparedServerSetup {
        session: ServerSession::new(step, session_id, keys),
        session_id,
        transcript,
        response_prefix,
    })
}

#[derive(Debug, ThisError)]
pub enum SetupError {
    #[error("encrypted setup failed: {0}")]
    Protocol(#[from] Error),
    #[error("encrypted setup evidence failed: {0}")]
    Evidence(crate::attestation::evidence::Error),
    /// The gateway runs on a platform that this version does not know.
    #[error("encrypted setup evidence failed: {0}")]
    Platform(crate::format::FormatError),
    #[error("the gateway of the encrypted setup is not verified")]
    Unverified,
}

impl SetupError {
    /// Stable reason for bindings; callers never classify failures by parsing display text.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            // Tells callers to update.
            Self::Platform(error) => error.code(),
            _ => "invalid_attestation",
        }
    }
}

impl From<crate::attestation::evidence::Error> for SetupError {
    fn from(error: crate::attestation::evidence::Error) -> Self {
        match error {
            crate::attestation::evidence::Error::Platform(error) => Self::Platform(error),
            error => Self::Evidence(error),
        }
    }
}

/// One fresh client key pair and its hello. Successful completion consumes the private keys.
pub struct PendingSetup {
    keys: Option<KeyPair>,
    hello: Vec<u8>,
    environment: Environment,
    exchange: KeyExchange,
}

impl PendingSetup {
    /// # Errors
    /// Returns Crypto if the platform's secure random generator fails.
    pub fn new(environment: Environment, exchange: KeyExchange) -> Result<Self, SetupError> {
        Self::new_with(environment, exchange, &mut system)
    }

    fn new_with(
        environment: Environment,
        exchange: KeyExchange,
        random: &mut impl Random,
    ) -> Result<Self, SetupError> {
        let keys = KeyPair::generate(exchange, random)?;
        let mut hello = Vec::with_capacity(exchange.client_setup_bytes());
        hello.extend_from_slice(&exchange.header(CLIENT_MESSAGE));
        hello.push(crate::attestation::environment_byte(environment));
        hello.extend_from_slice(keys.public.as_bytes());
        Ok(Self {
            keys: Some(keys),
            hello,
            environment,
            exchange,
        })
    }

    #[must_use]
    pub fn hello(&self) -> &[u8] {
        &self.hello
    }

    /// Read the gateway's answer, whose hardware must have committed to this exact exchange. This
    /// does not say which gateway answered: verify its evidence, then [`Self::complete`] the setup.
    ///
    /// # Errors
    /// Rejects malformed framing, a changed exchange and a setup that is complete already.
    pub fn read(&self, response: &[u8]) -> Result<Answer, SetupError> {
        if self.keys.is_none() {
            return Err(Error::Closed.into());
        }
        let end = self.exchange.server_prefix_bytes();
        if response.len() > self.exchange.max_server_setup_bytes()
            || !response.starts_with(&self.exchange.header(SERVER_MESSAGE))
        {
            return Err(Error::Record.into());
        }
        let (prefix, rest) = response.split_at_checked(end).ok_or(Error::Record)?;
        let (confirmation, evidence) = rest.split_first_chunk().ok_or(Error::Record)?;
        let evidence = SessionEvidence::from_bytes(evidence)?;
        let (session_id, rest) = prefix[HEADER_BYTES..]
            .split_first_chunk()
            .ok_or(Error::Record)?;
        let (idle_seconds, rest) = rest.split_first_chunk().ok_or(Error::Record)?;
        let idle_seconds = u32::from_be_bytes(*idle_seconds);
        if idle_seconds == 0 {
            return Err(Error::Record.into());
        }
        let (keys, ciphertexts) = rest.split_at(self.exchange.public_key_bytes());
        let transcript = transcript_hash(&self.hello, prefix, &evidence.boot_sha512);
        let binding = Binding {
            environment: self.environment,
            boot_sha512: evidence.boot_sha512,
            channel: Channel::E2ee(transcript),
        };
        Ok(Answer {
            server: PublicKeys::new(self.exchange, keys)?,
            ciphertexts: ciphertexts.into(),
            confirmation: *confirmation,
            transcript,
            session_id: *session_id,
            idle_seconds,
            evidence: Arc::new(ChannelEvidence::bound(evidence, &binding)?),
        })
    }

    /// Open the session, before any application data, once the gateway that answered is verified:
    /// `verified` says whether the caller's verifier accepted exactly this evidence, as
    /// [`VerifiedSession::covers`](crate::evidence::VerifiedSession::covers) does.
    ///
    /// # Errors
    /// Rejects unverified evidence, and a gateway that does not show that it has the session's keys.
    pub fn complete(
        &mut self,
        answer: Answer,
        verified: impl FnOnce(&Arc<ChannelEvidence>) -> bool,
    ) -> Result<ClientSession, SetupError> {
        if !verified(&answer.evidence) {
            return Err(SetupError::Unverified);
        }
        let keys = self.keys.take().ok_or(Error::Closed)?;
        // A changed ciphertext or key gives another secret, which the confirmation refuses. The
        // comparison takes the same time wherever the two differ.
        let step = keys.receive(
            None,
            &answer.server,
            &answer.ciphertexts,
            &label(&answer.transcript),
        )?;
        if !bool::from(step.secret.as_slice().ct_eq(&answer.confirmation)) {
            return Err(Error::Authentication.into());
        }
        Ok(ClientSession::new(
            step,
            answer.session_id,
            answer.idle_seconds,
            answer.server,
        ))
    }
}

/// A gateway's answer to one setup, which [`PendingSetup::read`] checked against that setup.
pub struct Answer {
    server: PublicKeys,
    ciphertexts: Box<[u8]>,
    confirmation: [u8; 32],
    transcript: [u8; 64],
    session_id: [u8; 32],
    idle_seconds: u32,
    evidence: Arc<ChannelEvidence>,
}

impl Answer {
    /// What proves who answered.
    #[must_use]
    pub const fn evidence(&self) -> &Arc<ChannelEvidence> {
        &self.evidence
    }
}

#[cfg(test)]
mod tests;
