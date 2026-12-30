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
    attestation::{Binding, evidence::SessionEvidence},
    authority::Environment,
};
use sha2::{Digest as _, Sha512};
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
    #[error("encrypted setup binding failed: {0}")]
    Binding(#[from] crate::attestation::Error),
    #[error("encrypted setup verification failed: {0}")]
    Verification(#[from] crate::Error),
    #[error("encrypted setup appraisal failed: {0}")]
    Appraisal(#[from] crate::evidence::Error),
}

impl From<crate::attestation::evidence::Error> for SetupError {
    fn from(error: crate::attestation::evidence::Error) -> Self {
        match error {
            // Keeps the code that tells callers to update.
            crate::attestation::evidence::Error::Platform(error) => Self::Appraisal(error.into()),
            error => Self::Evidence(error),
        }
    }
}

/// One fresh client key pair and its hello. Successful completion consumes the private keys;
/// failed evidence appraisal may recover without sending another hello.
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

    /// Inspect retained setup evidence during asynchronous evidence recovery.
    /// Parsing and Merkle binding alone never authorize a session.
    ///
    /// # Errors
    /// Rejects malformed response framing or a changed setup transcript.
    pub fn inspect<'a>(&self, response: &'a [u8]) -> Result<SetupEvidence<'a>, SetupError> {
        if self.keys.is_none() {
            return Err(Error::Closed.into());
        }
        let parsed = SetupEvidence::parse(response, self.exchange)?;
        let transcript = self.transcript(&parsed);
        parsed.evidence.proof.verify(
            &Binding::E2eeSession {
                environment: self.environment,
                boot_evidence_sha512: Sha512::digest(parsed.evidence.boot_document).into(),
                transcript_sha512: transcript,
            },
            parsed.evidence.report_data()?,
        )?;
        Ok(parsed)
    }

    /// Finish setup only after the caller's hardware, boot-inclusion and current
    /// evidence verifier accepts this exact evidence. The public SDK supplies its
    /// fixed verifier here; this primitive is not an SDK option to skip checks.
    ///
    /// # Errors
    /// Preserves the verifier's actual error. Framing, channel binding and
    /// possession failures cannot be converted into an established session.
    pub fn complete(
        &mut self,
        response: &[u8],
        verify: impl FnOnce(&SessionEvidence<'_>) -> Result<(), crate::Error>,
    ) -> Result<ClientSession, SetupError> {
        let parsed = self.inspect(response)?;
        verify(&parsed.evidence)?;
        self.finish(&parsed)
    }

    /// Establish a session using the current evidence verifier, before releasing application data.
    ///
    /// # Errors
    /// Preserves hardware and evidence failures and rejects another environment or incomplete setup.
    pub fn complete_verified(
        &mut self,
        response: &[u8],
        snapshot: &crate::evidence::Snapshot,
        now_unix_ms: i64,
    ) -> Result<(ClientSession, crate::evidence::VerifiedSession), SetupError> {
        let (parsed, verified) = self.inspect_verified(response, snapshot, now_unix_ms)?;
        Ok((self.finish(&parsed)?, verified))
    }

    /// Recheck this exact setup during evidence recovery without consuming its private key.
    /// This does not establish a session or prove possession; `complete_verified` must follow.
    ///
    /// # Errors
    /// Preserves binding, environment and appraisal failures for the asynchronous connector.
    pub fn check_evidence(
        &self,
        response: &[u8],
        snapshot: &crate::evidence::Snapshot,
        now_unix_ms: i64,
    ) -> Result<crate::evidence::VerifiedSession, SetupError> {
        self.inspect_verified(response, snapshot, now_unix_ms)
            .map(|(_, verified)| verified)
    }

    fn inspect_verified<'a>(
        &self,
        response: &'a [u8],
        snapshot: &crate::evidence::Snapshot,
        now_unix_ms: i64,
    ) -> Result<(SetupEvidence<'a>, crate::evidence::VerifiedSession), SetupError> {
        if self.environment != snapshot.evidence().document().environment {
            return Err(
                crate::evidence::Error::Authority(crate::authority::Error::Authority).into(),
            );
        }
        let parsed = self.inspect(response)?;
        let verified = snapshot.verify_session_identity(&parsed.evidence, now_unix_ms)?;
        Ok((parsed, verified))
    }

    fn finish(&mut self, parsed: &SetupEvidence<'_>) -> Result<ClientSession, SetupError> {
        let keys = self.keys.take().ok_or(Error::Closed)?;
        let server = PublicKeys::new(self.exchange, parsed.keys)?;
        let label = label(&self.transcript(parsed));
        // A changed ciphertext or key gives another secret, which the confirmation refuses. The
        // comparison takes the same time wherever the two differ.
        let step = keys.receive(None, &server, parsed.ciphertexts, &label)?;
        if !bool::from(step.secret.as_slice().ct_eq(parsed.confirmation)) {
            return Err(Error::Authentication.into());
        }
        Ok(ClientSession::new(
            step,
            parsed.session_id,
            parsed.idle_seconds,
            server,
        ))
    }

    fn transcript(&self, parsed: &SetupEvidence<'_>) -> [u8; 64] {
        transcript_hash(
            &self.hello,
            parsed.prefix,
            &Sha512::digest(parsed.evidence.boot_document).into(),
        )
    }
}

pub struct SetupEvidence<'a> {
    prefix: &'a [u8],
    keys: &'a [u8],
    ciphertexts: &'a [u8],
    confirmation: &'a [u8],
    pub session_id: [u8; 32],
    pub idle_seconds: u32,
    pub evidence: SessionEvidence<'a>,
}

impl<'a> SetupEvidence<'a> {
    fn parse(response: &'a [u8], exchange: KeyExchange) -> Result<Self, SetupError> {
        let end = exchange.server_prefix_bytes();
        if response.len() < end + 36
            || response.len() > exchange.max_server_setup_bytes()
            || response[..HEADER_BYTES] != exchange.header(SERVER_MESSAGE)
        {
            return Err(Error::Record.into());
        }
        let session = HEADER_BYTES + 32;
        let idle = session + 4;
        let session_id = response[HEADER_BYTES..session]
            .try_into()
            .map_err(|_| Error::Record)?;
        let idle_seconds = u32::from_be_bytes(
            response[session..idle]
                .try_into()
                .map_err(|_| Error::Record)?,
        );
        if idle_seconds == 0 {
            return Err(Error::Record.into());
        }
        let length = u32::from_be_bytes(
            response[end + 32..end + 36]
                .try_into()
                .map_err(|_| Error::Record)?,
        ) as usize;
        let payload = &response[end + 36..];
        if length != payload.len() {
            return Err(Error::Record.into());
        }
        let (keys, ciphertexts) = response[idle..end].split_at(exchange.public_key_bytes());
        Ok(Self {
            prefix: &response[..end],
            keys,
            ciphertexts,
            confirmation: &response[end..end + 32],
            session_id,
            idle_seconds,
            evidence: SessionEvidence::from_bytes(payload)?,
        })
    }
}

#[cfg(test)]
mod tests;
