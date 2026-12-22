//! The two messages that open a session, before any application data.

use super::{
    ClientSession, Error, KeyExchange, ServerSession,
    exchange::{
        CLIENT_MESSAGE, FRODO_CIPHERTEXT_BYTES, FRODO_PUBLIC_KEY_BYTES, HEADER_BYTES,
        SERVER_MESSAGE,
    },
    ratchet::KeyPair,
};
use crate::{
    attestation::{Binding, evidence::SessionEvidence},
    authority::Environment,
    curves::{X448_BYTES, x448, x448_public},
    kem::{MlKem1024, MlKem1024P384},
};
use frodo_kem::dynamic::{Algorithm, DecryptionKey};
use getrandom::SysRng;
use hkdf::Hkdf;
use hpke::{
    Deserializable as _, HpkeError, Kem, OpModeR, OpModeS, PskBundle, Serializable as _,
    aead::ExportOnlyAead, kdf::HkdfSha512, rand_core::UnwrapErr, setup_receiver, setup_sender,
};
use sha2::{Digest as _, Sha512};
use subtle::ConstantTimeEq as _;
use thiserror::Error as ThisError;
use x448::StaticSecret as X448Secret;
use zeroize::Zeroizing;

const FRODO: Algorithm = Algorithm::FrodoKem1344Aes;
const PSK_DOMAIN: &[u8] = b"stogas.e2ee.psk.v1\0";
const PSK_ID_DOMAIN: &[u8] = b"stogas.e2ee.psk-id.v1\0";
const INFO_DOMAIN: &[u8] = b"stogas.e2ee.setup.v1\0";
const TRANSCRIPT_DOMAIN: &[u8] = b"stogas.e2ee.transcript.v1\0";
const ROOT_DOMAIN: &[u8] = b"stogas.e2ee.root.v1\0";
const CONFIRMATION_DOMAIN: &[u8] = b"stogas.e2ee.confirmation.v1\0";

/// What the second exchange, `FrodoKEM-1344` with X448, adds to HPKE: the pre-shared key of its PSK
/// mode (RFC 9180, section 5.1.2).
struct Second {
    key: Zeroizing<[u8; 64]>,
    id: [u8; 64],
}

impl Second {
    /// The key is HKDF-SHA512's extract step, salted with a domain label, over both secrets, the
    /// client's X448 public key and what the server sent: its `FrodoKEM` ciphertext and X448
    /// public key. Every part has a fixed length. It stays secret while one of the two holds, as TLS
    /// 1.3's hybrid key exchange keeps its concatenated secrets. The name is a hash of what the
    /// server sent, so HPKE's key schedule holds the whole exchange: the hello in `info` holds the
    /// client's two public keys.
    fn new(frodo: &[u8], x448: &[u8; X448_BYTES], client: &[u8], sent: &[u8]) -> Self {
        let mut input = Zeroizing::new(Vec::with_capacity(
            frodo.len() + 2 * X448_BYTES + sent.len(),
        ));
        for part in [frodo, x448, client, sent] {
            input.extend_from_slice(part);
        }
        let (key, _) = Hkdf::<Sha512>::extract(Some(PSK_DOMAIN), &input);
        Self {
            key: Zeroizing::new(key.into()),
            id: Sha512::new_with_prefix(PSK_ID_DOMAIN)
                .chain_update(sent)
                .finalize()
                .into(),
        }
    }

    fn bundle(&self) -> Result<PskBundle<'_>, HpkeError> {
        PskBundle::new(self.key.as_ref(), &self.id)
    }
}

fn x448_secret() -> Result<X448Secret, Error> {
    let mut bytes = Zeroizing::new([0; X448_BYTES]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::Crypto)?;
    Ok(X448Secret::from(*bytes))
}

/// The secret export of one side's HPKE context, whichever KEM made it.
type Export = Box<dyn Fn(&[u8], &mut [u8]) -> Result<(), HpkeError>>;

fn send<K: Kem + 'static>(
    recipient: &[u8],
    second: Option<&Second>,
    info: &[u8],
) -> Result<(Vec<u8>, Export), Error> {
    // Parsing checks the ML-KEM key and that a point is on P-384.
    let recipient = K::PublicKey::from_bytes(recipient).map_err(|_| Error::Record)?;
    let mode = match second {
        Some(second) => OpModeS::Psk(second.bundle().map_err(|_| Error::Crypto)?),
        None => OpModeS::Base,
    };
    let (encapsulation, context) =
        setup_sender::<ExportOnlyAead, HkdfSha512, K>(&mode, &recipient, info)
            .map_err(|_| Error::Crypto)?;
    Ok((
        encapsulation.to_bytes().to_vec(),
        Box::new(move |context_info, output| context.export(context_info, output)),
    ))
}

fn receive<K: Kem + 'static>(
    private_key: &K::PrivateKey,
    encapsulation: &[u8],
    second: Option<&Second>,
    info: &[u8],
) -> Result<Export, Error> {
    let encapsulation = K::EncappedKey::from_bytes(encapsulation).map_err(|_| Error::Record)?;
    let mode = match second {
        Some(second) => OpModeR::Psk(second.bundle().map_err(|_| Error::Crypto)?),
        None => OpModeR::Base,
    };
    let context =
        setup_receiver::<ExportOnlyAead, HkdfSha512, K>(&mode, private_key, &encapsulation, info)
            .map_err(|_| Error::Crypto)?;
    Ok(Box::new(move |context_info, output| {
        context.export(context_info, output)
    }))
}

/// The session's root, and the public proof that the other side derived it too.
struct Exports {
    root: Zeroizing<[u8; 32]>,
    confirmation: [u8; 32],
}

impl Exports {
    fn new(export: &Export, transcript: &[u8; 64]) -> Result<Self, Error> {
        let mut root = Zeroizing::new([0; 32]);
        let mut confirmation = [0; 32];
        export(&[ROOT_DOMAIN, transcript].concat(), root.as_mut()).map_err(|_| Error::Crypto)?;
        export(
            &[CONFIRMATION_DOMAIN, transcript].concat(),
            &mut confirmation,
        )
        .map_err(|_| Error::Crypto)?;
        Ok(Self { root, confirmation })
    }
}

/// HPKE's info can bind only the hello, since the encapsulation answers it. Both exports and the
/// quote bind the server's prefix as well.
fn setup_info(hello: &[u8]) -> Vec<u8> {
    [INFO_DOMAIN, &Sha512::digest(hello)].concat()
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

/// Prepare the server's HPKE exchange without exporting secrets to an embedding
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
    let exchange = KeyExchange::of_hello(hello).ok_or(Error::Record)?;
    if hello[HEADER_BYTES] != crate::attestation::environment_byte(environment) || idle_seconds == 0
    {
        return Err(Error::Record);
    }
    let (first, second) = hello.split_at(exchange.hello_hpke_end());
    let recipient = &first[HEADER_BYTES + 1 + 32..];
    // The second exchange runs first, because its secrets key HPKE's schedule.
    let mut sent = Vec::new();
    let second = if exchange.full() {
        let (frodo, client) = second.split_at(FRODO_PUBLIC_KEY_BYTES);
        let key = FRODO
            .encryption_key_from_bytes(frodo)
            .map_err(|_| Error::Record)?;
        let (ciphertext, secret) = FRODO
            .encapsulate_with_rng(&key, &mut UnwrapErr(SysRng))
            .map_err(|_| Error::Crypto)?;
        let ephemeral = x448_secret()?;
        sent.extend_from_slice(ciphertext.value());
        sent.extend_from_slice(&x448_public(&ephemeral));
        let shared = x448(&ephemeral, client).ok_or(Error::Authentication)?;
        Some(Second::new(secret.value(), &shared, client, &sent))
    } else {
        None
    };
    let info = setup_info(hello);
    let (encapsulation, export) = if exchange.p384() {
        send::<MlKem1024P384>(recipient, second.as_ref(), &info)?
    } else {
        send::<MlKem1024>(recipient, second.as_ref(), &info)?
    };
    let mut session_id = [0; 32];
    getrandom::fill(&mut session_id).map_err(|_| Error::Crypto)?;
    let keys = KeyPair::generate(exchange)?;
    let mut response_prefix = Vec::with_capacity(exchange.server_prefix_bytes() + 32);
    for part in [
        &exchange.header(SERVER_MESSAGE),
        session_id.as_slice(),
        &idle_seconds.to_be_bytes(),
        &encapsulation,
        keys.public_key(),
        &sent,
    ] {
        response_prefix.extend_from_slice(part);
    }
    let transcript = transcript_hash(hello, &response_prefix, boot_hash);
    let exports = Exports::new(&export, &transcript)?;
    response_prefix.extend_from_slice(&exports.confirmation);
    Ok(PreparedServerSetup {
        session: ServerSession::new(&exports.root, session_id, keys),
        session_id,
        transcript,
        response_prefix,
    })
}

fn transcript_hash(hello: &[u8], prefix: &[u8], boot_hash: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(TRANSCRIPT_DOMAIN);
    hash.update(hello);
    hash.update(prefix);
    hash.update(boot_hash);
    hash.finalize().into()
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

/// The private key of a hello's HPKE recipient.
enum Recipient {
    MlKem1024(<MlKem1024 as Kem>::PrivateKey),
    MlKem1024P384(<MlKem1024P384 as Kem>::PrivateKey),
}

/// A fresh HPKE recipient and its public key.
fn recipient<K: Kem>() -> Result<(K::PrivateKey, Vec<u8>), Error> {
    let mut seed = Zeroizing::new(vec![0; K::PrivateKey::size()]);
    getrandom::fill(&mut seed).map_err(|_| Error::Crypto)?;
    let private_key = K::PrivateKey::from_bytes(&seed).map_err(|_| Error::Crypto)?;
    let public_key = K::sk_to_pk(&private_key).to_bytes().to_vec();
    Ok((private_key, public_key))
}

/// One fresh client recipient and challenge. Successful completion consumes its
/// private key; failed evidence appraisal may recover without sending another hello.
pub struct PendingSetup {
    recipient: Option<Recipient>,
    second: Option<(DecryptionKey, X448Secret)>,
    hello: Vec<u8>,
    environment: Environment,
    exchange: KeyExchange,
}

impl PendingSetup {
    /// # Errors
    /// Returns Crypto if the platform's secure random generator fails.
    pub fn new(environment: Environment, exchange: KeyExchange) -> Result<Self, SetupError> {
        let (recipient, public_key) = if exchange.p384() {
            let (private_key, public_key) = recipient::<MlKem1024P384>()?;
            (Recipient::MlKem1024P384(private_key), public_key)
        } else {
            let (private_key, public_key) = recipient::<MlKem1024>()?;
            (Recipient::MlKem1024(private_key), public_key)
        };
        let mut challenge = [0_u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| Error::Crypto)?;
        let mut hello = Vec::with_capacity(exchange.client_setup_bytes());
        hello.extend_from_slice(&exchange.header(CLIENT_MESSAGE));
        hello.push(crate::attestation::environment_byte(environment));
        hello.extend_from_slice(&challenge);
        hello.extend_from_slice(&public_key);
        let second = if exchange.full() {
            let (private, public) = FRODO.generate_keypair_from_rng(&mut UnwrapErr(SysRng));
            hello.extend_from_slice(public.value());
            let secret = x448_secret()?;
            hello.extend_from_slice(&x448_public(&secret));
            Some((private, secret))
        } else {
            None
        };
        Ok(Self {
            recipient: Some(recipient),
            second,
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
        if self.recipient.is_none() {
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
        let recipient = self.recipient.take().ok_or(Error::Closed)?;
        // A changed ciphertext or X448 key yields another secret, which the confirmation below
        // refuses.
        let second = if let Some((frodo, secret)) = self.second.take() {
            let (ciphertext, server) = parsed
                .second
                .split_at_checked(FRODO_CIPHERTEXT_BYTES)
                .ok_or(Error::Record)?;
            let ciphertext = FRODO
                .ciphertext_from_bytes(ciphertext)
                .map_err(|_| Error::Record)?;
            let frodo = FRODO
                .decapsulate(&frodo, &ciphertext)
                .map_err(|_| Error::Crypto)?;
            let shared = x448(&secret, server).ok_or(Error::Authentication)?;
            let client = &self.hello[self.hello.len() - X448_BYTES..];
            Some(Second::new(frodo.value(), &shared, client, parsed.second))
        } else {
            None
        };
        let info = setup_info(&self.hello);
        let export = match &recipient {
            Recipient::MlKem1024(key) => {
                receive::<MlKem1024>(key, parsed.encapsulation, second.as_ref(), &info)?
            }
            Recipient::MlKem1024P384(key) => {
                receive::<MlKem1024P384>(key, parsed.encapsulation, second.as_ref(), &info)?
            }
        };
        let exports = Exports::new(&export, &self.transcript(parsed))?;
        // The public confirmation is an independent exporter value, not the
        // session root. Constant work avoids a comparison timing oracle.
        if !bool::from(exports.confirmation.ct_eq(parsed.confirmation)) {
            return Err(Error::Authentication.into());
        }
        Ok(ClientSession::new(
            &exports.root,
            parsed.session_id,
            parsed.idle_seconds,
            self.exchange,
            parsed.ratchet_key,
        )?)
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
    encapsulation: &'a [u8],
    ratchet_key: &'a [u8],
    /// The server's part of the second exchange, empty in a key exchange without one.
    second: &'a [u8],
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
        Ok(Self {
            prefix: &response[..end],
            encapsulation: &response[idle..exchange.encapsulation_end()],
            ratchet_key: &response[exchange.encapsulation_end()..exchange.ratchet_key_end()],
            second: &response[exchange.ratchet_key_end()..end],
            confirmation: &response[end..end + 32],
            session_id,
            idle_seconds,
            evidence: SessionEvidence::from_bytes(payload)?,
        })
    }
}

#[cfg(test)]
mod tests;
