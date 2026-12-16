use super::{
    ClientSession, Error, ServerSession,
    ratchet::{InitialKey, Suite, x448},
};
use crate::{
    attestation::{
        Binding,
        evidence::{MAX_EVIDENCE_BYTES, SessionEvidence},
    },
    authority::Environment,
    kem::{self, MlKem1024P384},
};
use frodo_kem::Algorithm;
use getrandom::SysRng;
use hkdf::Hkdf;
use hpke::{
    Deserializable as _, Kem as _, OpModeR, OpModeS, PskBundle, Serializable as _,
    aead::ExportOnlyAead, kdf::HkdfSha512, rand_core::UnwrapErr, setup_receiver, setup_sender,
};
use sha2::{Digest as _, Sha512};
use std::str::FromStr;
use subtle::ConstantTimeEq as _;
use thiserror::Error as ThisError;
use x448::{PublicKey as X448PublicKey, StaticSecret as X448Secret};
use zeroize::Zeroizing;

const HEADER_BYTES: usize = 6;
const CLIENT_MESSAGE: u8 = 1;
const SERVER_MESSAGE: u8 = 2;
// Every hello starts with the header, environment, challenge and hybrid public key. Every server
// prefix starts with the header, session ID, idle and lifetime seconds, and hybrid encapsulation,
// followed by the ratchet key of the key exchange's suite. Key exchange 2 appends the public keys
// of its second exchange to the hello, and that exchange's FrodoKEM ciphertext and X448 public key
// to the server prefix.
const HELLO_BYTES: usize = HEADER_BYTES + 1 + 32 + kem::PUBLIC_KEY_BYTES;
const PREFIX_START_BYTES: usize = HEADER_BYTES + 32 + 4 + 4 + kem::ENCAPSULATION_BYTES;
const FRODO: Algorithm = Algorithm::FrodoKem1344Aes;
const FRODO_PUBLIC_KEY_BYTES: usize = 21_520;
const FRODO_CIPHERTEXT_BYTES: usize = 21_696;
const X448_BYTES: usize = 56;
const PSK_DOMAIN: &[u8] = b"stogas.e2ee.psk.v1\0";
const PSK_ID_DOMAIN: &[u8] = b"stogas.e2ee.psk-id.v1\0";
const INFO_DOMAIN: &[u8] = b"stogas.e2ee.setup.v1\0";
const TRANSCRIPT_DOMAIN: &[u8] = b"stogas.e2ee.transcript.v1\0";
const ROOT_DOMAIN: &[u8] = b"stogas.e2ee.root.v1\0";
const CONFIRMATION_DOMAIN: &[u8] = b"stogas.e2ee.confirmation.v1\0";

/// The key exchange of a session's setup.
///
/// Its number is the version byte in the header of both setup messages, so a message names its
/// whole cryptographic profile and has that profile's exact size. The client chooses, and the
/// transcript that every session key derives from holds the choice, so nobody between the two
/// ends can change it. Add a key exchange as a new number and remove one by refusing its number.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KeyExchange {
    /// MLKEM1024-P384 (ML-KEM-1024 with ECDH on P-384) in HPKE's base mode.
    MlKem1024P384,
    /// MLKEM1024-P384 in HPKE's pre-shared key mode (RFC 9180, section 5.1.2), keyed by a second
    /// exchange in the same two messages: FrodoKEM-1344-AES with X448. Neither algorithm of the
    /// second exchange is a NIST design. A recorded session stays private while one of the four
    /// parts holds, which without a quantum computer includes the two curves. It is the default:
    /// a transport that names no key exchange gets the widest margin, and the registered suite
    /// alone is the choice of a caller that needs the smaller setup.
    #[default]
    MlKem1024P384FrodoKem1344X448,
}

impl KeyExchange {
    pub const ALL: [Self; 2] = [Self::MlKem1024P384, Self::MlKem1024P384FrodoKem1344X448];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem1024P384 => "mlkem1024-p384",
            Self::MlKem1024P384FrodoKem1344X448 => "mlkem1024-p384-frodokem-1344-x448",
        }
    }

    /// Whether the setup runs the second exchange, FrodoKEM-1344 with X448.
    const fn second(self) -> bool {
        matches!(self, Self::MlKem1024P384FrodoKem1344X448)
    }

    /// The ratchet's suite: key exchange 2 adds X448 to every turn, as to its setup.
    #[must_use]
    pub const fn suite(self) -> Suite {
        match self {
            Self::MlKem1024P384 => Suite::P384MlKem1024,
            Self::MlKem1024P384FrodoKem1344X448 => Suite::P384X448MlKem1024,
        }
    }

    const fn ratchet_key_end(self) -> usize {
        PREFIX_START_BYTES + self.suite().public_key_bytes()
    }

    const fn header(self, message: u8) -> [u8; HEADER_BYTES] {
        let version = match self {
            Self::MlKem1024P384 => 1,
            Self::MlKem1024P384FrodoKem1344X448 => 2,
        };
        [b'S', b'T', b'G', b'S', version, message]
    }

    #[must_use]
    pub const fn client_setup_bytes(self) -> usize {
        HELLO_BYTES
            + if self.second() {
                FRODO_PUBLIC_KEY_BYTES + X448_BYTES
            } else {
                0
            }
    }

    const fn server_prefix_bytes(self) -> usize {
        self.ratchet_key_end()
            + if self.second() {
                FRODO_CIPHERTEXT_BYTES + X448_BYTES
            } else {
                0
            }
    }

    #[must_use]
    pub const fn max_server_setup_bytes(self) -> usize {
        self.server_prefix_bytes() + 32 + 4 + MAX_EVIDENCE_BYTES
    }

    /// The key exchange that a hello names, when the hello has that exchange's size.
    #[must_use]
    pub fn of_hello(hello: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|exchange| {
            hello.len() == exchange.client_setup_bytes()
                && hello[..HEADER_BYTES] == exchange.header(CLIENT_MESSAGE)
        })
    }
}

impl FromStr for KeyExchange {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|exchange| exchange.name() == name)
            .ok_or(())
    }
}

/// Names the pre-shared key by what the server sent for the second exchange, its `FrodoKEM`
/// ciphertext and X448 public key, so HPKE's key schedule holds that whole exchange: the hello in
/// `info` holds the client's two public keys.
fn psk_id(sent: &[u8]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(PSK_ID_DOMAIN);
    hash.update(sent);
    hash.finalize().into()
}

/// The pre-shared key of key exchange 2: HKDF-SHA512's extract step, salted with a domain label,
/// over both secrets of the second exchange, the client's X448 public key and what the server
/// sent. Every part has a fixed length. It stays secret while `FrodoKEM` or X448 holds, as TLS
/// 1.3's hybrid key exchange keeps its concatenated secrets.
fn psk(frodo: &[u8], x448: &[u8], client: &[u8], sent: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut input = Zeroizing::new(Vec::with_capacity(32 + 2 * X448_BYTES + sent.len()));
    for part in [frodo, x448, client, sent] {
        input.extend_from_slice(part);
    }
    let (key, _) = Hkdf::<Sha512>::extract(Some(PSK_DOMAIN), &input);
    Zeroizing::new(key.into())
}

fn x448_secret() -> Result<X448Secret, Error> {
    let mut bytes = Zeroizing::new([0; X448_BYTES]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::Crypto)?;
    Ok(X448Secret::from(*bytes))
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
/// `lifetime_seconds` bounds how long the session admits requests: the gateway refuses new ones
/// after it, and the client opens another session before it.
///
/// # Errors
/// Rejects a malformed hello, mismatched environment, a zero idle time or lifetime, or
/// failure of the random generator or cryptographic operations.
pub fn prepare_server_setup(
    environment: Environment,
    hello: &[u8],
    idle_seconds: u32,
    lifetime_seconds: u32,
    boot_hash: &[u8; 64],
) -> Result<PreparedServerSetup, Error> {
    let exchange = KeyExchange::of_hello(hello).ok_or(Error::Record)?;
    if hello[HEADER_BYTES] != crate::attestation::environment_byte(environment)
        || idle_seconds == 0
        || lifetime_seconds == 0
    {
        return Err(Error::Record);
    }
    // Parsing checks the ML-KEM key and that the point is on P-384, whose points all have
    // the full order.
    let public_key = <MlKem1024P384 as hpke::Kem>::PublicKey::from_bytes(
        &hello[HEADER_BYTES + 1 + 32..HELLO_BYTES],
    )
    .map_err(|_| Error::Record)?;
    // The second exchange runs first, because its secrets key HPKE's schedule.
    let second = if exchange.second() {
        let (frodo, client) = hello[HELLO_BYTES..].split_at(FRODO_PUBLIC_KEY_BYTES);
        let key = FRODO
            .encryption_key_from_bytes(frodo)
            .map_err(|_| Error::Record)?;
        let (ciphertext, secret) = FRODO
            .encapsulate_with_rng(&key, &mut UnwrapErr(SysRng))
            .map_err(|_| Error::Crypto)?;
        // frodo-kem 0.1.0 marks its secrets as erased on drop but never erases them.
        let secret = Zeroizing::new(secret);
        let ephemeral = x448_secret()?;
        let mut sent = ciphertext.value().to_vec();
        sent.extend_from_slice(X448PublicKey::from(&ephemeral).as_bytes());
        let key = psk(
            secret.value(),
            x448(&ephemeral, client)?.as_slice(),
            client,
            &sent,
        );
        Some((sent, key))
    } else {
        None
    };
    let psk_id = second.as_ref().map(|(sent, _)| psk_id(sent));
    let mode = match (&second, &psk_id) {
        (Some((_, key)), Some(id)) => {
            OpModeS::Psk(PskBundle::new(key.as_ref(), id).map_err(|_| Error::Crypto)?)
        }
        _ => OpModeS::Base,
    };
    // Info can bind only the client hello: including enc would be circular.
    // Both exports and the quote also bind the complete server prefix.
    let info = [INFO_DOMAIN, &Sha512::digest(hello)].concat();
    let (enc, sender) =
        setup_sender::<ExportOnlyAead, HkdfSha512, MlKem1024P384>(&mode, &public_key, &info)
            .map_err(|_| Error::Crypto)?;
    let mut session_id = [0; 32];
    getrandom::fill(&mut session_id).map_err(|_| Error::Crypto)?;
    let initial = InitialKey::generate(exchange.suite())?;
    let mut response_prefix = Vec::with_capacity(exchange.server_prefix_bytes() + 32);
    response_prefix.extend_from_slice(&exchange.header(SERVER_MESSAGE));
    response_prefix.extend_from_slice(&session_id);
    response_prefix.extend_from_slice(&idle_seconds.to_be_bytes());
    response_prefix.extend_from_slice(&lifetime_seconds.to_be_bytes());
    response_prefix.extend_from_slice(&enc.to_bytes());
    response_prefix.extend_from_slice(initial.public_key());
    if let Some((sent, _)) = &second {
        response_prefix.extend_from_slice(sent);
    }
    let transcript = transcript_hash(hello, &response_prefix, boot_hash);
    let mut root = Zeroizing::new([0; 32]);
    sender
        .export(&[ROOT_DOMAIN, &transcript].concat(), root.as_mut())
        .map_err(|_| Error::Crypto)?;
    let mut confirmation = [0; 32];
    sender
        .export(
            &[CONFIRMATION_DOMAIN, &transcript].concat(),
            &mut confirmation,
        )
        .map_err(|_| Error::Crypto)?;
    response_prefix.extend_from_slice(&confirmation);
    Ok(PreparedServerSetup {
        session: ServerSession::new(root, session_id, initial),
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
    Evidence(#[from] crate::attestation::evidence::Error),
    #[error("encrypted setup binding failed: {0}")]
    Binding(#[from] crate::attestation::Error),
    #[error("encrypted setup verification failed: {0}")]
    Verification(#[from] crate::Error),
    #[error("encrypted setup appraisal failed: {0}")]
    Appraisal(#[from] crate::evidence::Error),
}

/// One fresh client recipient and challenge. Successful completion consumes its
/// private key; failed evidence appraisal may recover without sending another hello.
pub struct PendingSetup {
    private_key: Option<<MlKem1024P384 as hpke::Kem>::PrivateKey>,
    second: Option<(Zeroizing<frodo_kem::DecryptionKey>, X448Secret)>,
    hello: Vec<u8>,
    environment: Environment,
    exchange: KeyExchange,
}

impl PendingSetup {
    /// # Errors
    /// Returns Crypto if the platform's secure random generator fails.
    pub fn new(environment: Environment, exchange: KeyExchange) -> Result<Self, SetupError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::Crypto)?;
        let private_key = <MlKem1024P384 as hpke::Kem>::PrivateKey::from_bytes(seed.as_ref())
            .map_err(|_| Error::Crypto)?;
        let public_key = MlKem1024P384::sk_to_pk(&private_key);
        let mut challenge = [0_u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| Error::Crypto)?;
        let mut hello = Vec::with_capacity(exchange.client_setup_bytes());
        hello.extend_from_slice(&exchange.header(CLIENT_MESSAGE));
        hello.push(crate::attestation::environment_byte(environment));
        hello.extend_from_slice(&challenge);
        hello.extend_from_slice(&public_key.to_bytes());
        let second = if exchange.second() {
            let (public, private) = FRODO.generate_keypair(&mut UnwrapErr(SysRng));
            hello.extend_from_slice(public.value());
            let secret = x448_secret()?;
            hello.extend_from_slice(X448PublicKey::from(&secret).as_bytes());
            Some((Zeroizing::new(private), secret))
        } else {
            None
        };
        Ok(Self {
            private_key: Some(private_key),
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
        if self.private_key.is_none() {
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
            parsed.evidence.report[0x50..0x90]
                .try_into()
                .map_err(|_| Error::Record)?,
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
        let mut info = Vec::with_capacity(INFO_DOMAIN.len() + 64);
        info.extend_from_slice(INFO_DOMAIN);
        info.extend_from_slice(&Sha512::digest(&self.hello));
        let enc = <MlKem1024P384 as hpke::Kem>::EncappedKey::from_bytes(parsed.enc)
            .map_err(|_| Error::Crypto)?;
        let private_key = self.private_key.take().ok_or(Error::Closed)?;
        // A changed ciphertext or X448 key yields another secret, which the confirmation below
        // refuses.
        let second = match (self.second.take(), parsed.second) {
            (Some((frodo, secret)), Some(sent)) => {
                let (ciphertext, server) = sent.split_at(FRODO_CIPHERTEXT_BYTES);
                let ciphertext = FRODO
                    .ciphertext_from_bytes(ciphertext)
                    .map_err(|_| Error::Record)?;
                let (frodo, message) = FRODO
                    .decapsulate(&frodo, &ciphertext)
                    .map_err(|_| Error::Crypto)?;
                drop(Zeroizing::new(message));
                let frodo = Zeroizing::new(frodo);
                let client = &self.hello[self.hello.len() - X448_BYTES..];
                let key = psk(
                    frodo.value(),
                    x448(&secret, server)?.as_slice(),
                    client,
                    sent,
                );
                Some((key, psk_id(sent)))
            }
            (None, None) => None,
            // The response was parsed by this hello's key exchange, so both sides agree.
            _ => return Err(Error::Record.into()),
        };
        let mode = match &second {
            Some((key, id)) => {
                OpModeR::Psk(PskBundle::new(key.as_ref(), id).map_err(|_| Error::Crypto)?)
            }
            None => OpModeR::Base,
        };
        let recipient = setup_receiver::<ExportOnlyAead, HkdfSha512, MlKem1024P384>(
            &mode,
            &private_key,
            &enc,
            &info,
        )
        .map_err(|_| Error::Crypto)?;
        let transcript = self.transcript(parsed);
        let mut confirmation = Zeroizing::new([0_u8; 32]);
        let context = [CONFIRMATION_DOMAIN, &transcript].concat();
        recipient
            .export(&context, confirmation.as_mut())
            .map_err(|_| Error::Crypto)?;
        // The public confirmation is an independent exporter value, not the
        // session root. Constant work avoids a comparison timing oracle.
        if !bool::from(confirmation.as_ref().ct_eq(parsed.confirmation)) {
            return Err(Error::Authentication.into());
        }
        let mut root = Zeroizing::new([0_u8; 32]);
        let context = [ROOT_DOMAIN, &transcript].concat();
        recipient
            .export(&context, root.as_mut())
            .map_err(|_| Error::Crypto)?;
        Ok(ClientSession::new(
            root,
            parsed.session_id,
            parsed.idle_seconds,
            parsed.lifetime_seconds,
            self.exchange.suite(),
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
    enc: &'a [u8],
    second: Option<&'a [u8]>,
    confirmation: &'a [u8],
    ratchet_key: &'a [u8],
    pub session_id: [u8; 32],
    pub idle_seconds: u32,
    pub lifetime_seconds: u32,
    pub evidence: SessionEvidence<'a>,
}

impl<'a> SetupEvidence<'a> {
    fn parse(response: &'a [u8], exchange: KeyExchange) -> Result<Self, SetupError> {
        let prefix = exchange.server_prefix_bytes();
        if response.len() < prefix + 36
            || response.len() > exchange.max_server_setup_bytes()
            || response[..HEADER_BYTES] != exchange.header(SERVER_MESSAGE)
        {
            return Err(Error::Record.into());
        }
        let start = HEADER_BYTES;
        let session_id = response[start..start + 32]
            .try_into()
            .map_err(|_| Error::Record)?;
        let seconds = |offset: usize| {
            response[offset..offset + 4]
                .try_into()
                .map(u32::from_be_bytes)
                .map_err(|_| Error::Record)
        };
        let idle_seconds = seconds(start + 32)?;
        let lifetime_seconds = seconds(start + 36)?;
        if idle_seconds == 0 || lifetime_seconds == 0 {
            return Err(Error::Record.into());
        }
        let length = u32::from_be_bytes(
            response[prefix + 32..prefix + 36]
                .try_into()
                .map_err(|_| Error::Record)?,
        ) as usize;
        let payload = &response[prefix + 36..];
        if length != payload.len() {
            return Err(Error::Record.into());
        }
        let ratchet_key_end = exchange.ratchet_key_end();
        Ok(Self {
            prefix: &response[..prefix],
            enc: &response[start + 40..PREFIX_START_BYTES],
            second: exchange
                .second()
                .then(|| &response[ratchet_key_end..prefix]),
            ratchet_key: &response[PREFIX_START_BYTES..ratchet_key_end],
            confirmation: &response[prefix..prefix + 32],
            session_id,
            idle_seconds,
            lifetime_seconds,
            evidence: SessionEvidence::from_bytes(payload)?,
        })
    }
}

#[cfg(test)]
mod tests;
