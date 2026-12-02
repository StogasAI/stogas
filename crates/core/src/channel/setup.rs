use super::{
    ClientSession, Error, ServerSession,
    ratchet::{InitialKey, PUBLIC_KEY_BYTES},
};
use crate::{
    attestation::{
        Binding,
        evidence::{MAX_EVIDENCE_BYTES, SessionEvidence},
    },
    authority::Environment,
    kem::XWing,
};
use frodo_kem::Algorithm;
use getrandom::SysRng;
use hpke::{
    Deserializable as _, Kem as _, OpModeR, OpModeS, PskBundle, Serializable as _,
    aead::ExportOnlyAead, kdf::HkdfSha256, rand_core::UnwrapErr, setup_receiver, setup_sender,
};
use sha2::{Digest as _, Sha256};
use std::str::FromStr;
use subtle::ConstantTimeEq as _;
use thiserror::Error as ThisError;
use zeroize::Zeroizing;

const HEADER_BYTES: usize = 6;
const CLIENT_MESSAGE: u8 = 1;
const SERVER_MESSAGE: u8 = 2;
const XWING_PUBLIC_KEY_BYTES: usize = 1216;
const XWING_ENCAPSULATION_BYTES: usize = 1120;
// Every hello starts with the header, environment, challenge and X-Wing public key. Every server
// prefix starts with the header, session ID, idle seconds, X-Wing encapsulation and ratchet key.
// A key exchange that adds a second exchange appends its public key and ciphertext to them.
const HELLO_BYTES: usize = HEADER_BYTES + 1 + 32 + XWING_PUBLIC_KEY_BYTES;
const PREFIX_BYTES: usize = HEADER_BYTES + 32 + 4 + XWING_ENCAPSULATION_BYTES + PUBLIC_KEY_BYTES;
const FRODO: Algorithm = Algorithm::FrodoKem1344Aes;
const FRODO_PUBLIC_KEY_BYTES: usize = 21_520;
const FRODO_CIPHERTEXT_BYTES: usize = 21_696;
const PSK_ID_DOMAIN: &[u8] = b"stogas.e2ee.psk.v1\0";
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
    /// X-Wing (X25519 with ML-KEM-768) in HPKE's base mode.
    #[default]
    XWing,
    /// X-Wing in HPKE's pre-shared key mode (RFC 9180, section 5.1.2), keyed with the secret of
    /// a FrodoKEM-1344-AES exchange in the same two messages. A recorded session stays private
    /// while ML-KEM or `FrodoKEM` holds.
    XWingFrodoKem1344,
}

impl KeyExchange {
    pub const ALL: [Self; 2] = [Self::XWing, Self::XWingFrodoKem1344];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::XWing => "x-wing",
            Self::XWingFrodoKem1344 => "x-wing-frodokem-1344",
        }
    }

    const fn frodo(self) -> bool {
        matches!(self, Self::XWingFrodoKem1344)
    }

    const fn header(self, message: u8) -> [u8; HEADER_BYTES] {
        let version = match self {
            Self::XWing => 1,
            Self::XWingFrodoKem1344 => 2,
        };
        [b'S', b'T', b'G', b'S', version, message]
    }

    #[must_use]
    pub const fn client_setup_bytes(self) -> usize {
        HELLO_BYTES
            + if self.frodo() {
                FRODO_PUBLIC_KEY_BYTES
            } else {
                0
            }
    }

    const fn server_prefix_bytes(self) -> usize {
        PREFIX_BYTES
            + if self.frodo() {
                FRODO_CIPHERTEXT_BYTES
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

/// Names the pre-shared key by the ciphertext that carries it, so HPKE's key schedule holds the
/// whole `FrodoKEM` exchange: the hello in `info` holds its public key.
fn psk_id(ciphertext: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PSK_ID_DOMAIN);
    hash.update(ciphertext);
    hash.finalize().into()
}

/// A locally prepared exchange with one opaque secret owner.
///
/// Quote `transcript` together with the environment and boot-document hash before
/// publishing the session or response. Drop this value if that fails.
pub struct PreparedServerSetup {
    pub session: ServerSession,
    pub session_id: [u8; 32],
    pub transcript: [u8; 32],
    /// Server prefix and possession confirmation, before the evidence length/body.
    pub response_prefix: Vec<u8>,
}

/// Prepare the server's HPKE exchange without exporting secrets to an embedding
/// runtime. This performs no attestation or I/O; the caller owns those steps.
///
/// # Errors
/// Rejects a malformed hello, mismatched environment, zero idle lifetime, or
/// failure of the random generator or cryptographic operations.
pub fn prepare_server_setup(
    environment: Environment,
    hello: &[u8],
    idle_seconds: u32,
    boot_hash: &[u8; 32],
) -> Result<PreparedServerSetup, Error> {
    let exchange = KeyExchange::of_hello(hello).ok_or(Error::Record)?;
    if hello[HEADER_BYTES] != crate::attestation::environment_byte(environment) || idle_seconds == 0
    {
        return Err(Error::Record);
    }
    // Preserve the server's contributory-X25519 policy. X-Wing permits either
    // RFC 7748 behavior, and its encapsulator does not expose the DH result.
    // A fixed public scalar validates low-order inputs without creating secrets.
    let classical = hello[HELLO_BYTES - 32..HELLO_BYTES]
        .try_into()
        .map_err(|_| Error::Record)?;
    if libcrux_curve25519::ecdh(&mut [0; 32], classical, &[0; 32]).is_err() {
        return Err(Error::Record);
    }
    let public_key =
        <XWing as hpke::Kem>::PublicKey::from_bytes(&hello[HEADER_BYTES + 1 + 32..HELLO_BYTES])
            .map_err(|_| Error::Record)?;
    // FrodoKEM runs first, because its secret keys HPKE's schedule.
    let frodo = if exchange.frodo() {
        let key = FRODO
            .encryption_key_from_bytes(&hello[HELLO_BYTES..])
            .map_err(|_| Error::Record)?;
        let (ciphertext, secret) = FRODO
            .encapsulate_with_rng(&key, &mut UnwrapErr(SysRng))
            .map_err(|_| Error::Crypto)?;
        // frodo-kem 0.1.0 marks its secrets as erased on drop but never erases them.
        Some((ciphertext, Zeroizing::new(secret)))
    } else {
        None
    };
    let psk_id = frodo
        .as_ref()
        .map(|(ciphertext, _)| psk_id(ciphertext.value()));
    let mode = match (&frodo, &psk_id) {
        (Some((_, secret)), Some(id)) => {
            OpModeS::Psk(PskBundle::new(secret.value(), id).map_err(|_| Error::Crypto)?)
        }
        _ => OpModeS::Base,
    };
    // Info can bind only the client hello: including enc would be circular.
    // Both exports and the quote also bind the complete server prefix.
    let info = [INFO_DOMAIN, &Sha256::digest(hello)].concat();
    let (enc, sender) =
        setup_sender::<ExportOnlyAead, HkdfSha256, XWing>(&mode, &public_key, &info)
            .map_err(|_| Error::Crypto)?;
    let mut session_id = [0; 32];
    getrandom::fill(&mut session_id).map_err(|_| Error::Crypto)?;
    let initial = InitialKey::generate()?;
    let mut response_prefix = Vec::with_capacity(exchange.server_prefix_bytes() + 32);
    response_prefix.extend_from_slice(&exchange.header(SERVER_MESSAGE));
    response_prefix.extend_from_slice(&session_id);
    response_prefix.extend_from_slice(&idle_seconds.to_be_bytes());
    response_prefix.extend_from_slice(&enc.to_bytes());
    response_prefix.extend_from_slice(initial.public_key());
    if let Some((ciphertext, _)) = &frodo {
        response_prefix.extend_from_slice(ciphertext.value());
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

fn transcript_hash(hello: &[u8], prefix: &[u8], boot_hash: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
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
    private_key: Option<<XWing as hpke::Kem>::PrivateKey>,
    frodo: Option<Zeroizing<frodo_kem::DecryptionKey>>,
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
        let private_key = <XWing as hpke::Kem>::PrivateKey::from_bytes(seed.as_ref())
            .map_err(|_| Error::Crypto)?;
        let public_key = XWing::sk_to_pk(&private_key);
        let mut challenge = [0_u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| Error::Crypto)?;
        let mut hello = Vec::with_capacity(exchange.client_setup_bytes());
        hello.extend_from_slice(&exchange.header(CLIENT_MESSAGE));
        hello.push(crate::attestation::environment_byte(environment));
        hello.extend_from_slice(&challenge);
        hello.extend_from_slice(&public_key.to_bytes());
        let frodo = exchange.frodo().then(|| {
            let (public, private) = FRODO.generate_keypair(&mut UnwrapErr(SysRng));
            hello.extend_from_slice(public.value());
            Zeroizing::new(private)
        });
        Ok(Self {
            private_key: Some(private_key),
            frodo,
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
                boot_evidence_sha256: Sha256::digest(parsed.evidence.boot_document).into(),
                transcript_sha256: transcript,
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
        let mut info = Vec::with_capacity(INFO_DOMAIN.len() + 32);
        info.extend_from_slice(INFO_DOMAIN);
        info.extend_from_slice(&Sha256::digest(&self.hello));
        let enc =
            <XWing as hpke::Kem>::EncappedKey::from_bytes(parsed.enc).map_err(|_| Error::Crypto)?;
        let private_key = self.private_key.take().ok_or(Error::Closed)?;
        // A changed ciphertext yields another secret, which the confirmation below refuses.
        let frodo = match (self.frodo.take(), parsed.frodo) {
            (Some(key), Some(ciphertext)) => {
                let ciphertext = FRODO
                    .ciphertext_from_bytes(ciphertext)
                    .map_err(|_| Error::Record)?;
                let (secret, message) = FRODO
                    .decapsulate(&key, &ciphertext)
                    .map_err(|_| Error::Crypto)?;
                drop(Zeroizing::new(message));
                Some(Zeroizing::new(secret))
            }
            _ => None,
        };
        let psk_id = parsed.frodo.map(psk_id);
        let mode = match (&frodo, &psk_id) {
            (Some(secret), Some(id)) => {
                OpModeR::Psk(PskBundle::new(secret.value(), id).map_err(|_| Error::Crypto)?)
            }
            _ => OpModeR::Base,
        };
        let recipient =
            setup_receiver::<ExportOnlyAead, HkdfSha256, XWing>(&mode, &private_key, &enc, &info)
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
            parsed.ratchet_key,
        )?)
    }

    fn transcript(&self, parsed: &SetupEvidence<'_>) -> [u8; 32] {
        transcript_hash(
            &self.hello,
            parsed.prefix,
            &Sha256::digest(parsed.evidence.boot_document).into(),
        )
    }
}

pub struct SetupEvidence<'a> {
    prefix: &'a [u8],
    enc: &'a [u8],
    frodo: Option<&'a [u8]>,
    confirmation: &'a [u8],
    ratchet_key: &'a [u8; PUBLIC_KEY_BYTES],
    pub session_id: [u8; 32],
    pub idle_seconds: u32,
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
        let idle_seconds = u32::from_be_bytes(
            response[start + 32..start + 36]
                .try_into()
                .map_err(|_| Error::Record)?,
        );
        if idle_seconds == 0 {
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
        Ok(Self {
            prefix: &response[..prefix],
            enc: &response[start + 36..PREFIX_BYTES - PUBLIC_KEY_BYTES],
            frodo: exchange.frodo().then(|| &response[PREFIX_BYTES..prefix]),
            ratchet_key: response[PREFIX_BYTES - PUBLIC_KEY_BYTES..PREFIX_BYTES]
                .try_into()
                .map_err(|_| Error::Record)?,
            confirmation: &response[prefix..prefix + 32],
            session_id,
            idle_seconds,
            evidence: SessionEvidence::from_bytes(payload)?,
        })
    }
}

#[cfg(test)]
mod tests;
