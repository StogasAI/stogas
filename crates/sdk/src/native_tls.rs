//! Fresh attested TLS over a caller-owned byte stream, independent of HTTP request formats.

use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::{
    CertificateError, CipherSuite, ClientConfig, DigitallySignedStruct, Error as TlsError,
    ProtocolVersion, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::SupportedKxGroup,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use stogas_core::{
    authority::Environment,
    evidence::{self, ChannelEvidence, Snapshot, VerifiedSession},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

mod traffic;
pub use traffic::TrafficStream;

use crate::evidence_client::{self, EvidenceClient};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("attested TLS setup deadline expired")]
    Deadline,
    #[error("could not create an attestation challenge")]
    Entropy,
    /// The certificate does not show that the hardware of a gateway made it for this handshake.
    #[error("attested TLS verification failed: {0}")]
    Verification(evidence::Error),
    #[error(transparent)]
    Evidence(#[from] evidence_client::Error),
    #[error("attested TLS handshake failed: {0}. On a network that inspects TLS, use E2EE")]
    Tls(#[from] std::io::Error),
    #[error("could not configure attested TLS: {0}")]
    Configuration(#[from] TlsError),
    #[error("attested TLS did not complete the required handshake profile")]
    Profile,
    #[error("attested TLS verification state is unavailable")]
    State,
}

impl Error {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Verification(error) => error.code(),
            Self::Evidence(error) => error.code(),
            Self::Profile => "unsupported_profile",
            Self::Deadline => "setup_deadline",
            Self::Tls(_) => "tls_failed",
            _ => "verification_unavailable",
        }
    }
}

/// Available only after hardware appraisal, TLS signature verification and handshake completion.
pub struct Connection<T> {
    pub stream: TrafficStream<T>,
    pub session: Arc<VerifiedSession>,
    pub snapshot: Arc<Snapshot>,
}

/// Set up a verified channel over the byte stream that `dial` opens. Credentials and inference
/// remain the caller's next step.
///
/// # Errors
/// The deadline covers the dial, the handshake and the evidence.
pub async fn connect_with_evidence<T>(
    evidence: &Arc<EvidenceClient>,
    dial: impl Future<Output = std::io::Result<T>>,
    server_name: ServerName<'static>,
    exchange: &'static dyn SupportedKxGroup,
    deadline: Instant,
) -> Result<Connection<T>, Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    if evidence.current()?.is_none() {
        evidence.recover(deadline, |_| Ok(())).await?;
    }
    // Evidence that a pause left old is renewed while the connection opens.
    let (stream, ()) = timeout_at(deadline, async {
        tokio::try_join!(dial, async {
            evidence.keep_recent(deadline).await;
            Ok(())
        })
    })
    .await
    .map_err(|_| Error::Deadline)??;
    let environment = evidence.environment();
    let (stream, channel) = shake(stream, server_name, exchange, environment, deadline).await?;
    let (snapshot, session) = evidence.verify_channel(channel, deadline).await?;
    Ok(Connection {
        stream: TrafficStream::new(stream),
        session,
        snapshot,
    })
}

/// Complete one fresh TLS 1.3 handshake that offers `exchange` alone, and read what the other
/// end's hardware reported of it. Nothing says yet whose hardware that is, so nothing may be sent.
async fn shake<T>(
    stream: T,
    server_name: ServerName<'static>,
    exchange: &'static dyn SupportedKxGroup,
    environment: Environment,
    deadline: Instant,
) -> Result<(TlsStream<T>, Arc<ChannelEvidence>), Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    let handshake = Handshake::new(environment, exchange)?;
    let result = timeout_at(
        deadline,
        TlsConnector::from(Arc::clone(&handshake.config)).connect(server_name, stream),
    )
    .await
    .map_err(|_| Error::Deadline)?;
    let read = handshake
        .verifier
        .result
        .lock()
        .map_err(|_| Error::State)?
        .take()
        .transpose()
        .map_err(Error::Verification)?;
    let stream = result?;
    let tls = &stream.get_ref().1;
    if tls.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || tls.negotiated_cipher_suite().map(|suite| suite.suite())
            != Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
        || tls
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name)
            != Some(exchange.name())
        || !matches!(tls.alpn_protocol(), Some(b"h2" | b"http/1.1"))
    {
        return Err(Error::Profile);
    }
    Ok((stream, Arc::new(read.ok_or(Error::State)?)))
}

struct Handshake {
    config: Arc<ClientConfig>,
    verifier: Arc<CertificateVerifier>,
}

impl Handshake {
    fn new(
        environment: Environment,
        exchange: &'static dyn SupportedKxGroup,
    ) -> Result<Self, Error> {
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| Error::Entropy)?;
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        // The cipher of encrypted sessions too, and the one that every regulator accepts.
        provider.cipher_suites =
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
        provider.kx_groups = vec![exchange];
        let verifier = Arc::new(CertificateVerifier {
            environment,
            challenge,
            result: Mutex::new(None),
        });
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        config.alpn_protocols = vec![
            format!("stogas-attest-v1.{}", URL_SAFE_NO_PAD.encode(challenge)).into_bytes(),
            b"h2".to_vec(),
            b"http/1.1".to_vec(),
        ];
        Ok(Self {
            config: Arc::new(config),
            verifier,
        })
    }
}

/// Accepts a certificate whose hardware report commits to this handshake's challenge and to the key
/// that signs the handshake. Who owns the hardware is verified after the handshake.
#[derive(Debug)]
struct CertificateVerifier {
    environment: Environment,
    challenge: [u8; 32],
    result: Mutex<Option<Result<ChannelEvidence, evidence::Error>>>,
}

impl ServerCertVerifier for CertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let rejected =
            || TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
        if !intermediates.is_empty() {
            return Err(rejected());
        }
        let now_ms = i64::try_from(now.as_secs())
            .ok()
            .and_then(|n| n.checked_mul(1000))
            .ok_or_else(rejected)?;
        let result =
            ChannelEvidence::of_certificate(self.environment, end_entity, self.challenge, now_ms);
        let accepted = result.is_ok();
        *self.result.lock().map_err(|_| rejected())? = Some(result);
        if accepted {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rejected())
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("attested TLS requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ML_DSA_87 {
            return Err(TlsError::General("attested TLS requires ML-DSA-87".into()));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_87]
    }
}

#[cfg(all(test, feature = "staging"))]
mod tests;
