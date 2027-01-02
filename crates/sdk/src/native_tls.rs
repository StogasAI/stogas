//! TLS connections whose other end proves, over the connection's own keys, that it is a gateway.
//!
//! The handshake is ordinary TLS 1.3. The client then asks for the gateway's evidence, in which the
//! hardware reports what both ends export of the connection's secrets, and sends nothing else
//! before it has verified that.

use crate::{
    encrypted_setup::CONTENT_TYPE,
    evidence_client,
    http2_pool::{Connection, Opener},
    https,
};
use axum::http::{HeaderValue, Request, StatusCode, Uri, header};
use http_body_util::BodyExt as _;
use hyper::body::Bytes;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::sync::Arc;
use stogas_core::{
    attestation::{TLS_EXPORTER_LABEL, evidence::MAX_EVIDENCE_BYTES},
    authority::Environment,
    evidence::{self, ChannelEvidence},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use url::Url;

mod traffic;
pub use traffic::TrafficStream;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Neither the server nor the proxy in front of it was reached.
    #[error(transparent)]
    Dial(std::io::Error),
    #[error("the attested TLS handshake failed: {0}. If your network inspects TLS, use E2EE")]
    Handshake(#[from] std::io::Error),
    #[error("the server does not support HTTP/2. If your network inspects TLS, use E2EE")]
    Protocol,
    #[error("could not read the gateway's attestation: {0}")]
    Http(#[from] hyper::Error),
    #[error("the gateway accepts no new connections right now. Try again later")]
    Refused,
    #[error("could not verify the gateway: {}. If your network inspects TLS, use E2EE", https::status(*.0))]
    Response(StatusCode),
    /// The proof is malformed or of another connection.
    #[error("could not verify the gateway: {0}. If your network inspects TLS, use E2EE")]
    Verification(evidence::Error),
    #[error(transparent)]
    Evidence(#[from] evidence_client::Error),
}

impl Error {
    /// Whether a new connection may reach a gateway that proves it.
    pub const fn may_pass_elsewhere(&self) -> bool {
        matches!(self, Self::Refused | Self::Http(_))
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Dial(_) => "connection_failed",
            Self::Handshake(_) => "tls_failed",
            Self::Protocol => "unsupported_profile",
            Self::Http(_) | Self::Refused | Self::Response(_) => "setup_delivery_failed",
            Self::Verification(error) => error.code(),
            Self::Evidence(error) => error.code(),
        }
    }
}

/// Opens connections to one server with one key exchange.
pub struct Connector {
    tls: TlsConnector,
    server_name: ServerName<'static>,
    /// Where the gateway proves a connection.
    endpoint: Uri,
}

impl Connector {
    /// # Errors
    /// The endpoint names no server.
    pub fn new(endpoint: &Url, exchange: &'static dyn SupportedKxGroup) -> anyhow::Result<Self> {
        let host = endpoint.host_str().unwrap_or_default().to_owned();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config(exchange)?)),
            server_name: ServerName::try_from(host)?,
            endpoint: endpoint.as_str().parse()?,
        })
    }

    /// Connect over the byte stream that `dial` opens, and ask the other end for its proof. Nothing
    /// says yet who it is.
    ///
    /// # Errors
    /// When the other end does not answer as a gateway does.
    pub async fn ask<T>(
        &self,
        environment: Environment,
        dial: impl Future<Output = std::io::Result<T>>,
        opener: Opener,
    ) -> Result<(Connection, Arc<ChannelEvidence>), Error>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (stream, exported) = self.connect(dial).await?;
        let (connection, first) = opener.open(stream).await?;
        let content = HeaderValue::from_static(CONTENT_TYPE);
        let mut request = Request::new(Bytes::new());
        *request.uri_mut() = self.endpoint.clone();
        request
            .headers_mut()
            .insert(header::ACCEPT, content.clone());
        let response = first.send(request).await?;
        let status = response.status();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            return Err(Error::Refused);
        }
        if status != StatusCode::OK
            || response.headers().get(header::CONTENT_TYPE) != Some(&content)
        {
            return Err(Error::Response(status));
        }
        let (mut body, mut proof) = (response.into_body(), Vec::new());
        while let Some(frame) = body.frame().await {
            let data = frame?.into_data().unwrap_or_default();
            if data.len() > MAX_EVIDENCE_BYTES - proof.len() {
                return Err(Error::Response(status));
            }
            proof.extend_from_slice(&data);
        }
        let channel =
            ChannelEvidence::of_tls(environment, &proof, exported).map_err(Error::Verification)?;
        Ok((connection, Arc::new(channel)))
    }

    /// The connection, and what both ends export of its secrets, which no other connection has.
    async fn connect<T>(
        &self,
        dial: impl Future<Output = std::io::Result<T>>,
    ) -> Result<(TrafficStream<T>, [u8; 64]), Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let stream = dial.await.map_err(Error::Dial)?;
        let stream = self.tls.connect(self.server_name.clone(), stream).await?;
        let connection = stream.get_ref().1;
        if connection.alpn_protocol() != Some(b"h2") {
            return Err(Error::Protocol);
        }
        let exported = connection
            .export_keying_material([0; 64], TLS_EXPORTER_LABEL, None)
            .map_err(std::io::Error::other)?;
        Ok((TrafficStream::new(stream), exported))
    }
}

/// TLS 1.3 with one key exchange, the cipher of encrypted sessions and no resumption.
fn config(exchange: &'static dyn SupportedKxGroup) -> Result<ClientConfig, TlsError> {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = vec![exchange];
    let certificates = AnyCertificate(provider.signature_verification_algorithms);
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(certificates))
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Accepts every certificate whose key signed the handshake. The proof says who the other end is,
/// and nobody gains anything with a certificate or its key.
#[derive(Debug)]
struct AnyCertificate(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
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
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(all(test, feature = "staging"))]
mod tests;
