use super::*;
use crate::evidence_client::tests::{hardware_session, serving};
use rustls::{
    ServerConfig, SupportedProtocolVersion,
    crypto::aws_lc_rs::{
        cipher_suite::{
            TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
        },
        kx_group::{MLKEM1024, SECP384R1, SECP384R1MLKEM1024, X25519, X25519MLKEM768},
        sign::any_supported_type,
    },
    pki_types::PrivatePkcs8KeyDer,
    sign::{CertifiedKey, SingleCertAndKey},
    version::{TLS12, TLS13},
};
use std::time::Duration;
use tokio::{io::DuplexStream, task::JoinHandle};
use tokio_rustls::TlsAcceptor;

const EXCHANGES: [&dyn SupportedKxGroup; 2] = [SECP384R1MLKEM1024, MLKEM1024];

fn connector(exchange: &'static dyn SupportedKxGroup) -> Connector {
    let endpoint = Url::parse("https://api.example.test/v1/session").unwrap();
    Connector::new(&endpoint, exchange).unwrap()
}

/// A certificate for a name that no client asks for, which ended long ago, and its key.
fn certificate(algorithm: &'static rcgen::SignatureAlgorithm) -> CertifiedKey {
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let mut parameters = rcgen::CertificateParams::new(vec!["elsewhere.test".into()]).unwrap();
    parameters.not_before = rcgen::date_time_ymd(2001, 1, 1);
    parameters.not_after = rcgen::date_time_ymd(2002, 1, 1);
    let certificate = parameters.self_signed(&key).unwrap();
    let key = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
    CertifiedKey::new(
        vec![certificate.der().clone()],
        any_supported_type(&key).unwrap(),
    )
}

/// A server that differs from a gateway in what `change` makes of it.
fn server(
    version: &'static SupportedProtocolVersion,
    change: impl FnOnce(&mut rustls::crypto::CryptoProvider),
) -> ServerConfig {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = EXCHANGES.to_vec();
    change(&mut provider);
    let certificate = SingleCertAndKey::from(certificate(&rcgen::PKCS_ECDSA_P384_SHA384));
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(certificate));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// A connection to a server, and what that exported of it, or why its handshake failed.
fn dial(config: ServerConfig) -> (DuplexStream, JoinHandle<std::io::Result<[u8; 64]>>) {
    let (client, socket) = tokio::io::duplex(16 * 1024);
    let peer = tokio::spawn(async move {
        let stream = TlsAcceptor::from(Arc::new(config)).accept(socket).await?;
        let connection = stream.get_ref().1;
        let exported = connection.export_keying_material([0; 64], TLS_EXPORTER_LABEL, None);
        exported.map_err(std::io::Error::other)
    });
    (client, peer)
}

async fn open(
    connector: &Connector,
    config: ServerConfig,
) -> (Result<[u8; 64], Error>, std::io::Result<[u8; 64]>) {
    let (evidence, ..) = hardware_session().await;
    let (stream, peer) = dial(config);
    let deadline = Instant::now() + Duration::from_secs(5);
    let connection = connector
        .connect(&evidence, async { Ok(stream) }, deadline)
        .await;
    // The server sends session tickets before it is done.
    let peer = peer.await.unwrap();
    (connection.map(|(_, exported)| exported), peer)
}

#[test]
fn a_client_offers_only_the_chosen_exchange_and_the_cipher_of_encrypted_sessions() {
    for exchange in EXCHANGES {
        let config = config(exchange).unwrap();
        assert_eq!(config.alpn_protocols, [b"h2"]);
        assert!(!config.enable_early_data);
        let provider = config.crypto_provider();
        let offered: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(offered, [exchange.name()]);
        assert_eq!(provider.cipher_suites, [TLS13_AES_256_GCM_SHA384]);
    }
}

#[tokio::test]
async fn both_ends_export_the_same_which_no_other_connection_does() {
    let mut seen = Vec::new();
    for exchange in [EXCHANGES, EXCHANGES].concat() {
        let (own, peer) = open(&connector(exchange), server(&TLS13, |_| {})).await;
        let own = own.unwrap();
        assert_eq!(own, peer.unwrap());
        assert!(!seen.contains(&own) && own != [0; 64]);
        seen.push(own);
    }
}

#[tokio::test]
async fn the_handshake_runs_while_the_first_evidence_loads() {
    let (origins, evidence) = serving(StatusCode::OK).await;
    origins.answer_after(Duration::from_secs(1));
    let connector = connector(SECP384R1MLKEM1024);
    let (stream, peer) = dial(server(&TLS13, |_| {}));
    let deadline = Instant::now() + Duration::from_secs(10);
    let (connection, early) = tokio::join!(
        connector.connect(&evidence, async { Ok(stream) }, deadline),
        async {
            peer.await.unwrap().unwrap();
            evidence.current().unwrap().is_none()
        },
    );
    assert!(early && connection.is_ok());
    assert!(evidence.current().unwrap().is_some());

    let (_origins, evidence) = serving(StatusCode::SERVICE_UNAVAILABLE).await;
    let (stream, _peer) = dial(server(&TLS13, |_| {}));
    let connection = connector.connect(&evidence, async { Ok(stream) }, deadline);
    assert!(matches!(connection.await, Err(Error::Evidence(_))));
}

#[tokio::test]
async fn a_server_without_the_profile_gets_no_connection() {
    let other: [(&dyn SupportedKxGroup, &[&dyn SupportedKxGroup]); 3] = [
        // Neither exchange falls back to the other, nor to a curve that it holds.
        (SECP384R1MLKEM1024, &[X25519MLKEM768, SECP384R1, X25519]),
        (SECP384R1MLKEM1024, &[MLKEM1024]),
        (MLKEM1024, &[SECP384R1MLKEM1024, X25519MLKEM768]),
    ];
    for (offered, groups) in other {
        let server = server(&TLS13, |provider| provider.kx_groups = groups.to_vec());
        let (client, peer) = open(&connector(offered), server).await;
        assert!(matches!(client, Err(Error::Handshake(_))), "{groups:?}");
        assert!(peer.is_err());
    }
    for suite in [TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256] {
        let server = server(&TLS13, |provider| provider.cipher_suites = vec![suite]);
        let (client, _) = open(&connector(SECP384R1MLKEM1024), server).await;
        let error = client.unwrap_err();
        assert_eq!(error.code(), "tls_failed", "{error}");
    }
    let (client, _) = open(&connector(SECP384R1MLKEM1024), server(&TLS12, |_| {})).await;
    assert!(matches!(client, Err(Error::Handshake(_))));
}

#[tokio::test]
async fn a_certificate_says_nothing_about_a_server_but_its_key_must_have_signed() {
    for algorithm in [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ED25519,
    ] {
        let mut config = server(&TLS13, |_| {});
        let key = certificate(algorithm);
        config.cert_resolver = Arc::new(SingleCertAndKey::from(key));
        let (client, peer) = open(&connector(SECP384R1MLKEM1024), config).await;
        assert_eq!(client.unwrap(), peer.unwrap());
    }
    // A server that shows a certificate of somebody else.
    let mut config = server(&TLS13, |_| {});
    let mut stolen = certificate(&rcgen::PKCS_ECDSA_P384_SHA384);
    stolen.key = certificate(&rcgen::PKCS_ECDSA_P384_SHA384).key;
    config.cert_resolver = Arc::new(SingleCertAndKey::from(stolen));
    let (client, _) = open(&connector(SECP384R1MLKEM1024), config).await;
    assert!(matches!(client, Err(Error::Handshake(_))));
}

#[tokio::test]
async fn a_server_without_http2_is_no_gateway() {
    for (protocols, code) in [
        (vec![], "unsupported_profile"),
        (vec![b"http/1.1".to_vec()], "tls_failed"),
    ] {
        let mut config = server(&TLS13, |_| {});
        config.alpn_protocols = protocols;
        let (client, _) = open(&connector(SECP384R1MLKEM1024), config).await;
        let error = client.unwrap_err();
        assert_eq!(error.code(), code, "{error}");
        assert!(error.to_string().ends_with("use E2EE"), "{error}");
        assert!(!error.may_pass_elsewhere());
    }
}
