use super::*;
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs::{
        cipher_suite::{
            TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
        },
        kx_group::{MLKEM1024, SECP384R1, SECP384R1MLKEM1024, X25519, X25519MLKEM768},
    },
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::io::AsyncReadExt as _;
use tokio_rustls::TlsAcceptor;

#[test]
fn every_attempt_has_a_fresh_nonce_and_offers_only_the_chosen_tls13_profile() {
    for exchange in [SECP384R1MLKEM1024, MLKEM1024] {
        let first = Handshake::new(Environment::Staging, exchange).unwrap();
        let second = Handshake::new(Environment::Staging, exchange).unwrap();
        assert_ne!(first.verifier.challenge, second.verifier.challenge);
        for handshake in [first, second] {
            let config = handshake.config;
            assert_eq!(config.alpn_protocols[0].len(), 60);
            assert_eq!(
                config.alpn_protocols[0],
                format!(
                    "stogas-attest-v1.{}",
                    URL_SAFE_NO_PAD.encode(handshake.verifier.challenge)
                )
                .as_bytes()
            );
            assert_eq!(
                &config.alpn_protocols[1..],
                &[b"h2".to_vec(), b"http/1.1".to_vec()]
            );
            assert!(!config.enable_early_data);
            let offered: Vec<_> = config
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect();
            assert_eq!(offered, [exchange.name()]);
            assert_eq!(
                handshake.verifier.supported_verify_schemes(),
                [SignatureScheme::ML_DSA_87]
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn absolute_setup_deadline_closes_an_unresponsive_peer_without_blocking_the_runtime() {
    for duration in [Duration::ZERO, Duration::from_secs(1)] {
        let (client, mut peer) = tokio::io::duplex(16 * 1024);
        let start = Instant::now();
        let result = shake(
            client,
            ServerName::try_from("api.example.test").unwrap(),
            SECP384R1MLKEM1024,
            Environment::Staging,
            start + duration,
        )
        .await;
        assert!(matches!(result, Err(Error::Deadline)));
        assert_eq!(Instant::now() - start, duration);
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes.is_empty(), duration.is_zero());
    }
}

#[derive(Debug)]
struct CertificateResolver {
    calls: Arc<AtomicUsize>,
    key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for CertificateResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let alpn: Vec<_> = hello.alpn().unwrap().collect();
        assert!(alpn[0].starts_with(b"stogas-attest-v1."));
        assert_eq!(alpn[0].len(), 60);
        Some(Arc::clone(&self.key))
    }
}

/// A genuine ML-DSA certificate and its key. Its synthetic evidence names another handshake.
fn unattested_key() -> Arc<CertifiedKey> {
    let certificate: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/native-certificate-v1.json"
    ))
    .unwrap();
    let signer: serde_json::Value =
        serde_json::from_str(include_str!("../../../../tests/fixtures/mldsa87-v1.json")).unwrap();
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(
            URL_SAFE_NO_PAD
                .decode(certificate["certificate"].as_str().unwrap())
                .unwrap(),
        )],
        rustls::crypto::aws_lc_rs::sign::any_supported_type(
            &rustls::pki_types::PrivatePkcs8KeyDer::from(
                hex::decode(signer["pkcs8"].as_str().unwrap()).unwrap(),
            )
            .into(),
        )
        .unwrap(),
    ))
}

#[tokio::test]
async fn real_tls_rejects_unsupported_profiles_and_certificates_of_another_handshake() {
    let key = unattested_key();
    let tls13 = &rustls::version::TLS13;
    for (offered, version, group, suite, certificate_expected) in [
        (
            SECP384R1MLKEM1024,
            &rustls::version::TLS12,
            X25519,
            None,
            false,
        ),
        (SECP384R1MLKEM1024, tls13, X25519, None, false),
        (SECP384R1MLKEM1024, tls13, X25519MLKEM768, None, false),
        // Neither exchange falls back to the other, nor to a curve that it holds.
        (SECP384R1MLKEM1024, tls13, MLKEM1024, None, false),
        (SECP384R1MLKEM1024, tls13, SECP384R1, None, false),
        (MLKEM1024, tls13, SECP384R1MLKEM1024, None, false),
        (
            SECP384R1MLKEM1024,
            tls13,
            SECP384R1MLKEM1024,
            Some(TLS13_AES_128_GCM_SHA256),
            false,
        ),
        (
            SECP384R1MLKEM1024,
            tls13,
            SECP384R1MLKEM1024,
            Some(TLS13_CHACHA20_POLY1305_SHA256),
            false,
        ),
        (
            SECP384R1MLKEM1024,
            tls13,
            SECP384R1MLKEM1024,
            Some(TLS13_AES_256_GCM_SHA384),
            true,
        ),
        (
            MLKEM1024,
            tls13,
            MLKEM1024,
            Some(TLS13_AES_256_GCM_SHA384),
            true,
        ),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        if let Some(suite) = suite {
            provider.cipher_suites = vec![suite];
        }
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(CertificateResolver {
                calls: Arc::clone(&calls),
                key: Arc::clone(&key),
            }));
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (client, server) = tokio::io::duplex(16 * 1024);
        let (client, server) = tokio::join!(
            shake(
                client,
                ServerName::try_from("api.example.test").unwrap(),
                offered,
                Environment::Staging,
                Instant::now() + Duration::from_secs(2)
            ),
            acceptor.accept(server)
        );
        assert!(server.is_err());
        if certificate_expected {
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(
                matches!(client, Err(Error::Verification(error)) if error.code() == "invalid_attestation")
            );
        } else {
            assert!(matches!(client, Err(Error::Tls(_))));
        }
    }
}
