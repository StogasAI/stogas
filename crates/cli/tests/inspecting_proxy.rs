//! The CLI behind the proxy of a company that inspects TLS. The proxy ends each connection with a
//! certificate from the company's own authority, which the company's devices trust.
//!
//! macOS and Windows keep that authority in a store that a test must not change.
#![cfg(target_os = "linux")]

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use std::{
    io::{self, BufRead, BufReader, Write as _},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::Arc,
    thread,
};

const ANSWER: &str = r#"{"inspected":true}"#;

/// The first line of an HTTP request, read up to the end of its headers.
fn request_line(reader: impl BufRead) -> io::Result<String> {
    let mut line = None;
    for next in reader.lines() {
        let next = next?;
        if next.is_empty() {
            break;
        }
        line.get_or_insert(next);
    }
    line.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

/// Ends the connection that `stream` asks for and answers the request in it.
fn inspect(mut stream: TcpStream, authority: &Issuer<'static, KeyPair>) -> io::Result<()> {
    let line = request_line(BufReader::new(&stream))?;
    let host = line.strip_prefix("CONNECT ").unwrap();
    let host = host.split(':').next().unwrap().to_owned();
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![host])
        .unwrap()
        .signed_by(&key, authority)
        .unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), stream);
    request_line(BufReader::new(&mut tls))?;
    write!(
        tls,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ANSWER}",
        ANSWER.len()
    )?;
    tls.flush()
}

#[test]
fn works_behind_a_proxy_whose_authority_the_device_trusts() {
    let mut company = CertificateParams::default();
    company.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    company
        .distinguished_name
        .push(DnType::CommonName, "Example Company");
    let key = KeyPair::generate().unwrap();
    let certificate = company.self_signed(&key).unwrap().pem();
    let authority = Issuer::new(company, key);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            // A client that refuses the certificate ends the connection, which is no error here.
            let _ = inspect(stream.unwrap(), &authority);
        }
    });

    let mut name = [0_u8; 8];
    getrandom::fill(&mut name).unwrap();
    let store = std::env::temp_dir().join(format!("stogas-authority-test-{}", hex::encode(name)));
    std::fs::write(&store, certificate).unwrap();
    let run = |trusted: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stogas"));
        command
            .args(["api", "/api/account"])
            .env_clear()
            .env("HTTPS_PROXY", &proxy)
            .env("STOGAS_TOKEN", "test");
        if trusted {
            command.env("SSL_CERT_FILE", &store);
        }
        command.output().unwrap()
    };
    let (trusted, untrusted) = (run(true), run(false));
    std::fs::remove_file(&store).unwrap();

    assert!(trusted.status.success(), "{trusted:?}");
    assert_eq!(String::from_utf8_lossy(&trusted.stdout).trim(), ANSWER);
    assert_eq!(untrusted.status.code(), Some(1), "{untrusted:?}");
    assert!(
        String::from_utf8_lossy(&untrusted.stderr).contains("UnknownIssuer"),
        "{untrusted:?}"
    );
}
