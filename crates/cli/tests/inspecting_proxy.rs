//! The CLI behind the proxy of a company that inspects TLS. The proxy ends each connection with a
//! certificate from the company's own authority, which the company's devices trust, and reads all
//! that passes.
//!
//! macOS and Windows keep that authority in a store that a test must not change.
#![cfg(target_os = "linux")]

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs::{default_provider, kx_group::SECP384R1MLKEM1024},
    pki_types::PrivatePkcs8KeyDer,
};
use std::{
    io,
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    runtime::Runtime,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const ANSWER: &str = r#"{"inspected":true}"#;

/// The bytes that the proxy has read inside the connections that it ended.
type Seen = Arc<Mutex<Vec<u8>>>;

/// What the proxy does with the requests in a connection that it ended.
#[derive(Clone, Copy)]
enum Requests {
    Answer,
    /// Over this protocol.
    #[cfg(feature = "staging")]
    PassOn(&'static str),
}

struct Company {
    proxy: String,
    /// A device's list of authorities, which holds only the company's own.
    store: PathBuf,
    seen: Seen,
    _runtime: Runtime,
}

impl Company {
    fn new(requests: Requests) -> Self {
        let mut company = CertificateParams::default();
        company.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        company
            .distinguished_name
            .push(DnType::CommonName, "Example Company");
        let key = KeyPair::generate().unwrap();
        let mut name = [0_u8; 8];
        getrandom::fill(&mut name).unwrap();
        let store =
            std::env::temp_dir().join(format!("stogas-authority-test-{}", hex::encode(name)));
        std::fs::write(&store, company.self_signed(&key).unwrap().pem()).unwrap();
        let authority = Arc::new(Issuer::new(company, key));

        let runtime = Runtime::new().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let seen = Seen::default();
        let reads = Arc::clone(&seen);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (authority, seen) = (Arc::clone(&authority), Arc::clone(&reads));
                // A client that refuses the certificate ends the connection, which is no error here.
                tokio::spawn(async move {
                    let protocol = match requests {
                        Requests::Answer => "http/1.1",
                        #[cfg(feature = "staging")]
                        Requests::PassOn(protocol) => protocol,
                    };
                    let client = end_tls(stream, &authority, protocol).await?;
                    match requests {
                        Requests::Answer => answer(client, &seen).await,
                        #[cfg(feature = "staging")]
                        Requests::PassOn(_) => staging::pass_on(client, &seen).await,
                    }
                });
            }
        });
        Self {
            proxy,
            store,
            seen,
            _runtime: runtime,
        }
    }

    /// `stogas` on a device whose traffic goes through the proxy.
    fn stogas(&self, arguments: &[&str], trusts_the_company: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stogas"));
        command
            .args(arguments)
            .env_clear()
            .env("HTTPS_PROXY", &self.proxy);
        if trusts_the_company {
            command.env("SSL_CERT_FILE", &self.store);
        }
        command
    }

    /// Whether the proxy has read `text`.
    fn read(&self, text: &str) -> bool {
        let seen = self.seen.lock().unwrap();
        seen.windows(text.len()).any(|read| read == text.as_bytes())
    }
}

impl Drop for Company {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.store);
    }
}

/// The start of an HTTP/1.1 message, read up to the end of its headers.
async fn head(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    String::from_utf8(head).map_err(io::Error::other)
}

/// Ends the connection that `stream` asks for as the host itself would, with a certificate of the
/// company.
async fn end_tls(
    mut stream: TcpStream,
    authority: &Issuer<'static, KeyPair>,
    protocol: &str,
) -> io::Result<TlsStream<TcpStream>> {
    let request = head(&mut stream).await?;
    let host = request.split([' ', ':']).nth(1).unwrap().to_owned();
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![host])
        .unwrap()
        .signed_by(&key, authority)
        .unwrap();
    // It even speaks the key exchange of attested TLS.
    let mut provider = default_provider();
    provider.kx_groups.push(SECP384R1MLKEM1024);
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![protocol.into()];
    TlsAcceptor::from(Arc::new(config)).accept(stream).await
}

async fn answer(mut client: TlsStream<TcpStream>, seen: &Seen) -> io::Result<()> {
    let request = head(&mut client).await?;
    seen.lock().unwrap().extend(request.as_bytes());
    let length = ANSWER.len();
    let headers = format!("Content-Type: application/json\r\nContent-Length: {length}");
    let response = format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n{ANSWER}");
    client.write_all(response.as_bytes()).await?;
    client.shutdown().await
}

#[test]
fn ordinary_https_works_and_the_company_reads_it() {
    let company = Company::new(Requests::Answer);
    let run = |trusts_the_company| {
        company
            .stogas(&["api", "/api/account"], trusts_the_company)
            .env("STOGAS_TOKEN", "a-token-for-the-dashboard")
            .output()
            .unwrap()
    };
    let refused = run(false);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("UnknownIssuer"),
        "{refused:?}"
    );
    assert!(!company.read("a-token-for-the-dashboard"));

    let answered = run(true);
    assert!(answered.status.success(), "{answered:?}");
    assert_eq!(String::from_utf8_lossy(&answered.stdout).trim(), ANSWER);
    assert!(company.read("a-token-for-the-dashboard"));
}

/// These reach staging, with a key that no account has. Its gateways must speak this version's
/// protocol, so only `scripts/live-test.py` runs them.
#[cfg(feature = "staging")]
mod staging {
    use super::*;
    use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
    use std::{
        io::{BufRead as _, BufReader, Read as _, Write as _},
        process::Stdio,
        time::Duration,
    };
    use tokio::io::AsyncWrite;
    use tokio_rustls::TlsConnector;

    const KEY: &str = "stogas-status-monitor-uncredentialed";
    const PROMPT: &str = "a prompt that no company reads";

    /// Connects to the host itself and passes everything on in both directions.
    pub async fn pass_on(client: TlsStream<TcpStream>, seen: &Seen) -> io::Result<()> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connection = client.get_ref().1;
        config.alpn_protocols = connection
            .alpn_protocol()
            .map(<[u8]>::to_vec)
            .into_iter()
            .collect();
        let host = connection.server_name().unwrap().to_owned();
        let stream = TcpStream::connect((host.as_str(), 443)).await?;
        let server = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(host).unwrap(), stream)
            .await?;
        let (client, server) = (tokio::io::split(client), tokio::io::split(server));
        tokio::try_join!(
            copy(client.0, server.1, seen),
            copy(server.0, client.1, seen)
        )?;
        Ok(())
    }

    async fn copy(
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
        seen: &Seen,
    ) -> io::Result<()> {
        let mut bytes = vec![0; 16 * 1024];
        loop {
            let size = from.read(&mut bytes).await?;
            if size == 0 {
                return to.shutdown().await;
            }
            seen.lock().unwrap().extend(&bytes[..size]);
            to.write_all(&bytes[..size]).await?;
            to.flush().await?;
        }
    }

    /// The response to a request that goes through `stogas serve` in one of its modes.
    fn ask(company: &Company, security: &str) -> String {
        let arguments = ["serve", "--environment", "staging", "--security", security];
        let mut serve = company
            .stogas(&arguments, true)
            .args(["--listen", "127.0.0.1:0", "--json", "--exit-on-stdin-close"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut urls = String::new();
        BufReader::new(serve.stdout.take().unwrap())
            .read_line(&mut urls)
            .unwrap();
        let urls: serde_json::Value = serde_json::from_str(&urls).unwrap();
        let base = url::Url::parse(urls["openai_base_url"].as_str().unwrap()).unwrap();
        let (path, port) = (base.path(), base.port().unwrap());
        let body = serde_json::json!({
            "model": "stogas-status-monitor",
            "messages": [{ "role": "user", "content": PROMPT }]
        })
        .to_string();
        let headers = [
            "Connection: close".to_owned(),
            "Content-Type: application/json".to_owned(),
            format!("Host: 127.0.0.1:{port}"),
            format!("Authorization: Bearer {KEY}"),
            format!("Content-Length: {}", body.len()),
        ]
        .join("\r\n");
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        write!(
            stream,
            "POST {path}/chat/completions HTTP/1.1\r\n{headers}\r\n\r\n{body}"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        drop(serve.stdin.take());
        assert!(serve.wait().unwrap().success());
        response
    }

    #[test]
    #[ignore = "needs a live gateway"]
    fn e2ee_works_and_the_company_reads_nothing() {
        let company = Company::new(Requests::PassOn("http/1.1"));
        let response = ask(&company, "e2ee");
        assert!(response.starts_with("HTTP/1.1 401 "), "{response}");
        assert!(response.contains("authentication_error"), "{response}");
        assert!(company.read("POST /v1/session HTTP/1.1"));
        for secret in [KEY, PROMPT, "authentication_error"] {
            assert!(!company.read(secret), "the proxy read {secret}");
        }
    }

    #[test]
    #[ignore = "needs a live gateway"]
    fn attested_tls_sends_nothing_and_names_the_way_out() {
        // The proof that a proxy gets from the gateway is of the proxy's own connection.
        for (protocol, code) in [("http/1.1", "tls_failed"), ("h2", "invalid_attestation")] {
            let company = Company::new(Requests::PassOn(protocol));
            let response = ask(&company, "tls");
            assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
            for part in [
                &format!(r#""code":"{code}""#),
                r#""submission":"not_sent""#,
                "If your network inspects TLS, use E2EE",
            ] {
                assert!(response.contains(part), "{response}");
            }
            // Only the second one reached the gateway, and read its proof.
            assert_eq!(company.read("\x07sev_snp"), protocol == "h2");
            assert!(!company.read(PROMPT), "the proxy read the prompt");
            // HTTP/2 compresses the headers.
            if protocol == "http/1.1" {
                assert!(company.read("GET /evidence/latest.json HTTP/1.1"));
                assert!(!company.read("POST ") && !company.read(KEY));
            }
        }
    }
}
