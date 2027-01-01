use super::*;
use std::net::SocketAddr;
use tokio::{
    net::{TcpListener, TcpSocket},
    sync::mpsc,
    task::JoinHandle,
};

const PROXY: &str = "socks5h://127.0.0.1:9050";

fn refusal_of(environment: Environment, proxy: Option<&str>, onion: bool) -> String {
    Network::new(environment, proxy, onion)
        .unwrap_err()
        .to_string()
}

/// An address where nothing listens. The socket keeps its port from every other test.
pub fn closed_port() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

/// A SOCKS5 proxy that connects every request to `target`. It sends each requested host and port
/// to the receiver, so a test sees the names that left this computer.
pub struct Forwarding {
    pub url: String,
    pub requests: mpsc::UnboundedReceiver<(String, u16)>,
    task: JoinHandle<()>,
}
impl Drop for Forwarding {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn forwarding(target: SocketAddr) -> Forwarding {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("socks5h://{}", listener.local_addr().unwrap());
    let (sender, requests) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let sender = sender.clone();
            tokio::spawn(async move {
                let Ok(request) = handshake(&mut client, [5, 0]).await else {
                    return;
                };
                let (name, port) = parse_request(&request);
                let _ = sender.send((name, port));
                let mut server = TcpStream::connect(target).await.unwrap();
                client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    Forwarding {
        url,
        requests,
        task,
    }
}

/// Reads a client's greeting, answers it with `method` and, when the method is "no login",
/// reads and returns the connect request.
async fn handshake(socket: &mut TcpStream, method: [u8; 2]) -> io::Result<Vec<u8>> {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await?;
    assert_eq!(
        greeting,
        [5, 1, 0],
        "the client offers only SOCKS5 without a login"
    );
    socket.write_all(&method).await?;
    if method != [5, 0] {
        return Ok(Vec::new());
    }
    let mut request = vec![0; 5];
    socket.read_exact(&mut request).await?;
    let mut rest = vec![0; usize::from(request[4]) + 2];
    socket.read_exact(&mut rest).await?;
    request.extend_from_slice(&rest);
    Ok(request)
}

fn parse_request(request: &[u8]) -> (String, u16) {
    assert_eq!(request[..4], [5, 1, 0, 3], "a CONNECT by host name");
    let name = &request[5..request.len() - 2];
    assert_eq!(name.len(), usize::from(request[4]));
    (
        String::from_utf8(name.to_vec()).unwrap(),
        u16::from_be_bytes(request[request.len() - 2..].try_into().unwrap()),
    )
}

/// A SOCKS5 proxy for one connection. It answers the greeting with `method` and the request with
/// `reply`, then sends "ready". The task returns the request.
async fn answering(method: [u8; 2], reply: Vec<u8>) -> (String, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("socks5h://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = handshake(&mut socket, method).await.unwrap();
        if !request.is_empty() {
            socket.write_all(&reply).await.unwrap();
            socket.write_all(b"ready").await.unwrap();
        }
        // Keep the socket open until the client has read what it needs.
        let _ = socket.read(&mut [0; 1]).await;
        request
    });
    (url, task)
}

async fn ready(mut stream: TcpStream) {
    let mut ready = [0; 5];
    stream.read_exact(&mut ready).await.unwrap();
    assert_eq!(&ready, b"ready");
}

/// The proxy that a network takes: its URL without the login, and the login.
fn proxy_of(network: &Network) -> (String, Option<(String, String)>) {
    let Route::Proxied { proxy, .. } = &*network.0 else {
        panic!("a proxy route");
    };
    (
        proxy.to_string(),
        proxy
            .login
            .as_ref()
            .map(|login| (login.username.clone(), login.password.clone())),
    )
}

#[test]
fn takes_a_socks5h_or_http_url_with_a_host_a_port_and_a_login() {
    let direct = Network::new(Environment::Production, None, false).unwrap();
    assert_eq!(format!("{direct:?}"), "Network::Direct");
    let proxied = Network::new(Environment::Production, Some(PROXY), false).unwrap();
    assert_eq!(
        format!("{proxied:?}"),
        "Network::Proxy { proxy: socks5h://127.0.0.1:9050, onion: None }"
    );
    let login = |user: &str, password: &str| Some((user.to_owned(), password.to_owned()));
    for (proxy, route, expected) in [
        (
            "socks5h://127.0.0.1:9050/",
            "socks5h://127.0.0.1:9050",
            None,
        ),
        ("SOCKS5H://localhost:9050", "socks5h://localhost:9050", None),
        ("socks5h://[::1]:9050", "socks5h://[::1]:9050", None),
        (
            "socks5h://run-1:secret@127.0.0.1:9150",
            "socks5h://127.0.0.1:9150",
            login("run-1", "secret"),
        ),
        ("http://127.0.0.1:8118", "http://127.0.0.1:8118", None),
        // An HTTP URL without a port names port 80, as curl and Go read it.
        ("http://proxy.example", "http://proxy.example:80", None),
        ("http://proxy.example:80/", "http://proxy.example:80", None),
        (
            "http://me%40corp:p%3Ass%20word@proxy.example:3128",
            "http://proxy.example:3128",
            login("me@corp", "p:ss word"),
        ),
        // A username alone suits an HTTP proxy, whose Basic login allows an empty password.
        (
            "http://me@proxy.example:3128",
            "http://proxy.example:3128",
            login("me", ""),
        ),
    ] {
        let network = Network::new(Environment::Production, Some(proxy), false).unwrap();
        assert_eq!(proxy_of(&network), (route.to_owned(), expected), "{proxy}");
        // The route shows no login.
        assert_eq!(
            format!("{network:?}"),
            format!("Network::Proxy {{ proxy: {route}, onion: None }}")
        );
    }
    let long = "a".repeat(256);
    for (proxy, message) in [
        ("socks5://127.0.0.1:9050", "use socks5h://"),
        (
            "https://proxy.example:443",
            "must be a socks5h:// or http:// URL",
        ),
        (
            "socks4a://127.0.0.1:9050",
            "must be a socks5h:// or http:// URL",
        ),
        ("localhost:9050", "must be a socks5h:// or http:// URL"),
        ("127.0.0.1:9050", "invalid proxy URL"),
        ("socks5h://127.0.0.1", "must have a host and a port"),
        ("socks5h://:9050", "invalid proxy URL"),
        (
            "socks5h://user@127.0.0.1:9050",
            "username and password must each have 1 to 255 bytes",
        ),
        (
            "socks5h://:secret@127.0.0.1:9050",
            "username and password must each have 1 to 255 bytes",
        ),
        (
            &format!("socks5h://{long}:secret@127.0.0.1:9050"),
            "username and password must each have 1 to 255 bytes",
        ),
        (
            "http://us%3Aer:secret@proxy.example:3128",
            "username cannot contain a colon",
        ),
        ("socks5h://%FF:secret@127.0.0.1:9050", "must be UTF-8"),
        (
            "socks5h://127.0.0.1:9050/tor",
            "cannot have a path, a query or a fragment",
        ),
        (
            "socks5h://127.0.0.1:9050?isolate=1",
            "cannot have a path, a query or a fragment",
        ),
        (
            "http://user:secret@127.0.0.1:9050#tor",
            "cannot have a path, a query or a fragment",
        ),
    ] {
        let refusal = refusal_of(Environment::Production, Some(proxy), false);
        assert!(refusal.contains(message), "{proxy}: {refusal}");
        assert!(
            !refusal.contains("secret"),
            "a refusal never repeats a password"
        );
    }
}

#[test]
fn onion_needs_a_proxy_but_not_a_compiled_address() {
    assert!(refusal_of(Environment::Production, None, true).contains("onion needs a proxy"));
    // Only verified evidence names the address, so every environment accepts the option.
    Network::new(Environment::Production, Some(PROXY), true).unwrap();
}

/// Onion addresses for tests; the checksums are not real, and the network does not check them.
fn services(api: &str) -> OnionServices {
    OnionServices {
        api: format!("{api}.onion"),
        app: "app.onion".into(),
        website: "website.onion".into(),
    }
}

#[cfg(feature = "staging")]
#[test]
fn the_onion_address_serves_every_host_of_its_environment_once_evidence_names_it() {
    let network = Network::new(Environment::Staging, Some(PROXY), true).unwrap();
    let Route::Proxied {
        onion: Some(onion), ..
    } = &*network.0
    else {
        panic!("an onion route");
    };
    assert_eq!(onion.api, "api-staging.stogas.ai");
    assert_eq!(
        onion.evidence,
        ["evidence-staging.stogas.ai", "evidence2-staging.stogas.ai"]
    );
    assert_eq!(
        format!("{network:?}"),
        "Network::Proxy { proxy: socks5h://127.0.0.1:9050, onion: Some(Unknown) }"
    );
    // Clones share the route, so the evidence client teaches every connection.
    assert!(network.awaits_onion_address());
    network.clone().learn(Some(&services("first")));
    assert!(!network.awaits_onion_address());
    assert_eq!(network.app_onion().as_deref(), Some("app.onion"));
    assert_eq!(
        format!("{network:?}"),
        "Network::Proxy { proxy: socks5h://127.0.0.1:9050, onion: Some(Named { api: \"first.onion\", \
         app: \"app.onion\" }) }"
    );
    network.learn(None);
    assert_eq!(network.app_onion(), None);
    assert_eq!(
        format!("{network:?}"),
        "Network::Proxy { proxy: socks5h://127.0.0.1:9050, onion: Some(Unpublished) }"
    );
    // Without onion there is nothing to learn.
    let plain = Network::new(Environment::Staging, Some(PROXY), false).unwrap();
    assert!(!plain.awaits_onion_address() && !Network::direct().awaits_onion_address());
    plain.learn(Some(&services("first")));
    assert_eq!(plain.app_onion(), None);
    assert_eq!(
        format!("{plain:?}"),
        "Network::Proxy { proxy: socks5h://127.0.0.1:9050, onion: None }"
    );
}

#[test]
fn a_proxy_waits_longer_for_each_setup_step() {
    let budget = Duration::from_secs(5);
    assert_eq!(Network::direct().patient(budget), budget);
    let proxied = Network::new(Environment::Production, Some(PROXY), false).unwrap();
    assert_eq!(proxied.patient(budget), budget * PROXIED_PATIENCE);
}

#[tokio::test]
async fn direct_connections_disable_nagle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stream = Network::direct()
        .connect("127.0.0.1", address.port())
        .await
        .unwrap();
    assert!(stream.nodelay().unwrap());
    assert_eq!(stream.peer_addr().unwrap(), address);
}

const SILENT_IPV6: &str = "[2001:db8::1]:443";
const IPV4: &str = "192.0.2.1:443";

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_family_that_drops_packets_costs_a_quarter_second() {
    let started = tokio::time::Instant::now();
    let racing = first_connection(vec![address(SILENT_IPV6), address(IPV4)], |to| async move {
        if to == address(SILENT_IPV6) {
            std::future::pending().await
        } else {
            Ok(to)
        }
    });
    let connected = timeout(DIRECT_CONNECT, racing).await.unwrap().unwrap();
    assert_eq!(connected, address(IPV4));
    assert_eq!(started.elapsed(), NEXT_ATTEMPT);
}

#[tokio::test(start_paused = true)]
async fn a_refused_address_moves_on_at_once() {
    let started = tokio::time::Instant::now();
    let connected = first_connection(vec![address(SILENT_IPV6), address(IPV4)], |to| async move {
        if to == address(SILENT_IPV6) {
            Err(io::ErrorKind::ConnectionRefused.into())
        } else {
            Ok(to)
        }
    })
    .await
    .unwrap();
    assert_eq!(connected, address(IPV4));
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_slow_attempt_keeps_running_after_the_next_starts() {
    let started = tokio::time::Instant::now();
    let connected = first_connection(vec![address(SILENT_IPV6), address(IPV4)], |to| async move {
        let delay = if to == address(SILENT_IPV6) {
            400
        } else {
            1_000
        };
        tokio::time::sleep(Duration::from_millis(delay)).await;
        Ok(to)
    })
    .await
    .unwrap();
    assert_eq!(connected, address(SILENT_IPV6));
    assert_eq!(started.elapsed(), Duration::from_millis(400));
}

#[tokio::test(start_paused = true)]
async fn the_last_failure_explains_why_no_address_connected() {
    let refused = first_connection(vec![address(SILENT_IPV6), address(IPV4)], |to| async move {
        Err::<(), _>(if to == address(IPV4) {
            io::ErrorKind::ConnectionRefused.into()
        } else {
            io::Error::from(io::ErrorKind::NetworkUnreachable)
        })
    })
    .await
    .unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    let none = first_connection(Vec::new(), |_| async { Ok(()) })
        .await
        .unwrap_err();
    assert_eq!(none.kind(), io::ErrorKind::NotFound);
}

#[test]
fn families_alternate_from_the_resolver_s_first_choice() {
    let v6 = |port| SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    let v4 = |port| SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    assert_eq!(
        alternate_families(vec![v6(1), v6(2), v4(3), v4(4), v4(5)]),
        [v6(1), v4(3), v6(2), v4(4), v4(5)]
    );
    assert_eq!(
        alternate_families(vec![v4(1), v6(2), v4(3)]),
        [v4(1), v6(2), v4(3)]
    );
}

#[tokio::test]
async fn the_proxy_looks_up_names_and_bound_addresses_are_skipped() {
    let bound_addresses = [
        vec![1, 127, 0, 0, 1],
        [vec![4], vec![0; 16]].concat(),
        [vec![3, 4], b"exit".to_vec()].concat(),
        vec![3, 0],
    ];
    for bound in bound_addresses {
        let reply = [vec![5, 0, 0], bound, vec![0x1f, 0x90]].concat();
        let (url, proxy) = answering([5, 0], reply).await;
        let network = Network::new(Environment::Production, Some(&url), false).unwrap();
        let stream = network.connect("api.stogas.ai", 443).await.unwrap();
        assert!(stream.nodelay().unwrap());
        // The connection starts right after the reply, whatever form its bound address takes.
        ready(stream).await;
        let request = proxy.await.unwrap();
        assert_eq!(parse_request(&request), ("api.stogas.ai".to_owned(), 443));
    }
}

#[tokio::test]
async fn ipv6_literals_lose_their_brackets() {
    let (url, proxy) = answering([5, 0], vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    ready(network.connect("[2001:db8::1]", 8443).await.unwrap()).await;
    assert_eq!(
        parse_request(&proxy.await.unwrap()),
        ("2001:db8::1".to_owned(), 8443)
    );
}

/// Where the proxy is asked to connect for `host`, or why the network refused.
async fn proxied_target(
    network_onion: bool,
    learned: &[Option<&OnionServices>],
    host: &str,
) -> Result<String, String> {
    let (url, proxy) = answering([5, 0], vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let network = Network::new(Environment::Production, Some(&url), network_onion).unwrap();
    for services in learned {
        network.learn(*services);
    }
    match network.connect(host, 443).await {
        Ok(stream) => {
            ready(stream).await;
            let (target, port) = parse_request(&proxy.await.unwrap());
            assert_eq!(port, 443);
            Ok(target)
        }
        Err(error) => {
            proxy.abort();
            Err(error.to_string())
        }
    }
}

#[tokio::test]
async fn the_onion_address_replaces_only_its_environment_s_hosts() {
    let first = services("first");
    let second = services("second");
    let other = ["app.stogas.ai", "api-staging.stogas.ai", "example.com"];
    // Before verified evidence: evidence comes through the exit, and the API waits.
    for host in ["evidence.stogas.ai", "EVIDENCE2.stogas.ai"]
        .into_iter()
        .chain(other)
    {
        assert_eq!(proxied_target(true, &[], host).await, Ok(host.to_owned()));
    }
    for host in ["api.stogas.ai", "API.Stogas.AI"] {
        let refusal = proxied_target(true, &[], host).await.unwrap_err();
        assert!(
            refusal.contains("before the evidence is verified"),
            "{refusal}"
        );
    }
    // Once evidence names it, every host of the environment goes to the onion address.
    for host in [
        "api.stogas.ai",
        "API.Stogas.AI",
        "evidence.stogas.ai",
        "evidence2.stogas.ai",
    ] {
        assert_eq!(
            proxied_target(true, &[Some(&first)], host).await,
            Ok("first.onion".to_owned())
        );
        // A newer revision moves every later connection to its address.
        assert_eq!(
            proxied_target(true, &[Some(&first), Some(&second)], host).await,
            Ok("second.onion".to_owned())
        );
    }
    for host in other {
        assert_eq!(
            proxied_target(true, &[Some(&first)], host).await,
            Ok(host.to_owned())
        );
    }
    // Evidence that names no address leaves the exit, as for a site without one.
    for host in ["evidence.stogas.ai", "api.stogas.ai"] {
        assert_eq!(
            proxied_target(true, &[Some(&first), None], host).await,
            Ok(host.to_owned())
        );
    }
    // Without onion, the proxy reaches the same hosts by name.
    assert_eq!(
        proxied_target(false, &[Some(&first)], "api.stogas.ai").await,
        Ok("api.stogas.ai".to_owned())
    );
}

#[tokio::test]
async fn proxy_refusals_explain_themselves() {
    for (code, reason) in [
        (1, "general failure"),
        (2, "not allowed by the proxy's rules"),
        (4, "host unreachable"),
        (5, "connection refused"),
        (0xF0, "the onion service is not published"),
        (0xF2, "the onion service's introduction failed"),
        (0xF6, "the onion address is invalid"),
        (0x42, "unknown error"),
    ] {
        let (url, _proxy) = answering([5, 0], vec![5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        let network = Network::new(Environment::Production, Some(&url), false).unwrap();
        let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(
            error.to_string(),
            format!("the proxy could not connect to api.stogas.ai: {reason}")
        );
    }
}

#[tokio::test]
async fn other_proxies_fail_clearly() {
    for (method, reply, message) in [
        // The proxy wants a username and password, or accepts none of the offered methods.
        (
            [5, 2],
            vec![],
            "the proxy requires authentication. Use socks5h://username:password@host:port",
        ),
        (
            [5, 0xFF],
            vec![],
            "the proxy requires authentication. Use socks5h://username:password@host:port",
        ),
        // An HTTP proxy answers in text.
        (*b"HT", vec![], "the server is not a SOCKS5 proxy"),
        ([5, 0], vec![4, 0, 0, 1], "the server is not a SOCKS5 proxy"),
        (
            [5, 0],
            vec![5, 0, 0, 9],
            "the proxy sent an unknown address type",
        ),
    ] {
        let (url, _proxy) = answering(method, reply).await;
        let network = Network::new(Environment::Production, Some(&url), false).unwrap();
        let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
        assert_eq!(error.to_string(), message);
    }
}

#[tokio::test]
async fn a_missing_proxy_names_its_address() {
    let (_closed, address) = closed_port();
    let network = Network::new(
        Environment::Production,
        Some(&format!("socks5h://{address}")),
        false,
    )
    .unwrap();
    let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with(&format!("could not reach the proxy at {address}: ")),
        "{error}"
    );
}

#[tokio::test]
async fn host_names_have_one_to_255_bytes() {
    // A longer or empty name fails before any connection to the proxy.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("socks5h://{}", listener.local_addr().unwrap());
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    for host in [String::new(), "a".repeat(256)] {
        let error = network.connect(&host, 443).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "a host name must have 1 to 255 bytes");
    }
    let accepted = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(accepted.is_err(), "the proxy saw no connection");
    let (url, proxy) = answering([5, 0], vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    let longest = format!("{}.test", "a".repeat(250));
    ready(network.connect(&longest, 443).await.unwrap()).await;
    assert_eq!(parse_request(&proxy.await.unwrap()).0, longest);
}

#[tokio::test(start_paused = true)]
async fn a_silent_proxy_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("socks5h://{}", listener.local_addr().unwrap());
    let _silent = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
        drop(socket);
    });
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    let started = tokio::time::Instant::now();
    let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        error.to_string(),
        "connecting to api.stogas.ai through the proxy timed out"
    );
    assert_eq!(started.elapsed(), PROXIED_CONNECT);
}

/// A SOCKS5 proxy for one connection that requires a login. It answers the login with `status`
/// and, when that accepts it, the request with success and then "ready". The task returns the
/// username and password that the client sent.
async fn requiring_login(status: u8) -> (SocketAddr, JoinHandle<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2], "the client offers only its login");
        socket.write_all(&[5, 2]).await.unwrap();
        assert_eq!(socket.read_u8().await.unwrap(), 1, "RFC 1929's version");
        let mut login = Vec::new();
        for _ in 0..2 {
            let mut part = vec![0; usize::from(socket.read_u8().await.unwrap())];
            socket.read_exact(&mut part).await.unwrap();
            login.push(String::from_utf8(part).unwrap());
        }
        socket.write_all(&[1, status]).await.unwrap();
        if status == 0 {
            let mut request = vec![0; 5];
            socket.read_exact(&mut request).await.unwrap();
            let mut rest = vec![0; usize::from(request[4]) + 2];
            socket.read_exact(&mut rest).await.unwrap();
            socket
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            socket.write_all(b"ready").await.unwrap();
            let _ = socket.read(&mut [0; 1]).await;
        }
        let password = login.pop().unwrap();
        (login.pop().unwrap(), password)
    });
    (address, task)
}

#[tokio::test]
async fn a_socks5_login_goes_to_the_proxy() {
    let (address, proxy) = requiring_login(0).await;
    let url = format!("socks5h://run-1:p%40ss@{address}");
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    ready(network.connect("api.stogas.ai", 443).await.unwrap()).await;
    assert_eq!(
        proxy.await.unwrap(),
        ("run-1".to_owned(), "p@ss".to_owned())
    );
    let (address, proxy) = requiring_login(1).await;
    let url = format!("socks5h://run-1:wrong@{address}");
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        error.to_string(),
        "the proxy rejected the username or password"
    );
    proxy.await.unwrap();
}

#[tokio::test]
async fn a_proxy_without_logins_refuses_one() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("socks5h://run-1:secret@{}", listener.local_addr().unwrap());
    let _proxy = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        socket.write_all(&[5, 0xFF]).await.unwrap();
        let _ = socket.read(&mut [0; 1]).await;
    });
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "the proxy does not support authentication with a username and \
                                   password"
    );
}

/// An HTTP proxy for one connection. It answers the CONNECT request with `response`, then sends
/// "ready" when `opens` says the response opened a tunnel. The task returns the request head.
async fn http_answering(response: &'static [u8], opens: bool) -> (String, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        socket.write_all(response).await.unwrap();
        if opens {
            socket.write_all(b"ready").await.unwrap();
        }
        let _ = socket.read(&mut [0; 1]).await;
        String::from_utf8(head).unwrap()
    });
    (url, task)
}

#[tokio::test]
async fn an_http_proxy_tunnels_to_the_host_by_name() {
    let (url, proxy) = http_answering(
        b"HTTP/1.1 200 Connection established\r\nVia: 1.1 proxy\r\n\r\n",
        true,
    )
    .await;
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    let stream = network.connect("api.stogas.ai", 443).await.unwrap();
    assert!(stream.nodelay().unwrap());
    // The tunnel starts right after the response head.
    ready(stream).await;
    assert_eq!(
        proxy.await.unwrap(),
        "CONNECT api.stogas.ai:443 HTTP/1.1\r\nHost: api.stogas.ai:443\r\n\r\n"
    );
    // A login goes in Proxy-Authorization, and an IPv6 literal in brackets.
    let (url, proxy) = http_answering(b"HTTP/1.0 200 OK\r\n\r\n", true).await;
    let url = url.replacen("http://", "http://me:p%40ss@", 1);
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    ready(network.connect("[2001:db8::1]", 8443).await.unwrap()).await;
    assert_eq!(
        proxy.await.unwrap(),
        format!(
            "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\
             Proxy-Authorization: Basic {}\r\n\r\n",
            BASE64.encode("me:p@ss")
        )
    );
}

#[tokio::test]
async fn http_proxy_refusals_explain_themselves() {
    const LOGIN: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                           Proxy-Authenticate: Basic realm=\"corp\"\r\n\r\n";
    for (response, login, kind, message) in [
        (
            LOGIN,
            false,
            io::ErrorKind::PermissionDenied,
            "the proxy requires authentication. Use http://username:password@host:port",
        ),
        (
            LOGIN,
            true,
            io::ErrorKind::PermissionDenied,
            "the proxy rejected the username or password",
        ),
        (
            &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..],
            false,
            io::ErrorKind::ConnectionRefused,
            "the proxy could not connect to api.stogas.ai: HTTP 403 Forbidden",
        ),
        // Tor's SOCKS port answers an HTTP request so.
        (
            &b"HTTP/1.0 501 Tor is not an HTTP Proxy\r\nContent-Type: text/html\r\n\r\n"[..],
            false,
            io::ErrorKind::ConnectionRefused,
            "the proxy could not connect to api.stogas.ai: HTTP 501 Not Implemented",
        ),
        (
            &b"\x05\xff\r\n\r\n"[..],
            false,
            io::ErrorKind::InvalidData,
            "the server is not an HTTP proxy",
        ),
        (
            &b"HTTP/1.1 2000 OK\r\n\r\n"[..],
            false,
            io::ErrorKind::InvalidData,
            "the server is not an HTTP proxy",
        ),
    ] {
        let (url, _proxy) = http_answering(response, false).await;
        let url = if login {
            url.replacen("http://", "http://me:secret@", 1)
        } else {
            url
        };
        let network = Network::new(Environment::Production, Some(&url), false).unwrap();
        let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
        assert_eq!((error.kind(), error.to_string().as_str()), (kind, message));
    }
}

#[tokio::test]
async fn an_endless_http_response_head_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let _proxy = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        let _ = socket.write_all(&vec![b'a'; MAX_PROXY_RESPONSE + 1]).await;
        let _ = socket.read(&mut [0; 1]).await;
    });
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    let error = network.connect("api.stogas.ai", 443).await.unwrap_err();
    assert_eq!(error.to_string(), "the proxy's response is too long");
}

#[tokio::test]
async fn an_http_proxy_never_sees_a_host_that_could_end_its_request_line() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let network = Network::new(Environment::Production, Some(&url), false).unwrap();
    for host in [
        "api.stogas.ai\r\nX-Injected: 1",
        "api stogas",
        "api.stogas.ai/v1",
        "",
    ] {
        let error = network.connect(host, 443).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{host:?}");
    }
    let accepted = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(accepted.is_err(), "the proxy saw no connection");
}

#[test]
fn no_proxy_names_hosts_and_their_subdomains() {
    let bypass = bypass_list(
        " localhost, .Example.COM ,*.stogas.ai, api.test:443, evidence.test., [::1], , 10.0.0.0/8",
    );
    assert_eq!(
        bypass,
        [
            "localhost",
            "example.com",
            "stogas.ai",
            "api.test",
            "evidence.test",
            "[::1]",
            "10.0.0.0/8"
        ]
    );
    for (host, expected) in [
        ("localhost", true),
        ("LOCALHOST.", true),
        ("example.com", true),
        ("www.example.com", true),
        ("notexample.com", false),
        ("stogas.ai", true),
        ("api.stogas.ai", true),
        ("stogas.ai.example", false),
        ("api.test", true),
        ("v1.api.test", true),
        ("test", false),
        ("evidence.test", true),
    ] {
        assert_eq!(bypassed(&bypass, host), expected, "{host}");
    }
    assert!(bypassed(&bypass_list("*"), "any.example"));
    assert!(!bypassed(&bypass_list(""), "localhost"));
    assert!(!bypassed(&bypass_list(" , ,"), "localhost"));
}

#[tokio::test]
async fn bypassed_hosts_connect_directly_but_onion_hosts_never_do() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (url, proxy) = answering([5, 0], vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let network = Network::bypassing(
        Environment::Production,
        Some(&url),
        false,
        "127.0.0.1, localhost",
    )
    .unwrap();
    assert_eq!(
        format!("{network:?}"),
        format!(
            "Network::Proxy {{ proxy: {url}, onion: None, bypass: [\"127.0.0.1\", \"localhost\"] }}"
        )
    );
    let stream = network.connect("127.0.0.1", address.port()).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), address);
    assert!(stream.nodelay().unwrap());
    // Other hosts take the proxy.
    ready(network.connect("api.stogas.ai", 443).await.unwrap()).await;
    assert_eq!(
        parse_request(&proxy.await.unwrap()),
        ("api.stogas.ai".to_owned(), 443)
    );
    // Only the proxy reaches the onion address, so a host that goes there ignores the list.
    let (url, proxy) = answering([5, 0], vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let network = Network::bypassing(Environment::Production, Some(&url), true, "*").unwrap();
    network.learn(Some(&services("first")));
    ready(network.connect("api.stogas.ai", 443).await.unwrap()).await;
    assert_eq!(parse_request(&proxy.await.unwrap()).0, "first.onion");
    let stream = network.connect("127.0.0.1", address.port()).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), address);
}
