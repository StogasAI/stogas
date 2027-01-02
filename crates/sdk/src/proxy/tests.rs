use super::*;
use crate::SecurityMode;

fn config(browser: Option<&str>) -> ServeConfig {
    ServeConfig::new(&TransportOptions::default(), "127.0.0.1:1234", browser).unwrap()
}
fn request(config: &ServeConfig, path: &str) -> Request {
    Request::post(path)
        .header(header::HOST, &config.expected_host)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn applications_get_each_part_of_a_reply_at_once() {
    let mut listener = listen(([127, 0, 0, 1], 0).into()).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_application, (connection, _)) =
        tokio::join!(TcpStream::connect(address), listener.accept());
    assert!(connection.nodelay().unwrap());
}

/// A start needs the evidence alone. Meanwhile it opens the one connection that the first request
/// takes, and a gateway that never answers on it holds up neither the start nor the end.
#[cfg(feature = "staging")]
#[tokio::test]
async fn a_start_opens_the_first_connection_while_the_evidence_loads() {
    use crate::evidence_client::tests::serving;
    use futures_util::FutureExt as _;
    use tokio::{io::AsyncReadExt as _, time::timeout};

    let start = async |security, status| {
        let (origins, evidence) = serving(status).await;
        origins.answer_after(Duration::from_secs(1));
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let options = TransportOptions {
            environment: evidence.environment(),
            security,
            base_url: Some(format!("https://{}", gateway.local_addr().unwrap())),
            ..TransportOptions::default()
        };
        let config = ServeConfig::new(&options, "127.0.0.1:1234", None).unwrap();
        let started = Instant::now();
        let (state, mut connection) =
            tokio::join!(ProxyState::start(config, Arc::clone(&evidence)), async {
                let accepted = timeout(Duration::from_secs(10), gateway.accept()).await;
                assert!(evidence.current().unwrap().is_none());
                accepted.unwrap().unwrap().0
            });
        assert_eq!(state.is_ok(), status == StatusCode::OK);
        assert_eq!(evidence.current().unwrap().is_some(), state.is_ok());
        match state {
            Ok(state) => state.close(started + Duration::from_mins(1)).await,
            Err(error) => {
                let error = error.downcast::<evidence_client::Error>().unwrap();
                assert!(matches!(error, evidence_client::Error::Http(_)), "{error}");
            }
        }
        // Nothing of the client stays open, and it opened no other connection.
        let _ = connection.read_to_end(&mut Vec::new()).await;
        assert!(gateway.accept().now_or_never().is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
    };
    tokio::join!(
        start(SecurityMode::Tls, StatusCode::OK),
        start(SecurityMode::E2ee, StatusCode::OK),
        start(SecurityMode::Tls, StatusCode::SERVICE_UNAVAILABLE),
        start(SecurityMode::E2ee, StatusCode::SERVICE_UNAVAILABLE),
    );
}

#[test]
fn loopback_capability_host_origin_and_route_checks_run_before_any_network_io() {
    let config = config(Some("https://client.example"));
    let path = format!("/{}/v1/chat/completions", config.client_capability);
    let valid = request(&config, &path);
    assert!(
        matches!(route(&config, &valid).unwrap(), Route::Gateway(value) if value == "/v1/chat/completions")
    );
    for path in [
        "/v1/chat/completions".to_owned(),
        format!("/{}/v1/files", config.client_capability),
        format!("{path}?key=secret"),
        format!("/{}/v1/../chat/completions", config.client_capability),
    ] {
        let error = route(&config, &request(&config, &path)).unwrap_err();
        assert_eq!(error.submission, "not_sent");
    }
    for host in [None, Some("localhost:1234"), Some("attacker.example")] {
        let mut request = request(&config, &path);
        request.headers_mut().remove(header::HOST);
        if let Some(host) = host {
            request
                .headers_mut()
                .insert(header::HOST, HeaderValue::from_str(host).unwrap());
        }
        assert_eq!(route(&config, &request).unwrap_err().reason, "invalid_host");
    }
    let mut duplicate = request(&config, &path);
    duplicate
        .headers_mut()
        .append(header::HOST, HeaderValue::from_static("127.0.0.1:1234"));
    assert_eq!(
        route(&config, &duplicate).unwrap_err().reason,
        "invalid_host"
    );
    for origin in ["null", "https://evil.example", "http://client.example"] {
        let mut request = request(&config, &path);
        request
            .headers_mut()
            .insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
        assert_eq!(
            route(&config, &request).unwrap_err().reason,
            "invalid_origin"
        );
    }
    let mut browser = request(&config, &path);
    browser.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://client.example"),
    );
    assert!(matches!(
        route(&config, &browser).unwrap(),
        Route::Gateway(_)
    ));
    browser.headers_mut().append(
        header::ORIGIN,
        HeaderValue::from_static("https://client.example"),
    );
    assert_eq!(
        route(&config, &browser).unwrap_err().reason,
        "invalid_origin"
    );
    let refresh = request(&config, &config.refresh_path());
    assert!(matches!(route(&config, &refresh).unwrap(), Route::Refresh));
    let mut refresh = refresh;
    refresh.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://client.example"),
    );
    assert_eq!(
        route(&config, &refresh).unwrap_err().reason,
        "invalid_refresh"
    );
}

#[test]
fn only_pages_with_the_printed_url_and_any_configured_origin_can_read_responses() {
    // Without the option, any page with the printed URL can call the endpoint.
    let config = config(None);
    let path = format!("/{}/v1/responses", config.client_capability);
    assert!(matches!(
        route(&config, &request(&config, &path)).unwrap(),
        Route::Gateway(_)
    ));
    for origin in [
        HeaderValue::from_static("null"),
        HeaderValue::from_static("https://any.example"),
        HeaderValue::from_bytes(b"\xff").unwrap(),
    ] {
        let mut request = request(&config, &path);
        request.headers_mut().insert(header::ORIGIN, origin.clone());
        assert!(matches!(
            route(&config, &request).unwrap(),
            Route::Gateway(_)
        ));
        assert_eq!(browser_access(&config, &request).unwrap(), "*");
        // A page without the random part cannot read even the error.
        let mut guess = self::request(&config, "/v1/responses");
        guess.headers_mut().insert(header::ORIGIN, origin);
        assert_eq!(route(&config, &guess).unwrap_err().reason, "invalid_path");
        assert_eq!(browser_access(&config, &guess), None);
    }
    // The option narrows access to one origin.
    let config = self::config(Some("https://client.example"));
    let path = format!("/{}/v1/responses", config.client_capability);
    let mut browser = request(&config, &path);
    browser.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://client.example"),
    );
    assert_eq!(
        browser_access(&config, &browser).unwrap(),
        "https://client.example"
    );
    browser.headers_mut().append(
        header::ORIGIN,
        HeaderValue::from_static("https://client.example"),
    );
    assert_eq!(browser_access(&config, &browser), None);
    browser.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.example"),
    );
    assert_eq!(browser_access(&config, &browser), None);
}

#[test]
fn configuration_and_browser_preflight_cannot_expand_the_transport_scope() {
    for origin in [
        "http://public.example",
        "https://user:password@api.example",
        "https://api.example/v1",
        "https://api.example?x=y",
        "https://api.example#fragment",
    ] {
        let options = TransportOptions {
            base_url: Some(origin.into()),
            ..TransportOptions::default()
        };
        assert!(ServeConfig::new(&options, "127.0.0.1:1234", None).is_err());
    }
    assert!(ServeConfig::new(&TransportOptions::default(), "0.0.0.0:1234", None).is_err());
    assert!(ServeConfig::new(&TransportOptions::default(), "[::]:1234", None).is_err());
    assert!(ServeConfig::new(&TransportOptions::default(), "[::1]:1234", None).is_ok());
    for security in [SecurityMode::Tls, SecurityMode::E2ee] {
        let options = TransportOptions {
            security,
            ..TransportOptions::default()
        };
        assert_eq!(
            ServeConfig::new(&options, "127.0.0.1:1234", None)
                .unwrap()
                .upstream
                .as_str(),
            "https://api.stogas.ai/"
        );
    }
    let config = config(Some("https://client.example"));
    let mut preflight = request(
        &config,
        &format!("/{}/v1/responses", config.client_capability),
    );
    *preflight.method_mut() = Method::OPTIONS;
    preflight.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://client.example"),
    );
    preflight.headers_mut().insert(
        header::ACCESS_CONTROL_REQUEST_METHOD,
        HeaderValue::from_static("POST"),
    );
    preflight.headers_mut().insert(
        header::ACCESS_CONTROL_REQUEST_HEADERS,
        HeaderValue::from_static("authorization, stogas-metadata, content-type"),
    );
    assert!(matches!(
        route(&config, &preflight).unwrap(),
        Route::Preflight(Method::POST)
    ));
    let response = browser_preflight(&preflight, &Method::POST).unwrap();
    assert_eq!(response.status(), 204);
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
        "POST, OPTIONS"
    );
    preflight.headers_mut().insert(
        header::ACCESS_CONTROL_REQUEST_METHOD,
        HeaderValue::from_static("GET"),
    );
    assert!(browser_preflight(&preflight, &Method::POST).is_err());
    preflight.headers_mut().insert(
        header::ACCESS_CONTROL_REQUEST_METHOD,
        HeaderValue::from_static("POST"),
    );
    preflight.headers_mut().insert(
        header::ACCESS_CONTROL_REQUEST_HEADERS,
        HeaderValue::from_static("cookie"),
    );
    assert!(browser_preflight(&preflight, &Method::POST).is_err());
}

// The gateway ignores a catalog read's query and reads the `beta=true` of a Messages request as no
// query, so the proxy takes both, as Claude Code sends them, and refuses any other query.
#[test]
fn only_queries_that_the_gateway_ignores_pass() {
    let config = config(None);
    let at = |method: Method, path: &str| {
        let mut request = request(&config, &format!("/{}{path}", config.client_capability));
        *request.method_mut() = method;
        route(&config, &request)
    };
    assert!(
        matches!(at(Method::POST, "/v1/messages?beta=true").unwrap(), Route::Gateway(path) if path == "/v1/messages")
    );
    assert!(
        matches!(at(Method::GET, "/v1/models?limit=1000").unwrap(), Route::Gateway(path) if path == "/v1/models")
    );
    for path in [
        "/v1/messages?beta=false",
        "/v1/messages?beta=true&limit=1",
        "/v1/responses?beta=true",
    ] {
        assert_eq!(at(Method::POST, path).unwrap_err().reason, "invalid_path");
    }
    let refresh = request(&config, &format!("{}?beta=true", config.refresh_path()));
    assert_eq!(route(&config, &refresh).unwrap_err().reason, "invalid_path");
}

#[test]
fn reads_take_get_and_nothing_else_does() {
    let config = config(None);
    let at = |method: Method, path: &str| {
        let mut request = request(&config, &format!("/{}{path}", config.client_capability));
        *request.method_mut() = method;
        route(&config, &request)
    };
    let part = format!("/v1/catalog/parts/{}", "0a".repeat(64));
    for path in [
        "/v1/key/limits",
        "/v1/catalog",
        "/v1/models",
        "/v1/models/provider%3Aopenai%20gpt-5.5",
        part.as_str(),
    ] {
        assert!(matches!(at(Method::GET, path).unwrap(), Route::Gateway(value) if value == path));
        assert_eq!(
            at(Method::POST, path).unwrap_err().reason,
            "unsupported_method"
        );
    }
    assert_eq!(
        at(Method::GET, "/v1/responses").unwrap_err().reason,
        "unsupported_method"
    );
    for path in [
        "/v1/models/".to_owned(),
        "/v1/catalog/parts/".to_owned(),
        format!("/v1/catalog/parts/{}", "0A".repeat(64)),
        format!("/v1/catalog/parts/{}", "0a".repeat(32)),
        format!("/v1/catalog/parts/{}/x", "0a".repeat(63)),
        "/v1/catalog/other".to_owned(),
    ] {
        assert_eq!(
            at(Method::GET, &path).unwrap_err().reason,
            "unsupported_path"
        );
    }
    // A browser's preflight is answered for the method that the path takes.
    let mut preflight = request(&config, &format!("/{}/v1/models", config.client_capability));
    *preflight.method_mut() = Method::OPTIONS;
    preflight.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://client.example"),
    );
    preflight.headers_mut().insert(
        header::ACCESS_CONTROL_REQUEST_METHOD,
        HeaderValue::from_static("GET"),
    );
    assert!(matches!(
        route(&config, &preflight).unwrap(),
        Route::Preflight(Method::GET)
    ));
    assert_eq!(
        browser_preflight(&preflight, &Method::GET)
            .unwrap()
            .headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
        "GET, OPTIONS"
    );
    assert!(browser_preflight(&preflight, &Method::POST).is_err());
}

#[test]
fn typed_failures_keep_revocation_separate_from_delivery_and_execution_uncertainty() {
    let revoked = Failure::native(&native_http::Error::Evidence(
        crate::evidence_client::Error::Verification(stogas_core::evidence::Error::Revoked),
    ));
    assert_eq!(
        (revoked.reason, revoked.submission),
        ("revoked", "not_sent")
    );
    let stale = Failure::evidence(&crate::evidence_client::Error::Verification(
        stogas_core::evidence::Error::CollateralExpired,
    ));
    assert_eq!(stale.reason, "expired_collateral");
    let absent = Failure::evidence(&crate::evidence_client::Error::Http(
        StatusCode::SERVICE_UNAVAILABLE,
    ));
    assert_eq!(absent.reason, "evidence_unavailable");
    let setup = Failure::native(&native_http::Error::Pool(http2_pool::Error::Connect(
        Box::new(crate::native_tls::Error::Protocol),
    )));
    assert_eq!(
        (setup.reason, setup.submission),
        ("unsupported_profile", "not_sent")
    );
    let timeout = Failure::native(&native_http::Error::Pool(
        http2_pool::Error::ResponseDeadline,
    ));
    assert_eq!(timeout.submission, "execution_unknown");
    let response = Failure::encrypted(&encrypted_client::Error::Http(
        encrypted_http::Error::Response(StatusCode::PAYLOAD_TOO_LARGE),
    ));
    assert_eq!(response.submission, "execution_unknown");
    assert_eq!(
        response.message,
        "the response was not encrypted: HTTP 413 Payload Too Large. The request may have run"
    );
    let invalid = Failure::encrypted(&encrypted_client::Error::Http(
        encrypted_http::Error::Request,
    ));
    assert_eq!(
        (invalid.reason, invalid.submission),
        ("invalid_request", "not_sent")
    );
}

#[test]
fn a_transport_with_encryption_keys_adds_them_only_to_requests_that_send_none() {
    let options = TransportOptions {
        encryption_keys: [("providers", "key-one"), ("policies", "key-two")]
            .into_iter()
            .collect(),
        ..TransportOptions::default()
    };
    assert_eq!(
        format!("{:?}", options.encryption_keys),
        r#"{"policies", "providers"}"#
    );
    let keyed = ServeConfig::new(&options, "127.0.0.1:1234", None).unwrap();
    let member = keyed.encryption_keys.as_deref().unwrap();
    let keys = r#""encryption_keys":{"policies":"key-two","providers":"key-one"}"#;
    assert_eq!(member.as_str(), keys);
    for (sent, forwarded) in [
        // The rest of the body keeps its bytes, such as a number that a parser would round.
        (
            r#" {"model":"m","seed":12345678901234567890.5}"#.to_owned(),
            format!(r#" {{{keys},"model":"m","seed":12345678901234567890.5}}"#),
        ),
        ("{}".to_owned(), format!("{{{keys}}}")),
        // A request's own keys stand, and so does a body that is no JSON object.
        (
            r#"{"encryption_keys":{"providers":"mine"},"model":"m"}"#.to_owned(),
            String::new(),
        ),
        (r#"["model"]"#.to_owned(), String::new()),
        (r#"{"model":"#.to_owned(), String::new()),
    ] {
        let expected = if forwarded.is_empty() {
            sent.clone()
        } else {
            forwarded
        };
        assert_eq!(
            with_encryption_keys(&mut HeaderMap::new(), Bytes::from(sent), member),
            Bytes::from(expected)
        );
    }
    assert!(config(None).encryption_keys.is_none());
    let empty = TransportOptions {
        encryption_keys: std::iter::once(("providers", "")).collect(),
        ..TransportOptions::default()
    };
    assert!(empty.validate().is_err());
}

#[test]
fn a_compressed_body_gains_the_keys_and_goes_uncompressed() {
    use std::io::Write as _;
    let member = r#""encryption_keys":{"providers":"key"}"#;
    let sent = br#"{"model":"m","input":"hi"}"#;
    let keyed = format!(r#"{{{member},"model":"m","input":"hi"}}"#);
    let gzip = |part: &[u8]| {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(part).unwrap();
        encoder.finish().unwrap()
    };
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    zlib.write_all(sent).unwrap();
    let mut br = Vec::new();
    brotli::BrotliCompress(
        &mut &sent[..],
        &mut br,
        &brotli::enc::BrotliEncoderParams::default(),
    )
    .unwrap();
    // Two frames with a skippable frame between them, from the reference zstd encoder.
    let zstd = hex::decode(concat!(
        "28b52ffd200d6900007b226d6f64656c223a226d222c502a4d18030000006162",
        "6328b52ffd200d69000022696e707574223a226869227d"
    ))
    .unwrap();
    for (coding, body) in [
        ("gzip", [gzip(&sent[..13]), gzip(&sent[13..])].concat()),
        (" Deflate ", zlib.finish().unwrap()),
        ("br", br),
        ("zstd", zstd),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_str(coding).unwrap(),
        );
        let forwarded = with_encryption_keys(&mut headers, Bytes::from(body), member);
        assert_eq!(forwarded, Bytes::from(keyed.clone()), "{coding}");
        assert!(headers.get(header::CONTENT_ENCODING).is_none(), "{coding}");
    }
    // What the proxy cannot read, or need not change, goes as the client sent it.
    let own = gzip(br#"{"encryption_keys":{"providers":"mine"}}"#);
    for (codings, body) in [
        (&["gzip"][..], own),
        (&["gzip"], b"not gzip".to_vec()),
        (&["compress"], gzip(sent)),
        (&["gzip", "gzip"], gzip(sent)),
    ] {
        let mut headers = HeaderMap::new();
        for coding in codings {
            headers.append(header::CONTENT_ENCODING, HeaderValue::from_static(coding));
        }
        let forwarded = with_encryption_keys(&mut headers, Bytes::from(body.clone()), member);
        assert_eq!(forwarded, Bytes::from(body), "{codings:?}");
        assert_eq!(
            headers.get_all(header::CONTENT_ENCODING).iter().count(),
            codings.len()
        );
    }
    // A body that decodes past the gateway's limit goes compressed, for the gateway to refuse.
    let mut large = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    large.write_all(b"{\"input\":\"").unwrap();
    let zeros = vec![b'0'; 1 << 20];
    for _ in 0..=MAX_REQUEST_BYTES >> 20 {
        large.write_all(&zeros).unwrap();
    }
    large.write_all(b"\"}").unwrap();
    let bomb = large.finish().unwrap();
    assert!(decoded("gzip", &bomb).is_none());
}

#[test]
fn a_workload_s_access_token_replaces_the_api_key_that_the_client_sends() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer client"),
    );
    // Anthropic's SDKs send a key in x-api-key, and the gateway refuses two different keys.
    for name in ["api-key", "x-api-key", "x-goog-api-key"] {
        headers.insert(name, HeaderValue::from_static("client"));
    }
    assert!(set_credential(&mut headers, "renewed").is_ok());
    assert_eq!(headers.len(), 1);
    let sent: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
    assert_eq!(sent, ["Bearer renewed"]);
    assert!(sent[0].is_sensitive());
    // A token that no header can carry sends nothing, and the client learns why.
    let Err(failure) = set_credential(&mut headers, "line\nbreak") else {
        panic!("a token with a line break became a header");
    };
    assert_eq!(failure.status, StatusCode::BAD_GATEWAY);
    assert_eq!(failure.submission, "not_sent");
    assert_eq!(failure.reason, "credential");
}

#[tokio::test]
async fn a_request_whose_access_token_the_gateway_refuses_goes_once_more_with_a_new_one() {
    use crate::workload::tests::{Endpoint, granted};
    let endpoint = Endpoint::start().await;
    endpoint.answers(StatusCode::OK, granted("second", 3600));
    let (workload, _file) = endpoint.workload();
    let workload = Renewing::new(workload);
    let credentials = Mutex::new(Vec::new());
    let answers = Mutex::new(vec![401, 401, 200, 401]);
    let send = |request: Request<Bytes>| {
        let credential = request.headers()[header::AUTHORIZATION].to_str().unwrap();
        assert_eq!(request.body(), "{}");
        credentials.lock().unwrap().push(credential.to_owned());
        let status = answers.lock().unwrap().pop().unwrap();
        std::future::ready(Ok(Response::builder()
            .status(status)
            .body(Body::empty())
            .unwrap()))
    };
    let ask = async || {
        let request = Request::new(Bytes::from_static(b"{}"));
        send_as_workload(&workload, request, &send)
            .await
            .unwrap()
            .status()
    };
    workload.hold("first", Duration::from_mins(30));
    assert_eq!(ask().await, StatusCode::OK);
    assert_eq!(
        *credentials.lock().unwrap(),
        ["Bearer first", "Bearer second"]
    );
    // The gateway refuses the new token too, which no other one could change.
    assert_eq!(ask().await, StatusCode::UNAUTHORIZED);
    assert_eq!(credentials.lock().unwrap().split_off(2), ["Bearer second"]);
    // A second refusal of one request is its answer.
    workload.hold("third", Duration::from_mins(30));
    answers.lock().unwrap().push(401);
    assert_eq!(ask().await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        credentials.lock().unwrap().split_off(2),
        ["Bearer third", "Bearer second"]
    );
    assert_eq!(endpoint.count(), 2);
}

#[test]
fn a_proof_key_goes_only_with_inference_requests_that_send_none() {
    let key = ProofKey::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
    for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
        let mut headers = HeaderMap::new();
        add_proof_key(&mut headers, &key, path);
        let sent: Vec<_> = headers.get_all("stogas-proof-key").iter().collect();
        assert_eq!(sent, ["AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"]);
        assert!(sent[0].is_sensitive());
        // A client's own key stays.
        let mut own = HeaderMap::new();
        own.insert("stogas-proof-key", HeaderValue::from_static("mine"));
        add_proof_key(&mut own, &key, path);
        assert_eq!(
            own.get_all("stogas-proof-key").iter().collect::<Vec<_>>(),
            ["mine"]
        );
    }
    for path in ["/v1/policies/validate", "/v1/models", "/v1/catalog"] {
        let mut headers = HeaderMap::new();
        add_proof_key(&mut headers, &key, path);
        assert!(headers.is_empty(), "{path}");
    }
}

#[test]
fn policy_checks_take_the_transport_s_keys() {
    let config = config(None);
    for path in [
        "/v1/policies/validate",
        "/v1/policies/simulate",
        "/v1/key/options",
    ] {
        let request = request(&config, &format!("/{}{path}", config.client_capability));
        assert!(
            matches!(route(&config, &request).unwrap(), Route::Gateway(value) if value == path)
        );
    }
    // A routing simulation names keys by their labels and opens nothing, and the list of a key's
    // deployments takes an empty object.
    for (path, keyed) in [
        ("/v1/policies/validate", true),
        ("/v1/policies/simulate", false),
        ("/v1/key/options", false),
    ] {
        assert_eq!(opens_encrypted_parts(path), keyed, "{path}");
    }
}

/// A Stogas API key of the organization, in its format: the version, the key's ID, its
/// organization's, its owner's, a folder's, random bytes and a MAC that only Control can check.
fn api_key(organization: [u8; 16]) -> String {
    let mut body = vec![0, 0, 0, 1];
    body.extend([7; 16]);
    body.extend(organization);
    body.extend([8; 16]);
    body.extend([0; 16]);
    body.extend([9; 16 + 24]);
    format!("sk_stogas_v1_{}", URL_SAFE_NO_PAD.encode(body))
}

#[test]
fn saved_keys_go_by_the_organization_that_the_api_key_names() {
    let first = "01020304-0506-0708-090a-0b0c0d0e0f10";
    let key = api_key([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    for (name, value) in [
        ("authorization", format!("Bearer {key}")),
        ("authorization", format!("bearer  {key} ")),
        ("x-api-key", key.clone()),
        ("api-key", key.clone()),
        ("x-goog-api-key", key.clone()),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_str(&value).unwrap());
        assert_eq!(
            api_key_organization(&headers).as_deref(),
            Some(first),
            "{name}"
        );
    }
    // Anything else names no organization: another scheme, another credential, a key of another
    // version or length, or one without an organization.
    let mut other_version = URL_SAFE_NO_PAD
        .decode(key.strip_prefix("sk_stogas_v1_").unwrap())
        .unwrap();
    other_version[3] = 2;
    for (name, value) in [
        ("authorization", format!("Basic {key}")),
        ("authorization", key.clone()),
        (
            "authorization",
            "Bearer stogas_workload_v1.token".to_owned(),
        ),
        (
            "authorization",
            format!(
                "Bearer sk_stogas_v1_{}",
                URL_SAFE_NO_PAD.encode(other_version)
            ),
        ),
        ("authorization", format!("Bearer {}", &key[..key.len() - 4])),
        ("authorization", format!("Bearer {}", api_key([0; 16]))),
        ("cookie", key),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_str(&value).unwrap());
        assert_eq!(api_key_organization(&headers), None, "{name}: {value}");
    }
}

#[tokio::test]
async fn each_organization_s_requests_get_its_saved_keys_which_are_read_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let saved = SavedKeys::new(move |organization: String| {
        counted.fetch_add(1, Ordering::SeqCst);
        async move {
            match organization.as_str() {
                "01010101-0101-0101-0101-010101010101" => {
                    Ok(std::iter::once(("prod", "first")).collect())
                }
                "02020202-0202-0202-0202-020202020202" => {
                    Ok(std::iter::once(("prod", "second")).collect())
                }
                "03030303-0303-0303-0303-030303030303" => {
                    Ok(std::iter::once(("providers", "clash")).collect())
                }
                _ => Err(format!(
                    "no key is saved as prod for organization {organization}"
                )),
            }
        }
    });
    let options = TransportOptions {
        encryption_keys: std::iter::once(("providers", "file")).collect(),
        ..TransportOptions::default()
    };
    let config = ServeConfig::new(&options, "127.0.0.1:1234", None)
        .unwrap()
        .with_saved_keys(Some(saved.clone()))
        .unwrap();
    let send = |organization: Option<[u8; 16]>, body: &'static str| {
        let mut headers = HeaderMap::new();
        if let Some(organization) = organization {
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", api_key(organization))).unwrap(),
            );
        }
        let config = &config;
        async move { add_encryption_keys(config, &mut headers, Bytes::from(body)).await }
    };
    let keyed = |keys: &str| Bytes::from(format!(r#"{{"encryption_keys":{keys},"model":"m"}}"#));
    assert_eq!(
        send(Some([1; 16]), r#"{"model":"m"}"#).await.unwrap(),
        keyed(r#"{"prod":"first","providers":"file"}"#)
    );
    assert_eq!(
        send(Some([2; 16]), r#"{"model":"m"}"#).await.unwrap(),
        keyed(r#"{"prod":"second","providers":"file"}"#)
    );
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // An organization's keys are read once, and never for a request that sends its own keys.
    assert_eq!(
        send(Some([1; 16]), r#"{"model":"m"}"#).await.unwrap(),
        keyed(r#"{"prod":"first","providers":"file"}"#)
    );
    let own = r#"{"encryption_keys":{"prod":"mine"},"model":"m"}"#;
    assert_eq!(send(Some([4; 16]), own).await.unwrap(), Bytes::from(own));
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // A request without a Stogas API key gets the transport's keys alone.
    assert_eq!(
        send(None, r#"{"model":"m"}"#).await.unwrap(),
        keyed(r#"{"providers":"file"}"#)
    );
    // An organization without the keys stops the request with the reason, and the next request
    // reads them again, so that keys saved in the meantime count.
    for _ in 0..2 {
        let Err(failure) = send(Some([4; 16]), r#"{"model":"m"}"#).await else {
            panic!("a request went without the keys that it needs");
        };
        assert_eq!(failure.status, StatusCode::BAD_REQUEST);
        assert_eq!(failure.submission, "not_sent");
        assert_eq!(failure.reason, "encryption_key_required");
        assert_eq!(
            failure.message,
            "no key is saved as prod for organization 04040404-0404-0404-0404-040404040404"
        );
    }
    assert_eq!(reads.load(Ordering::SeqCst), 4);
    let Err(failure) = send(Some([3; 16]), r#"{"model":"m"}"#).await else {
        panic!("two keys went under one label");
    };
    assert!(
        failure
            .message
            .ends_with("the same label as a key of this transport: providers")
    );
    // A workload's access token replaces the client's API key, so the endpoint could not tell
    // the organization.
    let workload = TransportOptions {
        workload_identity: Some(crate::workload::WorkloadIdentity::new(
            "01900000-0000-7000-8000-000000000001",
        )),
        ..TransportOptions::default()
    };
    assert!(
        ServeConfig::new(&workload, "127.0.0.1:1234", None)
            .unwrap()
            .with_saved_keys(Some(saved))
            .is_err()
    );
}
