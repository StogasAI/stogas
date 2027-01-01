//! The dashboard API client used by the account commands.

use anyhow::{Context as _, Result, anyhow, bail};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use std::{fmt, time::Duration};
use stogas::{
    Environment,
    https::{self, HttpsClient},
    network::Network,
};
use url::Url;
use zeroize::Zeroizing;

pub const ORIGIN: &str = Environment::Production.app_origin();
/// The dashboard API version whose requests and responses the CLI reads and writes.
/// `stogas api -H "Stogas-Version: <version>"` replaces it.
pub const API_VERSION: &str = "2026-11-16";
/// Where a person learns to install a newer CLI, once the dashboard ends `API_VERSION`.
const INSTALL: &str = "https://stogas.ai/docs/cli#install";
// Far above any API request or response; the CLI holds a whole body in memory.
pub const MAX_BODY_BYTES: usize = 32 << 20;
const REQUEST_BUDGET: Duration = Duration::from_mins(1);

pub struct Dashboard {
    client: HttpsClient,
    origin: Url,
    token: Option<Zeroizing<String>>,
}

/// A dashboard response, whatever its status.
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Headers that only the CLI sets: the token, the JSON body's framing, the content codings that
/// it decodes and the connection's own.
const PROTECTED_HEADERS: [header::HeaderName; 11] = [
    header::AUTHORIZATION,
    header::ACCEPT_ENCODING,
    header::COOKIE,
    header::HOST,
    header::CONTENT_TYPE,
    header::CONTENT_LENGTH,
    header::TRANSFER_ENCODING,
    header::CONNECTION,
    header::UPGRADE,
    header::TE,
    header::PROXY_AUTHORIZATION,
];

/// A refused request, with the code and the request fields the API names.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: Option<String>,
    pub message: String,
    pub issues: Vec<Issue>,
}

#[derive(Debug, Deserialize)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&printable(&self.message))?;
        for issue in &self.issues {
            write!(
                formatter,
                "\n  {}: {}",
                printable(&issue.path),
                printable(&issue.message)
            )?;
        }
        if self.status == StatusCode::UNAUTHORIZED
            && matches!(
                self.code.as_deref(),
                Some("AUTH_REQUIRED" | "TOKEN_EXPIRED" | "TOKEN_EXPOSED" | "TOKEN_REPLACED")
            )
        {
            formatter.write_str("\nSign in again with `stogas login`, or set STOGAS_TOKEN.")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

impl Dashboard {
    /// The dashboard, which serves production accounts. With --onion it is the onion address
    /// that verified evidence names, so the access token and the account's data never cross a
    /// Tor exit. Evidence that names no address leaves the clearnet dashboard, through the exit.
    pub async fn open(token: Option<Zeroizing<String>>, network: &Network) -> Result<Self> {
        // A harness runs whole commands against its own dashboard.
        #[cfg(test)]
        if let Ok(origin) = std::env::var("STOGAS_CLI_TEST_ORIGIN") {
            return Self::new(&origin, token, network.clone());
        }
        let origin = stogas::app_origin(Environment::Production, network)
            .await
            .context("could not get the onion address from current evidence")?;
        Self::new(origin.as_str(), token, network.clone())
    }

    pub fn new(origin: &str, token: Option<Zeroizing<String>>, network: Network) -> Result<Self> {
        Ok(Self {
            client: HttpsClient::public(network)?,
            origin: Url::parse(origin)?,
            token,
        })
    }

    /// The same dashboard with another access token.
    pub fn with_token(&self, token: Zeroizing<String>) -> Self {
        Self {
            client: self.client.clone(),
            origin: self.origin.clone(),
            token: Some(token),
        }
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.json(Method::GET, path, None).await
    }

    pub async fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T> {
        self.json(Method::POST, path, Some(body)).await
    }

    pub async fn put<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T> {
        self.json(Method::PUT, path, Some(body)).await
    }

    pub async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.json(Method::DELETE, path, None).await
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        serde_json::from_slice(&self.send(method, path, body).await?)
            .context("the dashboard sent an unexpected response")
    }

    /// Sends `body` as JSON and returns the response body. A status outside 2xx becomes an
    /// [`ApiError`].
    pub async fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Vec<u8>> {
        let reply = self.exchange(method, path, HeaderMap::new(), body).await?;
        if reply.status.is_success() {
            return Ok(reply.body);
        }
        Err(api_error(reply.status, &reply.body).into())
    }

    /// Sends `body` as JSON with `extra` headers, which cannot replace the token, and returns the
    /// response whatever its status.
    pub async fn exchange(
        &self,
        method: Method,
        path: &str,
        extra: HeaderMap,
        body: Option<&Value>,
    ) -> Result<Reply> {
        let body = body
            .map(|body| anyhow::Ok(("application/json", serde_json::to_vec(body)?)))
            .transpose()?;
        self.request(method, path, extra, body).await
    }

    /// Posts `fields` as an HTML form, as OAuth's endpoints take them (RFC 6749), and returns the
    /// response whatever its status.
    pub async fn post_form(&self, path: &str, fields: &[(&str, &str)]) -> Result<Reply> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.request(
            Method::POST,
            path,
            HeaderMap::new(),
            Some(("application/x-www-form-urlencoded", body.into_bytes())),
        )
        .await
    }

    /// The dashboard's origin, which serves its pages too: the onion address when requests go
    /// there, so the links that a command prints open in Tor Browser.
    pub const fn origin(&self) -> &Url {
        &self.origin
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        extra: HeaderMap,
        body: Option<(&'static str, Vec<u8>)>,
    ) -> Result<Reply> {
        let url = self.url(path)?;
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        // The codings that `decoded` reads, which shrink a large export several times over.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip"),
        );
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static(concat!("stogas-cli/", env!("CARGO_PKG_VERSION"))),
        );
        headers.insert("stogas-version", HeaderValue::from_static(API_VERSION));
        let own_version = !extra.contains_key("stogas-version");
        for name in extra.keys() {
            if PROTECTED_HEADERS.contains(name) {
                usage!("the {name} header cannot be changed");
            }
            headers.remove(name);
        }
        for (name, value) in &extra {
            headers.append(name, value.clone());
        }
        if let Some(token) = &self.token {
            let mut value =
                HeaderValue::from_str(&Zeroizing::new(format!("Bearer {}", token.as_str())))
                    .context("the access token has characters that a header cannot carry")?;
            value.set_sensitive(true);
            headers.insert(header::AUTHORIZATION, value);
        }
        let body = match body {
            Some((content_type, body)) => {
                headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
                https::full(body)
            }
            None => https::empty(),
        };
        let exchange = async {
            let response = self
                .client
                .fetch(method, &url, headers, body)
                .await
                .context("could not reach the Stogas dashboard")?;
            let status = response.status();
            let headers = response.headers().clone();
            let body = response
                .decoded(MAX_BODY_BYTES)
                .await
                .map_err(|error| match error {
                    https::Error::TooLarge(_) => {
                        anyhow!("the dashboard's response exceeds {MAX_BODY_BYTES} bytes")
                    }
                    error => {
                        anyhow::Error::new(error).context("could not read the dashboard's response")
                    }
                })?;
            anyhow::Ok(Reply {
                status,
                headers,
                body,
            })
        };
        let reply = tokio::time::timeout(self.client.network().patient(REQUEST_BUDGET), exchange)
            .await
            .context("the Stogas dashboard did not answer in time")??;
        if own_version && let Some(notice) = version_notice(&reply)? {
            static SHOWN: std::sync::Once = std::sync::Once::new();
            SHOWN.call_once(|| eprintln!("{notice}"));
        }
        Ok(reply)
    }

    /// Only paths under `/api/` on the dashboard origin receive the token.
    fn url(&self, path: &str) -> Result<Url> {
        if !path.starts_with("/api/") {
            bail!("the path must start with /api/");
        }
        let url = self.origin.join(path)?;
        if url.origin() != self.origin.origin() || !url.path().starts_with("/api/") {
            bail!("the path must stay under /api/ on the dashboard");
        }
        Ok(url)
    }
}

/// What the dashboard says of the API version that this CLI sends. A version that it no longer
/// accepts fails with how to update, and a version with an end date, which the dashboard names in
/// `Sunset` (RFC 8594) at least 24 months ahead, gives a notice.
fn version_notice(reply: &Reply) -> Result<Option<String>> {
    if reply.status == StatusCode::BAD_REQUEST
        && api_error(reply.status, &reply.body).code.as_deref() == Some("INVALID_API_VERSION")
    {
        bail!("API version {API_VERSION} is deprecated. Update your CLI: {INSTALL}");
    }
    Ok(reply
        .headers
        .get("sunset")
        .and_then(|value| httpdate::parse_http_date(value.to_str().ok()?).ok())
        .and_then(day)
        .map(|end| {
            format!("API version {API_VERSION} deprecates on {end}. Update your CLI: {INSTALL}")
        }))
}

/// A time's day in UTC, such as December 1, 2028.
fn day(time: std::time::SystemTime) -> Option<String> {
    // The standard form of an HTTP date: Fri, 01 Dec 2028 00:00:00 GMT.
    let date = httpdate::fmt_http_date(time);
    let mut parts = date.split(' ').skip(1);
    let (day, month, year) = (parts.next()?, parts.next()?, parts.next()?);
    let month = match month {
        "Jan" => "January",
        "Feb" => "February",
        "Mar" => "March",
        "Apr" => "April",
        "May" => "May",
        "Jun" => "June",
        "Jul" => "July",
        "Aug" => "August",
        "Sep" => "September",
        "Oct" => "October",
        "Nov" => "November",
        "Dec" => "December",
        _ => return None,
    };
    Some(format!("{month} {}, {year}", day.trim_start_matches('0')))
}

pub fn api_error(status: StatusCode, body: &[u8]) -> ApiError {
    #[derive(Deserialize)]
    struct Body {
        message: String,
        code: Option<String>,
        #[serde(default)]
        issues: Vec<Issue>,
    }
    serde_json::from_slice::<Body>(body).map_or_else(
        |_| ApiError {
            status,
            code: None,
            message: format!("the dashboard answered {status}"),
            issues: Vec::new(),
        },
        |body| ApiError {
            status,
            code: body.code,
            message: body.message,
            issues: body.issues,
        },
    )
}

/// What a gateway's refusal says, as the terminal can show it: its error message, or its status
/// when the body holds none.
pub fn gateway_refusal(status: StatusCode, body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Refusal {
        error: Detail,
    }
    #[derive(Deserialize)]
    struct Detail {
        message: String,
    }
    serde_json::from_slice::<Refusal>(body).map_or_else(
        |_| format!("the gateway answered {status}"),
        |refusal| printable(&refusal.error.message),
    )
}

/// Server text with control characters replaced, so it cannot drive the terminal.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
        net::TcpListener,
    };

    /// What a dashboard was asked: each request's method and path, and its body, in which a form
    /// is an object of its fields.
    pub type Asked = Arc<Mutex<Vec<(String, Value)>>>;

    /// A dashboard that gives each answer in turn. None closes the connection without one, as a
    /// network that fails after the request arrived does.
    pub async fn answering(answers: Vec<Option<(u16, Value)>>) -> (Dashboard, Asked) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let asked = Asked::default();
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            for answer in answers {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let (mut request, mut header, mut length) = (String::new(), String::new(), 0);
                socket.read_line(&mut request).await.unwrap();
                while socket.read_line(&mut header).await.unwrap() > 2 {
                    if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:")
                    {
                        length = value.trim().parse().unwrap();
                    }
                    header.clear();
                }
                let mut body = vec![0; length];
                socket.read_exact(&mut body).await.unwrap();
                seen.lock().unwrap().push((
                    request.trim_end_matches(" HTTP/1.1\r\n").to_owned(),
                    read(&body),
                ));
                let Some((status, answer)) = answer else {
                    continue;
                };
                let answer = answer.to_string();
                let length = answer.len();
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n\
                             Content-Length: {length}\r\nConnection: close\r\n\r\n{answer}"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        let dashboard = Dashboard::new(&origin, None, Network::direct()).unwrap();
        (dashboard, asked)
    }

    fn read(body: &[u8]) -> Value {
        if body.is_empty() {
            return Value::Null;
        }
        serde_json::from_slice(body).unwrap_or_else(|_| {
            url::form_urlencoded::parse(body)
                .map(|(name, value)| (name.into_owned(), Value::from(value)))
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_the_token_only_to_api_paths_on_the_dashboard_origin() {
        let dashboard = Dashboard::new(ORIGIN, None, Network::direct()).unwrap();
        assert_eq!(
            dashboard.url("/api/account").unwrap().as_str(),
            "https://app.stogas.ai/api/account"
        );
        assert_eq!(
            dashboard
                .url("/api/0192f3a4-5b6c-7d8e-9f01-23456789abcd/funding/payments?limit=10")
                .unwrap()
                .query(),
            Some("limit=10")
        );
        for path in [
            "api/account",
            "/account",
            "//example.com/api/account",
            "https://example.com/api/account",
            "/api/../account",
            "/api/%2e%2e/account",
            "\\\\example.com/api/account",
        ] {
            assert!(dashboard.url(path).is_err(), "{path}");
        }
    }

    #[tokio::test]
    async fn keeps_the_headers_that_carry_the_token_and_the_body() {
        let dashboard = Dashboard::new(ORIGIN, None, Network::direct()).unwrap();
        for name in [
            header::AUTHORIZATION,
            header::COOKIE,
            header::HOST,
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
        ] {
            let mut extra = HeaderMap::new();
            extra.insert(name.clone(), HeaderValue::from_static("x"));
            // The check comes before any connection.
            let error = dashboard
                .exchange(Method::GET, "/api/account", extra, None)
                .await
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                format!("the {name} header cannot be changed")
            );
        }
    }

    /// The CLI cannot learn new behavior after it is installed, so it reads both ends of a
    /// version's life from the first release on.
    #[test]
    fn names_the_end_of_its_api_version_and_how_to_update() {
        let reply = |status: StatusCode, sunset: Option<&'static str>, body: &[u8]| Reply {
            status,
            headers: sunset
                .map(|value| {
                    HeaderMap::from_iter([(
                        header::HeaderName::from_static("sunset"),
                        HeaderValue::from_static(value),
                    )])
                })
                .unwrap_or_default(),
            body: body.to_vec(),
        };
        assert!(
            version_notice(&reply(StatusCode::OK, None, b"{}"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            version_notice(&reply(
                StatusCode::OK,
                Some("Fri, 01 Dec 2028 00:00:00 GMT"),
                b"{}"
            ))
            .unwrap()
            .unwrap(),
            format!(
                "API version {API_VERSION} deprecates on December 1, 2028. Update your CLI: https://stogas.ai/docs/cli#install"
            )
        );
        // A value that is no date names nothing, so no server text reaches the terminal.
        assert!(
            version_notice(&reply(StatusCode::OK, Some("soon"), b"{}"))
                .unwrap()
                .is_none()
        );
        let retired = version_notice(&reply(
            StatusCode::BAD_REQUEST,
            None,
            br#"{"message":"Set the Stogas-Version header to 2028-12-01.","code":"INVALID_API_VERSION"}"#,
        ))
        .unwrap_err();
        assert_eq!(
            retired.to_string(),
            format!(
                "API version {API_VERSION} is deprecated. Update your CLI: https://stogas.ai/docs/cli#install"
            )
        );
        // Another refusal stays the caller's to read.
        assert!(
            version_notice(&reply(
                StatusCode::BAD_REQUEST,
                None,
                br#"{"message":"Invalid request body","code":"INVALID_REQUEST"}"#
            ))
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn reads_the_api_error_shape_and_keeps_server_text_inert() {
        let error = api_error(
            StatusCode::BAD_REQUEST,
            br#"{"message":"Invalid request body","code":"INVALID_REQUEST","issues":[{"path":"desiredCreditUsd","message":"Required\u001b[2J"}]}"#,
        );
        assert_eq!(error.code.as_deref(), Some("INVALID_REQUEST"));
        assert_eq!(
            error.to_string(),
            "Invalid request body\n  desiredCreditUsd: Required\u{fffd}[2J"
        );
        let unexpected = api_error(StatusCode::BAD_GATEWAY, b"<html>");
        assert_eq!(unexpected.message, "the dashboard answered 502 Bad Gateway");
        let expired = api_error(
            StatusCode::UNAUTHORIZED,
            br#"{"message":"The access token expired.","code":"TOKEN_EXPIRED"}"#,
        );
        assert!(expired.to_string().ends_with("or set STOGAS_TOKEN."));
    }
}
