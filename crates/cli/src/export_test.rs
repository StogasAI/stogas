//! `stogas policy test-export`: a test record sent to each export destination of a policy, saved
//! or not, by a verified gateway, as the gateway sends a request's record. A destination's URL,
//! headers, signing secret and format then show whether they work before a request needs them.
//! The dashboard signs a grant that lets the gateway send the test for the organization.

use crate::dashboard::{Dashboard, gateway_refusal, printable};
use crate::policy_check::Verified;
use anyhow::{Context as _, Result, bail};
use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{future::Future, time::Duration};
use stogas::gateway_request::GatewayResponse;
use zeroize::Zeroizing;

pub const TEST_PATH: &str = "/v1/policies/test-export";
// Evidence, a new verified connection, and the 10 seconds that each receiver has to answer.
const TEST_BUDGET: Duration = Duration::from_secs(30);

/// The dashboard's grant for a gateway to send test records for the organization.
pub trait TestApi: Sync {
    fn grant(&self, organization: &str) -> impl Future<Output = Result<Zeroizing<String>>> + Send;
}

/// The gateway that sends the test records.
pub trait TestGateway: Sync {
    fn test(
        &self,
        grant: &str,
        body: Vec<u8>,
    ) -> impl Future<Output = Result<GatewayResponse>> + Send;
}

impl TestApi for Dashboard {
    async fn grant(&self, organization: &str) -> Result<Zeroizing<String>> {
        #[derive(Deserialize)]
        struct Grant {
            grant: String,
        }
        let body = Zeroizing::new(
            self.send(
                Method::POST,
                &format!("/api/{organization}/policies/export-test-grant"),
                None,
            )
            .await?,
        );
        let grant: Grant =
            serde_json::from_slice(&body).context("the dashboard sent an unexpected response")?;
        Ok(Zeroizing::new(grant.grant))
    }
}

impl TestGateway for Verified {
    async fn test(&self, grant: &str, body: Vec<u8>) -> Result<GatewayResponse> {
        self.0.post_json(TEST_PATH, grant, body, TEST_BUDGET).await
    }
}

#[derive(Deserialize)]
struct Tested {
    destinations: Vec<Destination>,
    untested: Vec<Untested>,
}

#[derive(Deserialize)]
struct Destination {
    #[serde(default)]
    rule: Option<String>,
    index: usize,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct Untested {
    #[serde(default)]
    rule: Option<String>,
}

/// Where the policy lists a destination, as its author reads it: counted from one, in the rule
/// that holds it or in the policy itself.
fn place(rule: Option<&str>, index: usize) -> String {
    rule.map_or_else(
        || format!("Destination {}", index + 1),
        |rule| format!("Rule \"{}\", destination {}", printable(rule), index + 1),
    )
}

/// What a destination did with the record, and whether it accepted it.
fn outcome(destination: &Destination) -> (String, bool) {
    match (destination.status, destination.error.as_deref()) {
        (Some(status @ 200..=299), _) => (format!("accepted ({status})"), true),
        (Some(status @ 300..=399), _) => (
            format!("redirected ({status}); use the URL that it redirects to"),
            false,
        ),
        (Some(status), _) => (format!("refused ({status})"), false),
        (None, Some("dns")) => ("host not found".into(), false),
        (None, Some("address")) => ("host address is not public".into(), false),
        (None, Some("tls")) => ("TLS handshake failed".into(), false),
        (None, Some("timeout")) => ("no answer within 10 seconds".into(), false),
        (None, _) => ("connection failed".into(), false),
    }
}

/// Sends a test record to each export destination of a policy whose encrypted values are open or
/// still sealed, and prints what each did. Settings that stay sealed are reported as untested. It
/// fails unless every destination accepted the record.
pub async fn test(
    api: &impl TestApi,
    gateway: &impl TestGateway,
    organization: &str,
    policy: &Value,
) -> Result<Vec<String>> {
    let grant = api.grant(organization).await?;
    let body = Zeroizing::new(serde_json::to_vec(&json!({ "policy": policy }))?);
    let response = gateway.test(&grant, body.to_vec()).await?;
    if response.status != StatusCode::OK {
        bail!("{}", gateway_refusal(response.status, &response.body));
    }
    let tested: Tested = serde_json::from_slice(&response.body)
        .context("the gateway sent an unexpected response")?;
    if tested.destinations.is_empty() && tested.untested.is_empty() {
        bail!("the policy has no export destinations");
    }
    let mut lines = Vec::new();
    let mut failed = 0;
    for destination in &tested.destinations {
        let (text, accepted) = outcome(destination);
        failed += usize::from(!accepted);
        lines.push(format!(
            "{}: {text}",
            place(destination.rule.as_deref(), destination.index)
        ));
    }
    for section in &tested.untested {
        failed += 1;
        let place = section.rule.as_deref().map_or_else(
            || "The policy's export".to_owned(),
            |rule| format!("Rule \"{}\"", printable(rule)),
        );
        lines.push(format!(
            "{place}: not tested, because it is encrypted; pass its key with --key or --key-file"
        ));
    }
    for line in &lines {
        out!("{line}")?;
    }
    if failed > 0 {
        bail!(
            "{failed} of {} destinations or encrypted settings did not pass",
            tested.destinations.len() + tested.untested.len()
        );
    }
    Ok(lines)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Mutex;

    pub struct Api;

    impl TestApi for Api {
        async fn grant(&self, organization: &str) -> Result<Zeroizing<String>> {
            assert_eq!(organization, "019a0000-0000-7000-8000-0000000000c1");
            Ok(Zeroizing::new("stogas_export_test_v1.grant".into()))
        }
    }

    pub struct Gateway {
        status: StatusCode,
        body: Value,
        pub sent: Mutex<Vec<(String, Value)>>,
    }

    impl TestGateway for Gateway {
        async fn test(&self, grant: &str, body: Vec<u8>) -> Result<GatewayResponse> {
            self.sent
                .lock()
                .unwrap()
                .push((grant.to_owned(), serde_json::from_slice(&body)?));
            Ok(GatewayResponse {
                status: self.status,
                body: serde_json::to_vec(&self.body)?.into(),
            })
        }
    }

    pub fn gateway(status: StatusCode, body: Value) -> Gateway {
        Gateway {
            status,
            body,
            sent: Mutex::new(Vec::new()),
        }
    }

    const ORGANIZATION: &str = "019a0000-0000-7000-8000-0000000000c1";

    #[tokio::test]
    async fn names_each_destination_and_fails_unless_every_one_accepted() {
        let policy = json!({ "plugins": { "export": { "destinations": [{ "url": "https://a.example/" }] } } });
        let accepted = gateway(
            StatusCode::OK,
            json!({ "destinations": [{ "index": 0, "status": 204 }], "untested": [] }),
        );
        let lines = test(&Api, &accepted, ORGANIZATION, &policy).await.unwrap();
        assert_eq!(lines, ["Destination 1: accepted (204)"]);
        assert_eq!(
            *accepted.sent.lock().unwrap(),
            [(
                "stogas_export_test_v1.grant".to_owned(),
                json!({ "policy": policy })
            )]
        );

        let mixed = gateway(
            StatusCode::OK,
            json!({ "destinations": [
                { "index": 0, "status": 200 },
                { "rule": "eu\u{1b}", "index": 1, "status": 401 },
                { "rule": "eu", "index": 2, "status": 308 },
                { "index": 1, "error": "tls" },
                { "index": 2, "error": "timeout" }
            ], "untested": [{ "rule": "private" }, {}] }),
        );
        let error = test(&Api, &mixed, ORGANIZATION, &policy).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "6 of 7 destinations or encrypted settings did not pass"
        );

        let none = gateway(
            StatusCode::OK,
            json!({ "destinations": [], "untested": [] }),
        );
        assert_eq!(
            test(&Api, &none, ORGANIZATION, &json!(null))
                .await
                .unwrap_err()
                .to_string(),
            "the policy has no export destinations"
        );
        let refused = gateway(
            StatusCode::BAD_REQUEST,
            json!({ "error": { "code": "invalid_policy", "message": "Policy configuration is invalid" } }),
        );
        assert_eq!(
            test(&Api, &refused, ORGANIZATION, &policy)
                .await
                .unwrap_err()
                .to_string(),
            "Policy configuration is invalid"
        );
    }

    #[test]
    fn says_what_each_failure_needs() {
        let at = |status: Option<u16>, error: Option<&str>| {
            outcome(&Destination {
                rule: None,
                index: 0,
                status,
                error: error.map(str::to_owned),
            })
        };
        assert_eq!(at(Some(200), None), ("accepted (200)".into(), true));
        assert_eq!(at(Some(401), None), ("refused (401)".into(), false));
        assert_eq!(
            at(Some(301), None).0,
            "redirected (301); use the URL that it redirects to"
        );
        assert_eq!(at(None, Some("dns")).0, "host not found");
        assert_eq!(at(None, Some("address")).0, "host address is not public");
        assert_eq!(at(None, Some("connection")).0, "connection failed");
        // A class that a later gateway adds still reads as a failure.
        assert_eq!(at(None, Some("new")), ("connection failed".into(), false));
        assert_eq!(
            place(Some("eu\u{1b}[31m"), 1),
            "Rule \"eu\u{fffd}[31m\", destination 2"
        );
    }
}
