//! `stogas policy test-plugins`: what a policy sends outside the gateway, tried by a verified
//! gateway before a request needs it. Each export destination of the policy, saved or not, gets a
//! test record, and each screening service is asked about a test request, as the gateway sends and
//! asks for a request. A receiver's URL, headers, signing secret and answer then show whether they
//! work. The dashboard signs a grant that lets the gateway run the test for the organization, and
//! the CLI prints what the gateway says about each receiver as it says it.

use crate::credentials;
use crate::customer_encryption::{self, OrganizationKey};
use crate::dashboard::{Dashboard, gateway_refusal, printable};
use crate::policy_check::Verified;
use anyhow::{Context as _, Result, bail};
use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{future::Future, time::Duration};
use stogas::gateway_request::GatewayResponse;
use zeroize::Zeroizing;

pub const TEST_PATH: &str = "/v1/policies/test-plugins";
// Evidence, a new verified connection, and the 30 seconds that a screening service can have to
// answer. The gateway reaches all receivers at once.
const TEST_BUDGET: Duration = Duration::from_secs(60);

/// The dashboard's grant for a gateway to test plugins for the organization, and the labels that
/// the organization registers its keys under.
pub trait TestApi: Sync {
    fn grant(&self, organization: &str) -> impl Future<Output = Result<Zeroizing<String>>> + Send;
    /// Each registered key's label and identifier.
    fn labels(
        &self,
        organization: &str,
    ) -> impl Future<Output = Result<Vec<(String, String)>>> + Send;
}

/// The gateway that runs the test.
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
                &format!("/api/{organization}/policies/plugin-test-grant"),
                None,
            )
            .await?,
        );
        let grant: Grant =
            serde_json::from_slice(&body).context("the dashboard sent an unexpected response")?;
        Ok(Zeroizing::new(grant.grant))
    }

    async fn labels(&self, organization: &str) -> Result<Vec<(String, String)>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Key {
            label: String,
            key_id: String,
        }
        #[derive(Deserialize)]
        struct Keys {
            keys: Vec<Key>,
        }
        let keys: Keys = self
            .get(&format!("/api/{organization}/encryption-keys"))
            .await?;
        Ok(keys
            .keys
            .into_iter()
            .map(|key| (key.label, key.key_id))
            .collect())
    }
}

/// The keys that `stogas encryption-key` saved on this machine for the organization and that
/// encrypt the settings a test needs, found by the labels that the organization registers them
/// under. A system without a keychain has none.
pub async fn saved_keys(
    api: &impl TestApi,
    organization: &str,
    policy: &Value,
) -> Result<Vec<OrganizationKey>> {
    let needed = customer_encryption::tested_plugin_key_ids(policy);
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let mut keys = Vec::new();
    for (label, id) in api.labels(organization).await? {
        if !needed.contains(&id) {
            continue;
        }
        if let Some(Some(text)) = credentials::saved_key(organization, &label).await?
            && let Ok(key) = customer_encryption::parse_key(&text)
            && key.id == id
        {
            keys.push(key);
        }
    }
    Ok(keys)
}

impl TestGateway for Verified {
    async fn test(&self, grant: &str, body: Vec<u8>) -> Result<GatewayResponse> {
        self.0.post_json(TEST_PATH, grant, body, TEST_BUDGET).await
    }
}

#[derive(Deserialize)]
struct Tested {
    results: Vec<Line>,
    untested: Vec<Line>,
}

/// What the gateway says about a destination, a service, or a plugin that it could not test, in
/// the words that the CLI prints. A plugin that it could not test did not pass.
#[derive(Deserialize)]
struct Line {
    name: String,
    message: String,
    #[serde(default)]
    passed: bool,
}

/// Tests each export destination and each screening service of a policy whose encrypted values are
/// open or still sealed, and prints what the gateway says each did. Settings that stay sealed are
/// untested. It fails unless every destination took the record and every service answered yes or
/// no.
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
    if tested.results.is_empty() && tested.untested.is_empty() {
        bail!("the policy has no export destinations or screening services");
    }
    let all = tested.results.iter().chain(&tested.untested);
    let lines: Vec<String> = all
        .clone()
        .map(|line| format!("{}: {}", printable(&line.name), printable(&line.message)))
        .collect();
    for line in &lines {
        out!("{line}")?;
    }
    if !tested.untested.is_empty() {
        out!(
            "To test encrypted settings, save their key with `stogas encryption-key import`, or \
             pass it with --key-file."
        )?;
    }
    let failed = all.filter(|line| !line.passed).count();
    if failed > 0 {
        bail!(
            "{failed} of {} destinations, services or encrypted settings did not pass",
            lines.len()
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
            Ok(Zeroizing::new("stogas_plugin_test_v1.grant".into()))
        }

        async fn labels(&self, organization: &str) -> Result<Vec<(String, String)>> {
            assert_eq!(organization, "019a0000-0000-7000-8000-0000000000c1");
            Ok(Vec::new())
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
    async fn prints_what_the_gateway_says_and_fails_unless_every_receiver_passes() {
        let policy = json!({ "plugins": {
            "export": { "destinations": [{ "url": "https://a.example/" }] },
            "screening": { "services": [
                { "url": "https://yes.example/check?token=t" },
                { "url": "https://no.example/" }
            ] }
        } });
        let line = |name: &str, passed: bool, message: &str| json!({ "plugin": "export", "index": 0, "name": name, "passed": passed, "message": message });
        // A service that refuses the test request answers as it should, so the test passes. The
        // terminal gets no control character from the answer.
        let working = gateway(
            StatusCode::OK,
            json!({ "results": [
                line("Destination 1", true, "Accepted (204)"),
                line("Service 1", true, "Allowed the test request (200)"),
                line("Rule \"eu\u{1b}[31m\", service 1", true, "Refused the test request (403)")
            ], "untested": [] }),
        );
        let lines = test(&Api, &working, ORGANIZATION, &policy).await.unwrap();
        assert_eq!(
            lines,
            [
                "Destination 1: Accepted (204)",
                "Service 1: Allowed the test request (200)",
                "Rule \"eu\u{fffd}[31m\", service 1: Refused the test request (403)",
            ]
        );
        assert_eq!(
            *working.sent.lock().unwrap(),
            [(
                "stogas_plugin_test_v1.grant".to_owned(),
                json!({ "policy": policy })
            )]
        );

        // A plugin that the gateway could not test fails as a receiver that did not pass does.
        let mixed = gateway(
            StatusCode::OK,
            json!({ "results": [
                line("Destination 1", true, "Accepted (200)"),
                line("Rule \"eu\", destination 2", false, "Refused (401)")
            ], "untested": [{
                "plugin": "screening",
                "rule": "private",
                "name": "Rule \"private\", screening",
                "message": "Not tested, because the test has no key for its encrypted settings"
            }] }),
        );
        let error = test(&Api, &mixed, ORGANIZATION, &policy).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "2 of 3 destinations, services or encrypted settings did not pass"
        );

        let none = gateway(StatusCode::OK, json!({ "results": [], "untested": [] }));
        assert_eq!(
            test(&Api, &none, ORGANIZATION, &json!(null))
                .await
                .unwrap_err()
                .to_string(),
            "the policy has no export destinations or screening services"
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
}
