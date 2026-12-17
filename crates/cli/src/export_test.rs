//! `stogas policy test-export`: a test record sent to each export destination of a policy, saved
//! or not, by a verified gateway, as the gateway sends a request's record. A destination's URL,
//! headers, signing secret and format then show whether they work before a request needs them.
//! The dashboard signs a grant that lets the gateway send the test for the organization.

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

pub const TEST_PATH: &str = "/v1/policies/test-export";
// Evidence, a new verified connection, and the 10 seconds that each receiver has to answer.
const TEST_BUDGET: Duration = Duration::from_secs(30);

/// The dashboard's grant for a gateway to send test records for the organization, and the labels
/// that the organization registers its keys under.
pub trait TestApi: Sync {
    fn grant(&self, organization: &str) -> impl Future<Output = Result<Zeroizing<String>>> + Send;
    /// Each registered key's label and identifier.
    fn labels(
        &self,
        organization: &str,
    ) -> impl Future<Output = Result<Vec<(String, String)>>> + Send;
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
/// encrypt the policy's export settings, found by the labels that the organization registers them
/// under. A system without a keychain has none.
pub async fn saved_keys(
    api: &impl TestApi,
    organization: &str,
    policy: &Value,
) -> Result<Vec<OrganizationKey>> {
    let needed = customer_encryption::export_key_ids(policy);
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

/// A destination as its author reads it: its URL without the parts that often hold a credential,
/// which are the user name, password, query and fragment, after the rule that lists it. A URL that
/// the policy does not hold in plain text is its place in the list, counted from one.
fn place(policy: &Value, rule: Option<&str>, index: usize) -> String {
    let plugin = rule.map_or_else(
        || &policy["plugins"]["export"],
        |rule| &policy["rules"][rule]["plugins"]["export"],
    );
    let url = plugin["destinations"][index]["url"]
        .as_str()
        .and_then(|text| url::Url::parse(text).ok())
        .map(|mut url| {
            // Neither fails for an http or https URL, the only kinds that a destination takes.
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            printable(url.as_str())
        });
    let destination = url.unwrap_or_else(|| format!("Destination {}", index + 1));
    match rule {
        Some(rule) => format!("Rule \"{}\", {destination}", printable(rule)),
        None => destination,
    }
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
        (None, Some("credentials")) => ("AWS refused the role".into(), false),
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
            place(policy, destination.rule.as_deref(), destination.index)
        ));
    }
    for section in &tested.untested {
        failed += 1;
        let place = section.rule.as_deref().map_or_else(
            || "The policy's export".to_owned(),
            |rule| format!("Rule \"{}\"", printable(rule)),
        );
        lines.push(format!(
            "{place}: not tested, because the CLI has no key for it; save the key with `stogas \
             encryption-key import`, or pass it with --key-file"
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
    async fn names_each_destination_and_fails_unless_every_one_accepted() {
        let policy = json!({ "plugins": { "export": { "destinations": [{ "url": "https://a.example/" }] } } });
        let accepted = gateway(
            StatusCode::OK,
            json!({ "destinations": [{ "index": 0, "status": 204 }], "untested": [] }),
        );
        let lines = test(&Api, &accepted, ORGANIZATION, &policy).await.unwrap();
        assert_eq!(lines, ["https://a.example/: accepted (204)"]);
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
        assert_eq!(at(None, Some("credentials")).0, "AWS refused the role");
        // A class that a later gateway adds still reads as a failure.
        assert_eq!(at(None, Some("new")), ("connection failed".into(), false));
        // A URL leaves out the parts that often hold a credential.
        let policy = json!({
            "plugins": { "export": { "destinations": [
                { "url": "https://user:secret@logs.example.com/ingest?token=t#part" }
            ] } },
            "rules": { "eu": { "plugins": { "export": { "destinations": [
                { "url": "https://eu.example.com/" },
                { "url": { "encrypted": {} } }
            ] } } } }
        });
        assert_eq!(place(&policy, None, 0), "https://logs.example.com/ingest");
        assert_eq!(
            place(&policy, Some("eu"), 0),
            "Rule \"eu\", https://eu.example.com/"
        );
        assert_eq!(place(&policy, Some("eu"), 1), "Rule \"eu\", Destination 2");
        assert_eq!(
            place(&policy, Some("eu\u{1b}[31m"), 1),
            "Rule \"eu\u{fffd}[31m\", Destination 2"
        );
    }
}
