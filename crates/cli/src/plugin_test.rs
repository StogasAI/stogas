//! `stogas policy test-plugins`: what a policy sends outside the gateway, tried by a verified
//! gateway before a request needs it. Each export destination of the policy, saved or not, gets a
//! test record, and each screening service is asked about a test request, as the gateway sends and
//! asks for a request. A receiver's URL, headers, signing secret and answer then show whether they
//! work. The dashboard signs a grant that lets the gateway run the test for the organization.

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

// The seconds that a destination has to take a test record, and a service by default to answer.
const EXPORT_SECONDS: u64 = 10;
const SCREENING_SECONDS: u64 = 5;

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

/// A plugin that sends to addresses that a policy chooses.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Plugin {
    Export,
    Screening,
}

impl Plugin {
    const fn name(self) -> &'static str {
        match self {
            Self::Export => "export",
            Self::Screening => "screening",
        }
    }

    /// Its settings in the policy, or in the rule that lists them.
    fn settings<'a>(self, policy: &'a Value, rule: Option<&str>) -> &'a Value {
        let section = rule.map_or(policy, |rule| &policy["rules"][rule]);
        &section["plugins"][self.name()]
    }
}

#[derive(Deserialize)]
struct Tested {
    results: Vec<Receiver>,
    untested: Vec<Untested>,
}

/// What a destination or a service did with the test.
#[derive(Deserialize)]
struct Receiver {
    plugin: Plugin,
    #[serde(default)]
    rule: Option<String>,
    index: usize,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    error: Option<String>,
    /// What a screening service decided. An answer that decides nothing has none.
    #[serde(default)]
    allowed: Option<bool>,
}

#[derive(Deserialize)]
struct Untested {
    plugin: Plugin,
    #[serde(default)]
    rule: Option<String>,
}

impl Receiver {
    /// Its settings, as the policy lists them.
    fn settings<'a>(&self, policy: &'a Value) -> &'a Value {
        let list = match self.plugin {
            Plugin::Export => "destinations",
            Plugin::Screening => "services",
        };
        &self.plugin.settings(policy, self.rule.as_deref())[list][self.index]
    }

    /// The receiver as its author reads it: its URL without the parts that often hold a
    /// credential, which are the user name, password, query and fragment, after the rule that
    /// lists it. A URL that the policy does not hold in plain text is its place in the list,
    /// counted from one.
    fn place(&self, policy: &Value) -> String {
        let url = self.settings(policy)["url"]
            .as_str()
            .and_then(|text| url::Url::parse(text).ok())
            .map(|mut url| {
                // Neither fails for an http or https URL, the only kinds that a receiver takes.
                let _ = url.set_username("");
                let _ = url.set_password(None);
                url.set_query(None);
                url.set_fragment(None);
                printable(url.as_str())
            });
        let receiver = url.unwrap_or_else(|| {
            let kind = match self.plugin {
                Plugin::Export => "Destination",
                Plugin::Screening => "Service",
            };
            format!("{kind} {}", self.index + 1)
        });
        match &self.rule {
            Some(rule) => format!("Rule \"{}\", {receiver}", printable(rule)),
            None => receiver,
        }
    }

    /// The seconds that it had to answer.
    fn seconds(&self, policy: &Value) -> u64 {
        match self.plugin {
            Plugin::Export => EXPORT_SECONDS,
            Plugin::Screening => self.settings(policy)["timeoutSeconds"]
                .as_u64()
                .unwrap_or(SCREENING_SECONDS),
        }
    }

    /// What it did, and whether it works: a destination takes the test record, and a service says
    /// yes or no to the test request.
    fn outcome(&self, policy: &Value) -> (String, bool) {
        if let Some(status) = self.status {
            return match (self.allowed, self.plugin, status) {
                (Some(true), ..) => (format!("allowed the test request ({status})"), true),
                (Some(false), ..) => (format!("refused the test request ({status})"), true),
                (None, _, 300..=399) => (
                    format!("redirected ({status}); use the URL that it redirects to"),
                    false,
                ),
                (None, Plugin::Screening, _) => (
                    format!("answered {status} without allowing or refusing the test request"),
                    false,
                ),
                (None, Plugin::Export, 200..=299) => (format!("accepted ({status})"), true),
                (None, Plugin::Export, _) => (format!("refused ({status})"), false),
            };
        }
        let failure = match self.error.as_deref() {
            Some("dns") => "host not found".into(),
            Some("address") => "host address is not public".into(),
            Some("tls") => "TLS handshake failed".into(),
            Some("timeout") => match self.seconds(policy) {
                1 => "no answer within 1 second".into(),
                seconds => format!("no answer within {seconds} seconds"),
            },
            Some("credentials") => "AWS refused the role".into(),
            _ => "connection failed".into(),
        };
        (failure, false)
    }
}

/// Tests each export destination and each screening service of a policy whose encrypted values are
/// open or still sealed, and prints what each did. Settings that stay sealed are reported as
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
    let mut lines = Vec::new();
    let mut failed = 0;
    for receiver in &tested.results {
        let (text, works) = receiver.outcome(policy);
        failed += usize::from(!works);
        lines.push(format!("{}: {text}", receiver.place(policy)));
    }
    for section in &tested.untested {
        failed += 1;
        let plugin = section.plugin.name();
        let place = section.rule.as_deref().map_or_else(
            || format!("The policy's {plugin}"),
            |rule| format!("Rule \"{}\", {plugin}", printable(rule)),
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
            "{failed} of {} destinations, services or encrypted settings did not pass",
            tested.results.len() + tested.untested.len()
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
    async fn names_each_receiver_and_fails_unless_every_one_works() {
        let policy = json!({ "plugins": {
            "export": { "destinations": [{ "url": "https://a.example/" }] },
            "screening": { "services": [
                { "url": "https://yes.example/check?token=t" },
                { "url": "https://no.example/" }
            ] }
        } });
        // A service that refuses the test request answers as it should, so the test passes.
        let working = gateway(
            StatusCode::OK,
            json!({ "results": [
                { "plugin": "export", "index": 0, "status": 204 },
                { "plugin": "screening", "index": 0, "status": 200, "allowed": true },
                { "plugin": "screening", "index": 1, "status": 403, "allowed": false }
            ], "untested": [] }),
        );
        let lines = test(&Api, &working, ORGANIZATION, &policy).await.unwrap();
        assert_eq!(
            lines,
            [
                "https://a.example/: accepted (204)",
                "https://yes.example/check: allowed the test request (200)",
                "https://no.example/: refused the test request (403)",
            ]
        );
        assert_eq!(
            *working.sent.lock().unwrap(),
            [(
                "stogas_plugin_test_v1.grant".to_owned(),
                json!({ "policy": policy })
            )]
        );

        let mixed = gateway(
            StatusCode::OK,
            json!({ "results": [
                { "plugin": "export", "index": 0, "status": 200 },
                { "plugin": "export", "rule": "eu\u{1b}", "index": 1, "status": 401 },
                { "plugin": "export", "rule": "eu", "index": 2, "status": 308 },
                { "plugin": "screening", "index": 1, "error": "tls" },
                { "plugin": "screening", "index": 0, "status": 200 }
            ], "untested": [
                { "plugin": "screening", "rule": "private" },
                { "plugin": "export" }
            ] }),
        );
        let error = test(&Api, &mixed, ORGANIZATION, &policy).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "6 of 7 destinations, services or encrypted settings did not pass"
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

    #[test]
    fn says_what_each_failure_needs() {
        let policy = json!({ "plugins": { "screening": { "services": [
            { "url": "https://a.example/" },
            { "url": "https://b.example/", "timeoutSeconds": 1 },
            { "url": "https://c.example/", "timeoutSeconds": 30 }
        ] } } });
        let receiver = |plugin, index, status, error: Option<&str>, allowed| Receiver {
            plugin,
            rule: None,
            index,
            status,
            error: error.map(str::to_owned),
            allowed,
        };
        let export =
            |status, error| receiver(Plugin::Export, 0, status, error, None).outcome(&policy);
        assert_eq!(export(Some(200), None), ("accepted (200)".into(), true));
        assert_eq!(export(Some(401), None), ("refused (401)".into(), false));
        assert_eq!(
            export(Some(301), None),
            (
                "redirected (301); use the URL that it redirects to".into(),
                false
            )
        );
        assert_eq!(export(None, Some("dns")).0, "host not found");
        assert_eq!(
            export(None, Some("address")).0,
            "host address is not public"
        );
        assert_eq!(export(None, Some("connection")).0, "connection failed");
        assert_eq!(export(None, Some("credentials")).0, "AWS refused the role");
        assert_eq!(
            export(None, Some("timeout")),
            ("no answer within 10 seconds".into(), false)
        );
        // A class that a later gateway adds still reads as a failure.
        assert_eq!(
            export(None, Some("new")),
            ("connection failed".into(), false)
        );

        let screening = |index, status, error, allowed| {
            receiver(Plugin::Screening, index, status, error, allowed).outcome(&policy)
        };
        assert_eq!(
            screening(0, Some(200), None, Some(true)),
            ("allowed the test request (200)".into(), true)
        );
        assert_eq!(
            screening(0, Some(403), None, Some(false)),
            ("refused the test request (403)".into(), true)
        );
        for status in [200, 401, 500] {
            assert_eq!(
                screening(0, Some(status), None, None),
                (
                    format!("answered {status} without allowing or refusing the test request"),
                    false
                )
            );
        }
        assert_eq!(
            screening(0, Some(307), None, None).0,
            "redirected (307); use the URL that it redirects to"
        );
        for (index, seconds) in [(0, "5 seconds"), (1, "1 second"), (2, "30 seconds")] {
            assert_eq!(
                screening(index, None, Some("timeout"), None).0,
                format!("no answer within {seconds}")
            );
        }
    }

    #[test]
    fn names_a_receiver_without_what_its_url_may_hide() {
        let policy = json!({
            "plugins": { "export": { "destinations": [
                { "url": "https://user:secret@logs.example.com/ingest?token=t#part" }
            ] } },
            "rules": { "eu": { "plugins": {
                "export": { "destinations": [
                    { "url": "https://eu.example.com/" },
                    { "url": { "encrypted": {} } }
                ] },
                "screening": { "services": [
                    { "url": "https://check.example.com/eu?key=k" },
                    { "url": { "encrypted": {} } }
                ] }
            } } }
        });
        let place = |plugin, rule: Option<&str>, index| {
            Receiver {
                plugin,
                rule: rule.map(str::to_owned),
                index,
                status: None,
                error: None,
                allowed: None,
            }
            .place(&policy)
        };
        assert_eq!(
            place(Plugin::Export, None, 0),
            "https://logs.example.com/ingest"
        );
        assert_eq!(
            place(Plugin::Export, Some("eu"), 0),
            "Rule \"eu\", https://eu.example.com/"
        );
        assert_eq!(
            place(Plugin::Export, Some("eu"), 1),
            "Rule \"eu\", Destination 2"
        );
        assert_eq!(
            place(Plugin::Screening, Some("eu"), 0),
            "Rule \"eu\", https://check.example.com/eu"
        );
        assert_eq!(
            place(Plugin::Screening, Some("eu"), 1),
            "Rule \"eu\", Service 2"
        );
        assert_eq!(
            place(Plugin::Export, Some("eu\u{1b}[31m"), 1),
            "Rule \"eu\u{fffd}[31m\", Destination 2"
        );
    }
}
