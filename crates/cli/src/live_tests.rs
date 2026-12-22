//! The account, top-up and policy requests against a live dashboard, and whole commands in a
//! terminal. A harness that can reach a test dashboard sets `STOGAS_CLI_TEST_ORIGIN` and runs one of
//! these with `--ignored`. It answers the billing location questions on standard input and pays the
//! deposit address that `signs_up_tops_up_and_signs_out` prints, and types what the commands of
//! `runs_commands` ask for.

use crate::{
    Cli, account,
    dashboard::{ApiError, Dashboard},
    explain,
    organizations::{self, Access},
    policy::{self, Outcome, PolicyApi, SCHEMA, Saved, tests::run_edit},
    sign_in::{self, Machine, PasswordSignIn, Request},
    topup,
};
use clap::CommandFactory as _;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Mutex};
use stogas::network::Network;
use zeroize::Zeroizing;

/// Runs the commands in `STOGAS_CLI_TEST_COMMANDS`, a JSON array of the arguments of each, as a
/// person types them one after another. They share this process, whose keychain is in memory.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test dashboard and a terminal"]
async fn runs_commands() {
    let commands = std::env::var("STOGAS_CLI_TEST_COMMANDS").unwrap();
    for arguments in serde_json::from_str::<Vec<Vec<String>>>(&commands).unwrap() {
        eprintln!("$ stogas {}", arguments.join(" "));
        let arguments = std::iter::once("stogas".to_owned()).chain(arguments);
        let matches = Cli::command().get_matches_from(arguments);
        if let Err(error) = Box::pin(crate::run(&matches)).await {
            eprintln!("Error: {}", explain(&error));
        }
    }
}

#[tokio::test]
#[ignore = "needs a test dashboard and a payer"]
async fn signs_up_tops_up_and_signs_out() {
    let origin = std::env::var("STOGAS_CLI_TEST_ORIGIN").unwrap();
    let guest = Dashboard::new(&origin, None, Network::direct()).unwrap();
    let password = account::register(&guest).await.unwrap();
    assert_eq!(password.len(), 64);
    let token = signs_in(&guest, &password).await;
    let dashboard = Dashboard::new(&origin, Some(token.clone()), Network::direct()).unwrap();
    let organization = works_in_its_organization(&dashboard).await;
    let base = &format!("/api/{organization}/funding");

    // A new account has no billing location, so this asks for one first.
    topup::wallet(&dashboard, base, "BTC".into(), "5", false)
        .await
        .unwrap();
    // A card payment opens Stripe's page, which the CLI checks before it shows the link.
    topup::card(&dashboard, base, "5", false, false)
        .await
        .unwrap();

    let assets: Value = dashboard
        .get(&format!("{base}/ccpayment/assets"))
        .await
        .unwrap();
    assert_eq!(assets["testnet"], true);
    let asset = &assets["assets"][0];
    let (symbol, chain) = (
        asset["symbol"].as_str().unwrap(),
        asset["chain"].as_str().unwrap(),
    );
    let expected = topup::ccpayment(&dashboard, base, symbol, Some(chain), "5", false)
        .await
        .unwrap();
    // The dashboard returns the same address again, with the amount to send.
    let deposit: Value = dashboard
        .post(
            &format!("{base}/ccpayment/address"),
            &json!({ "coinId": asset["coinId"], "chain": chain, "desiredCreditUsd": "5" }),
        )
        .await
        .unwrap();
    let amount = [
        &deposit["estimate"]["amountCrypto"],
        &deposit["asset"]["minimumDeposit"],
    ]
    .map(|amount| amount.as_str().unwrap())
    .into_iter()
    .max_by(|left, right| {
        left.parse::<f64>()
            .unwrap()
            .total_cmp(&right.parse().unwrap())
    })
    .unwrap();
    println!(
        "STOGAS_CLI_TEST_DEPOSIT={} {amount}",
        deposit["address"].as_str().unwrap()
    );
    topup::wait(&dashboard, base, &expected, &HashSet::new(), false)
        .await
        .unwrap();
    // The payment made the organization active, so its policy can change.
    edits_the_organization_policy(&dashboard).await;
    #[cfg(feature = "staging")]
    checks_an_encrypted_credential(&dashboard).await;
    #[cfg(feature = "staging")]
    checks_plugin_settings_before_encrypting_them(&dashboard).await;
    #[cfg(feature = "staging")]
    edits_a_policy_with_an_organization_key(&dashboard).await;

    account::revoke(&guest, token).await.unwrap();
    let refused = dashboard
        .send(Method::GET, &format!("{base}/payments"), None)
        .await
        .unwrap_err();
    assert_eq!(
        refused.downcast_ref::<ApiError>().unwrap().status,
        StatusCode::UNAUTHORIZED
    );
}

/// `stogas login` with the password of a new account, which has no second factor. A token works for
/// 90 days unless the CLI asks for another time, and each sign-in replaces the last one's token.
async fn signs_in(guest: &Dashboard, password: &str) -> Zeroizing<String> {
    let machine = Machine {
        name: "live-test".into(),
        platform: "Linux x64".into(),
    };
    let mut token: Option<Zeroizing<String>> = None;
    for (lifetime, hours) in [
        (None, Some(90 * 24)),
        (Some("28800"), Some(8)),
        (Some("never"), None),
    ] {
        let request = Request {
            machine: &machine,
            previous: token.as_deref().map(String::as_str),
            lifetime,
        };
        let PasswordSignIn::Token {
            token: signed_in, ..
        } = sign_in::with_password(guest, request, password, |_, _| {
            panic!("a new account has no second factor")
        })
        .await
        .unwrap()
        else {
            panic!("a new account signs in without a browser");
        };
        assert_eq!(
            signed_in.expires_in.map(|seconds| seconds.div_ceil(3_600)),
            hours
        );
        assert!(signed_in.token.starts_with("pat_stogas_v1_"));
        token = Some(signed_in.token);
    }
    token.unwrap()
}

/// `stogas login --organization` and `stogas organizations` in the organization that sign-up
/// creates, which lets the token in.
async fn works_in_its_organization(dashboard: &Dashboard) -> String {
    let organization = organizations::default_organization(dashboard)
        .await
        .unwrap();
    let access = Access::read(dashboard, &organization).await.unwrap();
    organizations::sign_in(dashboard, access, false)
        .await
        .unwrap();
    let mut listed = Vec::new();
    organizations::list(dashboard, None, |organization, default| {
        listed.push(organizations::listed(organization, default));
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].starts_with(&organization) && listed[0].ends_with(": signed in, default"));
    organization
}

/// Saves through the dashboard, after someone else's save of `first` on the first try.
struct Overtaken<'a> {
    remote: policy::Remote<'a>,
    first: Mutex<Option<Value>>,
}

impl PolicyApi for Overtaken<'_> {
    async fn read(&self) -> anyhow::Result<Saved> {
        self.remote.read().await
    }

    async fn save(&self, config: &Value, revision: u64) -> anyhow::Result<Saved> {
        let first = self.first.lock().unwrap().take();
        if let Some(first) = first {
            self.remote.save(&first, revision).await?;
        }
        self.remote.save(config, revision).await
    }

    async fn check(&self, config: &Value) -> anyhow::Result<()> {
        self.remote.check(config).await
    }
}

/// `stogas policy edit organization` on the first organization: a save, a save that someone
/// else's overtook, and a policy that the dashboard refuses until it is fixed.
async fn edits_the_organization_policy(dashboard: &Dashboard) {
    let organization = organizations::default_organization(dashboard)
        .await
        .unwrap();
    let remote = || policy::Remote::new(dashboard, &organization, "organization", &organization);
    let initial = remote().read().await.unwrap().revision;

    let (result, _) = run_edit(
        &remote(),
        vec![(None, r#"{"timeouts":{"totalSeconds":120}}"#)],
        vec![],
    )
    .await;
    let Ok(Outcome::Saved(first)) = result else {
        panic!("the first edit was not saved");
    };
    assert!(first > initial);

    // Someone saves a retry setting while the timeout changes, so the timeout moves onto their
    // version and opens for review.
    let overtaken = Overtaken {
        remote: remote(),
        first: Mutex::new(Some(
            json!({ "timeouts": { "totalSeconds": 120 }, "routing": { "retries": 2 } }),
        )),
    };
    let combined = json!({
        "$schema": SCHEMA,
        "timeouts": { "totalSeconds": 90 },
        "routing": { "retries": 2 }
    });
    let reviewed = combined.to_string();
    let (result, _) = run_edit(
        &overtaken,
        vec![
            (None, r#"{"timeouts":{"totalSeconds":90}}"#),
            (Some(combined), &reviewed),
        ],
        vec![true],
    )
    .await;
    assert_eq!(result.ok(), Some(Outcome::Saved(first + 2)));
    assert_eq!(
        remote().read().await.unwrap().config,
        json!({ "timeouts": { "totalSeconds": 90 }, "routing": { "retries": 2 } })
    );

    // The dashboard refuses a timeout of 0; the second edit clears the policy.
    let (result, _) = run_edit(
        &remote(),
        vec![(None, r#"{"timeouts":{"totalSeconds":0}}"#), (None, "null")],
        vec![true],
    )
    .await;
    assert_eq!(result.ok(), Some(Outcome::Saved(first + 3)));
    assert_eq!(
        remote().read().await.unwrap(),
        Saved {
            config: Value::Null,
            revision: first + 3
        }
    );
}

/// `stogas byok check` on a customer-encrypted credential whose key the provider refuses, over each
/// kind of verified connection: the staging gateway opens the credential with the organization key,
/// asks the provider, and saves the refusal, which the dashboard then lists.
#[cfg(feature = "staging")]
async fn checks_an_encrypted_credential(dashboard: &Dashboard) {
    use crate::{
        byok::{self, KeySource, Keys, Verified},
        customer_encryption,
    };
    use stogas::{Environment, SecurityMode, TransportOptions};

    const REFUSED: &str = "OpenAI did not accept this API key or configuration";
    let organization = organizations::default_organization(dashboard)
        .await
        .unwrap();
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).unwrap();
    let directory = std::env::temp_dir().join(format!("stogas-live-byok-{}", hex::encode(random)));
    std::fs::create_dir(&directory).unwrap();
    let [key, secret, sealed] =
        ["org.key", "secret", "credential.json"].map(|name| directory.join(name));
    let generated = customer_encryption::generate().unwrap();
    customer_encryption::write_key(&key, &generated).unwrap();
    std::fs::write(&secret, format!("sk-stogas-live-{}", hex::encode(random))).unwrap();
    let input = customer_encryption::read_credential("openai", Some(&secret)).unwrap();
    customer_encryption::encrypt_credential(
        &generated,
        &organization,
        "openai",
        &input,
        Some(&sealed),
    )
    .unwrap();
    let registration: Value = serde_json::from_slice(&std::fs::read(&sealed).unwrap()).unwrap();

    let key_id = customer_encryption::read_key(&key).unwrap().id;
    let registration_path = format!("/api/{organization}/encryption-keys/{key_id}");
    let _: Value = dashboard
        .put(&registration_path, &json!({ "label": "live" }))
        .await
        .unwrap();
    let created: Value = dashboard
        .post(
            &format!("/api/{organization}/byok"),
            &json!({
                "kind": "encrypted",
                "provider": "openai",
                "name": "Live credential check",
                "encryptedSecret": registration["encryptedSecret"],
                "preview": registration["preview"],
            }),
        )
        .await
        .unwrap();
    let credential = created["id"].as_str().unwrap().to_owned();
    let api = byok::Remote::new(dashboard, &organization, &credential);
    for security in [SecurityMode::Tls, SecurityMode::E2ee] {
        let gateway = Verified(crate::route::VerifiedGateway::new(TransportOptions {
            environment: Environment::Staging,
            security,
            key_exchange: None,
            base_url: None,
            connections: 1,
            proxy: None,
            onion: false,
            no_proxy: None,
            encryption_keys: stogas::EncryptionKeys::default(),
            requirements: None,
            workload_identity: None,
        }));
        let refused = byok::check(&api, &gateway, &Keys::new(KeySource::File(key.clone())))
            .await
            .unwrap_err();
        assert_eq!(refused.to_string(), REFUSED);
    }
    let listed: Value = dashboard
        .get(&format!(
            "/api/{organization}/byok?limit=1&filter=id:{credential}"
        ))
        .await
        .unwrap();
    assert_eq!(listed["items"][0]["checkError"], REFUSED);

    dashboard
        .send(
            Method::DELETE,
            &format!("/api/{organization}/byok/{credential}"),
            None,
        )
        .await
        .unwrap();
    dashboard
        .send(Method::DELETE, &registration_path, None)
        .await
        .unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
}

/// `stogas encrypt` of a redaction plugin's settings, over each kind of verified connection: with a
/// grant from the dashboard, the staging gateway accepts the settings, and names the mistake in
/// settings that it refuses.
#[cfg(feature = "staging")]
async fn checks_plugin_settings_before_encrypting_them(dashboard: &Dashboard) {
    use crate::policy_check::{self, Verified};
    use stogas::{Environment, SecurityMode, TransportOptions};

    let organization = organizations::default_organization(dashboard)
        .await
        .unwrap();
    for security in [SecurityMode::Tls, SecurityMode::E2ee] {
        let gateway = Verified(crate::route::VerifiedGateway::new(TransportOptions {
            environment: Environment::Staging,
            security,
            key_exchange: None,
            base_url: None,
            connections: 1,
            proxy: None,
            onion: false,
            no_proxy: None,
            encryption_keys: stogas::EncryptionKeys::default(),
            requirements: None,
            workload_identity: None,
        }));
        let policy = |redaction| serde_json::json!({ "plugins": { "redaction": redaction } });
        let valid = policy(serde_json::json!({
            "presets": ["email_address"],
            "literals": [{ "values": ["Falcon"] }]
        }));
        policy_check::check(dashboard, &gateway, &organization, &valid)
            .await
            .unwrap();
        let misspelled = policy(serde_json::json!({ "presets": ["email_adress"] }));
        assert_eq!(
            policy_check::check(dashboard, &gateway, &organization, &misspelled)
                .await
                .unwrap_err()
                .to_string(),
            "Policy configuration is invalid: unknown redaction preset \"email_adress\""
        );
    }
}

/// `stogas policy edit organization --key-file`: the staging gateway checks the marked values, the
/// dashboard stores them encrypted, and a second edit opens them and keeps the envelope of the one
/// that it leaves alone.
#[cfg(feature = "staging")]
async fn edits_a_policy_with_an_organization_key(dashboard: &Dashboard) {
    use crate::{customer_encryption, policy::Opening, policy_check::Verified};
    use stogas::{Environment, SecurityMode, TransportOptions};

    let organization = organizations::default_organization(dashboard)
        .await
        .unwrap();
    let key = customer_encryption::generate().unwrap();
    let registration = format!("/api/{organization}/encryption-keys/{}", key.id);
    let _: Value = dashboard
        .put(&registration, &json!({ "label": "live-edit" }))
        .await
        .unwrap();
    let gateway = Verified(crate::route::VerifiedGateway::new(TransportOptions {
        environment: Environment::Staging,
        security: SecurityMode::E2ee,
        key_exchange: Some(stogas::KeyExchange::MlKem1024P384),
        base_url: None,
        connections: 1,
        proxy: None,
        onion: false,
        no_proxy: None,
        encryption_keys: stogas::EncryptionKeys::default(),
        requirements: None,
        workload_identity: None,
    }));
    let remote = policy::Remote::new(dashboard, &organization, "organization", &organization);
    let old = customer_encryption::parse_key(&key.encoded).unwrap();
    let opening = Opening::new(&remote, vec![key], &organization, dashboard, &gateway);
    let policy = |presets: Value| {
        json!({ "plugins": { "redaction": {
            "presets": presets,
            "literals": { "encrypt": [{ "values": ["Falcon"] }] }
        } } })
    };

    // The gateway names a misspelled preset before anything is encrypted or saved.
    let misspelled = policy(json!({ "encrypt": ["email_adress"] })).to_string();
    let marked = policy(json!({ "encrypt": ["email_address"] })).to_string();
    let (result, _) = run_edit(
        &opening,
        vec![(None, &misspelled), (None, &marked)],
        vec![true],
    )
    .await;
    let Ok(Outcome::Saved(first)) = result else {
        panic!("the marked policy was not saved");
    };
    let stored = remote.read().await.unwrap().config;
    let redaction = &stored["plugins"]["redaction"];
    let literals = redaction["literals"]["encrypted"].clone();
    assert!(literals["blob"].is_string() && redaction["presets"]["encrypted"]["blob"].is_string());
    assert!(!stored.to_string().contains("Falcon"));

    // The key opens both values, and the edit changes only the presets.
    let mut opened = policy(json!({ "encrypt": ["email_address"] }));
    opened["$schema"] = "https://stogas.ai/schemas/policy-edit-v1.json".into();
    let changed = policy(json!({ "encrypt": ["email_address", "phone_number"] })).to_string();
    let (result, _) = run_edit(&opening, vec![(Some(opened), &changed)], vec![]).await;
    assert_eq!(result.ok(), Some(Outcome::Saved(first + 1)));
    let stored = remote.read().await.unwrap().config;
    let redaction = &stored["plugins"]["redaction"];
    assert_eq!(redaction["literals"]["encrypted"], literals);
    assert!(redaction["presets"]["encrypted"]["blob"].is_string());

    // A second registered key before the first one takes over both values when the file closes
    // unchanged, and the first key's registration can then be removed.
    let new = customer_encryption::generate().unwrap();
    let new_id = new.id.clone();
    let new_registration = format!("/api/{organization}/encryption-keys/{new_id}");
    let _: Value = dashboard
        .put(&new_registration, &json!({ "label": "live-edit-2" }))
        .await
        .unwrap();
    let rotating = Opening::new(&remote, vec![new, old], &organization, dashboard, &gateway);
    let (result, _) = run_edit(&rotating, vec![(None, &changed)], vec![]).await;
    assert_eq!(result.ok(), Some(Outcome::Saved(first + 2)));
    let stored = remote.read().await.unwrap().config;
    let redaction = &stored["plugins"]["redaction"];
    for value in ["literals", "presets"] {
        assert_eq!(redaction[value]["encrypted"]["keyId"], *new_id);
    }
    dashboard
        .send(Method::DELETE, &registration, None)
        .await
        .unwrap();

    let (result, _) = run_edit(&remote, vec![(None, "null")], vec![]).await;
    assert_eq!(result.ok(), Some(Outcome::Saved(first + 3)));
    dashboard
        .send(Method::DELETE, &new_registration, None)
        .await
        .unwrap();
}
