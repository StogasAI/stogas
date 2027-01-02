//! `stogas whoami`: the account that commands act as, their access token, and the organization that
//! they use.

use crate::{
    account::signed_in,
    dashboard::{Dashboard, printable},
    organizations::{self, Organization},
};
use anyhow::{Context as _, Result};
use serde::Deserialize;
use serde_json::Value;
use stogas::network::Network;

#[derive(clap::Args)]
pub struct Args {
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

/// What the access token says about itself, as the dashboard API gives it.
#[derive(Deserialize)]
struct Identity {
    /// None for an organization's own token.
    account: Option<Account>,
    token: Token,
    organization: Option<Organization>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Account {
    id: String,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Token {
    name: String,
    access: String,
    expires_at: Option<String>,
}

pub async fn run(args: &Args, network: &Network) -> Result<()> {
    let named = organizations::named_by_environment()?;
    let identity = read(&signed_in(network).await?, named).await?;
    if args.json {
        return Ok(out!("{identity}")?);
    }
    for line in lines(identity)? {
        out!("{line}")?;
    }
    Ok(())
}

/// The identity, with the organization that `STOGAS_ORG` names in place of the default one.
async fn read(dashboard: &Dashboard, named: Option<String>) -> Result<Value> {
    let mut identity: Value = dashboard.get(organizations::CURRENT_TOKEN).await?;
    if let Some(named) = named {
        let access: Value = dashboard.get(&organizations::token_in(&named)).await?;
        identity["organization"] = access["organization"].clone();
    }
    Ok(identity)
}

fn lines(identity: Value) -> Result<Vec<String>> {
    let Identity {
        account,
        token,
        organization,
    } = serde_json::from_value(identity).context("the dashboard sent an unexpected response")?;
    let mut lines = Vec::new();
    if let Some(Account { id, display_name }) = account {
        lines.push(format!(
            "Account: {} ({})",
            printable(&display_name),
            printable(&id)
        ));
    }
    lines.push(format!(
        "Access token: {}, {}, {}",
        printable(&token.name),
        match token.access.as_str() {
            "read" => "read only",
            "write" => "read and write",
            _ => "custom permissions",
        },
        token.expires_at.as_deref().map_or_else(
            || "never expires".to_owned(),
            |time| format!("expires {}", minute(time)),
        )
    ));
    lines.push(format!(
        "Organization: {}",
        organization.map_or_else(|| "none".to_owned(), |organization| organization.with_id())
    ));
    Ok(lines)
}

/// The dashboard's time to the minute, such as `2027-03-27 04:09 UTC`.
fn minute(time: &str) -> String {
    match (time.get(..10), time.get(11..16), time.ends_with('Z')) {
        (Some(date), Some(clock), true) => printable(&format!("{date} {clock} UTC")),
        _ => printable(time),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::fake::answering;
    use serde_json::json;

    const ACME: &str = "018f6f6e-0000-7000-8000-000000000001";
    const GLOBEX: &str = "018f6f6e-0000-7000-8000-000000000002";

    fn organization(id: &str, name: &str, refusal: Option<&str>) -> Value {
        json!({
            "allowAccessTokens": true, "isActive": true, "keyLifetimeDays": null,
            "organizationId": id, "organizationName": name, "organizationPicture": null,
            "accessDeniedBy": refusal, "singleSignOnReady": refusal == Some("sso"),
        })
    }

    fn identity(account: &Value, token: &Value, organization: &Value) -> Value {
        json!({ "account": account, "token": token, "organization": organization })
    }

    #[test]
    fn names_the_account_the_token_and_the_organization() {
        let ada = json!({ "id": "019a0000-0000-7000-8000-00000000000a", "displayName": "Ada" });
        let token = |access: &str, expires: Option<&str>| json!({ "name": "Laptop", "access": access, "expiresAt": expires });
        for (identity, expected) in [
            (
                identity(
                    &ada,
                    &token("write", Some("2027-03-27T04:09:22.531Z")),
                    &organization(ACME, "Acme", None),
                ),
                vec![
                    "Account: Ada (019a0000-0000-7000-8000-00000000000a)".to_owned(),
                    "Access token: Laptop, read and write, expires 2027-03-27 04:09 UTC".to_owned(),
                    format!("Organization: Acme ({ACME})"),
                ],
            ),
            // An organization's own token acts as nobody.
            (
                identity(
                    &Value::Null,
                    &token("custom", None),
                    &organization(GLOBEX, "Globex", Some("address")),
                ),
                vec![
                    "Access token: Laptop, custom permissions, never expires".to_owned(),
                    format!("Organization: Globex ({GLOBEX}), allows only its listed networks"),
                ],
            ),
            (
                identity(&ada, &token("read", None), &Value::Null),
                vec![
                    "Account: Ada (019a0000-0000-7000-8000-00000000000a)".to_owned(),
                    "Access token: Laptop, read only, never expires".to_owned(),
                    "Organization: none".to_owned(),
                ],
            ),
        ] {
            assert_eq!(lines(identity).unwrap(), expected);
        }
        assert!(lines(json!({ "message": "Not found" })).is_err());
    }

    #[tokio::test]
    async fn shows_the_organization_that_the_environment_names() {
        let own = identity(
            &Value::Null,
            &json!({ "name": "Laptop", "access": "write", "expiresAt": null }),
            &organization(ACME, "Acme", None),
        );
        let there = json!({
            "token": {}, "singleSignOnUrl": null,
            "organization": organization(GLOBEX, "Globex", Some("sso")),
        });
        let (dashboard, asked) =
            answering(vec![Some((200, own.clone())), Some((200, there))]).await;
        let lines = lines(read(&dashboard, Some(GLOBEX.to_owned())).await.unwrap()).unwrap();
        assert_eq!(
            lines[1],
            format!("Organization: Globex ({GLOBEX}), requires single sign-on")
        );
        let paths: Vec<_> = asked
            .lock()
            .unwrap()
            .iter()
            .map(|(path, _)| path.clone())
            .collect();
        assert_eq!(
            paths,
            [
                "GET /api/account/tokens/current".to_owned(),
                format!("GET /api/account/tokens/current/organizations/{GLOBEX}"),
            ]
        );
        let (dashboard, _) = answering(vec![Some((200, own.clone()))]).await;
        assert_eq!(read(&dashboard, None).await.unwrap(), own);
    }
}
