//! Sign-up, sign-in and sign-out. Each saves or deletes this machine's access token.

use crate::{
    altcha,
    credentials::{self, VARIABLE},
    dashboard::{Dashboard, ORIGIN, printable},
    sign_in::{self, Machine, PasswordSignIn, Token},
    topup::uuid,
};
use anyhow::{Context as _, Result, bail};
use http::Method;
use serde::Deserialize;
use serde_json::json;
use std::{
    env,
    io::{self, BufRead as _, IsTerminal as _},
};
use stogas::network::Network;
use zeroize::Zeroizing;

/// The dashboard client with this machine's access token.
pub async fn signed_in(network: &Network) -> Result<Dashboard> {
    let token = credentials::token(ORIGIN)
        .await?
        .with_context(|| format!("not signed in; run `stogas login`, or set {VARIABLE}"))?;
    Dashboard::open(Some(token), network).await
}

/// The organization that commands use when --organization names none: the one that `STOGAS_ORG`
/// names, or else the first organization you joined that the access token covers.
pub async fn default_organization(dashboard: &Dashboard) -> Result<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Selection {
        selected_organization_id: Option<String>,
    }
    if let Some(named) = named_organization(std::env::var("STOGAS_ORG").ok().as_deref())? {
        return Ok(named);
    }
    let selection: Selection = dashboard.get("/api/organizations/selection").await?;
    selection
        .selected_organization_id
        .as_deref()
        .and_then(uuid)
        .context(
            "you belong to no organization that your access token covers; create one in the \
             dashboard, or name one with --organization",
        )
}

/// The organization that `STOGAS_ORG` names; none when it is unset or empty.
fn named_organization(value: Option<&str>) -> Result<Option<String>> {
    match value {
        None | Some("") => Ok(None),
        Some(value) => crate::topup::parse_organization(value)
            .map(Some)
            .map_err(|problem| anyhow::anyhow!("STOGAS_ORG: {problem}")),
    }
}

/// Creates an account, prints its password and signs this machine in with it.
pub async fn register_account(network: &Network) -> Result<()> {
    refuse_environment_token()?;
    let dashboard = Dashboard::open(None, network).await?;
    let previous = credentials::stored(ORIGIN).await?;
    let password = register(&dashboard).await?;
    // The password comes first, so a failed sign-in below cannot lose the account.
    eprintln!("Account created. Save this password now; it cannot be recovered:");
    // Unlike other output, a password that nobody read is an error, so this keeps no I/O error
    // that would let the command end quietly.
    out!("{}", password.as_str())
        .map_err(|error| anyhow::anyhow!("could not print the password: {error}"))?;
    let replaces = previous.as_deref().map(String::as_str);
    // A new account has no second factor.
    let signed_in =
        sign_in::with_password(&dashboard, &Machine::this(), replaces, &password, |_| {
            bail!("the dashboard asked a new account for a second factor")
        })
        .await;
    let token = match signed_in {
        Ok(PasswordSignIn::Token(token)) => token,
        Ok(PasswordSignIn::InBrowser(refusal)) => return Err(refusal.into()),
        Err(error) => return Err(error.context("could not sign in; run `stogas login`")),
    };
    save(token, previous, &dashboard).await
}

/// Signs in with the account's password, or with `web` through a browser on this computer or a
/// code for any device, which `code` asks for. Then names the organizations that refuse the new
/// token, and offers single sign-on in a browser where it would let the token in.
pub async fn login(network: &Network, web: bool, code: bool, tor: bool) -> Result<()> {
    refuse_environment_token()?;
    let dashboard = Dashboard::open(None, network).await?;
    let previous = credentials::stored(ORIGIN).await?;
    let replaces = previous.as_deref().map(String::as_str);
    let machine = Machine::this();
    let mut approved = web || code;
    let token = if approved {
        approve(&dashboard, &machine, replaces, code, tor).await?
    } else {
        let password = read_secret("Password (hidden): ")?;
        match sign_in::with_password(
            &dashboard,
            &machine,
            replaces,
            &password,
            read_second_factor,
        )
        .await?
        {
            PasswordSignIn::Token(token) => token,
            PasswordSignIn::InBrowser(refusal) => {
                eprintln!("{refusal}");
                approved = true;
                approve(&dashboard, &machine, replaces, code, tor).await?
            }
        }
    };
    let first = token.token.clone();
    save(token, previous, &dashboard).await?;
    // A browser that approved the sign-in already offered each organization's single sign-on.
    let ask = !approved && io::stdin().is_terminal() && io::stderr().is_terminal();
    if !refusals(&dashboard.with_token(first.clone()), ask).await? || !ask {
        return Ok(());
    }
    if !confirm("Sign in with single sign-on now? [Y/n] ")? {
        return Ok(());
    }
    let token = approve(&dashboard, &machine, Some(&first), code, tor).await?;
    let second = token.token.clone();
    // The second token replaces the first, which is the one to delete if the dashboard did not.
    save(token, Some(first), &dashboard).await?;
    refusals(&dashboard.with_token(second), false)
        .await
        .map(drop)
}

/// A sign-in that a person approves in a browser on this computer, or with a code on any device
/// when `code` is set, the route goes through Tor, or no browser can open here.
async fn approve(
    dashboard: &Dashboard,
    machine: &Machine,
    replaces: Option<&str>,
    code: bool,
    tor: bool,
) -> Result<Token> {
    // A browser outside Tor would show the dashboard where this computer is.
    let browser = !code && !tor && sign_in::browser_available();
    if browser {
        if let Some(token) = sign_in::in_browser(dashboard, machine, replaces).await? {
            return Ok(token);
        }
        eprintln!("No browser opened, so sign in with a code instead.");
    }
    sign_in::with_code(dashboard, machine, replaces).await
}

/// The organizations to name after a sign-in, up to this many.
const REFUSALS_SHOWN: usize = 20;

/// Names the organizations whose rules refuse the token that `dashboard` holds, and says whether
/// single sign-on in a browser would let it into any of them. `ask` leaves the offer to the caller.
async fn refusals(dashboard: &Dashboard, ask: bool) -> Result<bool> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Page {
        filtered_count: usize,
        items: Vec<Refused>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Refused {
        organization_name: String,
        allow_access_tokens: bool,
        sign_in_refusal: Option<String>,
        single_sign_on_ready: bool,
    }
    let page: Page = dashboard
        .get(&format!(
            "/api/organizations?refused=true&limit={REFUSALS_SHOWN}"
        ))
        .await?;
    if page.items.is_empty() {
        return Ok(false);
    }
    let (mut single_sign_on, mut two_factor) = (false, false);
    eprintln!(
        "You can't use the CLI in {} yet:",
        if page.filtered_count == 1 {
            "this organization".to_owned()
        } else {
            format!("these {} organizations", page.filtered_count)
        }
    );
    for organization in &page.items {
        let refusal = organization.sign_in_refusal.as_deref();
        let helps = refusal == Some("sso")
            || (refusal == Some("two_factor") && organization.single_sign_on_ready);
        single_sign_on |= helps && organization.allow_access_tokens;
        two_factor |= refusal == Some("two_factor") && organization.allow_access_tokens;
        eprintln!(
            "  {}: {}",
            printable(&organization.organization_name),
            refusal_reason(organization.allow_access_tokens, refusal, helps)
        );
    }
    let more = page.filtered_count.saturating_sub(page.items.len());
    if more > 0 {
        eprintln!("  and {more} more");
    }
    if two_factor {
        eprintln!(
            "To use an organization that requires two-factor authentication, add a passkey or an \
             authenticator app on your Account page."
        );
    }
    if single_sign_on && !ask {
        eprintln!("To sign in with single sign-on, run `stogas login --web`.");
    }
    Ok(single_sign_on)
}

/// Why an organization refuses the token, as `organization_sign_in_refusal` names it.
fn refusal_reason(
    allows_tokens: bool,
    refusal: Option<&str>,
    single_sign_on: bool,
) -> &'static str {
    if !allows_tokens {
        return "doesn't allow your access tokens";
    }
    match refusal {
        Some("sso") => "requires single sign-on",
        Some("two_factor") if single_sign_on => {
            "requires two-factor authentication or single sign-on"
        }
        Some("two_factor") => "requires two-factor authentication",
        Some("address") => "allows only its listed networks",
        Some("tor") => "doesn't allow Tor",
        Some("vpn") => "doesn't allow VPNs",
        Some("hosting") => "doesn't allow hosting providers",
        Some("country") => "doesn't allow your country",
        Some("key_lifetime") => "requires a newer access token",
        _ => "doesn't allow this sign-in",
    }
}

pub async fn logout(network: &Network) -> Result<()> {
    refuse_environment_token()?;
    let Some(token) = credentials::stored(ORIGIN).await? else {
        eprintln!("Not signed in.");
        return Ok(());
    };
    // Keep the saved token when the dashboard cannot delete it, since it would still work.
    revoke(&Dashboard::open(None, network).await?, token)
        .await
        .context("could not delete the access token, so it still works")?;
    credentials::delete(ORIGIN).await?;
    eprintln!("Signed out.");
    Ok(())
}

/// A token in the environment would hide the saved one, so the account commands refuse it.
fn refuse_environment_token() -> Result<()> {
    if env::var_os(VARIABLE).is_some_and(|token| !token.is_empty()) {
        usage!("{VARIABLE} is set, and the CLI uses it instead of a saved token; unset it first");
    }
    Ok(())
}

/// Creates an account and returns its password.
pub async fn register(dashboard: &Dashboard) -> Result<Zeroizing<String>> {
    #[derive(Deserialize)]
    struct Account {
        token: String,
    }
    let altcha = altcha::proof_of_work(dashboard).await?;
    let account: Account = dashboard
        .post("/api/auth/register", &json!({ "altcha": altcha }))
        .await?;
    Ok(Zeroizing::new(account.token))
}

/// How long a token works, in whole days as the dashboard offers them, or hours under a day.
fn lifetime(seconds: u64) -> String {
    let count =
        |value: u64, unit: &str| format!("{value} {unit}{}", if value == 1 { "" } else { "s" });
    match (seconds + 43_200) / 86_400 {
        0 => count(seconds.div_ceil(3_600).max(1), "hour"),
        days => count(days, "day"),
    }
}

/// Saves the new token, then deletes the one it replaces so that old tokens do not pile up. When
/// the same account approved the new one, the dashboard already deleted it.
async fn save(
    token: Token,
    previous: Option<Zeroizing<String>>,
    dashboard: &Dashboard,
) -> Result<()> {
    let lasts = token.expires_in.map(lifetime);
    if credentials::store(ORIGIN, token.token.clone()).await? {
        match &lasts {
            Some(lasts) => eprintln!("Signed in for {lasts}."),
            None => eprintln!("Signed in."),
        }
    } else {
        eprintln!("This system has no keychain. Save this access token and set it as {VARIABLE}:");
        out!("{}", token.token.as_str())
            .map_err(|error| anyhow::anyhow!("could not print the access token: {error}"))?;
        if let Some(lasts) = &lasts {
            eprintln!("It works for {lasts}.");
        }
    }
    if let Some(previous) = previous
        && let Err(error) = revoke(dashboard, previous).await
    {
        eprintln!(
            "Could not delete the previous access token ({error:#}). Delete it on the Account page."
        );
    }
    Ok(())
}

/// Deletes `token` on `dashboard`, whatever token the client itself holds.
pub async fn revoke(dashboard: &Dashboard, token: Zeroizing<String>) -> Result<()> {
    dashboard
        .with_token(token)
        .send(Method::POST, "/api/auth/logout", None)
        .await
        .map(drop)
}

/// Reads a secret without echoing it, or one line of standard input when that is no terminal.
fn read_secret(prompt: &str) -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
    }
    let mut line = Zeroizing::new(String::new());
    if io::stdin().lock().read_line(&mut line)? == 0 {
        bail!("the input ended before the password");
    }
    Ok(Zeroizing::new(line.trim().to_owned()))
}

/// Reads an authenticator or recovery code, after the reason when the dashboard asks again.
fn read_second_factor(reason: Option<&str>) -> Result<Zeroizing<String>> {
    if let Some(reason) = reason {
        eprintln!("{reason}");
    }
    let typed = read_line("Authenticator or recovery code: ")?;
    Ok(Zeroizing::new(typed.split_whitespace().collect()))
}

/// Asks a yes or no question, where an empty answer means yes.
fn confirm(prompt: &str) -> Result<bool> {
    Ok(matches!(
        read_line(prompt)?.to_ascii_lowercase().as_str(),
        "" | "y" | "yes"
    ))
}

/// Shows the prompt on standard error and reads one trimmed line; the end of input is an error.
pub fn read_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        bail!("the input ended");
    }
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_organization_that_the_environment_names() {
        let id = "018f6f6e-0000-7000-8000-000000000001";
        assert_eq!(named_organization(None).unwrap(), None);
        assert_eq!(named_organization(Some("")).unwrap(), None);
        assert_eq!(named_organization(Some(id)).unwrap().as_deref(), Some(id));
        // A value that is no ID stops the command; it never falls back to another organization.
        let error = named_organization(Some("acme")).unwrap_err().to_string();
        assert!(error.starts_with("STOGAS_ORG: "), "{error}");
    }

    #[test]
    fn says_why_an_organization_refuses_the_token() {
        assert_eq!(
            refusal_reason(false, None, false),
            "doesn't allow your access tokens"
        );
        // An organization that refuses access tokens says so first, since nothing else helps.
        assert_eq!(
            refusal_reason(false, Some("sso"), true),
            "doesn't allow your access tokens"
        );
        assert_eq!(
            refusal_reason(true, Some("sso"), true),
            "requires single sign-on"
        );
        assert_eq!(
            refusal_reason(true, Some("two_factor"), true),
            "requires two-factor authentication or single sign-on"
        );
        assert_eq!(
            refusal_reason(true, Some("two_factor"), false),
            "requires two-factor authentication"
        );
        assert_eq!(
            refusal_reason(true, Some("tor"), false),
            "doesn't allow Tor"
        );
        assert_eq!(
            refusal_reason(true, Some("a rule from a newer dashboard"), false),
            "doesn't allow this sign-in"
        );
    }

    #[test]
    fn says_how_long_a_token_works_as_the_dashboard_counts() {
        assert_eq!(lifetime(7 * 86_400), "7 days");
        // A token made a moment ago has a little less than its full lifetime left.
        assert_eq!(lifetime(90 * 86_400 - 5), "90 days");
        assert_eq!(lifetime(86_400), "1 day");
        assert_eq!(lifetime(5 * 3_600), "5 hours");
        assert_eq!(lifetime(59), "1 hour");
        assert_eq!(lifetime(0), "1 hour");
    }
}
