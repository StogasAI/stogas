//! Sign-up, sign-in and sign-out. Each saves or deletes this machine's access token.

use crate::{
    altcha,
    credentials::{self, VARIABLE},
    dashboard::{ApiError, Dashboard, ORIGIN, printable},
    explain,
    organizations::{self, Access},
    sign_in::{self, Machine, PasswordSignIn, Request, Token},
    topup::parse_organization,
};
use anyhow::{Context as _, Result, bail};
use http::{Method, StatusCode};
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
    let request = Request {
        machine: &Machine::this(),
        previous: previous.as_deref().map(String::as_str),
        expires_in: None,
    };
    let signed_in = sign_in::with_password(&dashboard, request, &password, |_, _| Ok(None)).await;
    let token = match signed_in.context("could not sign in; run `stogas login`")? {
        PasswordSignIn::Token(token) => token,
        PasswordSignIn::InBrowser(_) => bail!("a new account has no second factor"),
    };
    save(token, previous, &dashboard).await
}

/// What `stogas login` takes.
#[derive(clap::Args)]
pub struct Login {
    /// Sign in to this organization.
    ///
    /// Where the organization requires single sign-on, its sign-in opens in a browser, or the
    /// command prints a link for any device, and the command waits for it. An access token that
    /// this machine already has stays the same.
    #[arg(long, value_parser = parse_organization)]
    organization: Option<String>,
    /// The days until the access token expires: 1 to 366, or `never` [default: 90]
    #[arg(long, value_name = "DAYS", value_parser = parse_days)]
    expires_in: Option<String>,
    /// Approve the sign-in in a browser instead of entering your password here.
    ///
    /// A browser opens on this computer. Over SSH, through Tor, or without a display, the
    /// command prints a code to enter on any device instead.
    #[arg(long)]
    web: bool,
    /// Approve the sign-in on any device with a code that the command prints.
    #[arg(long, conflicts_with = "web")]
    device_code: bool,
}

impl Login {
    /// Whether an option asks for a new access token, where --organization alone keeps the one
    /// that this machine has.
    const fn asks_for_token(&self) -> bool {
        self.web || self.device_code || self.expires_in.is_some()
    }
}

/// The days that the dashboard takes for a token, in the form that it takes them.
fn parse_days(value: &str) -> Result<String, String> {
    if value == "never" {
        return Ok(value.to_owned());
    }
    value
        .parse::<u16>()
        .ok()
        .filter(|days| (1..=366).contains(days))
        .map(|days| days.to_string())
        .ok_or_else(|| "give 1 to 366 days, or never".to_owned())
}

/// Signs this machine in, and then in to the organization that `args` name, or without one names
/// the organizations that refuse the new access token. A machine that is signed in keeps its token
/// when it only signs in to an organization.
pub async fn login(args: Login, network: &Network, tor: bool) -> Result<()> {
    let dashboard = Dashboard::open(None, network).await?;
    // A browser outside Tor would show the dashboard where this computer is.
    let browser = !args.device_code && !tor && sign_in::browser_available();
    if let Some(organization) = &args.organization
        && !args.asks_for_token()
        && let Some(token) = credentials::token(ORIGIN).await?
    {
        let signed_in = dashboard.with_token(token);
        let access = Access::read(&signed_in, organization).await;
        match needs_new_token(&access).filter(|_| !environment_token()) {
            Some(reason) => eprintln!("{reason}"),
            None => return organizations::sign_in(&signed_in, access?, browser).await,
        }
    }
    refuse_environment_token()?;
    let previous = credentials::stored(ORIGIN).await?;
    let machine = Machine::this();
    let request = Request {
        machine: &machine,
        previous: previous.as_deref().map(String::as_str),
        expires_in: args.expires_in.as_deref(),
    };
    let token = if args.web || args.device_code {
        approve(&dashboard, request, browser).await?
    } else {
        let password = read_secret("Password (hidden): ")?;
        match sign_in::with_password(&dashboard, request, &password, read_second_factor).await? {
            PasswordSignIn::Token(token) => token,
            PasswordSignIn::InBrowser(refusal) => {
                if let Some(refusal) = refusal {
                    eprintln!("{refusal}");
                }
                approve(&dashboard, request, browser).await?
            }
        }
    };
    let signed_in = dashboard.with_token(token.token.clone());
    save(token, previous, &dashboard).await?;
    match &args.organization {
        Some(organization) => {
            let access = Access::read(&signed_in, organization).await?;
            organizations::sign_in(&signed_in, access, browser).await
        }
        None => organizations::after_sign_in(&signed_in, browser).await,
    }
}

/// Why this machine needs a new access token before it can use the organization: the one that it
/// has no longer works, or is too old for the organization.
fn needs_new_token(access: &Result<Access>) -> Option<String> {
    match access {
        Ok(access) => access.too_old(),
        Err(error) => error
            .downcast_ref::<ApiError>()
            .filter(|refused| refused.status == StatusCode::UNAUTHORIZED)
            .map(|refused| printable(&refused.message)),
    }
}

/// A sign-in that a person approves in a browser on this computer, or with a code on any device
/// when `browser` is false or none opens here.
async fn approve(dashboard: &Dashboard, request: Request<'_>, browser: bool) -> Result<Token> {
    if browser {
        if let Some(token) = sign_in::in_browser(dashboard, request).await? {
            return Ok(token);
        }
        eprintln!("No browser opened, so sign in with a code instead.");
    }
    sign_in::with_code(dashboard, request).await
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

/// Whether the environment gives the access token, which hides the saved one.
fn environment_token() -> bool {
    env::var_os(VARIABLE).is_some_and(|token| !token.is_empty())
}

/// Refuses to change a saved token that the environment's would hide.
fn refuse_environment_token() -> Result<()> {
    if environment_token() {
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
        match lasts {
            Some(lasts) => eprintln!("Signed in for {lasts}."),
            None => eprintln!("Signed in. The access token never expires."),
        }
    } else {
        eprintln!("This system has no keychain. Save this access token and set it as {VARIABLE}:");
        out!("{}", token.token.as_str())
            .map_err(|error| anyhow::anyhow!("could not print the access token: {error}"))?;
        match lasts {
            Some(lasts) => eprintln!("It works for {lasts}."),
            None => eprintln!("It never expires."),
        }
    }
    if let Some(previous) = previous
        && let Err(error) = revoke(dashboard, previous).await
    {
        eprintln!(
            "Could not delete the previous access token ({}). Delete it on the Account page.",
            explain(&error)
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

/// Reads the code of a second factor that the account has, after the reason when the dashboard
/// asks again. An empty answer picks the account's passkey, which only a browser can use.
fn read_second_factor(
    reason: Option<&str>,
    factors: &[String],
) -> Result<Option<Zeroizing<String>>> {
    if let Some(reason) = reason {
        eprintln!("{reason}");
    }
    let (prompt, passkey) = second_factor_prompt(factors);
    loop {
        let typed = Zeroizing::new(read_line(&prompt)?);
        let code: Zeroizing<String> = Zeroizing::new(typed.split_whitespace().collect());
        if !code.is_empty() {
            return Ok(Some(code));
        }
        if passkey {
            return Ok(None);
        }
    }
}

/// The question for the second factors that the dashboard takes, and whether an empty answer
/// picks a passkey.
fn second_factor_prompt(factors: &[String]) -> (String, bool) {
    let takes = |name: &str| factors.iter().any(|factor| factor == name);
    let code = match (takes("otp"), takes("recovery_code")) {
        (true, false) => "Authenticator code",
        (false, true) => "Recovery code",
        _ => "Authenticator or recovery code",
    };
    let passkey = takes("passkey");
    let browser = if passkey {
        ", or Enter to use your passkey in a browser"
    } else {
        ""
    };
    (format!("{code}{browser}: "), passkey)
}

/// Asks a yes or no question, where an empty answer means yes.
pub fn confirm(prompt: &str) -> Result<bool> {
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
    use crate::dashboard::fake::answering;

    #[test]
    fn takes_the_days_that_the_dashboard_takes() {
        for (value, days) in [
            ("1", "1"),
            ("366", "366"),
            ("030", "30"),
            ("never", "never"),
        ] {
            assert_eq!(parse_days(value).as_deref(), Ok(days), "{value}");
        }
        for value in ["", "0", "367", "-1", "1.5", "90 days", "Never", "65536"] {
            assert!(parse_days(value).is_err(), "{value}");
        }
    }

    #[test]
    fn asks_for_the_second_factors_that_the_account_has() {
        let prompt = |factors: &[&str]| {
            second_factor_prompt(&factors.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        for (factors, question, passkey) in [
            (
                &["otp", "recovery_code"][..],
                "Authenticator or recovery code: ",
                false,
            ),
            (&["otp"], "Authenticator code: ", false),
            (&["recovery_code"], "Recovery code: ", false),
            (
                &["otp", "recovery_code", "passkey"],
                "Authenticator or recovery code, or Enter to use your passkey in a browser: ",
                true,
            ),
            (
                &["recovery_code", "passkey"],
                "Recovery code, or Enter to use your passkey in a browser: ",
                true,
            ),
            // A dashboard that names none, or one that this CLI does not know, takes either code.
            (&[], "Authenticator or recovery code: ", false),
        ] {
            assert_eq!(prompt(factors), (question.to_owned(), passkey));
        }
    }

    #[tokio::test]
    async fn replaces_a_token_that_ended_or_is_too_old_for_the_organization() {
        let organization = |refusal: Option<&str>| {
            json!({
                "organization": {
                    "allowAccessTokens": true,
                    "organizationId": "018f6f6e-0000-7000-8000-000000000001",
                    "organizationName": "Acme",
                    "signInRefusal": refusal,
                    "singleSignOnReady": false,
                },
                "singleSignOnUrl": null,
            })
        };
        for (status, answer, reason) in [
            (200, organization(None), None),
            (200, organization(Some("address")), None),
            (
                200,
                organization(Some("key_lifetime")),
                Some("Acme requires a newer access token."),
            ),
            (
                401,
                json!({ "message": "The access token expired.", "code": "TOKEN_EXPIRED" }),
                Some("The access token expired."),
            ),
            // A new token would not make the person a member.
            (404, json!({ "message": "Organization not found" }), None),
            (500, json!({ "message": "Internal error" }), None),
        ] {
            let (dashboard, _) = answering(vec![Some((status, answer))]).await;
            let access = Access::read(&dashboard, "018f6f6e-0000-7000-8000-000000000001").await;
            assert_eq!(needs_new_token(&access).as_deref(), reason, "{status}");
        }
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
