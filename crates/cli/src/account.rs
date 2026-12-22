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
        lifetime: None,
    };
    let signed_in = sign_in::with_password(&dashboard, request, &password, |_, _| Ok(None)).await;
    let token = match signed_in.context("could not sign in; run `stogas login`")? {
        PasswordSignIn::Token { token, .. } => token,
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
    /// How long the access token works, such as `8h`, `30d` or `12w`, or `never` [default: 90d]
    ///
    /// It works for 1 hour to 366 days. The dashboard's Account page changes this later.
    #[arg(long, value_name = "TIME", value_parser = parse_lifetime)]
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

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;

/// How long a token works, as the dashboard takes it: in seconds, or `never`. A number needs its
/// unit, because other commands count seconds, minutes or days in an option like this one.
fn parse_lifetime(value: &str) -> Result<String, String> {
    if value == "never" {
        return Ok(value.to_owned());
    }
    let seconds = value
        .split_at_checked(value.len().saturating_sub(1))
        .and_then(|(count, unit)| {
            let unit = match unit {
                "h" => HOUR,
                "d" => DAY,
                "w" => 7 * DAY,
                _ => return None,
            };
            // `parse` alone would also take a plus sign.
            if !count.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            count.parse::<u64>().ok()?.checked_mul(unit)
        });
    seconds
        .filter(|seconds| (HOUR..=366 * DAY).contains(seconds))
        .map(|seconds| seconds.to_string())
        .ok_or_else(|| {
            "give hours, days or weeks, such as 8h, 30d or 12w, up to 366d, or never".to_owned()
        })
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
        lifetime: args.expires_in.as_deref(),
    };
    let in_browser = args.web || args.device_code;
    let password = if in_browser { None } else { read_password()? };
    let (token, recovery_codes_left) = match password {
        None => (approve(&dashboard, request, browser).await?, None),
        Some(password) => {
            let mut second_factor = SecondFactor::default();
            let ask = |reason: Option<&str>, factors: &[String]| {
                second_factor.read(reason, factors, read_line)
            };
            match sign_in::with_password(&dashboard, request, &password, ask).await? {
                PasswordSignIn::Token {
                    token,
                    recovery_codes_left,
                } => (token, recovery_codes_left),
                PasswordSignIn::InBrowser(refusal) => {
                    if let Some(refusal) = refusal {
                        eprintln!("{refusal}");
                    }
                    (approve(&dashboard, request, browser).await?, None)
                }
            }
        }
    };
    let signed_in = dashboard.with_token(token.token.clone());
    save(token, previous, &dashboard).await?;
    if let Some(left) = recovery_codes_left {
        eprintln!("{}", codes_left(left));
    }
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

fn count(value: u64, thing: &str) -> String {
    format!("{value} {thing}{}", if value == 1 { "" } else { "s" })
}

/// How long a token works, in days when they are whole and in hours otherwise. A token made a
/// moment ago has a little less left than it was given.
fn lifetime(seconds: u64) -> String {
    match seconds.div_ceil(HOUR).max(1) {
        hours if hours.is_multiple_of(24) => count(hours / 24, "day"),
        hours => count(hours, "hour"),
    }
}

/// What to do about the recovery codes after one signed the account in, as the Account page says.
fn codes_left(left: u32) -> String {
    let codes = count(left.into(), "recovery code");
    match left {
        0 => "No recovery codes left. Replace them on the Account page now.".to_owned(),
        1..=3 => format!("{codes} left. Replace your codes on the Account page soon."),
        _ => format!("{codes} left."),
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

/// Reads the password without echoing it, or one line of standard input when that is no terminal.
/// None means a browser, which someone without the password needs: a member who signs in through
/// their company, someone with a passkey, and someone who lost the password.
fn read_password() -> Result<Option<Zeroizing<String>>> {
    let mut typed = Zeroizing::new(String::new());
    let terminal = io::stdin().is_terminal();
    if terminal {
        typed = Zeroizing::new(rpassword::prompt_password(
            "Password (hidden), or Enter to use a browser: ",
        )?);
    } else if io::stdin().lock().read_line(&mut typed)? == 0 {
        bail!("the input ended before the password");
    }
    let password = without_spaces(&typed);
    Ok((!terminal || !password.is_empty()).then_some(password))
}

/// A pasted secret without the spaces and line ends that came with it, since none has any.
fn without_spaces(typed: &str) -> Zeroizing<String> {
    Zeroizing::new(typed.split_whitespace().collect())
}

/// The second factor that a sign-in in the terminal asks for.
#[derive(Default)]
struct SecondFactor {
    /// Whether the person lost the authenticator app and has a recovery code instead.
    app_lost: bool,
}

/// What an empty answer does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Empty {
    AskAgain,
    /// Asks for the other of the authenticator code and a recovery code.
    OtherCode,
    /// Uses the account's passkey, which only a browser can.
    Passkey,
}

impl SecondFactor {
    /// Reads a code with `read_line`, after the reason when the dashboard asks again, or none to
    /// use the account's passkey in a browser.
    fn read(
        &mut self,
        reason: Option<&str>,
        factors: &[String],
        mut read_line: impl FnMut(&str) -> Result<String>,
    ) -> Result<Option<Zeroizing<String>>> {
        if let Some(reason) = reason {
            eprintln!("{reason}");
        }
        loop {
            let (prompt, empty) = self.question(factors);
            let code = without_spaces(&Zeroizing::new(read_line(prompt)?));
            if !code.is_empty() {
                return Ok(Some(code));
            }
            match empty {
                Empty::AskAgain => {}
                Empty::OtherCode => self.app_lost = !self.app_lost,
                Empty::Passkey => return Ok(None),
            }
        }
    }

    /// The question for the factors that the dashboard takes. A recovery code stands in for a lost
    /// app or passkey, so the question names it only after them. An account with both an app and a
    /// passkey needs one only when both are lost, and the browser asks for it then.
    fn question(&self, factors: &[String]) -> (&'static str, Empty) {
        let takes = |name: &str| factors.iter().any(|factor| factor == name);
        match (takes("otp"), takes("passkey"), takes("recovery_code")) {
            (true, true, _) => (
                "Authenticator code, or Enter to use your passkey in a browser: ",
                Empty::Passkey,
            ),
            // A dashboard that names no factor that this CLI knows gets either code.
            (true, false, true) | (false, false, false) => {
                if self.app_lost {
                    ("Recovery code: ", Empty::OtherCode)
                } else {
                    (
                        "Authenticator code, or Enter to use a recovery code: ",
                        Empty::OtherCode,
                    )
                }
            }
            (true, false, false) => ("Authenticator code: ", Empty::AskAgain),
            (false, true, _) => (
                "Press Enter to use your passkey in a browser, or type a recovery code: ",
                Empty::Passkey,
            ),
            (false, false, true) => ("Recovery code: ", Empty::AskAgain),
        }
    }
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
    fn takes_a_lifetime_with_its_unit() {
        for (value, lifetime) in [
            ("1h", "3600"),
            ("8h", "28800"),
            ("36h", "129600"),
            ("30d", "2592000"),
            ("030d", "2592000"),
            ("12w", "7257600"),
            ("366d", "31622400"),
            ("8784h", "31622400"),
            ("never", "never"),
        ] {
            assert_eq!(parse_lifetime(value).as_deref(), Ok(lifetime), "{value}");
        }
        for value in [
            "",
            "d",
            // Seconds, minutes and days are all what a bare number means somewhere else.
            "30",
            "3600",
            "0h",
            "0d",
            "367d",
            "8785h",
            "53w",
            "1.5d",
            "-1d",
            "+1d",
            "30 d",
            "30D",
            "30m",
            "1y",
            "1d12h",
            "Never",
            "99999999999999999999d",
            "3074457345618258603w",
            "٣d",
            "3д",
        ] {
            assert!(parse_lifetime(value).is_err(), "{value}");
        }
    }

    /// The questions of one sign-in, and what it sends for each time that the dashboard asks.
    fn answers(asked: &[&[&str]], typed: &[&str]) -> (Vec<String>, Vec<Option<String>>) {
        let mut second_factor = SecondFactor::default();
        let mut typed = typed.iter();
        let mut questions = Vec::new();
        let sent = asked
            .iter()
            .map(|factors| {
                let factors: Vec<_> = factors.iter().map(ToString::to_string).collect();
                second_factor
                    .read(None, &factors, |question| {
                        questions.push(question.trim_end_matches(": ").to_owned());
                        Ok((*typed.next().expect("no more questions")).to_owned())
                    })
                    .unwrap()
                    .map(|code| code.to_string())
            })
            .collect();
        assert!(typed.next().is_none(), "every answer has its question");
        (questions, sent)
    }

    #[test]
    fn asks_for_the_second_factor_that_the_account_has() {
        const APP: &str = "Authenticator code";
        const APP_OR_CODE: &str = "Authenticator code, or Enter to use a recovery code";
        const APP_OR_PASSKEY: &str =
            "Authenticator code, or Enter to use your passkey in a browser";
        const PASSKEY: &str =
            "Press Enter to use your passkey in a browser, or type a recovery code";
        const CODE: &str = "Recovery code";
        for (factors, typed, questions, sent) in [
            (
                &["otp", "recovery_code"][..],
                &["123 456"][..],
                &[APP_OR_CODE][..],
                Some("123456"),
            ),
            // Enter goes to the recovery code and back.
            (
                &["otp", "recovery_code"],
                &["", " ABCD-EFGH-JKMN-PQRS "],
                &[APP_OR_CODE, CODE],
                Some("ABCD-EFGH-JKMN-PQRS"),
            ),
            (
                &["otp", "recovery_code"],
                &["", "", "123456"],
                &[APP_OR_CODE, CODE, APP_OR_CODE],
                Some("123456"),
            ),
            // The recovery codes ran out.
            (&["otp"], &["", "123456"], &[APP, APP], Some("123456")),
            // Wrong authenticator codes locked the app.
            (
                &["recovery_code"],
                &["", "ABCD"],
                &[CODE, CODE],
                Some("ABCD"),
            ),
            (
                &["otp", "recovery_code", "passkey"],
                &["123456"],
                &[APP_OR_PASSKEY],
                Some("123456"),
            ),
            (
                &["otp", "recovery_code", "passkey"],
                &[""],
                &[APP_OR_PASSKEY],
                None,
            ),
            (&["otp", "passkey"], &[""], &[APP_OR_PASSKEY], None),
            (&["recovery_code", "passkey"], &[""], &[PASSKEY], None),
            (
                &["recovery_code", "passkey"],
                &["ABCD"],
                &[PASSKEY],
                Some("ABCD"),
            ),
            // A dashboard that names no factor, or none that this CLI knows.
            (&[], &["", "ABCD"], &[APP_OR_CODE, CODE], Some("ABCD")),
            (&["sms"], &["123456"], &[APP_OR_CODE], Some("123456")),
        ] {
            assert_eq!(
                answers(&[factors], typed),
                (
                    questions.iter().map(ToString::to_string).collect(),
                    vec![sent.map(ToOwned::to_owned)]
                ),
                "{factors:?} {typed:?}"
            );
        }
    }

    #[test]
    fn keeps_asking_for_a_recovery_code_after_a_wrong_one() {
        let both = &["otp", "recovery_code"][..];
        let (questions, sent) = answers(&[both, both, &["otp"]], &["", "WRONG", "ABCD", "123456"]);
        assert_eq!(
            questions,
            [
                "Authenticator code, or Enter to use a recovery code",
                "Recovery code",
                "Recovery code",
                // The last recovery code was used up elsewhere meanwhile.
                "Authenticator code",
            ]
        );
        assert_eq!(
            sent.iter().map(Option::as_deref).collect::<Vec<_>>(),
            [Some("WRONG"), Some("ABCD"), Some("123456")]
        );
    }

    #[test]
    fn says_how_many_recovery_codes_are_left() {
        for (left, line) in [
            (9, "9 recovery codes left."),
            (4, "4 recovery codes left."),
            (
                3,
                "3 recovery codes left. Replace your codes on the Account page soon.",
            ),
            (
                1,
                "1 recovery code left. Replace your codes on the Account page soon.",
            ),
            (
                0,
                "No recovery codes left. Replace them on the Account page now.",
            ),
        ] {
            assert_eq!(codes_left(left), line);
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
        assert_eq!(lifetime(36 * 3_600 - 2), "36 hours");
        assert_eq!(lifetime(5 * 3_600), "5 hours");
        assert_eq!(lifetime(59), "1 hour");
        assert_eq!(lifetime(0), "1 hour");
    }
}
