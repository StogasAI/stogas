//! The account's organizations: the one that commands use, whether the access token works in each,
//! and the single sign-on that lets it into an organization that requires one.

use crate::{
    account::{confirm, signed_in},
    dashboard::{Dashboard, ORIGIN, printable},
    explain,
    sign_in::open_browser,
    topup::{Missed, NO_ANSWER, parse_organization, transient, uuid},
};
use anyhow::{Context as _, Result, anyhow, bail};
use serde::Deserialize;
use std::{
    io::{self, IsTerminal as _},
    time::Duration,
};
use stogas::network::Network;
use tokio::time::{Instant, sleep};
use url::{Url, form_urlencoded};

/// The organizations that one request reads, the most that the dashboard gives.
const PAGE: usize = 100;
/// The organizations that a sign-in names, before `stogas organizations` has to list them.
const NAMED: usize = 5;
/// How often to ask whether the sign-in in a browser happened.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// How long to wait for it.
const WAIT: Duration = Duration::from_mins(10);

/// The organization that commands use when --organization names none: the one that `STOGAS_ORG`
/// names, or else the first organization you joined that the access token covers.
pub async fn default_organization(dashboard: &Dashboard) -> Result<String> {
    selected(dashboard).await?.context(
        "your access token covers none of your organizations. Create one in the dashboard, or name \
         one with --organization",
    )
}

async fn selected(dashboard: &Dashboard) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Current {
        organization: Option<Organization>,
    }
    if let Some(named) = named_by_environment()? {
        return Ok(Some(named));
    }
    let current: Current = dashboard.get(CURRENT_TOKEN).await?;
    Ok(current
        .organization
        .and_then(|organization| uuid(&organization.id)))
}

/// Where the dashboard says what the access token is, whom it acts as and its default
/// organization, whatever the token's permissions are.
pub const CURRENT_TOKEN: &str = "/api/account/tokens/current";

/// Where the dashboard says whether the access token works in the organization with this ID.
pub fn token_in(organization: &str) -> String {
    format!("{CURRENT_TOKEN}/organizations/{organization}")
}

pub fn named_by_environment() -> Result<Option<String>> {
    named(std::env::var("STOGAS_ORG").ok().as_deref())
}

/// The organization that `STOGAS_ORG` names; none when it is unset or empty.
fn named(value: Option<&str>) -> Result<Option<String>> {
    match value {
        None | Some("") => Ok(None),
        Some(value) => parse_organization(value)
            .map(Some)
            .map_err(|problem| anyhow!("STOGAS_ORG: {problem}")),
    }
}

/// An organization of the account, and what keeps the access token out of it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Organization {
    #[serde(rename = "organizationId")]
    id: String,
    #[serde(rename = "organizationName")]
    name: String,
    allow_access_tokens: bool,
    access_denied_by: Option<String>,
    single_sign_on_ready: bool,
}

impl Organization {
    fn name(&self) -> String {
        printable(&self.name)
    }

    /// The name and the ID, and what keeps the access token out.
    pub fn with_id(&self) -> String {
        let named = format!("{} ({})", self.name(), printable(&self.id));
        match self.refusal() {
            Some(refusal) => format!("{named}, {refusal}"),
            None => named,
        }
    }

    /// Whether single sign-on is what lets the access token in.
    fn needs_single_sign_on(&self) -> bool {
        self.allow_access_tokens
            && match self.access_denied_by.as_deref() {
                Some("sso") => true,
                Some("two_factor") => self.single_sign_on_ready,
                _ => false,
            }
    }

    fn needs_two_factor(&self) -> bool {
        self.allow_access_tokens && self.access_denied_by.as_deref() == Some("two_factor")
    }

    /// Why the organization refuses the access token, as `organization_sign_in_refusal` names it.
    fn refusal(&self) -> Option<&'static str> {
        // Nothing else helps where access tokens are refused, so that comes first.
        if !self.allow_access_tokens {
            return Some("doesn't allow your access tokens");
        }
        Some(match self.access_denied_by.as_deref()? {
            "sso" => "requires single sign-on",
            "two_factor" if self.single_sign_on_ready => {
                "requires two-factor authentication or single sign-on"
            }
            "two_factor" => "requires two-factor authentication",
            "address" => "allows only its listed networks",
            "tor" => "doesn't allow Tor",
            "vpn" => "doesn't allow VPNs",
            "hosting" => "doesn't allow hosting providers",
            "country" => "doesn't allow your country",
            "key_lifetime" => "requires a newer access token",
            _ => "doesn't allow this sign-in",
        })
    }
}

const TWO_FACTOR: &str = "To use an organization that requires two-factor authentication, add a \
                          passkey or an authenticator app on your Account page.";

/// The access token in one organization.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Access {
    organization: Organization,
    /// Where the account's owner signs in, when single sign-on is what lets the token in.
    single_sign_on_url: Option<String>,
}

impl Access {
    /// The access token that `dashboard` holds in the organization with this ID.
    pub async fn read(dashboard: &Dashboard, organization: &str) -> Result<Self> {
        dashboard.get(&token_in(organization)).await
    }

    /// What the organization says of an access token that is too old for it, which only a new
    /// token changes.
    pub fn too_old(&self) -> Option<String> {
        let organization = &self.organization;
        (organization.allow_access_tokens
            && organization.access_denied_by.as_deref() == Some("key_lifetime"))
        .then(|| format!("{} requires a newer access token.", organization.name()))
    }
}

/// Makes sure that the access token which `dashboard` holds works in the organization. Where
/// single sign-on is what lets it in, the account's owner signs in on the dashboard's page, which
/// opens here with `browser`, and works on any other device too. The token keeps its secret, so
/// every program that uses it goes on.
pub async fn sign_in(dashboard: &Dashboard, access: Access, browser: bool) -> Result<()> {
    let access = match &access.single_sign_on_url {
        Some(page) => {
            let page = sign_in_page(page, dashboard)?;
            let name = access.organization.name();
            if browser && open_browser(page.as_str()).await {
                eprintln!(
                    "Sign in to {name} in your browser. If it did not open, open this link on \
                     any device:\n{page}"
                );
            } else {
                eprintln!("To sign in to {name}, open this link on any device:\n{page}");
            }
            eprintln!("Waiting for the sign-in. Press Ctrl-C to stop waiting.");
            signed_in_there(dashboard, &access.organization, CHECK_EVERY, WAIT).await?
        }
        None => access,
    };
    let organization = &access.organization;
    if let Some(refusal) = organization.refusal() {
        let help = if organization.needs_two_factor() {
            format!("\n{TWO_FACTOR}")
        } else {
            String::new()
        };
        bail!("{} {refusal}{help}", organization.name());
    }
    eprintln!("Signed in to {}.", organization.name());
    Ok(())
}

/// The dashboard's page for the sign-in. Identity providers send people back only to the clearnet
/// address, so a CLI on the onion address gets that one too, and a browser opens no other page.
fn sign_in_page(page: &str, dashboard: &Dashboard) -> Result<Url> {
    let clearnet = Url::parse(ORIGIN)?.origin();
    Url::parse(page)
        .ok()
        .filter(|page| {
            let origin = page.origin();
            origin == clearnet || origin == dashboard.origin().origin()
        })
        .context("the dashboard sent a sign-in link to another site")
}

/// Asks `every` so often, for `wait` at most, until single sign-on no longer keeps the access
/// token out, and returns what the organization says of the token then.
async fn signed_in_there(
    dashboard: &Dashboard,
    organization: &Organization,
    every: Duration,
    wait: Duration,
) -> Result<Access> {
    let deadline = Instant::now() + wait;
    let mut missed = Missed::default();
    loop {
        sleep(every).await;
        match Access::read(dashboard, &organization.id).await {
            Ok(access) if access.single_sign_on_url.is_none() => return Ok(access),
            Ok(_) => missed = Missed::default(),
            Err(error) if transient(&error) => missed
                .note(error, NO_ANSWER)
                .context("could not check for the sign-in")?,
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            bail!(
                "nobody signed in to {} within {} minutes. The link still works",
                organization.name(),
                wait.as_secs() / 60
            );
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    filtered_count: usize,
    items: Vec<Organization>,
    next_cursor: Option<String>,
}

/// Names the organizations that a new access token does not work in yet, and offers the single
/// sign-on when exactly one of them waits for it. The machine is signed in whatever comes of this.
pub async fn after_sign_in(dashboard: &Dashboard, browser: bool) -> Result<()> {
    let path = format!("/api/organizations?accessDenied=true&limit={PAGE}");
    let page: Page = match dashboard.get(&path).await {
        Ok(page) => page,
        Err(error) => {
            eprintln!("Could not check your organizations: {}", explain(&error));
            return Ok(());
        }
    };
    for line in refusals(&page) {
        eprintln!("{line}");
    }
    let Some(organization) = only_sign_in(&page) else {
        return Ok(());
    };
    if io::stdin().is_terminal()
        && io::stderr().is_terminal()
        && confirm(&format!("Sign in to {} now? [Y/n] ", organization.name()))?
    {
        let access = Access::read(dashboard, &organization.id).await?;
        return sign_in(dashboard, access, browser).await;
    }
    Ok(())
}

/// The organizations that refuse the access token: first the ones that a sign-in lets it into,
/// each with its command, and then what helps with the others.
fn refusals(page: &Page) -> Vec<String> {
    if page.items.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![match page.filtered_count {
        1 => "You can't use the CLI in this organization yet:".to_owned(),
        count => format!("You can't use the CLI in these {count} organizations yet:"),
    }];
    let (waiting, others): (Vec<_>, Vec<_>) = page
        .items
        .iter()
        .partition(|organization| organization.needs_single_sign_on());
    let named: Vec<_> = waiting.into_iter().chain(others).take(NAMED).collect();
    for organization in &named {
        lines.push(format!("  {}", described(organization)));
        if organization.needs_single_sign_on() {
            lines.push(format!(
                "    stogas login --organization {}",
                printable(&organization.id)
            ));
        }
    }
    let more = page.filtered_count.saturating_sub(named.len());
    if more > 0 {
        lines.push(format!(
            "  and {more} more, which `stogas organizations` lists"
        ));
    }
    if page.items.iter().any(Organization::needs_two_factor) {
        lines.push(TWO_FACTOR.to_owned());
    }
    lines
}

/// The one organization that waits for single sign-on, when there is no other.
fn only_sign_in(page: &Page) -> Option<&Organization> {
    let mut waiting = page
        .items
        .iter()
        .filter(|organization| organization.needs_single_sign_on());
    let only = waiting.next()?;
    let all_read = page.items.len() == page.filtered_count;
    (all_read && waiting.next().is_none()).then_some(only)
}

/// An organization's name and what it says of the access token.
fn described(organization: &Organization) -> String {
    format!(
        "{}: {}",
        organization.name(),
        organization.refusal().unwrap_or("signed in")
    )
}

#[derive(clap::Args)]
pub struct Args {
    /// List only organizations with this in their name.
    search: Option<String>,
}

/// Lists the account's organizations, and whether the access token works in each.
pub async fn run(args: &Args, network: &Network) -> Result<()> {
    let dashboard = signed_in(network).await?;
    let search = args.search.as_deref();
    let (mut found, mut waiting) = (false, false);
    list(&dashboard, search, |organization, default| {
        found = true;
        waiting |= organization.needs_single_sign_on();
        Ok(out!("{}", listed(organization, default))?)
    })
    .await?;
    if !found {
        eprintln!(
            "{}",
            if search.is_some() {
                "No organization has that name."
            } else {
                "Your access token covers none of your organizations."
            }
        );
    }
    if waiting {
        eprintln!(
            "To sign in where single sign-on is required, run `stogas login --organization <ID>`."
        );
    }
    Ok(())
}

/// The ID comes first at one width, so the lines align and other commands can take it.
pub fn listed(organization: &Organization, default: bool) -> String {
    format!(
        "{}  {}{}",
        printable(&organization.id),
        described(organization),
        if default { ", default" } else { "" }
    )
}

/// Gives each organization with `search` in its name, and whether commands use it by default, as
/// the pages arrive.
pub async fn list(
    dashboard: &Dashboard,
    search: Option<&str>,
    mut show: impl FnMut(&Organization, bool) -> Result<()> + Send,
) -> Result<()> {
    let default = selected(dashboard).await?;
    let mut cursor: Option<String> = None;
    loop {
        let page: Page = dashboard.get(&page_path(search, cursor.as_deref())).await?;
        for organization in &page.items {
            show(organization, default.as_deref() == Some(&*organization.id))?;
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(());
        }
    }
}

fn page_path(search: Option<&str>, cursor: Option<&str>) -> String {
    form_urlencoded::Serializer::new(format!("/api/organizations?limit={PAGE}"))
        .extend_pairs(search.map(|search| ("search", search)))
        .extend_pairs(cursor.map(|cursor| ("cursor", cursor)))
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::fake::answering;
    use serde_json::{Value, json};

    const ID: &str = "018f6f6e-0000-7000-8000-000000000001";
    const STATE: &str =
        "GET /api/account/tokens/current/organizations/018f6f6e-0000-7000-8000-000000000001";

    #[test]
    fn reads_the_organization_that_the_environment_names() {
        assert_eq!(named(None).unwrap(), None);
        assert_eq!(named(Some("")).unwrap(), None);
        assert_eq!(named(Some(ID)).unwrap().as_deref(), Some(ID));
        // A value that is no ID stops the command; it never falls back to another organization.
        let error = named(Some("acme")).unwrap_err().to_string();
        assert!(error.starts_with("STOGAS_ORG: "), "{error}");
    }

    fn organization(number: usize, refusal: Option<&str>, ready: bool) -> Value {
        json!({
            "allowAccessTokens": true,
            "isActive": true,
            "keyLifetimeDays": null,
            "organizationId": format!("018f6f6e-0000-7000-8000-{number:012}"),
            "organizationName": format!("Team {number}"),
            "organizationPicture": null,
            "accessDeniedBy": refusal,
            "singleSignOnReady": ready,
        })
    }

    /// An organization that refuses every access token of the member.
    fn closed(number: usize) -> Value {
        let mut closed = organization(number, Some("sso"), true);
        closed["allowAccessTokens"] = json!(false);
        closed
    }

    fn page(items: &[Value], count: usize) -> Page {
        serde_json::from_value(json!({
            "items": items, "nextCursor": null, "filteredCount": count, "total": count,
        }))
        .unwrap()
    }

    fn access(number: usize, refusal: Option<&str>, url: Option<&str>) -> Value {
        json!({
            "token": { "id": "019a0000-0000-7000-8000-000000000001", "name": "Laptop" },
            "organization": organization(number, refusal, refusal == Some("sso")),
            "singleSignOnUrl": url,
        })
    }

    #[test]
    fn says_why_an_organization_refuses_the_token() {
        for (value, refusal) in [
            (organization(1, None, true), None),
            (
                organization(1, Some("sso"), true),
                Some("requires single sign-on"),
            ),
            (
                organization(1, Some("two_factor"), true),
                Some("requires two-factor authentication or single sign-on"),
            ),
            (
                organization(1, Some("two_factor"), false),
                Some("requires two-factor authentication"),
            ),
            (
                organization(1, Some("tor"), false),
                Some("doesn't allow Tor"),
            ),
            (
                organization(1, Some("a rule from a newer dashboard"), false),
                Some("doesn't allow this sign-in"),
            ),
            (closed(1), Some("doesn't allow your access tokens")),
        ] {
            let read: Organization = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(read.refusal(), refusal, "{value}");
        }
    }

    #[test]
    fn names_the_organizations_that_a_sign_in_lets_the_token_into_first() {
        assert_eq!(refusals(&page(&[], 0)), Vec::<String>::new());
        let one = page(&[organization(1, Some("sso"), true)], 1);
        assert_eq!(
            refusals(&one),
            [
                "You can't use the CLI in this organization yet:",
                "  Team 1: requires single sign-on",
                "    stogas login --organization 018f6f6e-0000-7000-8000-000000000001",
            ]
        );
        assert_eq!(only_sign_in(&one).unwrap().name(), "Team 1");

        let many = page(
            &[
                organization(1, Some("two_factor"), false),
                closed(2),
                organization(3, Some("address"), false),
                organization(4, Some("country"), false),
                organization(5, Some("two_factor"), true),
                organization(6, Some("sso"), true),
            ],
            6,
        );
        assert_eq!(
            refusals(&many),
            [
                "You can't use the CLI in these 6 organizations yet:",
                "  Team 5: requires two-factor authentication or single sign-on",
                "    stogas login --organization 018f6f6e-0000-7000-8000-000000000005",
                "  Team 6: requires single sign-on",
                "    stogas login --organization 018f6f6e-0000-7000-8000-000000000006",
                "  Team 1: requires two-factor authentication",
                "  Team 2: doesn't allow your access tokens",
                "  Team 3: allows only its listed networks",
                "  and 1 more, which `stogas organizations` lists",
                TWO_FACTOR,
            ]
        );
        // A person who waits for several signs in where they use the CLI, one at a time.
        assert!(only_sign_in(&many).is_none());
        // Among hundreds, one page cannot say that no other waits.
        let partial = page(&[organization(1, Some("sso"), true)], 300);
        assert!(only_sign_in(&partial).is_none());
        assert!(
            refusals(&partial)
                .contains(&"  and 299 more, which `stogas organizations` lists".to_owned())
        );
        assert!(only_sign_in(&page(&[closed(1)], 1)).is_none());
    }

    #[tokio::test]
    async fn waits_for_the_sign_in_and_reports_what_the_organization_says_then() {
        let waiting = access(1, Some("sso"), Some("https://app.stogas.ai/sso"));
        let organization =
            || serde_json::from_value::<Organization>(organization(1, Some("sso"), true)).unwrap();
        let every = Duration::from_millis(1);
        let (dashboard, asked) = answering(vec![
            Some((200, waiting.clone())),
            // Neither a lost answer nor a busy dashboard ends the wait.
            None,
            Some((503, json!({ "message": "Unavailable" }))),
            Some((429, json!({ "message": "Too many requests" }))),
            Some((200, access(1, None, None))),
        ])
        .await;
        let access_then = signed_in_there(&dashboard, &organization(), every, WAIT)
            .await
            .unwrap();
        assert_eq!(access_then.organization.refusal(), None);
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked, vec![(STATE.to_owned(), Value::Null); 5]);

        // A token that was deleted during the wait ends it at once.
        let (dashboard, _) = answering(vec![Some((
            401,
            json!({ "message": "This access token was deleted.", "code": "AUTH_REQUIRED" }),
        ))])
        .await;
        let error = signed_in_there(&dashboard, &organization(), every, WAIT)
            .await
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .starts_with("This access token was deleted.")
        );

        let (dashboard, _) = answering(vec![Some((200, waiting))]).await;
        let error = signed_in_there(&dashboard, &organization(), every, Duration::ZERO)
            .await
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "nobody signed in to Team 1 within 0 minutes. The link still works"
        );
    }

    #[tokio::test]
    async fn succeeds_only_where_the_token_works() {
        let (dashboard, _) = answering(Vec::new()).await;
        for (value, refusal) in [
            (access(1, None, None), None),
            (
                access(1, Some("address"), None),
                Some("Team 1 allows only its listed networks".to_owned()),
            ),
            (
                access(1, Some("two_factor"), None),
                Some(format!(
                    "Team 1 requires two-factor authentication\n{TWO_FACTOR}"
                )),
            ),
        ] {
            let access: Access = serde_json::from_value(value).unwrap();
            let result = sign_in(&dashboard, access, false).await;
            assert_eq!(result.err().map(|error| error.to_string()), refusal);
        }
    }

    #[tokio::test]
    async fn opens_only_the_dashboards_own_page() {
        let (dashboard, _) = answering(Vec::new()).await;
        let own = dashboard.origin().join("/sso?organization=a").unwrap();
        for page in ["https://app.stogas.ai/sso?organization=a", own.as_str()] {
            assert_eq!(sign_in_page(page, &dashboard).unwrap().as_str(), page);
        }
        for page in [
            "https://app.stogas.ai.example.com/sso",
            "http://app.stogas.ai/sso",
            "https://example.com/sso",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "/sso",
            "",
        ] {
            assert!(sign_in_page(page, &dashboard).is_err(), "{page}");
        }
    }

    #[tokio::test]
    async fn lists_every_page_with_the_default_organization() {
        let (dashboard, asked) = answering(vec![
            Some((
                200,
                json!({ "account": null, "token": {}, "organization": organization(2, None, false) }),
            )),
            Some((
                200,
                json!({
                    "items": [organization(1, Some("sso"), true), organization(2, None, false)],
                    "nextCursor": "a+b/c=", "filteredCount": 3, "total": 300,
                }),
            )),
            Some((
                200,
                json!({
                    "items": [closed(3)], "nextCursor": null, "filteredCount": 3, "total": 300,
                }),
            )),
        ])
        .await;
        let mut lines = Vec::new();
        list(&dashboard, Some("team & co"), |organization, default| {
            lines.push(listed(organization, default));
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            lines,
            [
                "018f6f6e-0000-7000-8000-000000000001  Team 1: requires single sign-on",
                "018f6f6e-0000-7000-8000-000000000002  Team 2: signed in, default",
                "018f6f6e-0000-7000-8000-000000000003  Team 3: doesn't allow your access tokens",
            ]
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
                "GET /api/account/tokens/current",
                "GET /api/organizations?limit=100&search=team+%26+co",
                "GET /api/organizations?limit=100&search=team+%26+co&cursor=a%2Bb%2Fc%3D",
            ]
        );
    }
}
