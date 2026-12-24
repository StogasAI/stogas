//! Saved cards and automatic reload: the organization's cards, Stripe's page that saves one, a
//! payment with a saved card, and the reload that charges the cards when the balance is low.

use crate::{
    account::{read_line, signed_in},
    dashboard::{Dashboard, printable},
    organizations::default_organization,
    topup::{self, Missed, Next, Payment},
};
use anyhow::{Context as _, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::{self, IsTerminal as _},
    time::{Duration, SystemTime},
};
use stogas::network::Network;
use stogas_sigstore::rfc3339;

#[derive(clap::Subcommand)]
pub enum Command {
    /// List the saved cards and automatic reload.
    List {
        /// Print the dashboard API's answer as JSON, for a program.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        scope: Scope,
    },
    /// Save a card on Stripe's page.
    Add {
        /// Exit after the page's link instead of waiting for the card.
        #[arg(long)]
        no_wait: bool,
        #[command(flatten)]
        scope: Scope,
    },
    /// Remove a saved card.
    Remove {
        /// The card's last four digits or its ID.
        card: String,
        #[command(flatten)]
        scope: Scope,
    },
    /// Turn automatic reload on, change it, or turn it off.
    Reload {
        #[command(subcommand)]
        command: ReloadCommand,
    },
}

#[derive(clap::Subcommand)]
pub enum ReloadCommand {
    /// Turn automatic reload on, or change what it adds and the cards it charges.
    On {
        /// Credit that each reload adds in US dollars, such as 25.
        #[arg(value_parser = parse_cents)]
        amount: String,
        /// The balance in US dollars below which a reload starts.
        #[arg(long, value_parser = parse_cents)]
        below: String,
        /// A saved card to charge, by its last four digits or its ID. Repeat it for the cards to
        /// try next when a card is declined.
        #[arg(long = "card", required = true)]
        cards: Vec<String>,
        /// Accept the agreement that the command prints, without the question.
        #[arg(long)]
        agree: bool,
        #[command(flatten)]
        scope: Scope,
    },
    /// Turn automatic reload off.
    Off(Scope),
}

#[derive(clap::Args)]
pub struct Scope {
    /// The organization's ID; without it, the one that `STOGAS_ORG` names, or else the first
    /// organization you joined.
    #[arg(long, value_parser = topup::parse_organization)]
    organization: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct State {
    cards: Vec<Card>,
    reload: Option<Reload>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Card {
    id: String,
    /// What to call the card, such as Visa ending in 4242.
    label: String,
    last4: String,
    exp_month: Option<u32>,
    exp_year: Option<u32>,
    /// What is wrong with the card and what to do about it.
    detail: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reload {
    state: String,
    /// Why it is paused, when its settings start to apply, or what holds its next charge.
    detail: Option<String>,
    threshold_usd: String,
    amount_usd: String,
    cards: Vec<String>,
    /// When it changed last, so that a change never replaces what another member saved since.
    updated_at: String,
}

pub async fn run(command: Command, network: &Network) -> Result<()> {
    let dashboard = signed_in(network).await?;
    match command {
        Command::List { json: true, scope } => {
            let base = base(&dashboard, scope).await?;
            let state: Value = dashboard.get(&format!("{base}/cards")).await?;
            out!("{state}")?;
        }
        Command::List { json: false, scope } => {
            let base = base(&dashboard, scope).await?;
            for line in listing(&state(&dashboard, &base).await?) {
                out!("{line}")?;
            }
        }
        Command::Add { no_wait, scope } => {
            add(&dashboard, &base(&dashboard, scope).await?, no_wait).await?;
        }
        Command::Remove { card, scope } => {
            let base = base(&dashboard, scope).await?;
            let before = state(&dashboard, &base).await?;
            let card = choose(&before.cards, &card)?;
            let path = format!("{base}/cards/{}", card.id);
            let after: State = dashboard.delete(&path).await?;
            out!("{}", removed(&before, card, &after))?;
        }
        Command::Reload {
            command:
                ReloadCommand::On {
                    amount,
                    below,
                    cards,
                    agree,
                    scope,
                },
        } => {
            let base = base(&dashboard, scope).await?;
            turn_on(&dashboard, &base, &amount, &below, &cards, agree).await?;
        }
        Command::Reload {
            command: ReloadCommand::Off(scope),
        } => {
            let base = base(&dashboard, scope).await?;
            let _: Value = dashboard.delete(&format!("{base}/reload")).await?;
            out!("Automatic reload is off.")?;
        }
    }
    Ok(())
}

/// Turns automatic reload on with these amounts and cards, once the member agreed to it.
async fn turn_on(
    dashboard: &Dashboard,
    base: &str,
    amount: &str,
    below: &str,
    cards: &[String],
    agree: bool,
) -> Result<()> {
    let state = state(dashboard, base).await?;
    let chosen = cards
        .iter()
        .map(|card| choose(&state.cards, card))
        .collect::<Result<Vec<_>>>()?;
    let agreement: Agreement = dashboard
        .get(&format!(
            "{base}/reload/agreement?amountUsd={amount}&thresholdUsd={below}"
        ))
        .await?;
    out!("{}", printable(&agreement.agreement))?;
    out!(
        "Cards: {}",
        chosen
            .iter()
            .map(|card| printable(&card.label))
            .collect::<Vec<_>>()
            .join(", then ")
    )?;
    if !agree {
        if !io::stdin().is_terminal() {
            usage!("add --agree to accept this agreement");
        }
        if read_line("Type yes to agree: ")? != "yes" {
            bail!("automatic reload did not change");
        }
    }
    let body = json!({
        "consent": true,
        "settings": {
            "amountUsd": amount,
            "thresholdUsd": below,
            "cards": chosen.iter().map(|card| &card.id).collect::<Vec<_>>(),
        },
        "updatedAt": state.reload.as_ref().map(|reload| &reload.updated_at),
    });
    let saved: State = dashboard.put(&format!("{base}/reload"), &body).await?;
    out!("{}", reload_line(saved.reload.as_ref()))?;
    Ok(())
}

async fn base(dashboard: &Dashboard, scope: Scope) -> Result<String> {
    let organization = match scope.organization {
        Some(organization) => organization,
        None => default_organization(dashboard).await?,
    };
    Ok(format!("/api/{organization}/funding"))
}

async fn state(dashboard: &Dashboard, base: &str) -> Result<State> {
    dashboard.get(&format!("{base}/cards")).await
}

/// What a card pays for an amount of credit, and what paying it agrees to, as the dashboard
/// states them.
#[derive(Deserialize)]
struct Price {
    #[serde(rename = "creditUsd")]
    credit: String,
    #[serde(rename = "feeUsd")]
    fee: String,
    #[serde(rename = "taxUsd")]
    tax: String,
    #[serde(rename = "totalUsd")]
    total: String,
    agreement: String,
    #[serde(rename = "termsUrl")]
    terms: String,
}

/// What turning automatic reload on with its amounts agrees to, as the dashboard states it.
#[derive(Deserialize)]
struct Agreement {
    agreement: String,
}

/// The total and its parts, with sales tax only where the organization pays it.
fn price_line(price: &Price) -> String {
    let credit = money(&price.credit);
    let fees = money(&price.fee);
    let parts = match topup::cents(&price.tax) {
        Some(0) => format!("{credit} of credit and {fees} in fees"),
        _ => format!(
            "{credit} of credit, {fees} in fees and {} of sales tax",
            money(&price.tax)
        ),
    };
    format!("The total is {}: {parts}.", money(&price.total))
}

/// What the dashboard says of a payment with a saved card, each time the command asks.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Paid {
    /// The bank's page, while the payer still has to confirm the payment there.
    redirect_url: Option<String>,
    /// The payment, once the bank answered.
    payment: Option<Payment>,
}

impl Paid {
    /// What to tell the payer, and whether the payment can still change.
    fn progress(&self) -> Result<(String, Next)> {
        Ok(match (&self.redirect_url, &self.payment) {
            (Some(url), _) if !bank_page(url) => {
                bail!("the dashboard returned an unexpected confirmation page")
            }
            (Some(_), _) => (
                "Your bank asks you to confirm this payment. Open this page in a browser:"
                    .to_owned(),
                Next::Wait,
            ),
            (None, Some(payment)) => topup::describe(payment),
            // Stripe has not said what came of the payment.
            (None, None) => ("Your payment is processing.".to_owned(), Next::Wait),
        })
    }
}

/// Pays for the credit with a saved card, once the payer read the dashboard's price and agreed,
/// and follows the payment until its credit is added, or without `wait` until its first answer.
///
/// The payment names the total that the payer agreed to, so the dashboard charges no other one.
/// Its key makes the same request charge the card once, however often it goes out. So the command
/// asks again until it learns what came of the payment: a payer who starts another one because
/// this one seemed to fail would pay twice.
pub async fn pay(
    dashboard: &Dashboard,
    base: &str,
    card: &str,
    amount: &str,
    wait: bool,
) -> Result<()> {
    if !io::stdin().is_terminal() {
        usage!("pay with a saved card in a terminal, where you can read the total and agree");
    }
    let state = state(dashboard, base).await?;
    let card = choose(&state.cards, card)?;
    out!("Paying with {}.", printable(&card.label))?;
    let path = format!("{base}/cards/{}/pay", card.id);
    let every = wait.then_some(topup::CHECK_EVERY);
    charge(dashboard, base, &path, amount, every, &read_line).await
}

/// Why the command ends before it knows whether the card was charged.
const UNCHECKED: &str =
    "could not check the payment; look at the Balance page before you pay again";

/// Sends the payment that the payer agrees to, and asks for its outcome `every` so long, or
/// without it only until the first answer.
async fn charge(
    dashboard: &Dashboard,
    base: &str,
    path: &str,
    amount: &str,
    every: Option<Duration>,
    ask: &(impl Fn(&str) -> Result<String> + Sync),
) -> Result<()> {
    let mut request = agreed_payment(dashboard, base, amount, ask).await?;
    let mut said = String::new();
    let mut missed = Missed::default();
    // Whether a request can have charged the card, which no later refusal undoes.
    let mut open = false;
    loop {
        let answer: Result<Paid> = topup::with_location(dashboard, base, async || {
            dashboard.post(path, &request).await
        })
        .await;
        match answer {
            Ok(paid) => {
                missed = Missed::default();
                let (status, next) = paid.progress()?;
                if status != said {
                    out!("{status}")?;
                    if let Some(url) = &paid.redirect_url {
                        topup::print_link(url)?;
                    }
                    if said.is_empty() && next == Next::Wait && every.is_some() {
                        out!("{}", topup::WAITING)?;
                    }
                    said = status;
                }
                match next {
                    Next::Done => return Ok(()),
                    Next::Stop => bail!(topup::NO_CREDIT),
                    Next::Wait if every.is_none() => return Ok(()),
                    Next::Wait => open = true,
                }
            }
            // The sales tax or the fee changed after the payer read the total.
            Err(error) if topup::has_code(&error, "CARD_PRICE_CHANGED") => {
                eprintln!("{error}");
                request = agreed_payment(dashboard, base, amount, ask).await?;
                continue;
            }
            // Too many requests say nothing of a payment that an earlier request started.
            Err(error) if topup::unanswered(&error) || (open && topup::transient(&error)) => {
                open = true;
                missed
                    .note(error, "No answer yet. Still checking, so don't pay again.")
                    .context(UNCHECKED)?;
            }
            Err(error) if open && !topup::has_code(&error, "CARD_PAYMENT_ENDED") => {
                return Err(error).context(UNCHECKED);
            }
            Err(error) => return Err(error),
        }
        tokio::time::sleep(every.unwrap_or(topup::CHECK_EVERY)).await;
    }
}

/// Shows what the credit costs now and what paying agrees to, and returns the request that pays
/// that total once the payer agreed.
async fn agreed_payment(
    dashboard: &Dashboard,
    base: &str,
    amount: &str,
    ask: &(impl Fn(&str) -> Result<String> + Sync),
) -> Result<Value> {
    let price: Price = dashboard
        .get(&format!("{base}/card/price?creditUsd={amount}"))
        .await?;
    out!("{}", price_line(&price))?;
    out!(
        "{} The Terms: {}",
        printable(&price.agreement),
        printable(&price.terms)
    )?;
    let total = money(&price.total);
    if ask(&format!("Type yes to pay {total}: "))? != "yes" {
        bail!("nothing was paid");
    }
    Ok(json!({
        "creditUsd": amount,
        "totalUsd": price.total,
        "idempotencyKey": payment_key()?,
    }))
}

/// A random UUID (version 4), which names one payment with a saved card.
fn payment_key() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).context("cannot make a key for the payment")?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// The link goes into a terminal escape sequence, so it must be Stripe's and plain text.
fn bank_page(url: &str) -> bool {
    url.strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|host| host == "stripe.com" || host.ends_with(".stripe.com"))
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Opens Stripe's page that saves a card, and waits until it saved one or closed, unless the
/// caller only wants the page.
async fn add(dashboard: &Dashboard, base: &str, no_wait: bool) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Page {
        id: String,
        url: String,
        expires_at: String,
    }
    #[derive(Deserialize)]
    struct Returned {
        saved: bool,
        cards: State,
    }
    let earlier: HashSet<String> = state(dashboard, base)
        .await?
        .cards
        .into_iter()
        .map(|card| card.id)
        .collect();
    let page: Page = dashboard
        .post(&format!("{base}/cards/setup"), &json!({}))
        .await?;
    if !topup::stripe_page(&page.url) {
        bail!("the dashboard returned an unexpected page");
    }
    let closes = rfc3339::unix_time(&page.expires_at)
        .map(|time| SystemTime::UNIX_EPOCH + time)
        .context("the dashboard sent an unexpected expiry date")?;
    out!("Save your card on this page:")?;
    topup::print_link(&page.url)?;
    if no_wait {
        return Ok(());
    }
    out!("Waiting for the card. Press Ctrl-C to stop waiting.")?;
    let path = format!("{base}/cards/setup/{}/refresh", page.id);
    let mut missed = Missed::default();
    loop {
        tokio::time::sleep(topup::CHECK_EVERY).await;
        let returned: Returned = match dashboard.post(&path, &json!({})).await {
            Ok(returned) => returned,
            Err(error) if topup::transient(&error) => {
                missed
                    .note(error, topup::NO_ANSWER)
                    .context("could not check for the card; `stogas cards list` shows it")?;
                continue;
            }
            Err(error) => return Err(error),
        };
        missed = Missed::default();
        if returned.saved {
            let saved = returned
                .cards
                .cards
                .iter()
                .find(|card| !earlier.contains(&card.id));
            let Some(card) = saved else {
                return Ok(out!("Saved the card.")?);
            };
            out!("Saved {}.", printable(&card.label))?;
            // A card that its bank or a dispute stopped saves with its status.
            if let Some(detail) = &card.detail {
                out!("{}", printable(detail))?;
            }
            return Ok(());
        }
        if SystemTime::now() > closes + topup::CARD_SWEEP {
            bail!("the page closed without a card; run the command again to save one");
        }
    }
}

/// The card that `named` picks: its ID, or the last four digits when one saved card has them.
fn choose<'a>(cards: &'a [Card], named: &str) -> Result<&'a Card> {
    if let Some(card) = cards
        .iter()
        .find(|card| card.id.eq_ignore_ascii_case(named))
    {
        return Ok(card);
    }
    let matching: Vec<_> = cards.iter().filter(|card| card.last4 == named).collect();
    match matching.as_slice() {
        [card] => Ok(card),
        [] if cards.is_empty() => {
            usage!("the organization has no saved card; save one with `stogas cards add`")
        }
        [] => usage!(
            "no saved card ends in or has the ID {}; `stogas cards list` shows them",
            printable(named)
        ),
        _ => usage!(
            "several saved cards end in {}; name one by its ID from `stogas cards list`",
            printable(named)
        ),
    }
}

/// What came of removing a card. Automatic reload pauses once it can charge no other card.
fn removed(before: &State, card: &Card, after: &State) -> String {
    let state = |state: &State| state.reload.as_ref().map(|reload| reload.state.clone());
    let said = format!("Removed {}.", printable(&card.label));
    match state(after) {
        Some(now) if state(before).as_ref() != Some(&now) => {
            format!("{said} Automatic reload is {}.", printable(&now))
        }
        _ => said,
    }
}

/// Whether automatic reload is on, with what the dashboard says about it.
fn reload_line(reload: Option<&Reload>) -> String {
    let Some(reload) = reload else {
        return "Automatic reload is off.".to_owned();
    };
    let state = format!("Automatic reload is {}.", printable(&reload.state));
    match &reload.detail {
        Some(detail) => format!("{state} {}", printable(detail)),
        None => state,
    }
}

/// The cards with their ID and what is wrong with them, then automatic reload and its settings,
/// which it keeps while it is off or paused.
fn listing(state: &State) -> Vec<String> {
    if state.cards.is_empty() {
        return vec!["No saved cards. Save one with `stogas cards add`.".to_owned()];
    }
    let mut lines = Vec::new();
    for card in &state.cards {
        let expires = match (card.exp_month, card.exp_year) {
            (Some(month), Some(year)) => format!(", expires {month:02}/{year}"),
            _ => String::new(),
        };
        lines.push(format!(
            "{}{expires}  {}",
            printable(&card.label),
            printable(&card.id)
        ));
        lines.extend(
            card.detail
                .iter()
                .map(|detail| format!("  {}", printable(detail))),
        );
    }
    lines.push(reload_line(state.reload.as_ref()));
    if let Some(reload) = &state.reload {
        let charged = reload
            .cards
            .iter()
            .filter_map(|id| state.cards.iter().find(|card| card.id == *id))
            .map(|card| printable(&card.label))
            .collect::<Vec<_>>()
            .join(", then ");
        let charge = if charged.is_empty() {
            String::new()
        } else {
            format!(" and charge {charged}")
        };
        lines.push(format!(
            "  Settings: add {} when the balance falls below {}{charge}.",
            money(&reload.amount_usd),
            money(&reload.threshold_usd)
        ));
    }
    lines
}

/// Dollars with cents and thousands apart, as the agreements and the Balance page write amounts.
fn money(amount: &str) -> String {
    let Some(cents) = topup::cents(amount) else {
        return printable(amount);
    };
    let digits = (cents / 100).to_string();
    let mut whole = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            whole.push(',');
        }
        whole.push(digit);
    }
    format!("${whole}.{:02}", cents % 100)
}

/// An amount that the agreement can state exactly: US dollars in whole cents.
fn parse_cents(value: &str) -> Result<String, String> {
    let amount = topup::parse_usd(value)?;
    match amount.split_once('.') {
        Some((_, fraction)) if fraction.len() > 2 => {
            Err("enter US dollars in whole cents, such as 25 or 12.50".into())
        }
        _ => Ok(amount),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::fake::answering;
    use std::sync::Mutex;

    fn card(id: &str, brand: &str, last4: &str) -> Card {
        Card {
            id: id.to_owned(),
            label: format!("{brand} ending in {last4}"),
            last4: last4.to_owned(),
            exp_month: Some(3),
            exp_year: Some(2031),
            detail: None,
        }
    }

    fn reload(state: &str, detail: Option<&str>, cards: &[&str]) -> Reload {
        Reload {
            state: state.to_owned(),
            detail: detail.map(str::to_owned),
            threshold_usd: "5".to_owned(),
            amount_usd: "1000".to_owned(),
            cards: cards.iter().map(|&card| card.to_owned()).collect(),
            updated_at: "2026-12-01T00:00:00.000Z".to_owned(),
        }
    }

    #[test]
    fn writes_dollars_as_the_agreements_do() {
        for (amount, written) in [
            ("25", "$25.00"),
            ("1250.5", "$1,250.50"),
            ("0.01", "$0.01"),
            ("2000", "$2,000.00"),
            ("1999.99", "$1,999.99"),
            ("1000000", "$1,000,000.00"),
        ] {
            assert_eq!(money(amount), written);
        }
    }

    #[test]
    fn takes_reload_amounts_in_whole_cents_only() {
        assert_eq!(parse_cents("$25").as_deref(), Ok("25"));
        assert_eq!(parse_cents("12.50").as_deref(), Ok("12.5"));
        assert_eq!(parse_cents("0.05").as_deref(), Ok("0.05"));
        assert!(parse_cents("5.001").is_err());
        assert!(parse_cents("0").is_err());
    }

    #[test]
    fn picks_a_card_by_its_id_or_by_last_digits_that_one_card_has() {
        let cards = [
            card("0192f3a4-5b6c-7d8e-9f01-23456789abcd", "Visa", "4242"),
            card("0192f3a4-5b6c-7d8e-9f01-23456789abce", "Mastercard", "4444"),
            card("0192f3a4-5b6c-7d8e-9f01-23456789abcf", "Amex", "4444"),
        ];
        assert_eq!(choose(&cards, "4242").unwrap().id, cards[0].id);
        assert_eq!(
            choose(&cards, "0192F3A4-5B6C-7D8E-9F01-23456789ABCF")
                .unwrap()
                .id,
            cards[2].id
        );
        let several = choose(&cards, "4444").err().unwrap().to_string();
        assert!(
            several.contains("several saved cards end in 4444"),
            "{several}"
        );
        let none = choose(&cards, "1111").err().unwrap().to_string();
        assert!(none.contains("no saved card"), "{none}");
        let empty = choose(&[], "4242").err().unwrap().to_string();
        assert!(empty.contains("stogas cards add"), "{empty}");
    }

    #[test]
    fn lists_what_the_dashboard_says_of_each_card_and_the_reload() {
        let mut cards = vec![
            card("a", "Visa", "4242"),
            card("b", "Backup", "4444"),
            card("c", "Card", "0005"),
        ];
        cards[1].detail = Some("Declined. Use another card.".to_owned());
        cards[2].exp_month = None;
        let mut state = State {
            cards,
            reload: Some(reload(
                "paused",
                Some("No selected card can be charged."),
                &["b", "a"],
            )),
        };
        let cards = [
            "Visa ending in 4242, expires 03/2031  a",
            "Backup ending in 4444, expires 03/2031  b",
            "  Declined. Use another card.",
            "Card ending in 0005  c",
        ];
        let settings = "  Settings: add $1,000.00 when the balance falls below $5.00 and charge \
                        Backup ending in 4444, then Visa ending in 4242.";
        for (named, detail, line) in [
            (
                "paused",
                Some("No selected card can be charged."),
                "Automatic reload is paused. No selected card can be charged.",
            ),
            (
                "on",
                Some("It will start at 2026-12-22 15:42 UTC."),
                "Automatic reload is on. It will start at 2026-12-22 15:42 UTC.",
            ),
            ("on", None, "Automatic reload is on."),
            ("off", None, "Automatic reload is off."),
        ] {
            state.reload = Some(reload(named, detail, &["b", "a"]));
            let lines = listing(&state);
            assert_eq!(lines[..cards.len()], cards);
            assert_eq!(lines[cards.len()..], [line, settings]);
        }
        // Every selected card was removed, and the settings stay.
        state.reload = Some(reload("paused", None, &[]));
        assert_eq!(
            listing(&state)[cards.len()..],
            [
                "Automatic reload is paused.",
                "  Settings: add $1,000.00 when the balance falls below $5.00."
            ]
        );
        state.reload = None;
        assert_eq!(listing(&state)[cards.len()..], ["Automatic reload is off."]);
        state.cards.clear();
        assert_eq!(
            listing(&state),
            ["No saved cards. Save one with `stogas cards add`."]
        );
    }

    /// A member names cards, and the API's texts reach the terminal, so neither can drive it.
    #[test]
    fn prints_no_control_characters_from_the_dashboard() {
        let mut card = card("a\u{1b}", "Ops\u{1b}[2J", "4242");
        card.detail = Some("Declined.\u{7}".to_owned());
        let state = State {
            cards: vec![card],
            reload: Some(reload("on\u{1b}", Some("Held.\u{8}"), &["a\u{1b}"])),
        };
        let lines = listing(&state).join("");
        assert_eq!(lines.matches('\u{fffd}').count(), 6);
        assert!(!lines.chars().any(char::is_control));
    }

    #[test]
    fn says_when_removing_a_card_pauses_the_reload() {
        let state = |state: Option<&str>| State {
            cards: Vec::new(),
            reload: state.map(|state| reload(state, None, &[])),
        };
        let card = card("a", "Visa", "4242");
        assert_eq!(
            removed(&state(Some("on")), &card, &state(Some("paused"))),
            "Removed Visa ending in 4242. Automatic reload is paused."
        );
        // Another card still pays, or automatic reload charged nothing before.
        for (before, after) in [
            (None, None),
            (Some("on"), Some("on")),
            (Some("off"), Some("off")),
            (Some("paused"), Some("paused")),
        ] {
            assert_eq!(
                removed(&state(before), &card, &state(after)),
                "Removed Visa ending in 4242."
            );
        }
    }

    /// The price of $25 of credit with this much sales tax.
    fn price(tax: &str, total: &str) -> (u16, Value) {
        (
            200,
            json!({
                "creditUsd": "25", "feeUsd": "1.56", "taxUsd": tax, "totalUsd": total,
                "agreement": "By paying, you agree.", "termsUrl": "https://stogas.ai/tos",
            }),
        )
    }

    /// An answer to a payment: the bank's page, or the payment in this state, or neither.
    fn answer(page: Option<&str>, state: Option<(&str, Value)>) -> (u16, Value) {
        (
            200,
            json!({
                "id": "a", "redirectUrl": page,
                "payment": state.map(|(state, detail)| json!({
                    "amount": "26.56", "card": { "detail": detail }, "creditUsd": "25",
                    "currency": "USD", "id": "a", "method": "card", "payerIsViewer": true,
                    "provider": "stripe", "providerHold": false, "state": state,
                    "status": "settled",
                })),
            }),
        )
    }

    const BASE: &str = "/api/o/funding";
    const PAY: &str = "/api/o/funding/cards/a/pay";

    #[tokio::test]
    async fn turns_the_reload_on_in_place_of_the_one_that_it_read() {
        let state = |reload: Value| {
            json!({
                "cards": [
                    { "id": "a", "label": "Visa ending in 4242", "last4": "4242" },
                    { "id": "b", "label": "Mastercard ending in 4444", "last4": "4444" },
                ],
                "reload": reload,
            })
        };
        let saved = json!({
            "state": "on", "detail": null, "thresholdUsd": "5", "amountUsd": "25",
            "cards": ["b", "a"], "updatedAt": "2026-12-02T00:00:00.000Z",
        });
        for (before, read) in [
            (Value::Null, Value::Null),
            (saved.clone(), json!("2026-12-02T00:00:00.000Z")),
        ] {
            let (dashboard, asked) = answering(vec![
                Some((200, state(before))),
                Some((
                    200,
                    json!({ "agreement": "We charge a selected card $26.81." }),
                )),
                Some((200, state(saved.clone()))),
            ])
            .await;
            let cards = ["4444".to_owned(), "a".to_owned()];
            turn_on(&dashboard, BASE, "25", "5", &cards, true)
                .await
                .unwrap();
            assert_eq!(
                asked.lock().unwrap()[1..],
                [
                    (
                        format!("GET {BASE}/reload/agreement?amountUsd=25&thresholdUsd=5"),
                        Value::Null
                    ),
                    (
                        format!("PUT {BASE}/reload"),
                        json!({
                            "consent": true,
                            "settings": {
                                "amountUsd": "25", "thresholdUsd": "5", "cards": ["b", "a"],
                            },
                            "updatedAt": read,
                        })
                    ),
                ]
            );
        }
    }

    /// The command must neither charge a total that the payer did not read nor charge a card
    /// twice because an answer was lost.
    #[tokio::test]
    async fn pays_the_total_that_the_payer_agreed_to_and_pays_it_once() {
        let (dashboard, asked) = answering(vec![
            Some(price("0", "26.56")),
            // A state's sales tax began after the payer read the total.
            Some((
                409,
                json!({
                    "code": "CARD_PRICE_CHANGED",
                    "message": "The total is now $28.11. Check it and pay again.",
                }),
            )),
            Some(price("1.55", "28.11")),
            // The answer to a request that can have charged the card is lost, twice.
            None,
            Some((500, json!({ "message": "Internal error" }))),
            Some((
                429,
                json!({ "code": "RATE_LIMITED", "message": "Too many requests." }),
            )),
            Some(answer(Some("https://hooks.stripe.com/3ds"), None)),
            Some(answer(None, None)),
            Some(answer(None, Some(("confirming", Value::Null)))),
            Some(answer(None, Some(("credited", Value::Null)))),
        ])
        .await;
        let prompts = Mutex::new(Vec::new());
        let agree = |prompt: &str| {
            prompts.lock().unwrap().push(prompt.to_owned());
            Ok("yes".to_owned())
        };
        charge(
            &dashboard,
            BASE,
            PAY,
            "25",
            Some(Duration::from_millis(1)),
            &agree,
        )
        .await
        .unwrap();
        assert_eq!(
            prompts.into_inner().unwrap(),
            ["Type yes to pay $26.56: ", "Type yes to pay $28.11: "]
        );
        let asked = asked.lock().unwrap().clone();
        let paid: Vec<_> = asked
            .iter()
            .filter(|(request, _)| request == &format!("POST {PAY}"))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(asked.len(), 10);
        assert_eq!(paid.len(), 8);
        assert_eq!(paid[0]["totalUsd"], "26.56");
        // The new total is another payment, and every later request names that same one.
        assert_ne!(paid[0]["idempotencyKey"], paid[1]["idempotencyKey"]);
        assert_eq!(paid[1]["totalUsd"], "28.11");
        assert!(paid[2..].iter().all(|request| *request == paid[1]));
    }

    #[tokio::test]
    async fn ends_with_what_came_of_a_payment_that_adds_no_credit() {
        let ended = (
            409,
            json!({
                "code": "CARD_PAYMENT_ENDED",
                "message": "That payment ended before it charged your card. Pay again.",
            }),
        );
        let soon = Some(Duration::from_millis(1));
        let refused = (
            403,
            json!({ "code": "INSUFFICIENT_CAPABILITY", "message": "You can't manage billing." }),
        );
        for (typed, every, answers, outcome) in [
            // Without the payer's agreement nothing is sent.
            ("no", soon, vec![], Err("nothing was paid")),
            (
                "yes",
                soon,
                vec![answer(
                    None,
                    Some(("failed", json!("Your card was declined."))),
                )],
                Err(topup::NO_CREDIT),
            ),
            // The payer never confirmed the payment at their bank.
            (
                "yes",
                soon,
                vec![answer(Some("https://hooks.stripe.com/3ds"), None), ended],
                Err("That payment ended before it charged your card. Pay again."),
            ),
            // A refusal of the first request charged nothing. One that comes later says nothing of the
            // payment, which can still charge the card.
            (
                "yes",
                soon,
                vec![refused.clone()],
                Err("You can't manage billing."),
            ),
            (
                "yes",
                soon,
                vec![answer(None, None), refused],
                Err(UNCHECKED),
            ),
            // No page but Stripe's own is shown.
            (
                "yes",
                soon,
                vec![answer(Some("https://example.com/3ds"), None)],
                Err("the dashboard returned an unexpected confirmation page"),
            ),
            // --no-wait ends with the first answer, whatever it says.
            ("yes", None, vec![answer(None, None)], Ok(())),
        ] {
            let sent = answers.len();
            let answers = std::iter::once(price("0", "26.56"))
                .chain(answers)
                .map(Some)
                .collect();
            let (dashboard, asked) = answering(answers).await;
            let result = charge(
                &dashboard,
                BASE,
                PAY,
                "25",
                every,
                &|_| Ok(typed.to_owned()),
            )
            .await
            .map_err(|error| error.to_string());
            assert_eq!(result, outcome.map_err(str::to_owned));
            assert_eq!(asked.lock().unwrap().len(), 1 + sent);
        }
    }

    #[test]
    fn states_the_total_with_its_parts() {
        let price = |tax: &str, total: &str| Price {
            credit: "1000".to_owned(),
            fee: "50.31".to_owned(),
            tax: tax.to_owned(),
            total: total.to_owned(),
            agreement: String::new(),
            terms: String::new(),
        };
        assert_eq!(
            price_line(&price("0", "1050.31")),
            "The total is $1,050.31: $1,000.00 of credit and $50.31 in fees."
        );
        assert_eq!(
            price_line(&price("4.4", "1054.71")),
            "The total is $1,054.71: $1,000.00 of credit, $50.31 in fees and $4.40 of sales tax."
        );
    }

    #[test]
    fn opens_only_stripes_pages_for_a_bank_confirmation() {
        assert!(bank_page("https://hooks.stripe.com/3d_secure_2/hosted?x=1"));
        assert!(bank_page("https://stripe.com/a"));
        for url in [
            "http://hooks.stripe.com/a",
            "https://stripe.com.example.org/a",
            "https://examplestripe.com/a",
            "https://hooks.stripe.com/a\x1b]8;;",
            "https://hooks.stripe.com/a b",
        ] {
            assert!(!bank_page(url), "{url}");
        }
    }
}
