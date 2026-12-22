//! Saved cards and automatic reload: the organization's cards, Stripe's page that saves one, a
//! payment with a saved card, and the reload that charges the cards when the balance is low.

use crate::{
    account::{default_organization, read_line, signed_in},
    dashboard::{Dashboard, printable},
    topup::{self, Next, Payment},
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
    /// The name that a member gave the card.
    name: Option<String>,
    brand: Option<String>,
    last4: String,
    /// The phone wallet that the card was saved from, whose device number `last4` can be.
    wallet: Option<String>,
    exp_month: Option<u32>,
    exp_year: Option<u32>,
    problem: Option<String>,
    /// When banks declined the card as often as card networks allow, the time it can pay again.
    retry_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reload {
    state: String,
    reason: Option<String>,
    /// When the settings start to apply, while a reload that is on does not charge by them yet.
    starts_at: Option<String>,
    /// What keeps the next charge from being made, while the reload is on.
    problem: Option<String>,
    threshold_usd: String,
    amount_usd: String,
    cards: Vec<String>,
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
            let state = state(&dashboard, &base).await?;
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
                    .map(|card| name(card))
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
            });
            let saved: State = dashboard.put(&format!("{base}/reload"), &body).await?;
            for line in turned_on(&state, &saved) {
                out!("{line}")?;
            }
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
    out!("Paying with {}.", name(card))?;
    let path = format!("{base}/cards/{}/pay", card.id);
    let every = wait.then_some(topup::CHECK_EVERY);
    charge(dashboard, base, &path, amount, every, &read_line).await
}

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
    loop {
        let answer: Result<Paid> = topup::with_location(dashboard, base, async || {
            dashboard.post(path, &request).await
        })
        .await;
        match answer {
            Ok(paid) => {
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
                    Next::Wait => {}
                }
            }
            // The sales tax or the fee changed after the payer read the total.
            Err(error) if topup::has_code(&error, "CARD_PRICE_CHANGED") => {
                eprintln!("{error}");
                request = agreed_payment(dashboard, base, amount, ask).await?;
                continue;
            }
            Err(error) if topup::unanswered(&error) => eprintln!(
                "Could not check the payment: {error:#}. It may have charged your card, so wait, \
                 or look at the Balance page before you pay again."
            ),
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
    loop {
        tokio::time::sleep(topup::CHECK_EVERY).await;
        let returned: Returned = match dashboard.post(&path, &json!({})).await {
            Ok(returned) => returned,
            Err(error) if topup::transient(&error) => {
                eprintln!("Could not check for the card: {error:#}");
                continue;
            }
            Err(error) => return Err(error),
        };
        if returned.saved {
            let saved = returned
                .cards
                .cards
                .iter()
                .find(|card| !earlier.contains(&card.id));
            let Some(card) = saved else {
                return Ok(out!("Saved the card.")?);
            };
            out!("Saved {}.", name(card))?;
            // A card that its bank or a dispute stopped saves with its status.
            if let Some(status) = status(card) {
                out!("{status}")?;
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

/// A card as the Balance page names it, such as Visa ending in 4242, by the name that a member
/// gave it in place of its brand, and with its phone wallet.
fn name(card: &Card) -> String {
    let brand = match card.brand.as_deref() {
        Some("amex") => "American Express",
        Some("cartes_bancaires") => "Cartes Bancaires",
        Some("diners") => "Diners Club",
        Some("discover") => "Discover",
        Some("eftpos_au") => "eftpos",
        Some("interac") => "Interac",
        Some("jcb") => "JCB",
        Some("mastercard") => "Mastercard",
        Some("unionpay") => "UnionPay",
        Some("visa") => "Visa",
        _ => "Card",
    };
    let named = match card.name.as_deref() {
        Some(name) if !name.is_empty() => printable(name),
        _ => brand.to_owned(),
    };
    let wallet = match card.wallet.as_deref() {
        Some("apple_pay") => " · Apple Pay",
        Some("google_pay") => " · Google Pay",
        _ => "",
    };
    format!("{named} ending in {}{wallet}", printable(&card.last4))
}

/// What came of removing a card: automatic reload pauses once it can charge no other card.
fn removed(before: &State, card: &Card, after: &State) -> String {
    let is = |state: &State, named: &str| {
        state
            .reload
            .as_ref()
            .is_some_and(|reload| reload.state == named)
    };
    let mut said = format!("Removed {}.", name(card));
    if is(before, "on") && is(after, "paused") {
        said.push_str(" Automatic reload is paused, because it can charge no other card.");
    }
    said
}

/// What came of turning automatic reload on or changing it: when it starts, or when higher amounts
/// of a reload that was on apply, and what keeps its next charge from being made.
fn turned_on(before: &State, saved: &State) -> Vec<String> {
    let reload = saved.reload.as_ref();
    let was_on = before
        .reload
        .as_ref()
        .is_some_and(|reload| reload.state == "on");
    let mut lines = vec![
        match reload.and_then(|reload| reload.starts_at.as_deref()) {
            None => "Automatic reload is on.".to_owned(),
            Some(at) if was_on => format!(
                "Automatic reload is on. The higher amounts will apply from {}.",
                minute(at)
            ),
            Some(at) => format!(
                "Automatic reload will start at {}, once its confirmation email goes out. To add \
                 credit now, run `stogas topup`.",
                minute(at)
            ),
        },
    ];
    lines.extend(
        reload
            .and_then(|reload| reload.problem.as_deref())
            .map(charge_problem),
    );
    lines
}

/// The cards with their status and ID, then whether automatic reload is on and what it does.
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
        lines.push(format!("{}{expires}  {}", name(card), printable(&card.id)));
        lines.extend(status(card).map(|status| format!("  {status}")));
    }
    let Some(reload) = &state.reload else {
        lines.push("Automatic reload is off.".to_owned());
        return lines;
    };
    let on = reload.state == "on";
    let charged = reload
        .cards
        .iter()
        .filter_map(|id| state.cards.iter().find(|card| card.id == *id))
        .map(name)
        .collect::<Vec<_>>()
        .join(", then ");
    // A reload that is off or paused keeps its settings, which `stogas cards reload on` takes again.
    let does = format!(
        "It {} {} when the balance {} below {}{}.",
        if on { "adds" } else { "last added" },
        money(&reload.amount_usd),
        if on { "falls" } else { "fell" },
        money(&reload.threshold_usd),
        match (charged.is_empty(), on) {
            (true, _) => String::new(),
            (false, true) => format!(" and charges {charged}"),
            (false, false) => format!(" and charged {charged}"),
        }
    );
    match (reload.state.as_str(), reload.reason.as_deref()) {
        ("on", _) => {
            lines.push(format!("Automatic reload is on. {does}"));
            lines.extend(
                reload
                    .starts_at
                    .as_deref()
                    .map(|at| format!("  These settings apply from {}.", minute(at))),
            );
            lines.extend(
                reload
                    .problem
                    .as_deref()
                    .map(|problem| format!("  {}", charge_problem(problem))),
            );
        }
        ("paused", Some(reason)) => {
            lines.push(format!("Automatic reload is paused. {}", pause(reason)));
            lines.push(format!("  {does}"));
        }
        _ => {
            lines.push("Automatic reload is off.".to_owned());
            lines.push(format!("  {does}"));
        }
    }
    lines
}

/// The most credit that one card adds in 24 hours, as the dashboard API's description of card
/// payments states.
const CARD_CREDIT_PER_DAY: &str = "$10,000";

/// How long automatic reload skips a card after its bank declined it or Stripe could not charge
/// it, as the dashboard API's description of saved cards states.
const RELOAD_CARD_REST_HOURS: u32 = 72;

/// A card's status and what a member can do about it, as the Balance page states them, or nothing
/// while it can pay. A card that its bank declined as often as card networks allow says when it
/// can pay again, unless it needs replacing whatever declined it.
fn status(card: &Card) -> Option<String> {
    let replace = matches!(
        card.problem.as_deref(),
        Some("card_expired" | "card_unusable")
    );
    let waits = card.retry_at.as_deref().filter(|_| !replace);
    let label = if waits.is_some() {
        "Declined"
    } else {
        match card.problem.as_deref() {
            None => return None,
            Some("authentication_required") => "Confirmation needed",
            Some("card_expired") => "Expired",
            Some("payment_failed") => "Failed",
            // A bank's decline, a card that it said not to try again, and a problem that a newer
            // dashboard API adds.
            Some(_) => "Declined",
        }
    };
    let hint = if replace {
        "You can't pay with this card. Remove it and add another.".to_owned()
    } else if let Some(at) = waits {
        format!("You can use this card again after {}.", minute(at))
    } else if card.problem.as_deref() == Some("authentication_required") {
        "Confirm this card by paying once with it (`stogas topup --saved`) or by adding it again \
         (`stogas cards add`)."
            .to_owned()
    } else {
        format!(
            "You can still pay with this card, and we skip it in automatic reload for \
             {RELOAD_CARD_REST_HOURS} hours."
        )
    };
    Some(format!("{label}. {hint}"))
}

/// Why a reload stopped charging, as its email says it.
fn pause(reason: &str) -> String {
    match reason {
        "billing_details" => "Billing details are incomplete.".to_owned(),
        "member_left" => {
            "The member or access token that turned it on no longer manages billing.".to_owned()
        }
        "no_card" => "No selected card could be charged.".to_owned(),
        "organization_restricted" => "The organization is restricted.".to_owned(),
        "payment_canceled" => "A payment was canceled, refunded, disputed or reversed.".to_owned(),
        // A reason that a newer dashboard API adds.
        other => format!("Reason: {}.", printable(other)),
    }
}

/// What keeps the next charge of a reload from being made, as the Balance page says it.
fn charge_problem(problem: &str) -> String {
    match problem {
        "card_limit" => format!(
            "The next reload is held until a selected card is below its limit of \
             {CARD_CREDIT_PER_DAY} of credit in 24 hours."
        ),
        "no_card" => "No selected card can be charged right now.".to_owned(),
        "organization_limit" => {
            "The next reload is held by the organization top-up limit.".to_owned()
        }
        "payer_limit" => "The next reload is held by the personal top-up limit of the member who \
                          turned automatic reload on."
            .to_owned(),
        // A problem that a newer dashboard API adds.
        other => format!("The next reload can't charge ({}).", printable(other)),
    }
}

/// A time that the dashboard states in ISO 8601, to the minute in UTC, such as 2026-12-18 10:04 UTC.
fn minute(at: &str) -> String {
    match (at.get(..10), at.get(10..11), at.get(11..16)) {
        (Some(day), Some("T"), Some(time)) => printable(&format!("{day} {time} UTC")),
        _ => printable(at),
    }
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
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
        net::TcpListener,
    };

    fn card(id: &str, brand: &str, last4: &str) -> Card {
        Card {
            id: id.to_owned(),
            name: None,
            brand: Some(brand.to_owned()),
            last4: last4.to_owned(),
            wallet: None,
            exp_month: Some(3),
            exp_year: Some(2031),
            problem: None,
            retry_at: None,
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
            card("0192f3a4-5b6c-7d8e-9f01-23456789abcd", "visa", "4242"),
            card("0192f3a4-5b6c-7d8e-9f01-23456789abce", "mastercard", "4444"),
            card("0192f3a4-5b6c-7d8e-9f01-23456789abcf", "amex", "4444"),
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
    fn names_a_card_as_the_balance_page_does() {
        let mut named = card("a", "visa", "4242");
        assert_eq!(name(&named), "Visa ending in 4242");
        named.name = Some("Ops\u{1b}[2J card".to_owned());
        named.wallet = Some("apple_pay".to_owned());
        assert_eq!(
            name(&named),
            "Ops\u{fffd}[2J card ending in 4242 · Apple Pay"
        );
        named.name = None;
        named.wallet = Some("google_pay".to_owned());
        assert_eq!(name(&named), "Visa ending in 4242 · Google Pay");
        named.brand = None;
        named.wallet = None;
        assert_eq!(name(&named), "Card ending in 4242");
    }

    #[test]
    fn states_each_problem_with_what_to_do() {
        let at = "2026-12-18T10:04:31.123Z";
        let with = |problem: Option<&str>, retry_at: Option<&str>| {
            let mut card = card("a", "visa", "4242");
            card.problem = problem.map(str::to_owned);
            card.retry_at = retry_at.map(str::to_owned);
            status(&card)
        };
        let still = "You can still pay with this card, and we skip it in automatic reload for 72 \
                     hours.";
        let replace = "You can't pay with this card. Remove it and add another.";
        let again = "You can use this card again after 2026-12-18 10:04 UTC.";
        for (problem, retry_at, expected) in [
            (None, None, None),
            (
                Some("card_declined"),
                None,
                Some(format!("Declined. {still}")),
            ),
            (
                Some("payment_failed"),
                None,
                Some(format!("Failed. {still}")),
            ),
            (
                Some("authentication_required"),
                None,
                Some(
                    "Confirmation needed. Confirm this card by paying once with it (`stogas \
                     topup --saved`) or by adding it again (`stogas cards add`)."
                        .to_owned(),
                ),
            ),
            (
                Some("card_expired"),
                None,
                Some(format!("Expired. {replace}")),
            ),
            (
                Some("card_unusable"),
                None,
                Some(format!("Declined. {replace}")),
            ),
            // A problem that a newer dashboard API adds reads as a decline.
            (Some("card_lost"), None, Some(format!("Declined. {still}"))),
            // Banks declined the card as often as card networks allow, whatever its last problem.
            (None, Some(at), Some(format!("Declined. {again}"))),
            (
                Some("payment_failed"),
                Some(at),
                Some(format!("Declined. {again}")),
            ),
            (
                Some("authentication_required"),
                Some(at),
                Some(format!("Declined. {again}")),
            ),
            // A card that needs replacing says so, however often banks declined it.
            (
                Some("card_expired"),
                Some(at),
                Some(format!("Expired. {replace}")),
            ),
            (
                Some("card_unusable"),
                Some(at),
                Some(format!("Declined. {replace}")),
            ),
        ] {
            assert_eq!(
                with(problem, retry_at),
                expected,
                "{problem:?} {retry_at:?}"
            );
        }
    }

    #[test]
    fn lists_the_cards_and_what_the_reload_charges_in_order() {
        let mut cards = vec![
            card("a", "visa", "4242"),
            card("b", "mastercard", "4444"),
            card("c", "unknown", "0005"),
        ];
        cards[1].problem = Some("card_declined".to_owned());
        cards[1].name = Some("Backup".to_owned());
        cards[2].exp_month = None;
        let state = State {
            cards,
            reload: Some(Reload {
                state: "paused".to_owned(),
                reason: Some("no_card".to_owned()),
                starts_at: None,
                problem: None,
                threshold_usd: "5".to_owned(),
                amount_usd: "1000".to_owned(),
                cards: vec!["b".to_owned(), "a".to_owned()],
            }),
        };
        let cards = [
            "Visa ending in 4242, expires 03/2031  a",
            "Backup ending in 4444, expires 03/2031  b",
            "  Declined. You can still pay with this card, and we skip it in automatic reload for \
             72 hours.",
            "Card ending in 0005  c",
        ];
        let reload = |state: &State| listing(state)[cards.len()..].to_vec();
        assert_eq!(listing(&state)[..cards.len()], cards);
        assert_eq!(
            reload(&state),
            [
                "Automatic reload is paused. No selected card could be charged.",
                "  It last added $1,000.00 when the balance fell below $5.00 and charged Backup \
                 ending in 4444, then Visa ending in 4242.",
            ]
        );
        let mut state = state;
        let settings = state.reload.as_mut().unwrap();
        settings.state = "off".to_owned();
        settings.reason = None;
        assert_eq!(reload(&state)[0], "Automatic reload is off.");
        let settings = state.reload.as_mut().unwrap();
        settings.state = "on".to_owned();
        settings.problem = Some("organization_limit".to_owned());
        assert_eq!(
            reload(&state),
            [
                "Automatic reload is on. It adds $1,000.00 when the balance falls below $5.00 and \
                 charges Backup ending in 4444, then Visa ending in 4242.",
                "  The next reload is held by the organization top-up limit.",
            ]
        );
        let settings = state.reload.as_mut().unwrap();
        settings.problem = Some("card_limit".to_owned());
        settings.starts_at = Some("2026-12-22T15:42:10.123Z".to_owned());
        assert_eq!(
            reload(&state)[1..],
            [
                "  These settings apply from 2026-12-22 15:42 UTC.",
                "  The next reload is held until a selected card is below its limit of $10,000 of \
                 credit in 24 hours.",
            ]
        );
        let settings = state.reload.as_mut().unwrap();
        settings.problem = Some("no_card".to_owned());
        settings.starts_at = None;
        assert_eq!(
            reload(&state)[1],
            "  No selected card can be charged right now."
        );
        state.reload = None;
        assert_eq!(reload(&state), ["Automatic reload is off."]);
        let none = State {
            cards: Vec::new(),
            reload: None,
        };
        assert_eq!(
            listing(&none),
            ["No saved cards. Save one with `stogas cards add`."]
        );
    }

    #[test]
    fn says_when_a_reload_starts_or_its_higher_amounts_apply() {
        let state = |state: Option<&str>, starts_at: Option<&str>| State {
            cards: vec![card("a", "visa", "4242")],
            reload: state.map(|state| Reload {
                state: state.to_owned(),
                reason: None,
                starts_at: starts_at.map(str::to_owned),
                problem: None,
                threshold_usd: "5".to_owned(),
                amount_usd: "10".to_owned(),
                cards: vec!["a".to_owned()],
            }),
        };
        let starts = Some("2026-12-22T15:42:10.123Z");
        for before in [None, Some("off"), Some("paused")] {
            assert_eq!(
                turned_on(&state(before, None), &state(Some("on"), starts)),
                [
                    "Automatic reload will start at 2026-12-22 15:42 UTC, once its confirmation \
                     email goes out. To add credit now, run `stogas topup`."
                ]
            );
        }
        assert_eq!(
            turned_on(&state(Some("on"), None), &state(Some("on"), starts)),
            ["Automatic reload is on. The higher amounts will apply from 2026-12-22 15:42 UTC."]
        );
        // A limit that already holds the next reload shows at once.
        let mut held = state(Some("on"), None);
        held.reload.as_mut().unwrap().problem = Some("organization_limit".to_owned());
        assert_eq!(
            turned_on(&state(Some("on"), None), &held),
            [
                "Automatic reload is on.",
                "The next reload is held by the organization top-up limit."
            ]
        );
    }

    #[test]
    fn says_when_removing_a_card_pauses_the_reload() {
        let state = |state: Option<&str>| State {
            cards: Vec::new(),
            reload: state.map(|state| Reload {
                state: state.to_owned(),
                reason: None,
                starts_at: None,
                problem: None,
                threshold_usd: "5".to_owned(),
                amount_usd: "10".to_owned(),
                cards: Vec::new(),
            }),
        };
        let card = card("a", "visa", "4242");
        assert_eq!(
            removed(&state(Some("on")), &card, &state(Some("paused"))),
            "Removed Visa ending in 4242. Automatic reload is paused, because it can charge no \
             other card."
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

    /// What a dashboard was asked: each request's method and path, and its body.
    type Asked = Arc<Mutex<Vec<(String, Value)>>>;

    /// A dashboard that gives each answer in turn. None closes the connection without one, as a
    /// network that fails after the request arrived does.
    async fn answering(answers: Vec<Option<(u16, Value)>>) -> (Dashboard, Asked) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let asked = Asked::default();
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            for answer in answers {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let (mut request, mut header, mut length) = (String::new(), String::new(), 0);
                socket.read_line(&mut request).await.unwrap();
                while socket.read_line(&mut header).await.unwrap() > 2 {
                    if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:")
                    {
                        length = value.trim().parse().unwrap();
                    }
                    header.clear();
                }
                let mut body = vec![0; length];
                socket.read_exact(&mut body).await.unwrap();
                seen.lock().unwrap().push((
                    request.trim_end_matches(" HTTP/1.1\r\n").to_owned(),
                    serde_json::from_slice(&body).unwrap_or(Value::Null),
                ));
                let Some((status, answer)) = answer else {
                    continue;
                };
                let answer = answer.to_string();
                let length = answer.len();
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n\
                             Content-Length: {length}\r\nConnection: close\r\n\r\n{answer}"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        let dashboard = Dashboard::new(&origin, None, Network::direct()).unwrap();
        (dashboard, asked)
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
                "payment": state.map(|(state, canceled)| json!({
                    "amount": "26.56", "card": { "canceledReason": canceled }, "creditUsd": "25",
                    "currency": "USD", "id": "a", "method": "card", "payerIsViewer": true,
                    "provider": "stripe", "providerHold": false, "state": state,
                    "status": "settled",
                })),
            }),
        )
    }

    const BASE: &str = "/api/o/funding";
    const PAY: &str = "/api/o/funding/cards/a/pay";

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
        assert_eq!(asked.len(), 9);
        assert_eq!(paid.len(), 7);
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
        for (typed, every, answers, outcome) in [
            // Without the payer's agreement nothing is sent.
            ("no", soon, vec![], Err("nothing was paid")),
            (
                "yes",
                soon,
                vec![answer(None, Some(("failed", json!("card_declined"))))],
                Err(topup::NO_CREDIT),
            ),
            // The payer never confirmed the payment at their bank.
            (
                "yes",
                soon,
                vec![answer(Some("https://hooks.stripe.com/3ds"), None), ended],
                Err("That payment ended before it charged your card. Pay again."),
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
