//! Top-ups paid in cryptocurrency or by card: a deposit address or Stripe's payment page, then
//! the payment's progress.

use crate::{
    account::{read_line, signed_in},
    cards,
    dashboard::{ApiError, Dashboard, printable},
    organizations::default_organization,
};
use anyhow::{Context as _, Result, bail};
use http::StatusCode;
use qrcode::{QrCode, render::unicode::Dense1x2};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    io::{self, IsTerminal as _},
    time::{Duration, SystemTime},
};
use stogas::network::Network;
use stogas_sigstore::rfc3339;
use tokio::time::Instant;

pub const CHECK_EVERY: Duration = Duration::from_secs(15);
pub const WAITING: &str = "Waiting for the payment. Press Ctrl-C to stop waiting.";
pub const NO_ANSWER: &str = "No answer yet. Still checking.";
/// How long a command that waits goes on without an answer.
const GIVE_UP_AFTER: Duration = Duration::from_mins(5);
/// Why the command fails after it stated the status of a payment that ended the wait.
pub const NO_CREDIT: &str = "no credit was added; the Balance page shows the payment";
/// The dashboard's minute sweep records a payment made just before its page closed within two
/// minutes.
pub const CARD_SWEEP: Duration = Duration::from_mins(2);

#[derive(clap::Args)]
pub struct Args {
    /// The credit to add, in US dollars.
    #[arg(value_parser = parse_usd)]
    amount: String,
    /// card, or a cryptocurrency such as BTC or USDT.
    currency: String,
    /// The token's network, if it has several, such as ETH.
    #[arg(long, value_name = "NAME")]
    network: Option<String>,
    /// Pay with a saved card, by its last four digits or ID.
    #[arg(long, value_name = "CARD")]
    saved: Option<String>,
    /// The organization that gets the credit.
    #[arg(long, value_name = "ID", value_parser = parse_organization)]
    organization: Option<String>,
    /// Print JSON lines.
    // A saved card needs a person to read its price and agreement, so a program adds credit with
    // automatic reload instead.
    #[arg(long, conflicts_with = "saved")]
    json: bool,
    /// Exit without waiting for the credit.
    #[arg(long)]
    no_wait: bool,
}

/// How the payments list names the payment: by its ID for a card, and otherwise as a new payment
/// to the deposit address.
pub struct Expected {
    provider: &'static str,
    currency: String,
    method: String,
    id: Option<String>,
    /// When to stop waiting for a payment that has not arrived.
    until: Option<SystemTime>,
}

impl Expected {
    /// The card payment with this ID, whose page closes at `closes`.
    fn card(id: String, closes: SystemTime) -> Self {
        Self {
            provider: "stripe",
            currency: "USD".to_owned(),
            method: "card".to_owned(),
            id: Some(id),
            until: Some(closes + CARD_SWEEP),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Estimate {
    credit_usd: String,
    amount_crypto: String,
    rate_usd: String,
    processor_fee_usd: String,
    conversion_fee_usd: String,
    network_cost_usd: String,
    platform_fee_usd: String,
    tax_usd: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Asset {
    coin_id: u64,
    chain: String,
    symbol: String,
    network: String,
    /// Other names that exchanges and wallets give the network, such as TRC20.
    network_aliases: Vec<String>,
    /// About how long a payment takes to credit.
    credit_minutes: u32,
    minimum_deposit: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Payment {
    id: String,
    amount: String,
    /// The organization's list holds every member's payments, and each member has their own
    /// deposit addresses.
    payer_is_viewer: bool,
    card: Option<Card>,
    credit_usd: Option<String>,
    currency: String,
    method: String,
    provider: String,
    /// The processor holds the deposit until the payer contacts support.
    provider_hold: bool,
    /// What the credit is doing, as the Balance page names it.
    state: String,
    /// `pending` until the payment settles; a card in review is only authorized until then.
    status: String,
    /// The payment as the payments list returned it, which --json prints.
    #[serde(skip)]
    listed: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Card {
    /// Why the payment did not charge the card.
    detail: Option<String>,
}

pub async fn run(args: Args, network: &Network, onion: bool) -> Result<()> {
    let currency = args.currency.to_ascii_uppercase();
    let wallet_coin = matches!(currency.as_str(), "BTC" | "XMR");
    let card = currency == "CARD";
    one_network(&currency, args.network.as_deref())?;
    if args.saved.is_some() && !card {
        usage!("--saved names a saved card; use it with `card`");
    }
    let dashboard = signed_in(network).await?;
    let organization = match args.organization {
        Some(organization) => organization,
        None => default_organization(&dashboard).await?,
    };
    let base = format!("/api/{organization}/funding");
    if let Some(saved) = &args.saved {
        return cards::pay(&dashboard, &base, saved, &args.amount, !args.no_wait).await;
    }
    // Payments listed now belong to earlier top-ups.
    let earlier: HashSet<String> = if args.no_wait {
        HashSet::new()
    } else {
        payments(&dashboard, &base)
            .await?
            .into_iter()
            .map(|payment| payment.id)
            .collect()
    };
    let expected = if card {
        self::card(&dashboard, &base, &args.amount, onion, args.json).await?
    } else if wallet_coin {
        wallet(&dashboard, &base, currency, &args.amount, args.json).await?
    } else {
        ccpayment(
            &dashboard,
            &base,
            &currency,
            args.network.as_deref(),
            &args.amount,
            args.json,
        )
        .await?
    };
    if args.no_wait {
        return Ok(());
    }
    wait(&dashboard, &base, &expected, &earlier, args.json).await
}

/// The dashboard API's answer, as the type that the command reads and as it came, which --json
/// prints once the command has checked it, so a program reads the fields that the API reference
/// documents. With --json the command asks no questions, so a missing billing location fails.
async fn instructions<T: serde::de::DeserializeOwned>(
    dashboard: &Dashboard,
    base: &str,
    path: &str,
    body: &Value,
    json: bool,
) -> Result<(T, Value)> {
    let answer: Value = if json {
        dashboard.post(path, body).await?
    } else {
        with_location(dashboard, base, async || dashboard.post(path, body).await).await?
    };
    let read = serde_json::from_value(answer.clone())
        .context("the dashboard sent an unexpected answer")?;
    Ok((read, answer))
}

/// The first line of --json: the answer with the address or the payment page.
fn print_answer(answer: &Value) -> Result<()> {
    Ok(out!("{}", json!({ "instructions": answer }))?)
}

/// A card and the coins with one network take no `--network`.
fn one_network(currency: &str, network: Option<&str>) -> Result<()> {
    match (currency, network) {
        ("CARD", Some(_)) => usage!("a card payment has no network; leave out --network"),
        ("BTC" | "XMR", Some(_)) => usage!("{currency} has one network; leave out --network"),
        _ => Ok(()),
    }
}

pub async fn wallet(
    dashboard: &Dashboard,
    base: &str,
    coin: String,
    amount: &str,
    json: bool,
) -> Result<Expected> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Deposit {
        address: String,
        credit_minutes: u32,
        // Null while the exchange rate is out of date.
        estimate: Option<Estimate>,
        testnet: bool,
    }
    let path = format!("{base}/wallet/{coin}/address");
    let body = json!({ "desiredCreditUsd": amount });
    let (deposit, answer): (Deposit, _) = instructions(dashboard, base, &path, &body, json).await?;
    let expected = Expected {
        provider: "wallet",
        currency: coin.clone(),
        method: coin.clone(),
        id: None,
        until: None,
    };
    if json {
        print_answer(&answer)?;
        return Ok(expected);
    }
    let (network, scheme, amount_key) = if coin == "BTC" {
        ("Bitcoin", "bitcoin", "amount")
    } else {
        ("Monero", "monero", "tx_amount")
    };
    print_instructions(
        &coin,
        network,
        &deposit.address,
        deposit.estimate.as_ref(),
        deposit.credit_minutes,
    )?;
    // A payment URI with the amount lets a wallet that scans the code fill it in.
    let uri = match &deposit.estimate {
        Some(estimate) => format!(
            "{scheme}:{}?{amount_key}={}",
            deposit.address, estimate.amount_crypto
        ),
        None => deposit.address.clone(),
    };
    print_qr(&uri)?;
    out!("You can reuse this address for later payments.")?;
    if deposit.testnet {
        out!("Test network: send only test {coin}.")?;
    }
    Ok(expected)
}

/// Opens Stripe's payment page for the credit. The card number goes only into that page, so the
/// link and its code are for a browser, which the payer chooses: over SSH, it is on another
/// computer.
pub async fn card(
    dashboard: &Dashboard,
    base: &str,
    amount: &str,
    onion: bool,
    json: bool,
) -> Result<Expected> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Checkout {
        id: String,
        url: String,
        expires_at: String,
    }
    let path = format!("{base}/card/checkout");
    let body = json!({ "creditUsd": amount });
    let (checkout, answer): (Checkout, _) =
        instructions(dashboard, base, &path, &body, json).await?;
    if !stripe_page(&checkout.url) {
        bail!("the dashboard returned an unexpected payment page");
    }
    let closes = rfc3339::unix_time(&checkout.expires_at)
        .map(|time| SystemTime::UNIX_EPOCH + time)
        .context("the dashboard sent an unexpected expiry date")?;
    if json {
        print_answer(&answer)?;
        return Ok(Expected::card(checkout.id, closes));
    }
    if onion {
        out!("You pay by card in your browser, which does not use this command's Tor connection.")?;
    }
    let minutes = closes
        .duration_since(SystemTime::now())
        .unwrap_or_default()
        .as_secs()
        / 60;
    out!("Pay by card on this page within {minutes} minutes:")?;
    print_link(&checkout.url)?;
    Ok(Expected::card(checkout.id, closes))
}

/// A checked link to open in a browser, with its code for a phone.
pub fn print_link(url: &str) -> Result<()> {
    if escapes() {
        out!("\x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\")?;
    } else {
        out!("{url}")?;
    }
    print_qr(url)
}

/// The link goes into a terminal escape sequence, so it must be Stripe's and plain text.
pub fn stripe_page(url: &str) -> bool {
    url.starts_with("https://checkout.stripe.com/")
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
}

pub async fn ccpayment(
    dashboard: &Dashboard,
    base: &str,
    currency: &str,
    network: Option<&str>,
    amount: &str,
    json: bool,
) -> Result<Expected> {
    #[derive(Deserialize)]
    struct Assets {
        assets: Vec<Asset>,
    }
    #[derive(Deserialize)]
    struct Deposit {
        address: String,
        memo: String,
        asset: Asset,
        estimate: Estimate,
        testnet: bool,
    }
    let assets: Assets = dashboard.get(&format!("{base}/ccpayment/assets")).await?;
    let asset = choose(assets.assets, currency, network)?;
    let path = format!("{base}/ccpayment/address");
    let body = json!({ "coinId": asset.coin_id, "chain": asset.chain, "desiredCreditUsd": amount });
    let (deposit, answer): (Deposit, _) = instructions(dashboard, base, &path, &body, json).await?;
    let asset = deposit.asset;
    if json {
        print_answer(&answer)?;
        return Ok(Expected {
            provider: "ccpayment",
            currency: asset.symbol,
            method: asset.chain,
            id: None,
            until: None,
        });
    }
    print_instructions(
        &asset.symbol,
        &asset.network,
        &deposit.address,
        Some(&deposit.estimate),
        asset.credit_minutes,
    )?;
    if !deposit.memo.is_empty() {
        out!(
            "Memo: {} (required; send it with the payment)",
            printable(&deposit.memo)
        )?;
    }
    // A zero minimum means none, as for testnet tokens.
    if let Some(minimum) = minimum_usd(&asset.minimum_deposit, &deposit.estimate.rate_usd) {
        out!(
            "The minimum payment is {} {}, about ${minimum:.2}.",
            printable(&asset.minimum_deposit),
            printable(&asset.symbol)
        )?;
    }
    print_qr(&deposit.address)?;
    out!("You can reuse this address for later payments.")?;
    if deposit.testnet {
        out!("Test network: send only test {}.", printable(&asset.symbol))?;
    }
    Ok(Expected {
        provider: "ccpayment",
        currency: asset.symbol,
        method: asset.chain,
        id: None,
        until: None,
    })
}

/// Picks the asset for the currency, and for the network when the currency has several.
fn choose(assets: Vec<Asset>, currency: &str, network: Option<&str>) -> Result<Asset> {
    let (mut matching, others): (Vec<_>, Vec<_>) = assets
        .into_iter()
        .partition(|asset| asset.symbol.eq_ignore_ascii_case(currency));
    if matching.is_empty() {
        let mut symbols: Vec<_> = others
            .iter()
            .map(|asset| printable(&asset.symbol))
            .collect();
        symbols.sort();
        symbols.dedup();
        usage!(
            "{currency} is not available; choose one of BTC, XMR, {}",
            symbols.join(", ")
        );
    }
    let networks = matching
        .iter()
        .map(|asset| {
            format!(
                "{} ({})",
                printable(&asset.chain),
                printable(&asset.network)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    if let Some(network) = network {
        matching.retain(|asset| {
            [&asset.chain, &asset.network]
                .into_iter()
                .chain(&asset.network_aliases)
                .any(|name| name.eq_ignore_ascii_case(network))
        });
    }
    match matching.len() {
        1 => Ok(matching.remove(0)),
        0 => usage!("{currency} is not available on that network; choose one of {networks}"),
        _ => usage!(
            "{currency} is available on several networks; choose one with --network: {networks}"
        ),
    }
}

/// Sends the request, and when the organization has no billing country and ZIP code yet, asks for
/// them and sends the request again.
pub async fn with_location<T>(
    dashboard: &Dashboard,
    base: &str,
    request: impl AsyncFn() -> Result<T>,
) -> Result<T> {
    match request().await {
        Err(error) if has_code(&error, "BILLING_LOCATION_REQUIRED") => {
            eprintln!("{error}");
            set_location(dashboard, base).await?;
            request().await
        }
        result => result,
    }
}

/// The billing details as the dashboard takes them back. It also says whether email arrives.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BillingProfile {
    accounting_email: Option<String>,
    accounting_reference: Option<String>,
    address: Value,
    customer_type: String,
    legal_name: Option<String>,
    /// When they were saved last, so that a save never replaces what another member saved since.
    updated_at: Option<String>,
}

/// Asks for each address field the dashboard refuses until it accepts the billing profile.
async fn set_location(dashboard: &Dashboard, base: &str) -> Result<()> {
    let path = format!("{base}/billing-profile");
    let mut profile: BillingProfile = dashboard.get(&path).await?;
    if profile.address.is_null() {
        profile.address = json!({
            "city": null, "countryCode": null, "line1": null, "line2": null, "postalCode": null,
        });
    }
    loop {
        let Err(error) = dashboard.put::<Value>(&path, &json!(profile)).await else {
            return Ok(());
        };
        let Some(refused) = error
            .downcast_ref::<ApiError>()
            .filter(|refused| refused.code.as_deref() == Some("INVALID_REQUEST"))
            .filter(|refused| !refused.issues.is_empty())
        else {
            return Err(error);
        };
        // A refused value can fail several rules; ask for each field once.
        let mut asked = HashSet::new();
        for issue in &refused.issues {
            let (field, prompt) = match issue.path.as_str() {
                "address.countryCode" => ("countryCode", "Country (two-letter code, such as US): "),
                "address.postalCode" => ("postalCode", "ZIP code: "),
                _ => return Err(error),
            };
            if !asked.insert(field) {
                continue;
            }
            // Explain only a refused value; a missing one needs only the question.
            if profile.address[field]
                .as_str()
                .is_some_and(|value| !value.is_empty())
            {
                eprintln!("{}", printable(&issue.message));
            }
            let value = read_line(prompt)?;
            if value.is_empty() {
                bail!("the top-up needs a billing country and ZIP code");
            }
            profile.address[field] = json!(value.to_uppercase());
        }
    }
}

/// A token's minimum payment in dollars at the estimate's rate, rounded up to the cent, or none
/// when the token has no minimum.
fn minimum_usd(minimum: &str, rate_usd: &str) -> Option<f64> {
    let usd = minimum.parse::<f64>().ok()? * rate_usd.parse::<f64>().ok()?;
    // The margin keeps binary rounding from adding a cent to an exact amount.
    (usd > 0.0).then(|| usd.mul_add(100.0, -1e-6).ceil().max(1.0) / 100.0)
}

fn print_instructions(
    symbol: &str,
    network: &str,
    address: &str,
    estimate: Option<&Estimate>,
    credit_minutes: u32,
) -> Result<()> {
    let symbol = printable(symbol);
    let network = printable(network);
    match estimate {
        Some(estimate) => out!(
            "Send {} {symbol} to this {network} address:",
            printable(&estimate.amount_crypto)
        )?,
        None => out!("Send {symbol} to this {network} address:")?,
    }
    out!("{}", printable(address))?;
    match estimate {
        Some(estimate) => out!("{}", quote(estimate))?,
        None => out!(
            "There is no current exchange rate. The credit uses the rate at the payment's first confirmation."
        )?,
    }
    match credit_minutes {
        1 => out!("We add the credit about a minute after you send the payment.")?,
        minutes => out!("We add the credit about {minutes} minutes after you send the payment.")?,
    }
    Ok(())
}

/// What the payment adds and what it costs. The amount to send includes the sales tax, so the
/// line names it where a state taxes the payment.
fn quote(estimate: &Estimate) -> String {
    let tax = estimate.tax_usd.parse::<f64>().unwrap_or(f64::NAN);
    let tax = if tax == 0.0 {
        String::new()
    } else {
        format!(" and ${tax:.2} in sales tax")
    };
    format!(
        "You get about ${} in credit after ${:.2} in estimated fees{tax}.",
        dollars(&estimate.credit_usd),
        fees(estimate)
    )
}

/// All the fees of an estimate in dollars; not a number when the API sent one that is none.
fn fees(estimate: &Estimate) -> f64 {
    [
        &estimate.processor_fee_usd,
        &estimate.conversion_fee_usd,
        &estimate.network_cost_usd,
        &estimate.platform_fee_usd,
    ]
    .into_iter()
    .map(|fee| fee.parse::<f64>().unwrap_or(f64::NAN))
    .sum()
}

/// Whether stdout takes escape sequences: a terminal whose `TERM` allows them, where Windows
/// accepted them first.
fn escapes() -> bool {
    io::stdout().is_terminal()
        && anstyle_query::term_supports_color()
        && anstyle_query::windows::enable_ansi_colors() != Some(false)
}

/// Draws the code only on a terminal: black on white where colors are allowed, because some
/// scanners, such as some wallets', cannot read a code drawn light on dark, and otherwise light on
/// the dark background that most terminals have.
fn print_qr(text: &str) -> Result<()> {
    if !io::stdout().is_terminal() {
        return Ok(());
    }
    let code = QrCode::new(text)?;
    let mut drawing = code.render::<Dense1x2>();
    if escapes() && !anstyle_query::no_color() {
        for line in drawing.build().lines() {
            out!("\x1b[30;107m{line}\x1b[0m")?;
        }
    } else {
        drawing
            .dark_color(Dense1x2::Light)
            .light_color(Dense1x2::Dark);
        out!("{}", drawing.build())?;
    }
    Ok(())
}

async fn payments(dashboard: &Dashboard, base: &str) -> Result<Vec<Payment>> {
    #[derive(Deserialize)]
    struct Page {
        items: Vec<Value>,
    }
    let page: Page = dashboard.get(&format!("{base}/payments?limit=50")).await?;
    page.items.into_iter().map(listed).collect()
}

/// A payment of the payments list, which keeps the record for --json.
fn listed(record: Value) -> Result<Payment> {
    let mut payment: Payment = serde_json::from_value(record.clone())
        .context("the dashboard sent an unexpected payment")?;
    payment.listed = record;
    Ok(payment)
}

/// Reports each new payment to the address until one is credited or stops for another reason.
pub async fn wait(
    dashboard: &Dashboard,
    base: &str,
    expected: &Expected,
    earlier: &HashSet<String>,
    json: bool,
) -> Result<()> {
    if !json {
        out!("{WAITING}")?;
    }
    let mut reported = HashMap::new();
    let mut missed = Missed::default();
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        // Taken before the list is read, so a payment recorded during the last wait still shows.
        let now = SystemTime::now();
        let payments = match payments(dashboard, base).await {
            Ok(payments) => payments,
            Err(error) if transient(&error) => {
                missed
                    .note(error, NO_ANSWER)
                    .context("could not check for the payment; the Balance page shows it")?;
                continue;
            }
            Err(error) => return Err(error),
        };
        missed = Missed::default();
        let (changes, next) = follow(&payments, expected, earlier, &mut reported);
        for change in changes {
            if json {
                out!("{}", json!({ "payment": change.payment.listed }))?;
            } else {
                out!("{}", change.status)?;
            }
        }
        match next {
            Next::Wait if closed(expected, reported.is_empty(), now) => {
                bail!("the payment page closed without a payment; run the command again to pay")
            }
            Next::Wait => {}
            Next::Done => return Ok(()),
            Next::Stop => bail!(NO_CREDIT),
        }
    }
}

/// Whether the wait goes on after what the dashboard says of a payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Wait,
    /// A payment was credited.
    Done,
    /// A payment adds no credit now, and waiting would not change that soon.
    Stop,
}

/// A card's payment page closed, and no payment came from it.
fn closed(expected: &Expected, none_reported: bool, now: SystemTime) -> bool {
    none_reported && expected.until.is_some_and(|until| now > until)
}

/// A payment whose status changed since the last look, with the status in words.
struct Change<'a> {
    payment: &'a Payment,
    status: String,
}

/// The top-up's payments among those listed: new ones to its address, or the card payment by its
/// ID. Returns each payment whose status changed since the last look, and where the first payment
/// that ends the wait leaves it.
fn follow<'a>(
    payments: &'a [Payment],
    expected: &Expected,
    earlier: &HashSet<String>,
    reported: &mut HashMap<String, String>,
) -> (Vec<Change<'a>>, Next) {
    let mut lines = Vec::new();
    for payment in payments.iter().filter(|payment| {
        !earlier.contains(&payment.id)
            && payment.payer_is_viewer
            && expected.id.as_ref().is_none_or(|id| *id == payment.id)
            && payment.provider == expected.provider
            && payment.currency == expected.currency
            && payment.method == expected.method
    }) {
        let (status, next) = describe(payment);
        if reported.get(&payment.id) != Some(&status) {
            reported.insert(payment.id.clone(), status.clone());
            lines.push(Change { payment, status });
        }
        if next != Next::Wait {
            return (lines, next);
        }
    }
    (lines, Next::Wait)
}

/// What a payment's state means to its payer, in the words of the Balance page, and whether the
/// wait ends there.
pub fn describe(payment: &Payment) -> (String, Next) {
    let card = payment.card.as_ref();
    let received = match card {
        Some(_) => format!("Paid ${} by card", dollars(&payment.amount)),
        None => format!(
            "Received {} {}",
            printable(&payment.amount),
            printable(&payment.currency)
        ),
    };
    match payment.state.as_str() {
        "credited" => (
            format!(
                "{received}. Added ${} in credit.",
                dollars(payment.credit_usd.as_deref().unwrap_or("0"))
            ),
            Next::Done,
        ),
        "needs_confirmation" => (
            "Your bank asks you to confirm this payment. Confirm it on the Balance page."
                .to_owned(),
            Next::Wait,
        ),
        // A card is only authorized until its payment settles.
        "confirming" if card.is_some() => (
            "Your bank approved this payment. The charge is pending.".to_owned(),
            Next::Wait,
        ),
        "confirming" => (
            format!("{received}. Waiting for network confirmations."),
            Next::Wait,
        ),
        "crediting" => (format!("{received}. Adding the credit."), Next::Wait),
        "pricing" => (
            format!(
                "{received}. We will add the credit once two price sources agree on the price."
            ),
            Next::Wait,
        ),
        "pending" => (
            format!(
                "{received}. The credit is held until the prepaid limits allow it or the restriction is lifted."
            ),
            Next::Stop,
        ),
        "review" if payment.provider_hold => (
            format!("{received}. CCPayment is holding this payment. Contact billing@stogas.ai."),
            Next::Stop,
        ),
        "review" if card.is_some() && payment.status == "pending" => (
            "We're reviewing this payment. Your card won't be charged.".to_owned(),
            Next::Stop,
        ),
        "review" => (
            format!("{received}. We're reviewing this payment."),
            Next::Stop,
        ),
        "failed" => (
            match card.map(|card| card.detail.as_deref()) {
                Some(Some(detail)) => printable(detail),
                Some(None) => "The payment failed.".to_owned(),
                None => format!("{received}. The payment failed."),
            },
            Next::Stop,
        ),
        // A payment to our own wallets can still be credited, days or months later.
        "too_small" if payment.provider == "wallet" => (
            format!(
                "{received}. This payment was smaller than the network fee to receive it. We will credit it once that fee falls to half of the payment."
            ),
            Next::Stop,
        ),
        "too_small" => (
            format!("{received}. This payment was smaller than the fees to receive it."),
            Next::Stop,
        ),
        "disputed" => (
            format!(
                "{received}. Your bank questioned or disputed this payment, and the credit is held until that is settled."
            ),
            Next::Stop,
        ),
        "refunding" => (
            format!("{received}. We're refunding this payment."),
            Next::Stop,
        ),
        "refunded" => (format!("{received}. We refunded this payment."), Next::Stop),
        "partly_refunded" => (
            format!("{received}. We refunded part of this payment."),
            Next::Stop,
        ),
        // `not_credited`, and any state that a newer dashboard adds.
        _ => (format!("{received}. It adds no credit."), Next::Stop),
    }
}

/// The answers in a row that a waiting command missed. The next one can come, so the first failure
/// says only that the command still checks, and the wait ends with the error once none came for
/// `GIVE_UP_AFTER`.
#[derive(Default)]
pub struct Missed {
    since: Option<Instant>,
}

impl Missed {
    pub fn note(&mut self, error: anyhow::Error, said: &str) -> Result<()> {
        let since = *self.since.get_or_insert_with(|| {
            eprintln!("{said}");
            Instant::now()
        });
        if since.elapsed() < GIVE_UP_AFTER {
            Ok(())
        } else {
            Err(error)
        }
    }
}

/// Whether a request leaves open what the dashboard did with it: no answer came, or an error that
/// is no refusal. The dashboard answers 503 only when it did nothing.
pub fn unanswered(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ApiError>().is_none_or(|refused| {
        refused.status.is_server_error() && refused.status != StatusCode::SERVICE_UNAVAILABLE
    })
}

/// Network failures, server errors and rate limits pass; other refusals do not.
pub fn transient(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ApiError>().is_none_or(|refused| {
        refused.status.is_server_error() || refused.status == StatusCode::TOO_MANY_REQUESTS
    })
}

pub fn has_code(error: &anyhow::Error, code: &str) -> bool {
    error
        .downcast_ref::<ApiError>()
        .is_some_and(|refused| refused.code.as_deref() == Some(code))
}

/// The API's exact decimal dollar string, rounded half up to cents as the dashboard shows it.
fn dollars(amount: &str) -> String {
    cents(amount).map_or_else(
        || printable(amount),
        |cents| format!("{}.{:02}", cents / 100, cents % 100),
    )
}

pub fn cents(amount: &str) -> Option<u128> {
    let (whole, fraction) = amount.split_once('.').unwrap_or((amount, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let fraction = format!("{fraction:0<3}");
    let round_up = u128::from(fraction.as_bytes()[2] >= b'5');
    whole
        .parse::<u128>()
        .ok()?
        .checked_mul(100)?
        .checked_add(fraction[..2].parse::<u128>().ok()? + round_up)
}

/// The amount as the API's exact dollar string, without leading or trailing zeros.
pub fn parse_usd(value: &str) -> Result<String, String> {
    let digits = value.strip_prefix('$').unwrap_or(value);
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if (whole.is_empty() && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return Err("enter US dollars, such as 25 or 12.50".into());
    }
    let whole = match whole.trim_start_matches('0') {
        "" => "0",
        whole => whole,
    };
    let fraction = fraction.trim_end_matches('0');
    match (whole, fraction) {
        ("0", "") => Err("enter an amount above $0".into()),
        (whole, "") => Ok(whole.to_owned()),
        (whole, fraction) => Ok(format!("{whole}.{fraction}")),
    }
}

pub fn parse_organization(value: &str) -> Result<String, String> {
    uuid(value).ok_or_else(|| {
        "an organization ID is the UUID in the organization's dashboard address".into()
    })
}

/// A UUID in the lowercase form that the dashboard API names, which stays one path segment.
pub fn uuid(value: &str) -> Option<String> {
    let uuid = value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    uuid.then(|| value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::fake::answering;

    #[test]
    fn sends_amounts_in_the_exact_form_the_api_accepts() {
        for (typed, sent) in [
            ("25", "25"),
            ("$12.50", "12.5"),
            ("007.000", "7"),
            (".5", "0.5"),
            ("10.", "10"),
            ("0.000001", "0.000001"),
        ] {
            assert_eq!(parse_usd(typed).as_deref(), Ok(sent), "{typed}");
        }
        for typed in [
            "", "$", ".", "0", "0.00", "-5", "+5", "1e3", "1,000", "1.2.3", " 5", "５",
        ] {
            assert!(parse_usd(typed).is_err(), "{typed}");
        }
    }

    #[test]
    fn takes_only_organization_ids_that_stay_one_path_segment() {
        assert_eq!(
            parse_organization("0192F3A4-5B6C-7D8E-9F01-23456789ABCD").as_deref(),
            Ok("0192f3a4-5b6c-7d8e-9f01-23456789abcd")
        );
        for value in [
            "",
            "../keys",
            "0192f3a4-5b6c-7d8e-9f01-23456789abc/",
            "0192f3a4-5b6c-7d8e-9f01-23456789abcde",
            "0192f3a4+5b6c-7d8e-9f01-23456789abcd",
        ] {
            assert!(parse_organization(value).is_err(), "{value}");
        }
    }

    fn asset(symbol: &str, chain: &str, network: &str, aliases: &[&str]) -> Asset {
        Asset {
            coin_id: 1,
            chain: chain.into(),
            symbol: symbol.into(),
            network: network.into(),
            network_aliases: aliases.iter().map(|&alias| alias.into()).collect(),
            credit_minutes: 1,
            minimum_deposit: "1".into(),
        }
    }

    #[test]
    fn chooses_a_token_network_only_when_the_choice_is_unambiguous() {
        let assets = || {
            vec![
                asset("USDT", "ETH", "Ethereum", &["ERC20", "ERC-20"]),
                asset("USDT", "TRX", "Tron", &["TRC20", "TRC-20"]),
                asset("USDT", "BSC", "BNB Smart Chain", &["BEP20", "BNB"]),
                asset("USDT", "OPBNB", "opBNB", &["BNB"]),
                asset("USDC", "ETH", "Ethereum", &["ERC20", "ERC-20"]),
            ]
        };
        assert_eq!(choose(assets(), "usdc", None).unwrap().chain, "ETH");
        // A network answers to CCPayment's code, its own name and the names exchanges give it.
        for (typed, chain) in [
            ("tron", "TRX"),
            ("trx", "TRX"),
            ("trc20", "TRX"),
            ("ERC-20", "ETH"),
            ("bep20", "BSC"),
            ("opbnb", "OPBNB"),
        ] {
            assert_eq!(
                choose(assets(), "USDT", Some(typed)).unwrap().chain,
                chain,
                "{typed}"
            );
        }
        // A name that two of the token's networks share picks neither.
        let shared = choose(assets(), "USDT", Some("bnb"))
            .unwrap_err()
            .to_string();
        assert!(shared.contains("several networks"), "{shared}");
        let several = choose(assets(), "USDT", None).unwrap_err().to_string();
        assert!(several.contains("ETH (Ethereum), TRX (Tron)"), "{several}");
        assert!(!several.contains("ERC20"), "{several}");
        let missing = choose(assets(), "USDT", Some("SOL"))
            .unwrap_err()
            .to_string();
        assert!(
            missing.contains("choose one of ETH (Ethereum), TRX (Tron), BSC (BNB Smart Chain)"),
            "{missing}"
        );
        let unknown = choose(assets(), "DOGE", None).unwrap_err().to_string();
        assert_eq!(
            unknown,
            "DOGE is not available; choose one of BTC, XMR, USDC, USDT"
        );
    }

    fn payment(record: Value) -> Payment {
        listed(record).unwrap()
    }

    /// A card payment of $26.62 for $25.00 of credit, as the payments list returns it.
    fn card_payment(id: &str, state: &str, status: &str, detail: Option<&str>) -> Payment {
        payment(json!({
            "amount": "26.62", "card": { "brand": "visa", "last4": "4242", "detail": detail },
            "creditStatus": "waiting_settlement", "creditUsd": "25", "currency": "USD", "id": id,
            "method": "card", "payerIsViewer": true, "provider": "stripe", "providerHold": false,
            "state": state, "status": status,
        }))
    }

    /// A payment of 5.1 USDT on Tron for $4.9 of credit.
    fn coin_payment(id: &str, state: &str, hold: bool) -> Payment {
        payment(json!({
            "amount": "5.1", "card": null, "creditStatus": "waiting_settlement",
            "creditUsd": "4.9", "currency": "USDT", "id": id, "method": "TRX",
            "payerIsViewer": true, "provider": "ccpayment", "providerHold": hold, "state": state,
            "status": "settled",
        }))
    }

    /// The statuses of the payments that a look reported, in order.
    fn statuses((changes, next): (Vec<Change<'_>>, Next)) -> (Vec<String>, Next) {
        (
            changes.into_iter().map(|change| change.status).collect(),
            next,
        )
    }

    fn expected_coin() -> Expected {
        Expected {
            provider: "ccpayment",
            currency: "USDT".into(),
            method: "TRX".into(),
            id: None,
            until: None,
        }
    }

    fn expected_card(id: &str, until: SystemTime) -> Expected {
        Expected {
            provider: "stripe",
            currency: "USD".into(),
            method: "card".into(),
            id: Some(id.into()),
            until: Some(until),
        }
    }

    #[tokio::test]
    async fn saves_a_location_over_the_details_that_it_read() {
        let record = json!({
            "accountingEmail": "billing@example.com",
            "accountingEmailProblem": "undeliverable",
            "accountingReference": "PO 42",
            "address": null,
            "customerType": "business",
            "legalName": "Example Inc.",
            "updatedAt": "2026-12-01T00:00:00.000Z",
        });
        let (dashboard, asked) = answering(vec![
            Some((200, record.clone())),
            Some((200, record.clone())),
        ])
        .await;
        set_location(&dashboard, "/api/org/funding").await.unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            [
                (
                    "GET /api/org/funding/billing-profile".to_owned(),
                    Value::Null
                ),
                (
                    "PUT /api/org/funding/billing-profile".to_owned(),
                    json!({
                        "accountingEmail": "billing@example.com",
                        "accountingReference": "PO 42",
                        "address": {
                            "city": null, "countryCode": null, "line1": null, "line2": null,
                            "postalCode": null,
                        },
                        "customerType": "business",
                        "legalName": "Example Inc.",
                        "updatedAt": "2026-12-01T00:00:00.000Z",
                    })
                ),
            ]
        );
    }

    #[test]
    fn describes_every_state_of_a_coin_payment() {
        for (state, hold, text, next) in [
            (
                "confirming",
                false,
                "Received 5.1 USDT. Waiting for network confirmations.",
                Next::Wait,
            ),
            (
                "crediting",
                false,
                "Received 5.1 USDT. Adding the credit.",
                Next::Wait,
            ),
            (
                "pricing",
                false,
                "Received 5.1 USDT. We will add the credit once two price sources agree on the price.",
                Next::Wait,
            ),
            (
                "credited",
                false,
                "Received 5.1 USDT. Added $4.90 in credit.",
                Next::Done,
            ),
            // The limits or a restriction can hold credit for a day or longer.
            (
                "pending",
                false,
                "Received 5.1 USDT. The credit is held until the prepaid limits allow it or the restriction is lifted.",
                Next::Stop,
            ),
            (
                "review",
                false,
                "Received 5.1 USDT. We're reviewing this payment.",
                Next::Stop,
            ),
            (
                "review",
                true,
                "Received 5.1 USDT. CCPayment is holding this payment. Contact billing@stogas.ai.",
                Next::Stop,
            ),
            (
                "failed",
                false,
                "Received 5.1 USDT. The payment failed.",
                Next::Stop,
            ),
            (
                "too_small",
                false,
                "Received 5.1 USDT. This payment was smaller than the fees to receive it.",
                Next::Stop,
            ),
            (
                "not_credited",
                false,
                "Received 5.1 USDT. It adds no credit.",
                Next::Stop,
            ),
            // A state that this version does not know ends the wait instead of running forever.
            (
                "escrowed",
                false,
                "Received 5.1 USDT. It adds no credit.",
                Next::Stop,
            ),
        ] {
            assert_eq!(
                describe(&coin_payment("a", state, hold)),
                (text.to_owned(), next),
                "{state}"
            );
        }
    }

    #[test]
    fn says_when_a_small_payment_of_coins_is_credited_after_all() {
        let mut small = coin_payment("a", "too_small", false);
        small.provider = "wallet".into();
        small.currency = "BTC".into();
        small.amount = "0.00001".into();
        assert_eq!(
            describe(&small),
            (
                "Received 0.00001 BTC. This payment was smaller than the network fee to receive it. We will credit it once that fee falls to half of the payment."
                    .to_owned(),
                Next::Stop
            )
        );
    }

    fn assert_describes(cases: &[(&str, &str, Option<&str>, &str, Next)]) {
        for (state, status, detail, text, next) in cases {
            assert_eq!(
                describe(&card_payment("a", state, status, *detail)),
                ((*text).to_owned(), *next),
                "{state} {status}"
            );
        }
    }

    #[test]
    fn describes_a_card_payment_that_charged_nothing() {
        assert_describes(&[
            // Nothing is charged until the payer confirms the payment at the bank.
            (
                "needs_confirmation",
                "pending",
                None,
                "Your bank asks you to confirm this payment. Confirm it on the Balance page.",
                Next::Wait,
            ),
            // The bank approved the payment, and the card is not charged yet.
            (
                "confirming",
                "pending",
                None,
                "Your bank approved this payment. The charge is pending.",
                Next::Wait,
            ),
            // A card payment in review is never charged, so the wait ends.
            (
                "review",
                "pending",
                None,
                "We're reviewing this payment. Your card won't be charged.",
                Next::Stop,
            ),
            (
                "failed",
                "failed",
                Some("Your card was declined.\u{7}"),
                "Your card was declined.\u{fffd}",
                Next::Stop,
            ),
            ("failed", "failed", None, "The payment failed.", Next::Stop),
        ]);
    }

    #[test]
    fn describes_a_card_payment_after_its_charge() {
        assert_describes(&[
            (
                "crediting",
                "settled",
                None,
                "Paid $26.62 by card. Adding the credit.",
                Next::Wait,
            ),
            (
                "credited",
                "settled",
                None,
                "Paid $26.62 by card. Added $25.00 in credit.",
                Next::Done,
            ),
            (
                "review",
                "settled",
                None,
                "Paid $26.62 by card. We're reviewing this payment.",
                Next::Stop,
            ),
            (
                "pending",
                "settled",
                None,
                "Paid $26.62 by card. The credit is held until the prepaid limits allow it or the restriction is lifted.",
                Next::Stop,
            ),
            (
                "partly_refunded",
                "settled",
                None,
                "Paid $26.62 by card. We refunded part of this payment.",
                Next::Stop,
            ),
            (
                "refunding",
                "settled",
                None,
                "Paid $26.62 by card. We're refunding this payment.",
                Next::Stop,
            ),
            (
                "refunded",
                "settled",
                None,
                "Paid $26.62 by card. We refunded this payment.",
                Next::Stop,
            ),
            (
                "disputed",
                "settled",
                None,
                "Paid $26.62 by card. Your bank questioned or disputed this payment, and the credit is held until that is settled.",
                Next::Stop,
            ),
            // A refund or a lost dispute took the payment back.
            (
                "not_credited",
                "settled",
                None,
                "Paid $26.62 by card. It adds no credit.",
                Next::Stop,
            ),
        ]);
    }

    /// A lost answer is no failure of the payment, and a wait without any answer still ends.
    #[tokio::test(start_paused = true)]
    async fn keeps_checking_for_minutes_without_an_answer() {
        let mut missed = Missed::default();
        let mut note = async |after: Duration| {
            tokio::time::advance(after).await;
            missed.note(anyhow::anyhow!("connection reset"), NO_ANSWER)
        };
        assert!(note(Duration::ZERO).await.is_ok());
        assert!(note(GIVE_UP_AFTER / 2).await.is_ok());
        assert_eq!(
            note(GIVE_UP_AFTER / 2).await.unwrap_err().to_string(),
            "connection reset"
        );
    }

    #[test]
    fn follows_a_coin_payment_from_its_arrival_to_its_credit() {
        let expected = expected_coin();
        let earlier = HashSet::from(["old".to_owned()]);
        let mut reported = HashMap::new();
        let mut look =
            |payments: &[Payment]| statuses(follow(payments, &expected, &earlier, &mut reported));
        // Nothing arrived yet, and an earlier payment to the same address is not this top-up.
        assert_eq!(look(&[]), (vec![], Next::Wait));
        assert_eq!(
            look(&[coin_payment("old", "credited", false)]),
            (vec![], Next::Wait)
        );
        // Each state prints once, however often the list repeats it.
        let confirming = [
            coin_payment("new", "confirming", false),
            coin_payment("old", "credited", false),
        ];
        assert_eq!(
            look(&confirming),
            (
                vec!["Received 5.1 USDT. Waiting for network confirmations.".to_owned()],
                Next::Wait
            )
        );
        assert_eq!(look(&confirming), (vec![], Next::Wait));
        assert_eq!(
            look(&[coin_payment("new", "crediting", false)]),
            (
                vec!["Received 5.1 USDT. Adding the credit.".to_owned()],
                Next::Wait
            )
        );
        assert_eq!(
            look(&[coin_payment("new", "credited", false)]),
            (
                vec!["Received 5.1 USDT. Added $4.90 in credit.".to_owned()],
                Next::Done
            )
        );
    }

    /// --json prints a payment as the payments list returned it, with the fields that the
    /// command itself never reads, so a program reads what the API reference documents.
    #[test]
    fn reports_a_changed_payment_with_the_record_that_the_list_returned() {
        let record = json!({
            "amount": "5.1", "card": null, "creditStatus": "waiting_settlement",
            "creditUsd": "4.9", "currency": "USDT", "id": "new", "method": "TRX",
            "payerIsViewer": true, "provider": "ccpayment", "providerHold": false,
            "state": "confirming", "status": "settled", "transactionHash": "abc",
        });
        let payments = [payment(record.clone())];
        let (changes, next) = follow(
            &payments,
            &expected_coin(),
            &HashSet::new(),
            &mut HashMap::new(),
        );
        assert_eq!(next, Next::Wait);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].payment.listed, record);
    }

    #[test]
    fn follows_only_payments_of_the_coin_and_network_it_asked_for() {
        let expected = expected_coin();
        let other = |change: fn(&mut Payment)| {
            let mut payment = coin_payment("new", "credited", false);
            change(&mut payment);
            payment
        };
        let payments = [
            other(|payment| payment.method = "ETH".into()),
            other(|payment| payment.currency = "USDC".into()),
            other(|payment| payment.provider = "wallet".into()),
            // Another member's payment of the same coin went to their own address.
            other(|payment| payment.payer_is_viewer = false),
        ];
        assert_eq!(
            statuses(follow(
                &payments,
                &expected,
                &HashSet::new(),
                &mut HashMap::new()
            )),
            (vec![], Next::Wait)
        );
    }

    #[test]
    fn reports_two_payments_to_one_address_and_ends_with_the_first_credit() {
        let expected = expected_coin();
        let mut reported = HashMap::new();
        let payments = [
            coin_payment("second", "confirming", false),
            coin_payment("first", "credited", false),
        ];
        let (lines, next) = statuses(follow(&payments, &expected, &HashSet::new(), &mut reported));
        assert_eq!(
            lines,
            [
                "Received 5.1 USDT. Waiting for network confirmations.",
                "Received 5.1 USDT. Added $4.90 in credit."
            ]
        );
        assert_eq!(next, Next::Done);
        // A payment that stops ends the wait even while another is still confirming.
        let stopped = [
            coin_payment("first", "too_small", false),
            coin_payment("second", "confirming", false),
        ];
        let (lines, next) = statuses(follow(
            &stopped,
            &expected,
            &HashSet::new(),
            &mut HashMap::new(),
        ));
        assert_eq!(lines.len(), 1);
        assert_eq!(next, Next::Stop);
    }

    #[test]
    fn follows_a_card_payment_by_its_id_alone() {
        let closes = SystemTime::now() + Duration::from_mins(31);
        let expected = expected_card("mine", closes);
        let mut reported = HashMap::new();
        // Another card payment of the same member, started in another terminal, is not this one.
        let payments = [
            card_payment("other", "credited", "settled", None),
            card_payment("mine", "confirming", "pending", None),
        ];
        assert_eq!(
            statuses(follow(&payments, &expected, &HashSet::new(), &mut reported)),
            (
                vec!["Your bank approved this payment. The charge is pending.".to_owned()],
                Next::Wait
            )
        );
        let canceled = [card_payment(
            "mine",
            "failed",
            "failed",
            Some("This payment is over the prepaid limits. Your card wasn't charged."),
        )];
        assert_eq!(
            statuses(follow(&canceled, &expected, &HashSet::new(), &mut reported)),
            (
                vec![
                    "This payment is over the prepaid limits. Your card wasn't charged.".to_owned()
                ],
                Next::Stop
            )
        );
    }

    #[test]
    fn stops_when_the_card_page_closed_without_a_payment() {
        let now = SystemTime::now();
        let open = expected_card("mine", now + Duration::from_secs(1));
        let shut = expected_card("mine", now - Duration::from_secs(1));
        assert!(!closed(&open, true, now));
        assert!(closed(&shut, true, now));
        // A payment that was reported keeps the wait going past the page's end.
        assert!(!closed(&shut, false, now));
        // A deposit address never closes.
        assert!(!closed(&expected_coin(), true, now));
    }

    #[test]
    fn retries_only_failures_that_can_pass() {
        let refused = |status: StatusCode| {
            anyhow::Error::new(ApiError {
                status,
                code: None,
                message: String::new(),
                issues: Vec::new(),
            })
        };
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(transient(&refused(status)), "{status}");
        }
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
        ] {
            assert!(!transient(&refused(status)), "{status}");
        }
        // A failure that is no answer from the API, such as a lost connection.
        assert!(transient(&anyhow::anyhow!("connection reset")));
    }

    /// A card can be charged by a request whose answer never came, so only an answer that says
    /// nothing was done lets the payer start another payment.
    #[test]
    fn asks_again_after_every_failure_that_may_have_charged_the_card() {
        let refused = |status: StatusCode| {
            anyhow::Error::new(ApiError {
                status,
                code: None,
                message: String::new(),
                issues: Vec::new(),
            })
        };
        assert!(unanswered(&anyhow::anyhow!("connection reset")));
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert!(unanswered(&refused(status)), "{status}");
        }
        for status in [
            StatusCode::CONFLICT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(!unanswered(&refused(status)), "{status}");
        }
    }

    #[test]
    fn asks_for_the_billing_location_only_when_the_api_names_it() {
        let refused = |code: Option<&str>| {
            anyhow::Error::new(ApiError {
                status: StatusCode::BAD_REQUEST,
                code: code.map(Into::into),
                message: String::new(),
                issues: Vec::new(),
            })
        };
        assert!(has_code(
            &refused(Some("BILLING_LOCATION_REQUIRED")),
            "BILLING_LOCATION_REQUIRED"
        ));
        assert!(!has_code(
            &refused(Some("INVALID_REQUEST")),
            "BILLING_LOCATION_REQUIRED"
        ));
        assert!(!has_code(&refused(None), "BILLING_LOCATION_REQUIRED"));
        assert!(!has_code(
            &anyhow::anyhow!("BILLING_LOCATION_REQUIRED"),
            "BILLING_LOCATION_REQUIRED"
        ));
    }

    #[test]
    fn takes_a_network_only_for_a_coin_that_has_several() {
        assert!(one_network("USDT", Some("TRX")).is_ok());
        assert!(one_network("USDT", None).is_ok());
        for currency in ["CARD", "BTC", "XMR"] {
            assert!(one_network(currency, None).is_ok(), "{currency}");
            assert!(one_network(currency, Some("ETH")).is_err(), "{currency}");
        }
    }

    #[test]
    fn prints_only_a_plain_link_to_stripe() {
        assert!(stripe_page(
            "https://checkout.stripe.com/c/pay/cs_test_a1#fid"
        ));
        for url in [
            "http://checkout.stripe.com/c/pay/cs_test_a1",
            "https://checkout.stripe.com.example.com/c/pay",
            "https://checkout.stripe.com",
            "https://example.com/https://checkout.stripe.com/",
            "https://checkout.stripe.com/c/pay\u{1b}]8;;https://example.com\u{1b}\\",
            "https://checkout.stripe.com/c/pay x",
            "https://checkout.stripe.com/c/pay\n",
        ] {
            assert!(!stripe_page(url), "{url:?}");
        }
    }

    #[test]
    fn shows_fees_as_what_the_payment_costs_above_its_credit() {
        // Every fee of the estimate counts, and a missing one must not read as free.
        let estimate = |platform: &str, tax: &str| Estimate {
            credit_usd: "25".into(),
            amount_crypto: "25.9".into(),
            rate_usd: "1".into(),
            processor_fee_usd: "0.13".into(),
            conversion_fee_usd: "0.05".into(),
            network_cost_usd: "0.2".into(),
            platform_fee_usd: platform.into(),
            tax_usd: tax.into(),
        };
        assert_eq!(format!("{:.2}", fees(&estimate("0.52", "0"))), "0.90");
        assert!(fees(&estimate("free", "0")).is_nan());
        // The amount to send includes the sales tax, so the line names it.
        assert_eq!(
            quote(&estimate("0.52", "0")),
            "You get about $25.00 in credit after $0.90 in estimated fees."
        );
        assert_eq!(
            quote(&estimate("0.52", "1.72")),
            "You get about $25.00 in credit after $0.90 in estimated fees and $1.72 in sales tax."
        );
    }

    #[test]
    fn states_a_token_minimum_in_dollars_rounded_up() {
        assert_eq!(minimum_usd("0.1", "1"), Some(0.1));
        assert_eq!(minimum_usd("0.07", "1"), Some(0.07));
        assert_eq!(minimum_usd("0.000005", "3012.4"), Some(0.02));
        assert_eq!(minimum_usd("0.000001", "1"), Some(0.01));
        // A zero minimum means none, as for testnet tokens.
        assert_eq!(minimum_usd("0", "2000"), None);
        assert_eq!(minimum_usd("0.000", "2000"), None);
        assert_eq!(minimum_usd("abc", "2000"), None);
    }

    #[test]
    fn shows_dollars_with_cents() {
        assert_eq!(dollars("10"), "10.00");
        assert_eq!(dollars("10.5"), "10.50");
        assert_eq!(dollars("0.125"), "0.13");
        assert_eq!(dollars("5.00050351584"), "5.00");
        assert_eq!(dollars("9.995"), "10.00");
        assert_eq!(dollars("-1.5"), "-1.5");
    }
}
