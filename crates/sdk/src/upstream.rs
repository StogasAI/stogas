use crate::{
    KeyExchange, SecurityMode, TransportOptions, encrypted_client, evidence_client::EvidenceClient,
    native_http, native_tls, network::SETUP_BUDGET,
};
use anyhow::{Context as _, Result, bail};
use rustls::crypto::aws_lc_rs::kx_group;
use std::{num::NonZeroUsize, sync::Arc};
use tokio::time::Instant;
use url::Url;

pub fn origin(options: &TransportOptions) -> Result<Url> {
    options.validate()?;
    let value = options
        .base_url
        .as_deref()
        .unwrap_or_else(|| options.environment.api_origin());
    let url = Url::parse(value).context("invalid upstream URL")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        bail!("upstream URL must be an HTTPS origin without credentials, query, fragment, or path");
    }
    Ok(url)
}

/// The evidence client that the connections of a transport with these options share.
pub fn evidence(options: &TransportOptions) -> Result<Arc<EvidenceClient>> {
    let environment = options.environment;
    Ok(Arc::new(EvidenceClient::new(
        environment,
        environment.stogas_root()?,
        options.network()?,
        options.requirements.clone(),
    )?))
}

pub enum Upstream {
    Tls(native_http::Client),
    E2ee(encrypted_client::Client),
}

impl Upstream {
    pub(crate) fn new(
        options: &TransportOptions,
        origin: &Url,
        evidence: Arc<EvidenceClient>,
    ) -> Result<Self> {
        let connections =
            NonZeroUsize::new(options.connections).context("invalid number of connections")?;
        let endpoint = origin.join("/v1/session")?;
        Ok(match options.security {
            SecurityMode::Tls => {
                let exchange = options
                    .key_exchange
                    .and_then(KeyExchange::group)
                    .unwrap_or(kx_group::SECP384R1MLKEM1024);
                let connector = native_tls::Connector::new(&endpoint, exchange)?;
                let host = origin
                    .host_str()
                    .context("missing upstream host")?
                    .to_owned();
                let port = origin
                    .port_or_known_default()
                    .context("missing upstream port")?;
                // Attested TLS takes the same route as the evidence that it checks.
                let network = evidence.network().clone();
                let setup = network.patient(SETUP_BUDGET);
                Self::Tls(native_http::Client::new(
                    evidence,
                    connector,
                    move || {
                        let host = host.clone();
                        let network = network.clone();
                        async move { network.connect(&host, port).await }
                    },
                    connections,
                    setup,
                ))
            }
            SecurityMode::E2ee => Self::E2ee(encrypted_client::Client::new(
                evidence,
                endpoint,
                options.environment,
                options
                    .key_exchange
                    .and_then(KeyExchange::session)
                    .unwrap_or_default(),
                connections,
            )),
        })
    }

    /// Opens the first connection or session, so that the first request need not.
    pub(crate) fn open_first(&self) {
        match self {
            Self::Tls(client) => client.open_first(),
            Self::E2ee(client) => client.open_first(),
        }
    }

    pub(crate) async fn close(&self, deadline: Instant) {
        match self {
            Self::Tls(client) => {
                let _ = client.close(deadline).await;
            }
            Self::E2ee(client) => {
                let _ = client.close(deadline).await;
            }
        }
    }
}
