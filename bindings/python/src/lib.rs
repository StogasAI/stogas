//! Thin Python adapter for the deterministic verifier core.

use pyo3::{exceptions::PyValueError, prelude::*, types::PyBytes};
use std::time::{SystemTime, UNIX_EPOCH};
use stogas_sdk::{
    KeyExchange, SecurityMode, Transport as ManagedTransport, TransportError, TransportOptions,
};
mod evidence;

/// Reads a workload identity as JSON text, so an unknown field fails as in every other binding.
fn workload_identity_of(
    value: &Bound<'_, PyAny>,
) -> PyResult<stogas_sdk::workload::WorkloadIdentity> {
    let text: String = value
        .py()
        .import("json")?
        .call_method1("dumps", (value,))?
        .extract()?;
    serde_json::from_str(&text)
        .map_err(|error| PyValueError::new_err(format!("invalid workload_identity: {error}")))
}

/// The same stable codes as every other binding, on `VerificationError`, a `ValueError`.
fn transport_error(py: Python<'_>, error: &TransportError) -> PyErr {
    evidence::coded_error(py, error.code(), error.to_string())
}

#[pyclass(name = "Transport")]
struct PythonTransport {
    inner: Option<ManagedTransport>,
}

#[pymethods]
impl PythonTransport {
    #[new]
    #[expect(
        clippy::too_many_arguments,
        reason = "one parameter for each Python keyword"
    )]
    #[pyo3(signature = (*, environment = "prod", security = "tls", key_exchange = None, max_connections = 4, base_url = None, proxy = None, onion = false, encryption_keys = None, requirements = None, workload_identity = None))]
    fn new(
        py: Python<'_>,
        environment: &str,
        security: &str,
        key_exchange: Option<&str>,
        max_connections: usize,
        base_url: Option<String>,
        proxy: Option<String>,
        onion: bool,
        encryption_keys: Option<std::collections::BTreeMap<String, String>>,
        requirements: Option<&Bound<'_, PyAny>>,
        workload_identity: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let options = TransportOptions {
            environment: serde_json::from_value(serde_json::Value::String(environment.to_owned()))
                .map_err(|_| PyValueError::new_err("environment is unsupported by this build"))?,
            security: match security {
                "tls" => SecurityMode::Tls,
                "e2ee" => SecurityMode::E2ee,
                _ => return Err(PyValueError::new_err("security must be tls or e2ee")),
            },
            key_exchange: key_exchange
                .map(str::parse::<KeyExchange>)
                .transpose()
                .map_err(|error| PyValueError::new_err(error.to_string()))?,
            max_connections,
            base_url,
            proxy,
            onion,
            no_proxy: None,
            encryption_keys: encryption_keys.unwrap_or_default().into_iter().collect(),
            requirements: requirements.map(evidence::requirements).transpose()?,
            workload_identity: workload_identity.map(workload_identity_of).transpose()?,
        };
        let inner = py
            .detach(move || ManagedTransport::start(&options))
            .map_err(|error| transport_error(py, &error))?;
        Ok(Self { inner: Some(inner) })
    }

    #[getter]
    fn base_url(&self) -> PyResult<&str> {
        self.inner
            .as_ref()
            .map(ManagedTransport::base_url)
            .ok_or_else(|| PyValueError::new_err("Stogas transport is closed"))
    }

    #[getter]
    fn anthropic_base_url(&self) -> PyResult<&str> {
        self.inner
            .as_ref()
            .map(ManagedTransport::anthropic_base_url)
            .ok_or_else(|| PyValueError::new_err("Stogas transport is closed"))
    }

    fn refresh_evidence(&self, py: Python<'_>) -> PyResult<bool> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("Stogas transport is closed"))?;
        py.detach(|| inner.refresh_evidence())
            .map_err(|error| transport_error(py, &error))
    }

    fn close(&mut self, py: Python<'_>) {
        let inner = self.inner.take();
        py.detach(move || {
            if let Some(mut inner) = inner {
                inner.close();
            }
        });
    }

    /// `with Transport(...) as transport:` closes the transport when the block ends.
    const fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (*_exception))]
    fn __exit__(&mut self, py: Python<'_>, _exception: &Bound<'_, pyo3::types::PyTuple>) {
        self.close(py);
    }
}

fn wall_clock_ms() -> PyResult<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| PyValueError::new_err("system clock predates the Unix epoch"))?
            .as_millis(),
    )
    .map_err(|_| PyValueError::new_err("system clock is too large"))
}

fn json_bytes<'py, T: serde::Serialize>(
    py: Python<'py>,
    value: &T,
) -> PyResult<Bound<'py, PyBytes>> {
    let json =
        serde_json::to_vec(value).map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(PyBytes::new(py, &json))
}

#[pymodule]
#[pyo3(name = "_stogas")]
fn stogas(module: &Bound<'_, PyModule>) -> PyResult<()> {
    evidence::register(module)?;
    module.add_class::<PythonTransport>()
}
