mod request;
pub use request::EncryptedRequest;
use std::sync::Arc;

use stogas_core::{
    channel::{
        ClientSession, Error, KeyExchange,
        setup::{Answer, PendingSetup, SetupError},
    },
    evidence::{BootArchive, Snapshot, VerifiedSession},
};
use wasm_bindgen::prelude::*;

use crate::evidence::{EvidenceSnapshot, boot_archive, coded_error, verification_error};

#[cfg(all(test, target_arch = "wasm32", feature = "staging"))]
mod tests;

/// A fresh setup contains no application credentials or content.
#[wasm_bindgen(js_name = EncryptedSetup)]
pub struct EncryptedSetup {
    core: PendingSetup,
    exchange: KeyExchange,
}

fn key_exchange(name: Option<&str>) -> Result<KeyExchange, JsError> {
    name.map_or(Ok(KeyExchange::default()), |name| {
        name.parse().map_err(|()| {
            JsError::new(
                "keyExchange must be mlkem1024, mlkem1024-p384 or mlkem1024-x448-sntrup1277",
            )
        })
    })
}

#[wasm_bindgen(js_class = EncryptedSetup)]
impl EncryptedSetup {
    /// # Errors
    /// Rejects unsupported environments, an unknown key exchange or unavailable secure randomness.
    #[wasm_bindgen(constructor)]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "wasm-bindgen takes an optional string only by value"
    )]
    pub fn new(environment: &str, key_exchange_name: Option<String>) -> Result<Self, JsError> {
        let environment = serde_json::from_value(serde_json::json!(environment))
            .map_err(|_| JsError::new("unsupported verification environment"))?;
        let exchange = key_exchange(key_exchange_name.as_deref())?;
        Ok(Self {
            core: PendingSetup::new(environment, exchange)?,
            exchange,
        })
    }

    /// The name of the key exchange that `name` selects, or of the default without one.
    ///
    /// # Errors
    /// Rejects a name that no key exchange has.
    #[wasm_bindgen(js_name = keyExchange)]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "wasm-bindgen takes an optional string only by value"
    )]
    pub fn key_exchange(name: Option<String>) -> Result<String, JsError> {
        Ok(key_exchange(name.as_deref())?.name().to_owned())
    }

    /// The largest reply that the gateway can send to this setup.
    #[wasm_bindgen(getter, js_name = maxResponseBytes)]
    #[expect(
        clippy::missing_const_for_fn,
        reason = "wasm-bindgen exports only non-const functions"
    )]
    pub fn max_response_bytes(&self) -> usize {
        self.exchange.max_server_setup_bytes()
    }

    #[wasm_bindgen(getter)]
    pub fn hello(&self) -> Vec<u8> {
        self.core.hello().to_vec()
    }

    /// Read the gateway's answer, which names the boot whose public file `complete` needs.
    ///
    /// # Errors
    /// Rejects malformed answers and hardware that did not commit to this exact setup.
    pub fn read(&self, response: &[u8]) -> Result<SetupAnswer, JsValue> {
        self.core
            .read(response)
            .map(|core| SetupAnswer {
                boot_sha512: hex::encode(core.evidence().boot_sha512()),
                core: Some(core),
            })
            .map_err(|error| setup_error(&error))
    }

    /// Open the session once `snapshot` verifies the gateway that answered, with the public file of
    /// its boot. Evidence that refuses the gateway keeps the setup and its answer for another try
    /// with newer evidence. Everything else ends both.
    ///
    /// # Errors
    /// No session is returned before the hardware, the boot's log entry, the evidence and the
    /// gateway's possession of the session's keys are verified.
    pub fn complete(
        &mut self,
        answer: &mut SetupAnswer,
        boot: &[u8],
        snapshot: &EvidenceSnapshot,
    ) -> Result<EncryptedSession, JsValue> {
        let refused = |error| verification_error(&error);
        let evidence = answer.core.as_ref().ok_or_else(used)?.evidence();
        let verified = snapshot
            .core
            .verify_session(
                evidence,
                &Arc::new(boot_archive(boot)?),
                crate::wall_clock_ms()?,
            )
            .map_err(refused)?;
        let answer = answer.core.take().ok_or_else(used)?;
        let core = self
            .core
            .complete(answer, |evidence| verified.covers(evidence))
            .map_err(|error| setup_error(&error))?;
        Ok(EncryptedSession {
            core,
            appraisal: Arc::new(verified),
            snapshot: Arc::clone(&snapshot.core),
        })
    }
}

/// A gateway's answer to one setup. It proves the hardware that answered, and the public file of
/// the boot that it names says which gateway that is.
#[wasm_bindgen(js_name = SetupAnswer)]
pub struct SetupAnswer {
    core: Option<Answer>,
    boot_sha512: String,
}

#[wasm_bindgen(js_class = SetupAnswer)]
impl SetupAnswer {
    /// Where the evidence hosts serve the public file of the boot that answered.
    #[wasm_bindgen(getter, js_name = bootPath)]
    pub fn boot_path(&self) -> String {
        BootArchive::path(&self.boot_sha512)
    }
}

fn used() -> JsValue {
    js_sys::Error::new("the answer already opened a session").into()
}

fn setup_error(error: &SetupError) -> JsValue {
    match error {
        SetupError::Protocol(_) => js_sys::Error::new(&error.to_string()).into(),
        error => coded_error(&error.to_string(), error.code()),
    }
}

/// Reusable encrypted state. Individual requests own independent directional keys.
#[wasm_bindgen(js_name = EncryptedSession)]
pub struct EncryptedSession {
    core: ClientSession,
    appraisal: Arc<VerifiedSession>,
    snapshot: Arc<Snapshot>,
}

#[wasm_bindgen(js_class = EncryptedSession)]
impl EncryptedSession {
    #[wasm_bindgen(getter)]
    pub fn node_id(&self) -> String {
        self.appraisal.boot().hardware().node_id().to_owned()
    }

    #[wasm_bindgen(getter)]
    #[allow(
        clippy::missing_const_for_fn,
        reason = "wasm-bindgen exports cannot be const"
    )]
    pub fn idle_seconds(&self) -> u32 {
        self.core.idle_seconds()
    }

    /// # Errors
    /// Rejects learned revocations, invalid current evidence and exhausted or
    /// closed sessions before application bytes are encrypted or submitted.
    pub fn request(
        &mut self,
        snapshot: &EvidenceSnapshot,
        receipt: bool,
    ) -> Result<EncryptedRequest, JsValue> {
        let now = crate::wall_clock_ms()?;
        if Arc::ptr_eq(&snapshot.core, &self.snapshot) {
            snapshot
                .core
                .check_session(&self.appraisal, now)
                .map_err(|error| verification_error(&error))?;
        } else {
            let appraisal = snapshot
                .core
                .reappraise_session(&self.appraisal, now)
                .map_err(|error| verification_error(&error))?;
            self.appraisal = Arc::new(appraisal);
            self.snapshot = Arc::clone(&snapshot.core);
        }
        let request = self
            .core
            .request_with::<crate::host_cipher::HostCipher>()
            .map_err(|error| channel_error(&error))?;
        Ok(EncryptedRequest::new(
            request,
            Arc::clone(&self.snapshot),
            Arc::clone(&self.appraisal),
            receipt,
        ))
    }

    /// Local disposal. The HTTP transport sends an authenticated close request first
    /// when possible; lost close messages are handled by the server's idle expiry.
    pub fn close(&mut self) {
        self.core.close();
    }
}

#[wasm_bindgen(js_name = ResponseCompletion)]
pub struct ResponseCompletion {
    core: Option<stogas_core::receipt::StreamCompletion>,
}

#[wasm_bindgen(js_class = ResponseCompletion)]
impl ResponseCompletion {
    /// # Errors
    /// Rejects malformed SSE or use after completion.
    pub fn push_sse(&mut self, bytes: &[u8]) -> Result<JsValue, JsError> {
        let core = self
            .core
            .as_mut()
            .ok_or_else(|| JsError::new("response is closed"))?;
        let output = js_sys::Array::new();
        for chunk in core.push(bytes)? {
            output.push(&js_sys::Uint8Array::from(chunk.as_slice()));
        }
        Ok(output.into())
    }

    /// Whether the stream ended with a terminal event, whose delimiter the caller now releases.
    /// Call only after the encrypted response's completion and outer EOF are verified.
    /// # Errors
    /// Rejects a stream that ended inside an event, or duplicate completion.
    pub fn finish_sse(&mut self) -> Result<bool, JsError> {
        Ok(self
            .core
            .take()
            .ok_or_else(|| JsError::new("response is closed"))?
            .finish()?)
    }
}

/// The response metadata verifier owns the request's original boot, not a newer catalog snapshot.
#[wasm_bindgen(js_name = ResponseReceipt)]
pub struct ResponseReceipt {
    appraisal: Arc<VerifiedSession>,
    request: stogas_core::receipt::ContentDigest,
    stream: Option<stogas_core::receipt::Stream>,
    finished: bool,
}

#[wasm_bindgen(js_class = ResponseReceipt)]
impl ResponseReceipt {
    /// # Errors
    /// Rejects malformed, excessive or misordered streaming metadata.
    pub fn push_sse(&mut self, bytes: &[u8]) -> Result<JsValue, JsError> {
        if self.finished {
            return Err(JsError::new("receipt verifier is closed"));
        }
        let stream = self
            .stream
            .get_or_insert_with(|| stogas_core::receipt::Stream::new(self.request));
        match stream.push(bytes) {
            Ok(chunks) => {
                let output = js_sys::Array::new();
                for chunk in chunks {
                    output.push(&js_sys::Uint8Array::from(chunk.as_slice()));
                }
                Ok(output.into())
            }
            Err(error) => {
                self.finished = true;
                self.stream = None;
                Err(JsError::new(&error.to_string()))
            }
        }
    }

    /// Whether the stream had a receipt, which is then verified and lets the caller release the
    /// terminal delimiter. A stream that ended with an error event has none.
    /// Call only at authenticated transport EOF.
    ///
    /// # Errors
    /// Rejects missing receipts, changed content, truncation and invalid signatures.
    pub fn finish_sse(&mut self) -> Result<bool, JsError> {
        if self.finished {
            return Err(JsError::new("receipt verifier is closed"));
        }
        self.finished = true;
        let stream = self
            .stream
            .take()
            .ok_or_else(|| JsError::new("empty receipt stream"))?;
        Ok(stream.finish(self.appraisal.boot())?.is_some())
    }

    /// # Errors
    /// Rejects malformed responses or receipts not bound to this request and boot.
    pub fn finish_buffered(&mut self, response: &[u8]) -> Result<(), JsError> {
        if self.finished || self.stream.is_some() {
            return Err(JsError::new("receipt verifier is closed"));
        }
        self.finished = true;
        stogas_core::receipt::verify_buffered(self.appraisal.boot(), &self.request, response)?;
        Ok(())
    }
}

fn channel_error(error: &Error) -> JsValue {
    let value = js_sys::Error::new(&error.to_string());
    value.set_name("EncryptedChannelError");
    let code = match error {
        Error::Closed => "closed",
        Error::Limit => "limit",
        Error::Record => "record",
        Error::Authentication => "authentication",
        Error::Truncated => "truncated",
        Error::Crypto => "crypto",
    };
    let _ = js_sys::Reflect::set(&value, &JsValue::from_str("code"), &JsValue::from_str(code));
    value.into()
}
