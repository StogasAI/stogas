//! The gateway on real hardware that `hardware-session-v1.json` recorded. Its guest had public
//! secrets, and only a public test root approved it.
#![allow(dead_code, reason = "Each test uses a part.")]
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use std::sync::Arc;
use stogas_core::{
    authority::Environment,
    evidence::{BootArchive, ChannelEvidence, Error, Snapshot, VerifiedSession, Verifier},
};

pub struct Hardware {
    pub fixture: Value,
    pub verifier: Verifier,
    /// The published evidence that approved the gateway.
    pub evidence: Vec<u8>,
    /// The gateway's answer to one TLS handshake, and the client's challenge.
    pub certificate: Vec<u8>,
    pub challenge: [u8; 32],
    /// The gateway's public file.
    pub archive: Arc<BootArchive>,
    /// When the session was recorded.
    pub now: i64,
}

pub fn load() -> Hardware {
    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/hardware-session-v1.json")).unwrap();
    Hardware {
        verifier: Verifier::new(
            Environment::Staging,
            serde_json::from_value(fixture["root"].clone()).unwrap(),
        )
        .unwrap(),
        evidence: bytes(&fixture["evidence"]),
        certificate: URL_SAFE_NO_PAD
            .decode(fixture["certificate"].as_str().unwrap())
            .unwrap(),
        challenge: hex::decode(fixture["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        archive: Arc::new(BootArchive::parse(&bytes(&fixture["boot_archive"])).unwrap()),
        now: fixture["verified_at_ms"].as_i64().unwrap(),
        fixture,
    }
}

pub fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

impl Hardware {
    pub fn snapshot(&mut self) -> Arc<Snapshot> {
        self.verifier.refresh(&self.evidence, self.now).unwrap()
    }

    /// What the certificate proves of the handshake.
    pub fn channel(&self) -> Arc<ChannelEvidence> {
        let (environment, challenge) = (Environment::Staging, self.challenge);
        Arc::new(
            ChannelEvidence::of_certificate(environment, &self.certificate, challenge, self.now)
                .unwrap(),
        )
    }

    /// Verify the recorded TLS session against other evidence.
    pub fn session(&self, snapshot: &Snapshot) -> Result<VerifiedSession, Error> {
        snapshot.verify_session(&self.channel(), &self.archive, self.now)
    }
}
