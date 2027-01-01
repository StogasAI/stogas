//! Synthetic channel setup for public transport tests. Never used by shipped clients.
use stogas_core::{
    authority::Environment,
    channel::{
        ClientSession, KeyExchange, ServerSession,
        setup::{PendingSetup, prepare_server_setup},
    },
};

#[path = "evidence.rs"]
pub mod evidence;

// The real server setup with synthetic evidence, which no verifier accepts.
pub fn session(exchange: KeyExchange) -> (ClientSession, ServerSession) {
    let mut pending = PendingSetup::new(Environment::Production, exchange).unwrap();
    let boot = [17; 64];
    let prepared =
        prepare_server_setup(Environment::Production, pending.hello(), 600, &boot).unwrap();
    let response = [
        prepared.response_prefix.as_slice(),
        &evidence::synthetic(&boot, &prepared.transcript),
    ]
    .concat();
    let answer = pending.read(&response).unwrap();
    (
        pending.complete(answer, |_| true).unwrap(),
        prepared.session,
    )
}
