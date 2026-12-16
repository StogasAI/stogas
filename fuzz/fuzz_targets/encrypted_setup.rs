#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use stogas_core::{
    authority::Environment,
    channel::{
        record_size,
        setup::{KeyExchange, PendingSetup, prepare_server_setup},
    },
};

fuzz_target!(|data: &[u8]| {
    static SETUPS: OnceLock<[PendingSetup; 2]> = OnceLock::new();
    let setups = SETUPS.get_or_init(|| {
        KeyExchange::ALL.map(|exchange| PendingSetup::new(Environment::Staging, exchange).unwrap())
    });
    for setup in setups {
        let _ = setup.inspect(data);
    }
    let _ = prepare_server_setup(Environment::Staging, data, 600, 120, &[0; 64]);
    let _ = record_size(data);
});
