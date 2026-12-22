//! What a session costs each side, for every key exchange: the median time in microseconds and
//! the bytes on the wire. `cargo bench --package stogas-core --bench sessions` prints one JSON
//! object for each step.

use std::{collections::BTreeMap, hint::black_box, time::Instant};

use serde_json::json;
use sha2::{Digest as _, Sha512};
use stogas_core::{
    authority::Environment,
    channel::{
        ClientRequest, ClientSession, Error, KeyExchange, Kind, ServerSession, ServerWriter,
        setup::{PendingSetup, prepare_server_setup},
    },
};

#[path = "../../../tests/support/evidence.rs"]
mod evidence;

const METADATA: &[u8] = br#"{"method":"POST","path":"/v1/responses","headers":{}}"#;

#[derive(Default)]
struct Steps(BTreeMap<&'static str, Vec<f64>>);

impl Steps {
    fn time<T>(&mut self, step: &'static str, run: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let value = black_box(run());
        let elapsed = started.elapsed().as_secs_f64() * 1e6;
        self.0.entry(step).or_default().push(elapsed);
        value
    }

    fn print(self, exchange: KeyExchange, bytes: &BTreeMap<&'static str, usize>) {
        for (step, mut times) in self.0 {
            times.sort_by(f64::total_cmp);
            println!(
                "{}",
                json!({
                    "key_exchange": exchange.name(),
                    "step": step,
                    "median_us": (times[times.len() / 2] * 10.0).round() / 10.0,
                    "samples": times.len(),
                    "bytes": bytes.get(step),
                })
            );
        }
    }
}

/// A request and its first record.
fn send(client: &ClientSession) -> (ClientRequest, Vec<u8>) {
    let mut request = client.request().unwrap();
    let start = request.seal(Kind::Metadata, METADATA).unwrap();
    (request, start)
}

/// The reply's first record.
fn accept(server: &mut ServerSession, number: u64, start: &mut [u8]) -> Vec<u8> {
    let (_, mut writer, _): (_, ServerWriter, _) = server.accept_start(number, start, 0).unwrap();
    writer.seal(Kind::Keepalive, &[]).unwrap()
}

fn setup(
    exchange: KeyExchange,
    steps: &mut Steps,
    bytes: &mut BTreeMap<&'static str, usize>,
) -> (ClientSession, ServerSession) {
    let boot = br#"{"synthetic":"benchmark"}"#;
    let mut pending = steps.time("setup 1, client", || {
        PendingSetup::new(Environment::Production, exchange).unwrap()
    });
    bytes.insert("setup 1, client", pending.hello().len());
    let boot_hash = Sha512::digest(boot).into();
    let prepared = steps.time("setup 2, server", || {
        prepare_server_setup(Environment::Production, pending.hello(), 600, &boot_hash).unwrap()
    });
    bytes.insert("setup 2, server", prepared.response_prefix.len());
    let reply = [
        prepared.response_prefix.as_slice(),
        &evidence::framed(boot, &prepared.transcript),
    ]
    .concat();
    // Without the evidence, whose checks are the same for every key exchange.
    let client = steps.time("setup 3, client", || {
        pending.complete(&reply, |_| Ok(())).unwrap()
    });
    (client, prepared.session)
}

fn main() {
    // Cargo passes this argument to a benchmark, and none when it runs every target as a test.
    let samples = if std::env::args().any(|argument| argument == "--bench") {
        300
    } else {
        1
    };
    for exchange in KeyExchange::ALL {
        let (mut steps, mut bytes) = (Steps::default(), BTreeMap::new());
        for _ in 1..samples {
            setup(exchange, &mut steps, &mut bytes);
        }
        let (client, mut server) = setup(exchange, &mut steps, &mut bytes);
        for _ in 0..samples {
            // The first request opens a turn, and the first reply that the client reads ends it.
            let (mut first, mut first_start) =
                steps.time("turn 1, client's request", || send(&client));
            let (mut second, mut second_start) =
                steps.time("same turn 1, client's request", || send(&client));
            let (third, mut third_start) = send(&client);
            bytes.insert("turn 1, client's request", first_start.len());

            let mut forged = first_start.clone();
            *forged.last_mut().unwrap() ^= 1;
            let refused = steps.time("forged start, next turn's header", || {
                server.accept_start(first.number(), &mut forged, 0).err()
            });
            assert_eq!(refused, Some(Error::Authentication));

            let mut first_reply = steps.time("turn 2, server", || {
                accept(&mut server, first.number(), &mut first_start)
            });
            bytes.insert("turn 2, server", first_reply.len());
            steps.time("same turn 2, server", || {
                accept(&mut server, third.number(), &mut third_start)
            });

            let mut forged = vec![0; second_start.len()];
            let header = second_start[..6].to_vec();
            forged[..6].copy_from_slice(&header);
            let mut garbage = forged.clone();
            let refused = steps.time("forged start, missing number", || {
                server.accept_start(second.number(), &mut forged, 0).err()
            });
            assert_eq!(refused, Some(Error::Authentication));
            let refused = steps.time("forged start, unknown header", || {
                server
                    .accept_start(third.number() + 1, &mut garbage, 0)
                    .err()
            });
            assert_eq!(refused, Some(Error::Authentication));

            let mut second_reply = steps.time("late request, server", || {
                accept(&mut server, second.number(), &mut second_start)
            });
            steps.time("turn 3, client reads the reply", || {
                first.open(&mut first_reply).unwrap().0
            });
            steps.time("same turn 3, client reads the reply", || {
                second.open(&mut second_reply).unwrap().0
            });
        }
        steps.print(exchange, &bytes);
    }
}
