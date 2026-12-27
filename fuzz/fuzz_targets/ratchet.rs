#![no_main]

use libfuzzer_sys::fuzz_target;
use stogas_core::channel::{ClientRequest, Kind};

#[path = "../../tests/support/channel.rs"]
mod channel_fixture;
#[path = "shared/exchange.rs"]
mod exchange;

/// How long a request can arrive after a later one.
const DELAY_MS: u64 = 5 * 60_000;

/// A request whose first record has not arrived.
struct Start {
    request: ClientRequest,
    record: Vec<u8>,
    /// When a later request arrived.
    late_since: Option<u64>,
}

// Requests and responses in any order across the turns of the ratchet, through the public
// sessions that an attacker reaches. A forged start neither prevents the authentic one nor allows
// its replay, and a request arrives unless a later one was there five minutes before.
fuzz_target!(|input: &[u8]| {
    let (client, mut server) = channel_fixture::session(exchange::picked(input));
    let mut starts: Vec<Start> = Vec::new();
    let mut replies: Vec<(ClientRequest, Vec<u8>)> = Vec::new();
    let mut next = 0;
    let mut now = 0;
    for command in input.chunks(4).take(256) {
        let argument = command.get(1).copied().unwrap_or(0);
        let pick = |length: usize| usize::from(argument) % length;
        match command[0] % 4 {
            // Nothing bounds the requests that wait for a response.
            0 => {
                let mut request = client.request().unwrap();
                assert_eq!(request.number(), next);
                next += 1;
                let record = request.seal(Kind::Metadata, b"m").unwrap();
                starts.push(Start {
                    request,
                    record,
                    late_since: None,
                });
            }
            1 if !starts.is_empty() => {
                let start = starts.remove(pick(starts.len()));
                let number = start.request.number();
                let mut changed = start.record.clone();
                let offset = usize::from(u16::from_be_bytes([
                    command[0] >> 2,
                    command.get(2).copied().unwrap_or(0),
                ])) % changed.len();
                changed[offset] ^= command.get(3).copied().unwrap_or(1).max(1);
                assert!(server.accept_start(number, &mut changed, now).is_err());
                let mut record = start.record.clone();
                let accepted = server.accept_start(number, &mut record, now);
                if start
                    .late_since
                    .is_some_and(|since| now - since >= DELAY_MS)
                {
                    assert!(accepted.is_err());
                    continue;
                }
                let (_, mut writer, metadata) = accepted.unwrap();
                assert_eq!(metadata, b"m");
                for other in &mut starts {
                    if other.request.number() < number {
                        other.late_since.get_or_insert(now);
                    }
                }
                let reply = writer.seal(Kind::Metadata, b"r").unwrap();
                let mut replayed = start.record;
                assert!(server.accept_start(number, &mut replayed, now).is_err());
                replies.push((start.request, reply));
            }
            2 if !replies.is_empty() => {
                let (mut request, mut reply) = replies.remove(pick(replies.len()));
                assert_eq!(
                    request.open(&mut reply).unwrap(),
                    (Kind::Metadata, &b"r"[..])
                );
            }
            // One step can pass the deadline.
            3 => now += u64::from(argument) * 1_280,
            _ => {}
        }
    }
    // Arbitrary bytes never authenticate as a request start.
    assert!(server.accept_start(next, &mut input.to_vec(), now).is_err());
});
