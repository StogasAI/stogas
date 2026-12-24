//! The transcripts of an independent implementation, which `go/reference/cmd/vectors` writes.

use super::{
    Client, KeyExchange, Outgoing,
    test_support::{Pair, check, stream},
};
use serde::Deserialize;
use sha2::{Digest as _, Sha512};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Fixture {
    transcripts: Vec<Transcript>,
}

#[derive(Deserialize)]
struct Transcript {
    exchange: String,
    root_hex: String,
    headers_hex: String,
    seed_hex: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Step {
    Lost {
        lost: usize,
    },
    Request {
        request: u64,
        #[serde(flatten)]
        message: Message,
    },
    Accept {
        accept: u64,
        #[serde(flatten)]
        message: Message,
    },
    Read {
        read: u64,
    },
}

#[derive(Deserialize)]
struct Message {
    header_sha512: String,
    secret_hex: String,
}

impl Message {
    fn check(&self, sent: &Outgoing) {
        assert_eq!(
            hex::encode(Sha512::digest(&sent.header)),
            self.header_sha512
        );
        assert_eq!(hex::encode(**sent.secret), self.secret_hex);
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn both_sides_repeat_an_independent_implementation() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/channel-ratchet.json"
    ))
    .unwrap();
    assert_eq!(fixture.transcripts.len(), KeyExchange::ALL.len());
    for (transcript, exchange) in fixture.transcripts.iter().zip(KeyExchange::ALL) {
        assert_eq!(transcript.exchange, exchange.name());
        assert_eq!(transcript.root_hex, hex::encode([5; 32]));
        assert_eq!(transcript.headers_hex, hex::encode([6; 32]));
        let mut random = stream(&hex::decode(&transcript.seed_hex).unwrap());
        let mut pair = Pair::with(exchange, &mut random);
        let mut requests = BTreeMap::new();
        let mut replies = BTreeMap::new();
        let mut read = 0;
        for step in &transcript.steps {
            match step {
                Step::Lost { lost } => {
                    for _ in 0..*lost {
                        Client::request_with(&pair.client, &mut random).unwrap();
                    }
                }
                Step::Request { request, message } => {
                    let (number, sent, reply) =
                        Client::request_with(&pair.client, &mut random).unwrap();
                    assert_eq!(number, *request);
                    message.check(&sent);
                    requests.insert(number, (sent, reply));
                }
                Step::Accept { accept, message } => {
                    let (request, reply) = requests.remove(accept).unwrap();
                    let authenticate = check(&request.secret);
                    let ((), sent) = pair
                        .server
                        .accept_with(*accept, &request.header, 0, authenticate, &mut random)
                        .unwrap();
                    message.check(&sent);
                    replies.insert(*accept, (sent, reply));
                }
                Step::Read { read: number } => {
                    let (sent, reply) = replies.remove(number).unwrap();
                    reply.receive(&sent.header, check(&sent.secret)).unwrap();
                    read += 1;
                }
            }
        }
        assert!(read > 20 && replies.is_empty());
    }
}
