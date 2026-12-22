use super::{Client, Error, KeyExchange, KeyPair, Outgoing, Reply, Secret, Server, secret};
use sha2::{Digest as _, Sha512};
use std::sync::{Arc, Mutex};

/// SHA-512 of a seed and a counter, which the independent Go implementation draws from as well.
pub fn stream(seed: &[u8]) -> impl FnMut(&mut [u8]) -> Result<(), Error> + use<> {
    let seed = seed.to_vec();
    let mut counter = 0_u64;
    move |bytes| {
        for piece in bytes.chunks_mut(64) {
            let hash = Sha512::new_with_prefix(&seed)
                .chain_update(counter.to_be_bytes())
                .finalize();
            piece.copy_from_slice(&hash[..piece.len()]);
            counter += 1;
        }
        Ok(())
    }
}

/// The keys that a server draws first from a stream.
pub fn seeded_keys(exchange: KeyExchange, seed: &[u8]) -> KeyPair {
    KeyPair::generate_with(exchange, &mut stream(seed)).unwrap()
}

/// A request on its way, with the right to its reply.
pub struct Request {
    pub number: u64,
    pub sent: Outgoing,
    pub reply: Reply,
}

/// A reply on its way.
pub struct Answer {
    pub reply: Reply,
    pub sent: Outgoing,
}

pub struct Pair {
    pub client: Arc<Mutex<Client>>,
    pub server: Server,
}

impl Pair {
    pub fn new(exchange: KeyExchange) -> Self {
        Self::with(exchange, &mut stream(b"initial"))
    }

    pub fn with(
        exchange: KeyExchange,
        random: &mut impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Self {
        let root = secret(&[5; 32]);
        let keys = KeyPair::generate_with(exchange, random).unwrap();
        Self {
            client: Arc::new(Mutex::new(
                Client::new(exchange, &root, keys.public_key()).unwrap(),
            )),
            server: Server::new(&root, keys),
        }
    }

    pub fn request(&self) -> Request {
        let (number, sent, reply) = Client::request(&self.client).unwrap();
        Request {
            number,
            sent,
            reply,
        }
    }

    pub fn requests(&self, count: usize) -> Vec<Request> {
        (0..count).map(|_| self.request()).collect()
    }

    /// Deliver a request, check that both sides have its key, and that it works once.
    pub fn deliver(&mut self, request: Request, now_ms: u64) -> Answer {
        let turn = self.server.turn();
        let opens = self.server.opens_turn(request.number, &request.sent.header);
        let ((), sent) = self
            .server
            .accept(request.number, &request.sent.header, now_ms, |key| {
                assert_eq!(*key, *request.sent.secret);
                Ok(())
            })
            .unwrap();
        assert_eq!(opens, self.server.turn() != turn);
        assert!(!self.server.opens_turn(request.number, &request.sent.header));
        self.refuse(&request, now_ms);
        Answer {
            reply: request.reply,
            sent,
        }
    }

    /// A number that the server refuses before it uses a key.
    pub fn refuse(&mut self, request: &Request, now_ms: u64) {
        assert!(
            self.server
                .accept::<()>(request.number, &request.sent.header, now_ms, |_| panic!(
                    "a key for {}",
                    request.number
                ))
                .is_err()
        );
    }

    /// A request and its reply.
    pub fn exchange(&mut self, now_ms: u64) {
        let request = self.request();
        self.deliver(request, now_ms).read();
    }
}

impl Answer {
    /// Read the reply, and check that both sides have its key.
    pub fn read(self) {
        self.reply
            .receive(&self.sent.header, |key| {
                assert_eq!(*key, *self.sent.secret);
                Ok(())
            })
            .unwrap();
    }
}

/// An authentication that checks the key as a record does.
pub fn check(expected: &Secret) -> impl FnOnce(&Secret) -> Result<(), Error> + '_ {
    move |key| {
        if key == expected {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
}
