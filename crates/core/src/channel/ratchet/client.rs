//! The side that sends requests: it numbers them, and opens a turn with the first one after a
//! reply.

use super::{
    Error, KeyExchange, MAX_SESSION_REQUESTS, Outgoing, Secret,
    header::{Header, HeaderCipher},
    initial,
    keys::{KeyPair, PublicKeys, Random, system},
    tree::Leaves,
};
use std::sync::{Arc, Mutex, Weak};

/// The state that the requests of a session share.
pub struct Client {
    state: State,
    /// The number of the next request.
    next: u64,
}

enum State {
    /// The next request opens a turn.
    Ready(Ready),
    /// Requests belong to the open turn until its first reply.
    Open(Open),
}

struct Ready {
    root: Secret,
    headers: HeaderCipher,
    server: PublicKeys,
}

struct Open {
    requests: Leaves,
    headers: HeaderCipher,
    header: Header,
    turn: Arc<Mutex<Turn>>,
}

/// What the replies of a turn need. Every request that waits for one owns it as well, so replies
/// outlive the session.
enum Turn {
    /// The first reply brings the server's step.
    Waiting(Box<Waiting>),
    Known(Leaves),
}

struct Waiting {
    root: Secret,
    keys: KeyPair,
    headers: HeaderCipher,
}

/// The right to read one reply.
pub struct Reply {
    client: Weak<Mutex<Client>>,
    turn: Arc<Mutex<Turn>>,
    exchange: KeyExchange,
    number: u64,
    /// The number of the turn's first request.
    first: u64,
}

impl Client {
    /// # Errors
    /// Rejects public keys of another key exchange's size or that fail validation.
    pub fn new(exchange: KeyExchange, root: &Secret, server: &[u8]) -> Result<Self, Error> {
        let server = PublicKeys::new(exchange, server)?;
        server.validate()?;
        let (root, headers) = initial(exchange, root);
        Ok(Self {
            state: State::Ready(Ready {
                root,
                headers,
                server,
            }),
            next: 0,
        })
    }

    /// The number, header and key of the next request, and the right to its reply.
    ///
    /// # Errors
    /// Rejects failed randomness, and a session or a turn without a reply that has no number left.
    pub fn request(client: &Arc<Mutex<Self>>) -> Result<(u64, Outgoing, Reply), Error> {
        Self::request_with(client, &mut system)
    }

    pub(super) fn request_with(
        client: &Arc<Mutex<Self>>,
        random: &mut impl Random,
    ) -> Result<(u64, Outgoing, Reply), Error> {
        let mut owner = client.lock().map_err(|_| Error::Closed)?;
        let Self { state, next } = &mut *owner;
        if *next >= MAX_SESSION_REQUESTS {
            return Err(Error::Limit);
        }
        if let State::Ready(ready) = state {
            *state = State::Open(ready.open(*next, random)?);
        }
        let State::Open(open) = state else {
            return Err(Error::Closed);
        };
        let (exchange, first) = (open.header.public.exchange(), open.header.first);
        let number = *next;
        let secret = open
            .requests
            .take(exchange, number - first)
            .ok_or(Error::Limit)?;
        // The key is used up, whatever becomes of the request.
        *next += 1;
        let header = open.headers.seal(&open.header, number)?;
        let turn = Arc::clone(&open.turn);
        drop(owner);
        Ok((
            number,
            Outgoing { header, secret },
            Reply {
                client: Arc::downgrade(client),
                turn,
                exchange,
                number,
                first,
            },
        ))
    }
}

impl Ready {
    /// The client's step. A failure of the generator leaves the state as it was.
    fn open(&self, first: u64, random: &mut impl Random) -> Result<Open, Error> {
        let (keys, ciphertexts, step) =
            KeyPair::send(&self.root, &self.server, b":Requests", random)?;
        Ok(Open {
            requests: Leaves::new(&step.secret),
            headers: self.headers.clone(),
            header: Header {
                public: keys.public.clone(),
                ciphertexts,
                first,
            },
            turn: Arc::new(Mutex::new(Turn::Waiting(Box::new(Waiting {
                root: step.root,
                keys,
                headers: step.headers,
            })))),
        })
    }
}

impl Reply {
    /// Give the key of the reply with this header to `authenticate`, which has to check a record
    /// that covers the header. Only its success takes the server's step.
    ///
    /// # Errors
    /// Rejects a header of another turn or number, public keys that fail validation, and what
    /// `authenticate` rejects.
    pub fn receive<T>(
        self,
        header: &[u8],
        authenticate: impl FnOnce(&Secret) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let place = self.number - self.first;
        let mut turn = self.turn.lock().map_err(|_| Error::Closed)?;
        let (header, step) = match &mut *turn {
            // The header repeats the step that this side took, or is random once the server knows.
            Turn::Known(replies) => {
                let key = replies.take(self.exchange, place).ok_or(Error::Record)?;
                drop(turn);
                return authenticate(&key);
            }
            Turn::Waiting(waiting) => {
                let header = waiting.headers.open(header, self.number)?;
                if header.first != self.first {
                    return Err(Error::Record);
                }
                let step = waiting.keys.receive(&waiting.root, &header, b":Replies")?;
                (header, step)
            }
        };
        let mut replies = Leaves::new(&step.secret);
        let key = replies.take(self.exchange, place).ok_or(Error::Record)?;
        let output = authenticate(&key)?;
        *turn = Turn::Known(replies);
        drop(turn);
        // Only the open turn waits, so this ends it. A closed session needs no next turn.
        if let Some(client) = self.client.upgrade()
            && let Ok(mut client) = client.lock()
        {
            client.state = State::Ready(Ready {
                root: step.root,
                headers: step.headers,
                server: header.public,
            });
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests;
