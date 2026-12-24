//! The side that answers requests: it accepts each number once, in any order, and takes its step
//! with the first request of a turn.

use super::{
    DELAY_MS, Error, KeyExchange, MAX_SESSION_REQUESTS, MAX_UNUSED, Outgoing, Secret,
    TURN_REQUESTS,
    header::{Header, HeaderCipher},
    header_bytes,
    keys::{Fresh, KeyPair, Random, Step, system},
    tree::Node,
};
use std::{collections::BTreeMap, mem};

/// It owns no clock, transport or persisted state.
pub struct Server {
    /// The keys of requests that have not arrived, by the first number of each node. A number
    /// that no node covers was used, has expired, or was never given out.
    unused: BTreeMap<u64, Unused>,
    open: Option<Open>,
    next: Next,
    now_ms: u64,
}

struct Unused {
    /// The same place in the trees of the turn's requests and of its replies.
    requests: Node,
    replies: Node,
    /// Only keys before the newest request expire, so deadlines rise with the numbers.
    expires_ms: Option<u64>,
}

/// The newest turn.
struct Open {
    first: u64,
    /// The highest number that arrived.
    newest: u64,
    /// Opens the headers of its requests.
    requests: HeaderCipher,
    /// Seals the headers of its replies.
    replies: HeaderCipher,
    header: Header,
}

/// What the first request of the next turn needs.
struct Next {
    root: Secret,
    requests: HeaderCipher,
    keys: KeyPair,
}

impl Server {
    /// The server's side after the setup's step, which made the keys.
    #[must_use]
    pub fn new(setup: Step, keys: KeyPair) -> Self {
        Self {
            unused: BTreeMap::new(),
            open: None,
            next: Next {
                root: setup.root,
                requests: setup.headers,
                keys,
            },
            now_ms: 0,
        }
    }

    const fn exchange(&self) -> KeyExchange {
        self.next.keys.public.exchange()
    }

    /// A number up to the newest one belongs to a known turn, and its record's authentication
    /// covers the header. A higher number belongs to the newest turn or opens the next.
    fn is_known(&self, number: u64, header: &[u8]) -> bool {
        self.open
            .as_ref()
            .is_some_and(|open| number <= open.newest || open.requests.open(header, number).is_ok())
    }

    /// Whether a start opens the next turn. Only the session's client can make such a header.
    pub fn opens_turn(&self, number: u64, header: &[u8]) -> bool {
        !self.is_known(number, header) && self.next.requests.open(header, number).is_ok()
    }

    /// Give the key of a request to `authenticate`, which has to check a record that covers the
    /// header, and return the header and key of the reply. Only its success uses the number's key
    /// or takes a step.
    ///
    /// # Errors
    /// Rejects a number that was used or has expired, a header of neither the newest nor the next
    /// turn, public keys that fail validation, what `authenticate` rejects, and failed randomness.
    pub fn accept<T>(
        &mut self,
        number: u64,
        header: &[u8],
        now_ms: u64,
        authenticate: impl FnOnce(&Secret) -> Result<T, Error>,
    ) -> Result<(T, Outgoing), Error> {
        self.accept_with(number, header, now_ms, authenticate, &mut system)
    }

    pub(super) fn accept_with<T>(
        &mut self,
        number: u64,
        header: &[u8],
        now_ms: u64,
        authenticate: impl FnOnce(&Secret) -> Result<T, Error>,
        random: &mut impl Random,
    ) -> Result<(T, Outgoing), Error> {
        if number >= MAX_SESSION_REQUESTS {
            return Err(Error::Limit);
        }
        self.expire(now_ms);
        if self.is_known(number, header) {
            self.accept_known(number, authenticate, random)
        } else {
            self.accept_next(number, header, authenticate, random)
        }
    }

    fn accept_known<T>(
        &mut self,
        number: u64,
        authenticate: impl FnOnce(&Secret) -> Result<T, Error>,
        random: &mut impl Random,
    ) -> Result<(T, Outgoing), Error> {
        let exchange = self.exchange();
        let open = self.open.as_ref().ok_or(Error::Record)?;
        let (&start, unused) = self
            .unused
            .range(..=number)
            .next_back()
            .filter(|(start, unused)| number - **start < unused.requests.leaves())
            .ok_or(Error::Record)?;
        let (key, requests) = unused.requests.find(exchange, number - start);
        let output = authenticate(&key)?;
        let header = if number >= open.first {
            open.replies.seal(&open.header, number)?
        } else {
            // The client opened a later turn, so it knows this one's step and reads no header.
            let mut header = vec![0; header_bytes(exchange)];
            random(&mut header)?;
            header
        };
        let (secret, replies) = unused.replies.find(exchange, number - start);
        let expires_ms = unused.expires_ms;
        self.unused.remove(&start);
        self.keep(start, requests, replies, expires_ms);
        self.arrived(number);
        Ok((output, Outgoing { header, secret }))
    }

    fn accept_next<T>(
        &mut self,
        number: u64,
        header: &[u8],
        authenticate: impl FnOnce(&Secret) -> Result<T, Error>,
        random: &mut impl Random,
    ) -> Result<(T, Outgoing), Error> {
        let exchange = self.exchange();
        let header = self.next.requests.open(header, number)?;
        let first = header.first;
        // The client numbers its requests from zero without a gap, and a turn has a fixed size.
        let follows = self.open.as_ref().map_or(first == 0, |open| {
            open.newest < first && first - open.first <= TURN_REQUESTS
        });
        if !follows || number < first || number - first >= TURN_REQUESTS {
            return Err(Error::Record);
        }
        let client = self
            .next
            .keys
            .turn(&self.next.root, &header, b":Requests")?;
        let (key, requests) = Node::root(&client.secret).find(exchange, number - first);
        let output = authenticate(&key)?;
        let (keys, ciphertexts, server) =
            Fresh::new(&header.public, random)?.send(Some(&client.root), b":Replies");
        let header = Header {
            public: keys.public.clone(),
            ciphertexts,
            first,
        };
        let sealed = client.headers.seal(&header, number)?;
        let (secret, replies) = Node::root(&server.secret).find(exchange, number - first);
        // Nothing fails from here on.
        let next = Next {
            root: server.root,
            requests: server.headers,
            keys,
        };
        self.end_turn(first);
        self.open = Some(Open {
            first,
            newest: number,
            requests: mem::replace(&mut self.next, next).requests,
            replies: client.headers,
            header,
        });
        self.keep(first, requests, replies, None);
        self.arrived(number);
        let reply = Outgoing {
            header: sealed,
            secret,
        };
        Ok((output, reply))
    }

    /// Erase the keys that the ending turn has for numbers of the next one.
    fn end_turn(&mut self, first: u64) {
        let exchange = self.exchange();
        drop(self.unused.split_off(&first));
        if let Some(last) = self.unused.last_entry()
            && first - last.key() < last.get().requests.leaves()
        {
            let (start, last) = last.remove_entry();
            let before = |node: &Node| {
                let (_, mut others) = node.find(exchange, first - start);
                others.retain(|(offset, _)| start + offset < first);
                others
            };
            let (requests, replies) = (before(&last.requests), before(&last.replies));
            self.keep(start, requests, replies, last.expires_ms);
        }
    }

    /// Keep what a used number at or after `start` leaves of both trees, in the same places.
    fn keep(
        &mut self,
        start: u64,
        requests: Vec<(u64, Node)>,
        replies: Vec<(u64, Node)>,
        expires_ms: Option<u64>,
    ) {
        for ((offset, requests), (_, replies)) in requests.into_iter().zip(replies) {
            let unused = Unused {
                requests,
                replies,
                expires_ms,
            };
            self.unused.insert(start + offset, unused);
        }
    }

    /// A request arrived, so those before it are late from now on.
    fn arrived(&mut self, number: u64) {
        if let Some(open) = &mut self.open {
            open.newest = open.newest.max(number);
        }
        let expires_ms = self.now_ms.saturating_add(DELAY_MS);
        for (_, unused) in self.unused.range_mut(..number).rev() {
            if unused.expires_ms.is_some() {
                break;
            }
            unused.expires_ms = Some(expires_ms);
        }
        while self.unused.len() > MAX_UNUSED {
            self.unused.pop_first();
        }
    }

    /// Erase the keys of requests that are too late.
    pub fn expire(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
        while let Some(first) = self.unused.first_entry()
            && first
                .get()
                .expires_ms
                .is_some_and(|expires_ms| expires_ms <= self.now_ms)
        {
            first.remove();
        }
    }
}

#[cfg(test)]
mod tests;
