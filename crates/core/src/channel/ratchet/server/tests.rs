use super::{
    super::{seeded, test_support::*},
    *,
};
use crate::{
    channel::ratchet::{Client, PublicKeys},
    curves::{X448_BYTES, point},
    mlkem,
};
use p384::elliptic_curve::sec1::ToSec1Point as _;
use std::collections::{BTreeSet, VecDeque};

impl Server {
    /// The first number of the newest turn.
    pub(in crate::channel::ratchet) fn turn(&self) -> Option<u64> {
        self.open.as_ref().map(|open| open.first)
    }

    /// The numbers whose keys are kept, except those that have not been given out.
    fn late(&self) -> Vec<u64> {
        self.unused
            .iter()
            .filter(|(_, unused)| unused.expires_ms.is_some())
            .flat_map(|(start, unused)| *start..*start + unused.requests.leaves())
            .collect()
    }

    /// What every state has to keep.
    fn check(&self) {
        assert!(self.unused.len() <= MAX_UNUSED);
        let mut end = 0;
        let mut latest = 0;
        for (start, unused) in &self.unused {
            assert!(*start >= end, "overlapping nodes");
            end = start + unused.requests.leaves();
            assert_eq!(unused.requests.leaves(), unused.replies.leaves());
            // Deadlines rise with the numbers, and end where keys that do not expire begin.
            let expires = unused.expires_ms.unwrap_or(u64::MAX);
            assert!(expires >= latest);
            latest = expires;
            let newest = self.open.as_ref().unwrap().newest;
            assert_eq!(unused.expires_ms.is_some(), *start < newest);
        }
        if let Some(open) = &self.open {
            assert!(end <= open.first + TURN_REQUESTS);
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn turns_of_bursts_have_fresh_keys_and_headers_of_one_size() {
    for exchange in KeyExchange::ALL {
        let mut pair = Pair::new(exchange);
        let mut keys = BTreeSet::new();
        let mut steps = BTreeSet::new();
        for turn in 0..6 {
            let requests = pair.requests(5);
            let mut answers = Vec::new();
            for request in requests {
                assert_eq!(request.sent.header.len(), header_bytes(exchange));
                assert!(keys.insert(**request.sent.secret));
                let number = request.number;
                let answer = pair.deliver(request, turn);
                assert_eq!(answer.sent.header.len(), header_bytes(exchange));
                assert!(keys.insert(**answer.sent.secret));
                answers.push(answer);
                let open = pair.server.open.as_ref().unwrap();
                assert_eq!((open.first, open.newest), (turn * 5, number));
            }
            // One step for the burst, whose keys and ciphertexts are new.
            let header = &pair.server.open.as_ref().unwrap().header;
            assert!(steps.insert(header.public.as_bytes().to_vec()));
            assert!(steps.insert(header.ciphertexts.to_vec()));
            for answer in answers {
                assert!(
                    !answer
                        .sent
                        .header
                        .windows(32)
                        .any(|bytes| bytes == &header.public.as_bytes()[..32])
                );
                answer.read();
            }
            pair.server.check();
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn the_last_of_many_requests_can_arrive_first_and_the_others_in_any_order() {
    let mut pair = Pair::new(KeyExchange::MlKem1024);
    let mut requests = pair.requests(4_000);
    let last = requests.pop().unwrap();
    let answer = pair.deliver(last, 0);
    // The path of one leaf stays, whatever the distance.
    assert!(pair.server.unused.len() <= 20);
    // 1,597 has no factor in common with 3,999, so this visits every request once.
    let mut requests: Vec<_> = requests.into_iter().map(Some).collect();
    let mut answers = vec![answer];
    let mut largest = 0;
    for step in 0..requests.len() {
        let index = step * 1_597 % requests.len();
        let request = requests[index].take().unwrap();
        answers.push(pair.deliver(request, 1));
        largest = largest.max(pair.server.unused.len());
        if step % 500 == 0 {
            pair.server.check();
        }
    }
    assert_eq!(pair.server.late(), [] as [u64; 0]);
    assert!(largest < MAX_UNUSED, "{largest}");
    // Replies need no order either.
    for answer in answers.into_iter().rev() {
        answer.read();
    }
    pair.exchange(2);
}

/// A model of what the server has to accept: each number once, until [`DELAY_MS`] after a later one.
#[derive(Default)]
struct Model {
    used: BTreeSet<u64>,
    late_since: Vec<Option<u64>>,
}

impl Model {
    fn accepts(&self, number: u64, now_ms: u64) -> bool {
        !self.used.contains(&number)
            && self
                .late_since
                .get(usize::try_from(number).unwrap())
                .copied()
                .flatten()
                .is_none_or(|since| now_ms < since + DELAY_MS)
    }

    fn accept(&mut self, number: u64, now_ms: u64) {
        self.used.insert(number);
        let count = usize::try_from(number).unwrap();
        if self.late_since.len() < count {
            self.late_since.resize(count, None);
        }
        for since in self.late_since[..count].iter_mut().rev() {
            if since.is_some() {
                break;
            }
            *since = Some(now_ms);
        }
    }
}

// Requests and replies overtake each other, get lost, arrive twice or damaged, and are late,
// across many turns. Both sides agree on every key and the server accepts what the model does.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn any_schedule_of_the_network_agrees_with_the_model() {
    let mut turns = 0;
    let (mut accepted, mut late) = (0, 0);
    for seed in 0..40_u8 {
        let mut random = seeded(&[seed]);
        let mut below = move |limit: usize| {
            let mut bytes = [0; 8];
            random(&mut bytes).unwrap();
            usize::try_from(u64::from_be_bytes(bytes) % u64::try_from(limit).unwrap()).unwrap()
        };
        let mut pair = Pair::new(KeyExchange::MlKem1024);
        let mut model = Model::default();
        let mut requests = Vec::new();
        let mut answers = Vec::new();
        let mut now_ms = 0;
        for _ in 0..400 {
            now_ms += u64::try_from(below(7_500)).unwrap();
            match below(10) {
                0..=3 => {
                    for _ in 0..=below(4) {
                        requests.push(pair.request());
                    }
                }
                4..=7 if !requests.is_empty() => {
                    let request = requests.swap_remove(below(requests.len()));
                    if model.accepts(request.number, now_ms) {
                        // Damage on the way costs nothing.
                        let mut damaged = request.sent.header.clone();
                        let place = below(damaged.len());
                        damaged[place] ^= 1;
                        let expected: &Secret = &request.sent.secret;
                        let result = pair.server.accept(request.number, &damaged, now_ms, |key| {
                            // The record covers the header, so its authentication fails.
                            assert_eq!(key, expected);
                            Err::<(), _>(Error::Authentication)
                        });
                        assert!(result.is_err());
                        model.accept(request.number, now_ms);
                        answers.push(pair.deliver(request, now_ms));
                        accepted += 1;
                    } else {
                        pair.refuse(&request, now_ms);
                        late += 1;
                    }
                }
                8 if !answers.is_empty() => answers.swap_remove(below(answers.len())).read(),
                9 if !requests.is_empty() => drop(requests.swap_remove(below(requests.len()))),
                _ => pair.server.expire(now_ms),
            }
            pair.server.check();
            let kept: BTreeSet<_> = pair.server.late().into_iter().collect();
            for number in 0..model.late_since.len() {
                let number = u64::try_from(number).unwrap();
                assert_eq!(
                    kept.contains(&number),
                    model.accepts(number, pair.server.now_ms),
                    "{number}"
                );
            }
        }
        for answer in answers {
            answer.read();
        }
        turns += pair.server.open.map_or(0, |open| u32::from(open.first > 0));
    }
    // The schedules reach later turns, and both accept and refuse.
    assert!(turns > 30, "{turns}");
    assert!(accepted > 2_000 && late > 100, "{accepted} {late}");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_request_is_late_from_the_next_one_on_and_unsent_keys_never_expire() {
    let mut pair = Pair::new(KeyExchange::MlKem1024);
    let mut requests: VecDeque<_> = pair.requests(5).into();
    let [zero, one, two, three, four] = [(); 5].map(|()| requests.pop_front().unwrap());
    let start = 1_000;
    pair.deliver(three, start);
    // A clock that goes backwards changes nothing.
    pair.server.expire(0);
    assert_eq!(pair.server.now_ms, start);
    // The next request does not extend the deadline of those that were late before.
    pair.deliver(four, start + DELAY_MS / 2);
    pair.deliver(zero, start + DELAY_MS - 1);
    assert_eq!(pair.server.late(), [1, 2]);
    pair.refuse(&one, start + DELAY_MS);
    assert_eq!(pair.server.late(), [] as [u64; 0]);
    pair.refuse(&two, 0);
    // Years later, the session still takes new requests of the same turn.
    let request = pair.request();
    pair.deliver(request, u64::MAX - 1).read();
    pair.exchange(u64::MAX);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn numbers_of_an_ended_turn_stay_valid_and_the_next_turn_has_its_own() {
    let mut pair = Pair::new(KeyExchange::MlKem1024P384);
    let mut old: VecDeque<_> = pair.requests(7).into();
    let answer = pair.deliver(old.remove(3).unwrap(), 0);
    answer.read();
    // The client's next request opens a turn, which can reach the server before the old one's
    // last requests.
    let mut new: VecDeque<_> = pair.requests(3).into();
    assert_eq!(new[0].number, 7);
    let answer = pair.deliver(new.remove(1).unwrap(), 0);
    pair.server.check();
    // Numbers 0 to 2 and 4 to 6 of the old turn and 7 of the new one.
    assert_eq!(pair.server.late(), [0, 1, 2, 4, 5, 6, 7]);
    let old_answers: Vec<_> = old
        .into_iter()
        .rev()
        .map(|request| pair.deliver(request, 1))
        .collect();
    answer.read();
    // A third turn, while replies of the first are still unread.
    pair.exchange(2);
    for answer in old_answers {
        // The client knows the turn, so nothing of the server's step is sent again.
        answer.read();
    }
    for request in new {
        pair.deliver(request, 3).read();
    }
    assert_eq!(pair.server.late(), [] as [u64; 0]);
    assert_eq!(pair.server.open.as_ref().unwrap().first, 10);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn the_oldest_keys_go_first_when_too_many_requests_are_missing() {
    let mut pair = Pair::new(KeyExchange::MlKem1024);
    // Every second request is missing, which costs a node each.
    let count = 2 * MAX_UNUSED + 100;
    let mut missing = VecDeque::new();
    for number in 0..count {
        let request = pair.request();
        if number % 2 == 0 {
            missing.push_back(request);
        } else {
            pair.deliver(request, 0);
        }
    }
    pair.server.check();
    assert_eq!(pair.server.unused.len(), MAX_UNUSED);
    let kept = pair.server.late();
    // The last missing numbers are kept without a gap.
    let expected: Vec<_> = (0..u64::try_from(count).unwrap())
        .step_by(2)
        .skip(count / 2 - kept.len())
        .collect();
    assert_eq!(kept, expected);
    assert!(kept.len() > MAX_UNUSED - 32);
    for request in missing {
        if request.number < kept[0] {
            pair.refuse(&request, 0);
        } else {
            pair.deliver(request, 0).read();
        }
    }
    pair.exchange(0);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_changed_header_or_number_takes_no_step() {
    for exchange in KeyExchange::ALL {
        let mut pair = Pair::new(exchange);
        // The first request of a session, one that opens a later turn, and one of an open turn.
        for opens in [true, true, false] {
            let request = pair.request();
            let refused = |server: &mut Server, number, header: &[u8]| {
                server
                    .accept(number, header, 0, check(&request.sent.secret))
                    .err()
            };
            let next = pair.server.next.keys.public.as_bytes().to_vec();
            for place in 0..request.sent.header.len() {
                let mut changed = request.sent.header.clone();
                changed[place] ^= 1;
                assert_eq!(
                    refused(&mut pair.server, request.number, &changed),
                    Some(Error::Authentication)
                );
            }
            for length in [0, 1, request.sent.header.len() - 1] {
                assert_eq!(
                    refused(
                        &mut pair.server,
                        request.number,
                        &request.sent.header[..length]
                    ),
                    Some(Error::Record)
                );
            }
            let longer = [request.sent.header.as_slice(), &[0]].concat();
            assert_eq!(
                refused(&mut pair.server, request.number, &longer),
                Some(Error::Record)
            );
            // The header's nonce is the visible number.
            assert_eq!(
                refused(&mut pair.server, request.number + 1, &request.sent.header),
                Some(Error::Authentication)
            );
            assert_eq!(pair.server.next.keys.public.as_bytes(), next);
            let answer = pair.deliver(request, 0);
            assert_eq!(pair.server.next.keys.public.as_bytes() != next, opens);
            if opens && pair.server.open.as_ref().unwrap().first == 0 {
                answer.read();
            }
        }
    }
}

/// The same P-384 point with the opposite Y coordinate. Both share the X coordinate, and with it
/// every P-384 secret.
fn negate(encoded: &[u8]) -> Vec<u8> {
    let point = point(encoded).unwrap();
    p384::PublicKey::from_affine((-point.to_projective()).to_affine())
        .unwrap()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec()
}

type Change<T> = Box<dyn Fn(&mut T)>;

// A client of its own making can seal any header. Bad keys and numbers stop it, and keys that
// leave every secret as it was still change the request's key.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_dishonest_step_is_refused_and_every_public_key_is_bound() {
    const MLKEM: usize = mlkem::PUBLIC_KEY_BYTES;
    const SNTRUP: usize = MLKEM + X448_BYTES;
    for exchange in KeyExchange::ALL {
        let mut pair = Pair::new(exchange);
        let request = pair.request();
        let original = pair
            .server
            .next
            .requests
            .open(&request.sent.header, request.number)
            .unwrap();
        let other = KeyPair::generate(exchange, &mut system).unwrap();
        let mut cases: Vec<(&str, Change<Header>, bool)> = Vec::new();
        let replace = |change: Change<Vec<u8>>| -> Change<Header> {
            Box::new(move |header| {
                let mut bytes = header.public.as_bytes().to_vec();
                change(&mut bytes);
                assert_ne!(bytes, header.public.as_bytes());
                header.public = PublicKeys::new(exchange, &bytes).unwrap();
            })
        };
        // An ML-KEM key with a coefficient of the modulus or more is refused, another valid one
        // is bound.
        cases.push((
            "mlkem",
            replace(Box::new(|bytes| bytes[..2].fill(0xff))),
            false,
        ));
        let key = other.public.as_bytes().to_vec();
        cases.push((
            "other mlkem",
            replace(Box::new(move |bytes| {
                bytes[..MLKEM].copy_from_slice(&key[..MLKEM]);
            })),
            true,
        ));
        cases.push((
            "ciphertext",
            Box::new(|header| header.ciphertexts[0] ^= 1),
            true,
        ));
        cases.push(("first", Box::new(|header| header.first = 1), false));
        if exchange == KeyExchange::MlKem1024P384 {
            cases.push((
                "off the curve",
                replace(Box::new(|bytes| *bytes.last_mut().unwrap() ^= 1)),
                false,
            ));
            cases.push((
                "negated",
                replace(Box::new(|bytes| {
                    let negated = negate(&bytes[MLKEM..]);
                    bytes[MLKEM..].copy_from_slice(&negated);
                })),
                true,
            ));
        }
        if exchange == KeyExchange::MlKem1024X448Sntrup1277 {
            cases.push((
                "low order",
                replace(Box::new(|bytes| bytes[MLKEM..SNTRUP].fill(0))),
                false,
            ));
            let key = other.public.as_bytes().to_vec();
            cases.push((
                "other sntrup",
                replace(Box::new(move |bytes| {
                    bytes[SNTRUP..].copy_from_slice(&key[SNTRUP..]);
                })),
                true,
            ));
            cases.push((
                "sntrup ciphertext",
                Box::new(|header| *header.ciphertexts.last_mut().unwrap() ^= 1),
                true,
            ));
        }
        for (name, change, reaches_a_key) in cases {
            let mut header = original.clone();
            change(&mut header);
            let forged = pair
                .server
                .next
                .requests
                .seal(&header, request.number)
                .unwrap();
            let mut reached = false;
            let result = pair.server.accept(request.number, &forged, 0, |key| {
                reached = true;
                assert_ne!(*key, request.sent.secret, "{exchange:?} {name}");
                Err::<(), _>(Error::Authentication)
            });
            assert!(result.is_err());
            assert_eq!(reached, reaches_a_key, "{exchange:?} {name}");
            assert!(pair.server.open.is_none());
            assert!(pair.server.unused.is_empty());
        }
        pair.deliver(request, 0).read();
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_turn_begins_after_every_request_that_arrived_and_within_the_last_ones_size() {
    let mut pair = Pair::new(KeyExchange::MlKem1024);
    let mut requests: VecDeque<_> = pair.requests(4).into();
    pair.deliver(requests.remove(2).unwrap(), 0).read();
    // Requests 0, 1 and 3 are missing, and the next number is 4.
    let request = pair.request();
    let original = pair
        .server
        .next
        .requests
        .open(&request.sent.header, request.number)
        .unwrap();
    assert_eq!(original.first, 4);
    for (first, number) in [
        // At or before a number that arrived.
        (0, 4),
        (2, 4),
        // After its own number.
        (5, 4),
        // Beyond the numbers that the open turn has.
        (TURN_REQUESTS + 1, TURN_REQUESTS + 1),
        // Beyond its own size.
        (4, 4 + TURN_REQUESTS),
        (u64::MAX, 4),
    ] {
        let header = Header {
            first,
            ..original.clone()
        };
        let forged = pair.server.next.requests.seal(&header, number).unwrap();
        let result = pair.server.accept::<()>(number, &forged, 0, |_| {
            panic!("a key for a turn from {first} on")
        });
        assert_eq!(result.err(), Some(Error::Record), "{first} {number}");
    }
    assert!(matches!(
        pair.server
            .accept::<()>(MAX_SESSION_REQUESTS, &request.sent.header, 0, |_| panic!()),
        Err(Error::Limit)
    ));
    pair.deliver(request, 0).read();
    for request in requests {
        pair.deliver(request, 0).read();
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_failure_of_the_generator_takes_no_step_on_either_side() {
    for exchange in KeyExchange::ALL {
        let mut pair = Pair::new(exchange);
        for _ in 0..2 {
            let mut succeeded = false;
            // The client's step draws its keys and the randomness of its ciphertexts.
            for fail_at in 0..100 {
                let mut draws = 0;
                let mut failing = |bytes: &mut [u8]| {
                    draws += 1;
                    if draws > fail_at {
                        return Err(Error::Crypto);
                    }
                    system(bytes)
                };
                let result = Client::request_with(&pair.client, &mut failing);
                if let Ok((number, sent, reply)) = result {
                    assert!(fail_at >= 2);
                    let request = Request {
                        number,
                        sent,
                        reply,
                    };
                    for fail_at in 0..100 {
                        let mut draws = 0;
                        let mut failing = |bytes: &mut [u8]| {
                            draws += 1;
                            if draws > fail_at {
                                return Err(Error::Crypto);
                            }
                            system(bytes)
                        };
                        let result = pair.server.accept_with(
                            request.number,
                            &request.sent.header,
                            0,
                            check(&request.sent.secret),
                            &mut failing,
                        );
                        if let Ok(((), sent)) = result {
                            assert!(fail_at >= 2);
                            Answer {
                                reply: request.reply,
                                sent,
                            }
                            .read();
                            succeeded = true;
                            break;
                        }
                        assert_eq!(result.err(), Some(Error::Crypto));
                    }
                    break;
                }
                assert_eq!(result.err(), Some(Error::Crypto));
            }
            assert!(succeeded);
        }
    }
}

// Two sessions from the same random bytes are the same session twice, so one of them stands for
// an attacker who copied the state of either side at some moment.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_copied_state_reads_neither_the_past_nor_what_follows_fresh_turns() {
    for exchange in KeyExchange::ALL {
        let run = || {
            let mut random = seeded(b"copied");
            let mut pair = Pair::with(exchange, &mut random);
            // One request arrived, one is missing.
            let (_, missing, _) = Client::request_with(&pair.client, &mut random).unwrap();
            let (number, sent, reply) = Client::request_with(&pair.client, &mut random).unwrap();
            let ((), answer) = pair
                .server
                .accept_with(number, &sent.header, 0, check(&sent.secret), &mut random)
                .unwrap();
            (pair, missing, (number, sent, reply, answer))
        };
        let (mut honest, missing, (number, sent, reply, answer)) = run();
        let (mut copy, ..) = run();
        // The past is gone, as the used key left nothing that derives it.
        assert!(
            copy.server
                .accept::<()>(number, &sent.header, 0, |_| panic!("a used key"))
                .is_err()
        );
        // What was under way is readable, as in any ratchet.
        copy.server
            .accept(0, &missing.header, 0, check(&missing.secret))
            .unwrap();
        // The copied server still reads the next turn's request, which answers its own keys.
        reply
            .receive(&answer.header, check(&answer.secret))
            .unwrap();
        let next = honest.request();
        copy.server
            .accept(next.number, &next.sent.header, 0, check(&next.sent.secret))
            .unwrap();
        // The honest server's step has fresh keys, which the copy lacks from here on.
        honest.deliver(next, 0).read();
        let healed = honest.request();
        assert_eq!(
            copy.server
                .accept::<()>(healed.number, &healed.sent.header, 0, |_| panic!("a key"))
                .err(),
            Some(Error::Authentication)
        );
        honest.deliver(healed, 0).read();
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[global_allocator]
static ALLOCATOR: stogas_alloc_probe::Counting = stogas_alloc_probe::Counting;

#[cfg(not(target_arch = "wasm32"))]
mod erasure {
    use super::{
        super::super::{expand, secret},
        *,
    };
    use zeroize::Zeroizing;

    /// What each place of the stack holds that nothing has written since.
    const LEFT: u8 = 0xa7;

    /// Three turns with one request each, from the same random bytes every time. `made` gets each
    /// secret with the turn that made it, or with 0 for the keys of messages, which are used at
    /// once.
    fn three_turns(exchange: KeyExchange, mut made: impl FnMut(u8, &[u8])) -> Box<Pair> {
        let mut noted = |turn, side| {
            let mut bytes = Zeroizing::new(vec![0; 1 << 15]);
            seeded(&[turn, side])(&mut bytes).unwrap();
            made(turn, &bytes);
            let mut random = seeded(&[turn, side]);
            move |bytes: &mut [u8]| {
                stogas_alloc_probe::mark_stack(LEFT);
                random(bytes)
            }
        };
        let mut pair = Box::new(Pair::with(exchange, &mut noted(0, 0)));
        let mut random = [1, 2, 3].map(|turn| (turn, noted(turn, 0), noted(turn, 1)));
        for (turn, client, server) in &mut random {
            let (number, sent, reply) = Client::request_with(&pair.client, client).unwrap();
            // Both steps once more, for the secrets that they give to nobody.
            let next = &pair.server.next;
            let header = next.requests.open(&sent.header, number).unwrap();
            let requests = next.keys.turn(&next.root, &header, b":Requests").unwrap();
            let (_, _, replies) = Fresh::new(&header.public, &mut seeded(&[*turn, 1]))
                .unwrap()
                .send(Some(&requests.root), b":Replies");
            let ((), answer) = pair
                .server
                .accept_with(number, &sent.header, 0, check(&sent.secret), server)
                .unwrap();
            for (step, message) in [(&requests, &sent), (&replies, &answer)] {
                made(*turn, step.root.as_slice());
                made(*turn, step.secret.as_slice());
                // The tree's first leaf is the key of the message, and all beside its path stay
                // unused.
                let mut node = step.secret.clone();
                for _ in 0..TURN_REQUESTS.trailing_zeros() {
                    let children = expand::<64>(exchange, None, node.as_slice(), b":Tree");
                    made(*turn, children.as_slice());
                    node = secret(&children[..32]);
                }
                assert_eq!(node, message.secret);
                made(0, message.secret.as_slice());
            }
            reply
                .receive(&answer.header, check(&answer.secret))
                .unwrap();
        }
        pair
    }

    // Whoever reads the memory of either side later finds nothing of an earlier turn there, in what
    // is in use or in what was freed.
    #[test]
    fn memory_holds_no_secret_of_an_earlier_turn() {
        for exchange in KeyExchange::ALL {
            std::thread::spawn(move || {
                let mut secrets = Vec::new();
                three_turns(exchange, |turn, secret| {
                    secrets.extend(secret.as_chunks().0.iter().map(|piece| (turn, *piece)));
                });
                let of = |turns: std::ops::RangeInclusive<u8>| -> Vec<[u8; 16]> {
                    let made = secrets.iter().filter(|(turn, _)| turns.contains(turn));
                    made.map(|(_, piece)| *piece).collect()
                };
                let (pair, memory) = stogas_alloc_probe::keep(|| three_turns(exchange, |_, _| ()));
                assert!(!memory.holds_any(&[[LEFT; 16]]), "{exchange:?}: the stack");
                assert!(memory.holds_any(&of(3..=3)), "the newest root");
                assert!(!memory.holds_any(&of(0..=2)), "{exchange:?}");
                drop(pair);
                assert!(!memory.holds_any(&of(0..=3)), "{exchange:?}");
            })
            .join()
            .unwrap();
        }
    }
}

// The gateway charges 1 MiB for a session.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn the_most_unused_keys_and_turns_fit_the_sessions_memory_charge() {
    // Thousands of turns are quicker with fewer algorithms, and add less than 10 KiB each way.
    for (exchange, turns) in [
        (KeyExchange::MlKem1024X448Sntrup1277, false),
        (KeyExchange::MlKem1024, true),
    ] {
        let mut pair = Pair::new(exchange);
        let baseline = stogas_alloc_probe::used();
        let mut largest = 0;
        for _ in 0..MAX_UNUSED + 50 {
            drop(pair.request());
            let request = pair.request();
            let sent = stogas_alloc_probe::used();
            stogas_alloc_probe::reset_peak();
            let answer = pair
                .server
                .accept(
                    request.number,
                    &request.sent.header,
                    0,
                    check(&request.sent.secret),
                )
                .unwrap()
                .1;
            largest = largest.max(stogas_alloc_probe::peak().saturating_sub(sent));
            if turns {
                // Every missing request belongs to a turn of its own.
                Answer {
                    reply: request.reply,
                    sent: answer,
                }
                .read();
            }
        }
        assert_eq!(pair.server.unused.len(), MAX_UNUSED);
        let retained = stogas_alloc_probe::used().saturating_sub(baseline);
        println!("turns={turns} retained={retained} staged={largest}");
        assert!(retained + largest < 512 * 1024, "{retained} {largest}");
    }
}

// Iwata, Ohashi and Minematsu, CRYPTO 2012, theorems 1 and 2 with 96-bit nonces:
// https://www.iacr.org/archive/crypto2012/74170032/74170032.pdf
// Unique request numbers give each header key unique nonces. A header of n ciphertext blocks with
// a blocks of associated data takes n + 1 block-cipher calls to seal and a tag polynomial of
// n + a + 1 blocks. A key seals the headers of one turn in one direction. A start tries two keys
// at most, and one key can be tried by every start. Squared terms are summed over keys through
// max(x) * sum(x). This is the ideal-cipher header component, without the advantage against AES
// and HKDF.
#[test]
#[expect(
    clippy::suboptimal_flops,
    clippy::cast_precision_loss,
    reason = "Keep the published bound recognizable; the integers are exact in f64."
)]
fn the_headers_stay_within_the_bound_of_gcm() {
    let turn = TURN_REQUESTS as f64;
    let mut largest = 0.0_f64;
    for exchange in KeyExchange::ALL {
        let blocks = (header_bytes(exchange) - 16).div_ceil(16) as f64;
        let associated = exchange.protocol().len().div_ceil(16) as f64;
        let calls = blocks + 1.0;
        let bound = |requests: u64| {
            let requests = requests as f64;
            let trials = 2.0 * requests;
            let denominator = 2_f64.powi(128);
            let sealed = calls * requests.min(turn);
            let privacy = (sealed + 1.0) * ((calls + 1.0) * requests) / (2.0 * denominator);
            let integrity = (sealed + requests + 1.0) * ((calls + 1.0) * requests + trials)
                / (2.0 * denominator)
                + trials * (calls + associated) / denominator;
            2.0 * (privacy + integrity)
        };
        // RFC 9001 (QUIC) and TLS 1.3 accept an advantage of 2^-57 against integrity.
        assert!(
            bound(MAX_SESSION_REQUESTS) < 2_f64.powi(-57),
            "{exchange:?}"
        );
        largest = largest.max(bound(2 * MAX_SESSION_REQUESTS));
    }
    // The next power of two exceeds it for the largest header.
    assert!(largest > 2_f64.powi(-57));
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_key_exchange_reads_no_header_of_another() {
    for exchange in KeyExchange::ALL {
        let request = Pair::new(exchange).request();
        for other in KeyExchange::ALL {
            let mut server = Pair::new(other).server;
            assert_eq!(
                PublicKeys::new(exchange, server.next.keys.public.as_bytes()).is_ok(),
                exchange == other
            );
            if exchange != other {
                assert!(
                    server
                        .accept::<()>(0, &request.sent.header, 0, |_| panic!())
                        .is_err()
                );
            }
        }
    }
}
