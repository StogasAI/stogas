use super::{super::test_support::*, *};
use crate::channel::ratchet::{Server, TURN_REQUESTS, header_bytes, secret};

fn waits(client: &Arc<Mutex<Client>>) -> bool {
    matches!(client.lock().unwrap().state, State::Open(_))
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn only_an_authentic_reply_ends_the_turn_and_any_of_them_can() {
    for exchange in KeyExchange::ALL {
        let mut pair = Pair::new(exchange);
        assert!(!waits(&pair.client));
        let requests = pair.requests(4);
        let mut answers: Vec<_> = requests
            .into_iter()
            .map(|request| pair.deliver(request, 0))
            .collect();
        // A damaged header, a reply to another request, and a record that fails authentication.
        let mut damaged = answers.pop().unwrap();
        damaged.sent.header[0] ^= 1;
        let refused = damaged
            .reply
            .receive::<()>(&damaged.sent.header, |_| panic!("a key"));
        assert_eq!(refused, Err(Error::Authentication));
        let swapped = answers.pop().unwrap();
        let refused = swapped
            .reply
            .receive::<()>(&answers[0].sent.header, |_| panic!("a key"));
        assert_eq!(refused, Err(Error::Authentication));
        let forged = answers.pop().unwrap();
        let refused = forged
            .reply
            .receive::<()>(&forged.sent.header, |_| Err(Error::Authentication));
        assert_eq!(refused, Err(Error::Authentication));
        assert!(waits(&pair.client));
        // The request that is left ends the turn.
        answers.pop().unwrap().read();
        assert!(!waits(&pair.client));
        pair.exchange(0);
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn replies_outlive_the_session_and_its_keys_do_not() {
    let mut pair = Pair::new(KeyExchange::Full);
    pair.exchange(0);
    let answers: Vec<_> = pair
        .requests(3)
        .into_iter()
        .map(|request| pair.deliver(request, 0))
        .collect();
    let client = Arc::downgrade(&pair.client);
    drop(pair);
    // Waiting for a reply does not keep the session's state.
    assert!(client.upgrade().is_none());
    let turn = Arc::downgrade(&answers[0].reply.turn);
    for answer in answers {
        let place = answer.reply.number - answer.reply.first;
        let turn = turn.upgrade().unwrap();
        answer.read();
        // A key that was used is gone, while the turn waits for other replies.
        let Turn::Known(replies) = &mut *turn.lock().unwrap() else {
            panic!("the turn waits for its first reply");
        };
        assert!(replies.take(KeyExchange::Full, place).is_none());
    }
    // The last reply leaves nothing of the turn.
    assert!(turn.upgrade().is_none());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_late_reply_of_a_known_turn_carries_no_step() {
    let mut pair = Pair::new(KeyExchange::MlKem1024P384);
    let mut requests = pair.requests(3).into_iter();
    let first = pair.deliver(requests.next().unwrap(), 0);
    let open = pair.deliver(requests.next().unwrap(), 0);
    first.read();
    pair.exchange(0);
    let late = pair.deliver(requests.next().unwrap(), 0);
    // The turn's header key opens the header of the reply that was sent while it was open.
    assert_eq!(late.sent.header.len(), open.sent.header.len());
    late.read();
    open.read();
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_dishonest_reply_header_is_refused_before_a_key() {
    let mut pair = Pair::new(KeyExchange::MlKem1024P384);
    let mut requests = pair.requests(3).into_iter();
    let mut forge = |change: fn(&mut Header)| {
        let request = requests.next().unwrap();
        let answer = pair.deliver(request, 0);
        let turn = answer.reply.turn.lock().unwrap();
        let Turn::Waiting(waiting) = &*turn else {
            panic!("the turn is known");
        };
        let mut header = waiting
            .headers
            .open(&answer.sent.header, answer.reply.number)
            .unwrap();
        change(&mut header);
        let sealed = waiting.headers.seal(&header, answer.reply.number).unwrap();
        drop(turn);
        answer
            .reply
            .receive::<()>(&sealed, |_| panic!("a key"))
            .unwrap_err()
    };
    assert_eq!(forge(|header| header.first += 1), Error::Record);
    assert_eq!(
        forge(|header| {
            let mut bytes = header.public.as_bytes().to_vec();
            *bytes.last_mut().unwrap() ^= 1;
            header.public = PublicKeys::new(KeyExchange::MlKem1024P384, &bytes).unwrap();
        }),
        Error::Authentication
    );
    assert!(waits(&pair.client));
    let request = pair.request();
    pair.deliver(request, 0).read();
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_turn_and_a_session_have_a_last_number() {
    let mut pair = Pair::new(KeyExchange::MlKem1024);
    let first = pair.request();
    pair.client.lock().unwrap().next = TURN_REQUESTS - 1;
    let last = pair.request();
    assert_eq!(last.number, TURN_REQUESTS - 1);
    assert!(matches!(Client::request(&pair.client), Err(Error::Limit)));
    // The last request can arrive first, and the reply opens the next turn.
    let answer = pair.deliver(last, 0);
    pair.deliver(first, 0).read();
    answer.read();
    let next = pair.request();
    assert_eq!(next.number, TURN_REQUESTS);
    pair.deliver(next, 0).read();

    pair.client.lock().unwrap().next = MAX_SESSION_REQUESTS;
    assert!(matches!(Client::request(&pair.client), Err(Error::Limit)));
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn server_keys_are_checked_before_a_session_begins() {
    let root = secret(&[5; 32]);
    let keys = KeyPair::generate(KeyExchange::MlKem1024P384).unwrap();
    for place in [0, keys.public_key().len() - 1] {
        let mut changed = keys.public_key().to_vec();
        changed[place..]
            .iter_mut()
            .take(2)
            .for_each(|byte| *byte = 0xff);
        assert!(Client::new(KeyExchange::MlKem1024P384, &root, &changed).is_err());
    }
    let short = &keys.public_key()[1..];
    assert!(Client::new(KeyExchange::MlKem1024P384, &root, short).is_err());
    assert_eq!(
        Server::new(&root, keys)
            .accept::<()>(
                0,
                &vec![0; header_bytes(KeyExchange::MlKem1024P384)],
                0,
                |_| { panic!("a key") }
            )
            .err(),
        Some(Error::Authentication)
    );
}

// Threads share a session as an SDK's callers do. A deadlock or a turn that two replies end would
// stop or fail this test.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn threads_share_one_session() {
    let Pair { client, server } = Pair::new(KeyExchange::MlKem1024);
    let server = Mutex::new(server);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..200 {
                    let (number, sent, reply) = Client::request(&client).unwrap();
                    let ((), answer) = server
                        .lock()
                        .unwrap()
                        .accept(number, &sent.header, 0, check(&sent.secret))
                        .unwrap();
                    reply
                        .receive(&answer.header, check(&answer.secret))
                        .unwrap();
                }
            });
        }
    });
    assert_eq!(client.lock().unwrap().next, 1_600);
}
