//! The response that a stream's events carry, which its receipt signs.
//!
//! A Chat Completions stream signs the `chat.completion` that its chunks assemble to, and a
//! Messages stream the message that its events assemble to, so whoever changes an event changes
//! the response. A Responses stream signs the `response` of its terminal event, which repeats
//! every output item, and therefore also its events: the list of all of them, in order and without
//! the bag. The gateway and every verifier read events here, so both sides sign and check one form.
//!
//! The stream's last events carry the `stogas` bag in a `stogas` field, where any client of
//! these APIs reads it: a Chat Completions stream in one more chunk without choices before
//! `[DONE]`, and a Responses or Messages stream on its terminal event. The bag is no part of
//! the response that it signs.
//!
//! A stream whose request fails after it began ends with an error event instead. It carries no
//! whole response and no bag.

use super::{
    Error,
    canonical::{self, CanonicalError, ContentDigest, ListHash, ResponseDigest},
    chat::ChatAssembler,
    messages::{self, MessagesAssembler},
};
use serde_json::Value;

const RESPONSES_TERMINALS: [&str; 2] = ["response.completed", "response.incomplete"];
/// The event that follows an error in a Responses stream.
const RESPONSES_FAILED: &[u8] = b"response.failed";

/// A response as a receipt signs it, with the digest of the events that a Responses stream sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseContent {
    pub response: Value,
    pub events: Option<ContentDigest>,
}

impl ResponseContent {
    /// # Errors
    /// Rejects a response that RFC 8785 cannot write.
    pub fn digest(&self) -> Result<ResponseDigest, CanonicalError> {
        Ok(ResponseDigest {
            response: canonical::digest(&self.response)?,
            events: self.events,
        })
    }
}

/// A buffered response, without its `stogas` bag.
impl From<Value> for ResponseContent {
    fn from(response: Value) -> Self {
        Self {
            response,
            events: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct StreamContent {
    kind: Option<Kind>,
    chat: ChatAssembler,
    messages: MessagesAssembler,
    /// The events of a Responses stream, and the response that its terminal event held.
    events: ListHash,
    response: Option<Value>,
    receipt: Option<Value>,
    ended: bool,
    failed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Chat,
    Responses,
    Messages,
}

impl StreamContent {
    /// Read one complete event, with or without its closing blank line. As in any SSE client,
    /// comment lines carry nothing, so a block of comments, such as a keepalive, changes nothing.
    ///
    /// # Errors
    /// Rejects malformed events, events after the terminal one or after an error, a mix of APIs, a
    /// second `stogas` bag and a Chat Completions chunk after the one that carries the bag.
    pub fn push(&mut self, frame: &[u8]) -> Result<(), Error> {
        let Some((event, data)) = fields(frame)? else {
            return Ok(());
        };
        if self.ended || self.failed && event != Some(RESPONSES_FAILED) {
            return Err(Error::Invalid);
        }
        match event {
            None => {
                self.set_kind(Kind::Chat)?;
                if data == b"[DONE]" {
                    self.ended = true;
                    return Ok(());
                }
                if self.receipt.is_some() {
                    return Err(Error::Invalid);
                }
                let mut chunk = canonical::parse_object(&data)?;
                if is_error(&chunk) {
                    self.failed = true;
                    return Ok(());
                }
                if self.take_receipt(&mut chunk)? {
                    return receipt_chunk(&chunk);
                }
                self.chat.push(chunk).map_err(|_| Error::Invalid)
            }
            Some(b"error" | RESPONSES_FAILED) => {
                self.failed = true;
                Ok(())
            }
            Some(name) => {
                if let Some(name) = messages::EVENTS
                    .iter()
                    .find(|event| event.as_bytes() == name)
                {
                    self.set_kind(Kind::Messages)?;
                    let mut event = canonical::parse_object(&data)?;
                    self.ended = *name == "message_stop";
                    if self.ended {
                        self.take_receipt(&mut event)?;
                    }
                    return self.messages.push(name, event).map_err(|_| Error::Invalid);
                }
                self.set_kind(Kind::Responses)?;
                let mut event = canonical::parse_object(&data)?;
                let kind = event.get("type").and_then(Value::as_str);
                if kind.map(str::as_bytes) != Some(name) {
                    return Err(Error::Invalid);
                }
                if !kind.is_some_and(|kind| RESPONSES_TERMINALS.contains(&kind)) {
                    return Ok(self.events.push(&event)?);
                }
                self.take_receipt(&mut event)?;
                self.events.push(&event)?;
                let response = event
                    .as_object_mut()
                    .and_then(|event| event.remove("response"))
                    .filter(Value::is_object)
                    .ok_or(Error::Invalid)?;
                self.response = Some(response);
                self.ended = true;
                Ok(())
            }
        }
    }

    /// Takes the `stogas` bag out of the event that carries it, and reports whether it did.
    fn take_receipt(&mut self, event: &mut Value) -> Result<bool, Error> {
        let Some(receipt) = event
            .as_object_mut()
            .and_then(|event| event.remove("stogas"))
        else {
            return Ok(false);
        };
        if self.receipt.is_some() || !receipt.is_object() {
            return Err(Error::Invalid);
        }
        self.receipt = Some(receipt);
        Ok(true)
    }

    /// The `stogas` bag that the stream carried, once.
    pub const fn receipt(&mut self) -> Option<Value> {
        self.receipt.take()
    }

    #[must_use]
    pub const fn has_receipt(&self) -> bool {
        self.receipt.is_some()
    }

    /// Whether the stream told its client of an error, after which it has no response.
    #[must_use]
    pub const fn failed(&self) -> bool {
        self.failed
    }

    fn set_kind(&mut self, kind: Kind) -> Result<(), Error> {
        match self.kind.replace(kind) {
            Some(previous) if previous != kind => Err(Error::Invalid),
            _ => Ok(()),
        }
    }

    /// The response that the complete stream carries.
    ///
    /// # Errors
    /// Rejects a stream that ended with an error, or before its terminal event.
    pub fn finish(self) -> Result<ResponseContent, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        let response = match (self.kind, self.ended) {
            (Some(Kind::Chat), true) => self.chat.finish(),
            (Some(Kind::Responses), true) => self.response.ok_or(Error::Invalid)?,
            (Some(Kind::Messages), true) => self.messages.finish().map_err(|_| Error::Invalid)?,
            _ => return Err(Error::Invalid),
        };
        Ok(ResponseContent {
            response,
            events: self.events.finish(),
        })
    }

    /// # Errors
    /// Rejects an incomplete stream and a response that RFC 8785 cannot write.
    pub fn digest(self) -> Result<ResponseDigest, Error> {
        Ok(self.finish()?.digest()?)
    }
}

/// Whether a reply, or the event of a Chat Completions stream, tells of a failed request. A
/// successful object of the Responses API has an `error` too, which is null.
pub fn is_error(reply: &Value) -> bool {
    reply.get("error").is_some_and(Value::is_object)
}

/// The chunk that carries a Chat Completions stream's `stogas` bag has no choices, so it adds
/// nothing to the completion. Its other fields repeat the stream's and are not read.
fn receipt_chunk(chunk: &Value) -> Result<(), Error> {
    let fields = chunk.as_object().ok_or(Error::Invalid)?;
    let empty = fields
        .get("choices")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    let known = fields.iter().all(|(key, value)| match key.as_str() {
        "object" => value == "chat.completion.chunk",
        "id" | "created" | "model" | "choices" => true,
        _ => false,
    });
    if empty && known {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

/// The event name and the joined data of one event.
type Fields<'a> = (Option<&'a [u8]>, Vec<u8>);

/// Reads one event as an SSE client reads it, or nothing for a block of comments. Only comments
/// and `event` and `data` lines occur in the gateway's streams, so any other line is an error.
fn fields(frame: &[u8]) -> Result<Option<Fields<'_>>, Error> {
    let frame = frame.strip_suffix(b"\n\n").unwrap_or(frame);
    let mut event = None;
    let mut data: Option<Vec<u8>> = None;
    for line in frame.split(|byte| *byte == b'\n') {
        if line.first() == Some(&b':') {
            continue;
        }
        let (field, value) = line
            .iter()
            .position(|byte| *byte == b':')
            .map_or((line, &[][..]), |colon| {
                (&line[..colon], &line[colon + 1..])
            });
        let value = value.strip_prefix(b" ").unwrap_or(value);
        match field {
            b"event" if event.is_none() => event = Some(value),
            b"data" => match &mut data {
                Some(joined) => {
                    joined.push(b'\n');
                    joined.extend_from_slice(value);
                }
                None => data = Some(value.to_vec()),
            },
            _ => return Err(Error::Invalid),
        }
    }
    match (event, data) {
        (None, None) => Ok(None),
        (event, Some(data)) => Ok(Some((event, data))),
        (Some(_), None) => Err(Error::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn content(frames: &[&[u8]]) -> Result<Value, Error> {
        let mut content = StreamContent::default();
        for frame in frames {
            content.push(frame)?;
        }
        Ok(content.finish()?.response)
    }

    #[test]
    fn a_responses_stream_carries_its_terminal_response() {
        let terminal = br#"event: response.completed
data: {"type":"response.completed","sequence_number":3,"response":{"id":"resp_1","output":[]}}

"#;
        for frames in [
            vec![
                b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n".as_slice(),
                b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Hi\"}\n\n",
                terminal,
            ],
            vec![terminal.as_slice()],
        ] {
            assert_eq!(
                content(&frames).unwrap(),
                json!({"id": "resp_1", "output": []})
            );
        }
        let incomplete =
            b"event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{}}";
        assert_eq!(content(&[incomplete]).unwrap(), json!({}));
        for bad in [
            vec![b"event: response.completed\ndata: {\"type\":\"response.incomplete\",\"response\":{}}\n\n".as_slice()],
            vec![b"event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n"],
            vec![b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":[]}\n\n"],
            vec![b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n"],
            // An event says twice what it is, and a client can read either.
            vec![b"event: response.created\ndata: {}\n\n", terminal],
            vec![b"event: response.created\ndata: {\"type\":\"response.failed\"}\n\n", terminal],
            vec![terminal.as_slice(), terminal],
            vec![b"data: {\"object\":\"chat.completion.chunk\"}\n\n", terminal],
        ] {
            assert!(content(&bad).is_err());
        }
    }

    #[test]
    fn a_stream_that_failed_carries_no_response() {
        let chat = b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[]}\n\n".as_slice();
        let chat_bag = b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"stogas\":{\"receipt\":{}}}\n\n";
        let chat_error = b"data: {\"error\":{\"message\":\"overloaded\"}}\n\n".as_slice();
        let created =
            b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n".as_slice();
        let start = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}\n\n"
            .as_slice();
        let error =
            b"event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"overloaded\"}}\n\n"
                .as_slice();
        let failed = b"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{}}}\n\n"
            .as_slice();
        let completed = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n";
        for frames in [
            vec![chat_error],
            vec![chat, chat_error, b": STOGAS PROCESSING\n\n"],
            vec![created, error, failed],
            vec![created, error],
            vec![failed],
            vec![start, error],
        ] {
            assert!(matches!(content(&frames), Err(Error::Failed)));
        }
        for frames in [
            vec![chat, chat_error, b"data: [DONE]\n\n"],
            vec![chat, chat_error, chat],
            vec![chat, chat_bag, chat_error],
            vec![created, error, completed],
            vec![created, failed, error],
            vec![
                start,
                error,
                b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            ],
            // OpenAI's successful events have an error that is null.
            vec![b"data: {\"error\":null}\n\n"],
        ] {
            assert!(matches!(content(&frames), Err(Error::Invalid)));
        }
    }

    #[test]
    fn a_messages_stream_carries_its_assembled_message() {
        let event = |value: Value| {
            format!(
                "event: {}\ndata: {value}\n\n",
                value["type"].as_str().unwrap()
            )
        };
        let start = event(json!({"type": "message_start",
                                 "message": {"id": "msg_1", "content": [], "usage": {"output_tokens": 1}}}));
        let block = event(json!({"type": "content_block_start", "index": 0,
                                 "content_block": {"type": "text", "text": ""}}));
        let text = event(json!({"type": "content_block_delta", "index": 0,
                                "delta": {"type": "text_delta", "text": "Hi"}}));
        let block_stop = event(json!({"type": "content_block_stop", "index": 0}));
        let delta = event(
            json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                 "usage": {"output_tokens": 2}}),
        );
        let stop = event(json!({"type": "message_stop"}));
        let ping = event(json!({"type": "ping"}));
        let error = b"event: error\ndata: {\"type\":\"error\",\"error\":{}}\n\n".as_slice();
        assert_eq!(
            content(&[
                start.as_bytes(),
                ping.as_bytes(),
                block.as_bytes(),
                text.as_bytes(),
                block_stop.as_bytes(),
                delta.as_bytes(),
                b"event: message_stop\ndata: {\"type\":\"message_stop\",\"stogas\":{\"receipt\":{}}}\n\n",
            ])
            .unwrap(),
            json!({"id": "msg_1", "content": [{"type": "text", "text": "Hi"}],
                   "stop_reason": "end_turn", "usage": {"output_tokens": 2}})
        );
        for bad in [
            vec![start.as_bytes(), block.as_bytes(), text.as_bytes()],
            vec![start.as_bytes(), stop.as_bytes(), ping.as_bytes()],
            vec![start.as_bytes(), error, stop.as_bytes()],
            vec![start.as_bytes(), error],
            vec![
                start.as_bytes(),
                b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n",
                stop.as_bytes(),
            ],
            vec![
                b"data: {\"object\":\"chat.completion.chunk\"}\n\n".as_slice(),
                start.as_bytes(),
            ],
        ] {
            assert!(content(&bad).is_err());
        }
    }

    #[test]
    fn a_chat_stream_carries_its_assembled_completion() {
        let chunk = |text: &str| {
            format!(
                "data: {}\n\n",
                json!({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": text}}]})
            )
        };
        let (first, second) = (chunk("Hel"), chunk("lo"));
        assert_eq!(
            content(&[first.as_bytes(), second.as_bytes(), b"data: [DONE]\n\n"]).unwrap()["choices"]
                [0]["message"]["content"],
            "Hello"
        );
        // Data lines join with newlines, as an SSE client joins them.
        assert_eq!(
            content(&[
                b"data: {\"object\":\"chat.completion.chunk\",\ndata: \"choices\":[]}\n\n"
                    .as_slice(),
                b"data:[DONE]"
            ])
            .unwrap(),
            json!({"object": "chat.completion", "choices": []})
        );
        // Comments carry nothing, wherever they stand, but data beside a comment still counts.
        let commented = format!(": note\n{}", chunk("lo"));
        assert_eq!(
            content(&[
                b": keepalive\n\n".as_slice(),
                first.as_bytes(),
                commented.as_bytes(),
                b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"stogas\":{\"receipt\":{}}}\n\n",
                b"data: [DONE]\n\n",
                b": keepalive",
            ])
            .unwrap()["choices"][0]["message"]["content"],
            "Hello"
        );
        for bad in [
            vec![first.as_bytes()],
            vec![b"data: [DONE]\n\n".as_slice(), first.as_bytes()],
            vec![b"data: [DONE]\n\n".as_slice(), b": note\ndata: {}\n\n"],
            vec![b"".as_slice()],
            vec![b"\n\n".as_slice()],
            vec![b"id: 1\ndata: {}\n\n".as_slice()],
            vec![b"event: a\nevent: b\ndata: {}\n\n".as_slice()],
            vec![b"event: response.created\n\n".as_slice()],
            vec![
                b"data: {\"seed\":9007199254740993}\n\n".as_slice(),
                b"data: [DONE]\n\n",
            ],
            vec![b"data: not json\n\n".as_slice()],
        ] {
            assert!(content(&bad).is_err());
        }
    }
}
