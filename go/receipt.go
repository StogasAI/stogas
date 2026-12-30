//go:build cgo

package stogas

/*
#include <stddef.h>
#include <stdint.h>
typedef struct StogasStreamContent StogasStreamContent;
uint32_t stogas_receipt_request_digest(const uint8_t *body, size_t body_len, uint8_t *digest);
uint32_t stogas_receipt_response_digest(const uint8_t *body, size_t body_len, uint8_t *digest);
uint32_t stogas_receipt_proof_salts(const uint8_t *key, size_t key_len, const uint8_t *request_id, size_t request_id_len, uint8_t *salts);
uint32_t stogas_receipt_commitments(const uint8_t *salts, const uint8_t *request_digest, const uint8_t *response_digest, size_t response_digest_len, uint8_t *commitments);
StogasStreamContent *stogas_stream_content_new(void);
uint32_t stogas_stream_content_push(StogasStreamContent *content, const uint8_t *event, size_t event_len);
uint32_t stogas_stream_content_digest(StogasStreamContent *content, uint8_t *digest, size_t *digest_len);
void stogas_stream_content_free(StogasStreamContent *content);
*/
import "C"

import (
	"errors"
	"runtime"
)

// digestBytes is the length of one SHA-512 digest.
const digestBytes = 64

func contentStatus(status C.uint32_t) error {
	switch status {
	case 0:
		return nil
	case 3:
		return ErrInexactInteger
	case 255:
		return errors.New("native verifier aborted a receipt content operation")
	default:
		return ErrReceiptContent
	}
}

// RequestDigest returns the digest that a receipt commits a request body to: its RFC 8785
// form without the top-level encryption_keys.
func RequestDigest(body []byte) (ContentDigest, error) {
	digest := make(ContentDigest, digestBytes)
	status := C.stogas_receipt_request_digest(bytePointer(body), C.size_t(len(body)), bytePointer(digest))
	runtime.KeepAlive(body)
	if err := contentStatus(status); err != nil {
		return nil, err
	}
	return digest, nil
}

// ResponseDigest returns the digest that a receipt commits a buffered response body to: its
// RFC 8785 form without the top-level stogas bag.
func ResponseDigest(body []byte) (ContentDigest, error) {
	digest := make(ContentDigest, digestBytes)
	status := C.stogas_receipt_response_digest(bytePointer(body), C.size_t(len(body)), bytePointer(digest))
	runtime.KeepAlive(body)
	if err := contentStatus(status); err != nil {
		return nil, err
	}
	return digest, nil
}

// ProofSalts returns the salts, request first, that a client's proof key gives a request. The
// key is its text, as Stogas-Proof-Key sends it, and the request ID has the gateway's form of 36
// lowercase characters. A key in another form fails with ErrProofKey.
func ProofSalts(key, requestID string) ([2][32]byte, error) {
	var salts [2][32]byte
	keyText, id := []byte(key), []byte(requestID)
	defer clear(keyText)
	status := C.stogas_receipt_proof_salts(bytePointer(keyText), C.size_t(len(keyText)), bytePointer(id), C.size_t(len(id)), bytePointer(salts[0][:]))
	runtime.KeepAlive(keyText)
	runtime.KeepAlive(id)
	switch status {
	case 0:
		return salts, nil
	case 1:
		return [2][32]byte{}, ErrProofKey
	case 2:
		return [2][32]byte{}, errors.New("a proof key derives salts only for a request ID in the gateway's form")
	default:
		return [2][32]byte{}, errors.New("native verifier aborted a proof key derivation")
	}
}

// Commitments returns the commitments of content digests under their salts, as a receipt signs
// them and a request record holds them: to the request, to the response and, when its digest is
// that of a Responses stream, to the stream's events.
func Commitments(salts *[2][32]byte, request, response ContentDigest) ([][64]byte, error) {
	if len(request) != digestBytes {
		return nil, errors.New("a request digest has 64 bytes")
	}
	var commitments [3][64]byte
	status := C.stogas_receipt_commitments(bytePointer(salts[0][:]), bytePointer(request),
		bytePointer(response), C.size_t(len(response)), bytePointer(commitments[0][:]))
	runtime.KeepAlive(salts)
	switch status {
	case 0:
		return commitments[:1+len(response)/digestBytes], nil
	case 1:
		return nil, errors.New("a response digest has 64 bytes, or 128 for a Responses stream")
	default:
		return nil, errors.New("native verifier aborted a commitment")
	}
}

// StreamContent reads a stream's events into the response that its receipt signs: the
// chat.completion that Chat Completions chunks assemble to, the message that a Messages stream's
// events assemble to, or the response of a Responses stream's terminal event, together with all of
// its events. Use it from one goroutine at a time, and Close it.
type StreamContent struct {
	handle *C.StogasStreamContent
}

// NewStreamContent starts reading a stream.
func NewStreamContent() *StreamContent {
	return &StreamContent{handle: C.stogas_stream_content_new()}
}

// Push reads one complete event as it was sent. A block of comments, such as a keepalive,
// changes nothing, and neither does the stogas object of the stream's last events. After an
// error every later call fails.
func (c *StreamContent) Push(event []byte) error {
	if c == nil || c.handle == nil {
		return ErrClosed
	}
	status := C.stogas_stream_content_push(c.handle, bytePointer(event), C.size_t(len(event)))
	runtime.KeepAlive(event)
	return contentStatus(status)
}

// Digest returns the digest of the response that the complete stream carries, and with it that of
// a Responses stream's events. Every later call fails.
func (c *StreamContent) Digest() (ContentDigest, error) {
	if c == nil || c.handle == nil {
		return nil, ErrClosed
	}
	digest := make(ContentDigest, 2*digestBytes)
	var length C.size_t
	if err := contentStatus(C.stogas_stream_content_digest(c.handle, bytePointer(digest), &length)); err != nil {
		return nil, err
	}
	return digest[:length], nil
}

// Close releases what the reader holds. It may be called more than once.
func (c *StreamContent) Close() {
	if c != nil && c.handle != nil {
		C.stogas_stream_content_free(c.handle)
		c.handle = nil
	}
}
