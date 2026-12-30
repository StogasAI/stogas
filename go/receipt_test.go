//go:build cgo

package stogas

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestContentDigestsMatchTheReceiptSample(t *testing.T) {
	bytes, err := os.ReadFile("../tests/fixtures/content-receipt-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var sample struct {
		Request        string `json:"request"`
		Response       string `json:"response"`
		RequestDigest  string `json:"request_digest"`
		ResponseDigest string `json:"response_digest"`
		Stream         struct {
			Body           string `json:"body"`
			ResponseDigest string `json:"response_digest"`
			EventsDigest   string `json:"events_digest"`
		} `json:"stream"`
	}
	if err := json.Unmarshal(bytes, &sample); err != nil {
		t.Fatal(err)
	}
	if digest, err := RequestDigest([]byte(sample.Request)); err != nil || hex.EncodeToString(digest) != sample.RequestDigest {
		t.Fatalf("request digest %x: %v", digest, err)
	}
	if digest, err := ResponseDigest([]byte(sample.Response)); err != nil || hex.EncodeToString(digest) != sample.ResponseDigest {
		t.Fatalf("response digest %x: %v", digest, err)
	}
	// A Responses stream has the digest of its response and that of its events.
	if digest := streamDigest(t, sample.Stream.Body); hex.EncodeToString(digest) != sample.Stream.ResponseDigest+sample.Stream.EventsDigest {
		t.Fatalf("stream digest %x", digest)
	}
	for body, want := range map[string]error{
		`{"seed":9007199254740993}`: ErrInexactInteger,
		`[1]`:                       ErrReceiptContent,
		`{"a":1,"a":2}`:             ErrReceiptContent,
		``:                          ErrReceiptContent,
	} {
		if _, err := RequestDigest([]byte(body)); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", body, err, want)
		}
	}
}

// streamDigest reads a saved stream event by event.
func streamDigest(t *testing.T, body string) ContentDigest {
	t.Helper()
	content := NewStreamContent()
	defer content.Close()
	for event := range strings.SplitAfterSeq(body, "\n\n") {
		if event == "" {
			continue
		}
		if err := content.Push([]byte(event)); err != nil {
			t.Fatalf("%q: %v", event, err)
		}
	}
	digest, err := content.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestStreamContentDigestsTheAssembledResponseOnce(t *testing.T) {
	want, err := ResponseDigest([]byte(`{"object":"chat.completion","choices":[{"index":0,"message":{"content":"Hello"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	content := NewStreamContent()
	defer content.Close()
	for _, event := range []string{
		"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
		"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\"}}]}\n\n",
		"data: [DONE]\n\n",
	} {
		if err := content.Push([]byte(event)); err != nil {
			t.Fatalf("%q: %v", event, err)
		}
	}
	if got, err := content.Digest(); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("stream digest %x: %v", got, err)
	}
	if _, err := content.Digest(); !errors.Is(err, ErrReceiptContent) {
		t.Fatalf("second digest: %v", err)
	}
	inexact := NewStreamContent()
	if err := inexact.Push([]byte("data: {\"object\":\"chat.completion.chunk\",\"created\":9007199254740993}\n\n")); !errors.Is(err, ErrInexactInteger) {
		t.Fatalf("inexact integer: %v", err)
	}
	if err := inexact.Push([]byte("data: [DONE]\n\n")); !errors.Is(err, ErrReceiptContent) {
		t.Fatalf("push after a failure: %v", err)
	}
	inexact.Close()
	inexact.Close()
	if err := inexact.Push([]byte("data: [DONE]\n\n")); !errors.Is(err, ErrClosed) {
		t.Fatalf("push after close: %v", err)
	}
}

func TestProofSaltsCommitBothSidesAsTheCoreDerivesThem(t *testing.T) {
	// The key is the bytes 0 to 31.
	key := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	// RFC 5869 HKDF-SHA512, computed independently with Python's hmac and hashlib.
	salts, err := ProofSalts(key, "01a2624f-4401-720f-ad6e-f2c93855ba3f")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(salts[0][:]); got != "5139b7c4f84ae0f837ce94690130838c2eabed453ddad0bdc8f922c5036378d6" {
		t.Fatalf("request salt %s", got)
	}
	if got := hex.EncodeToString(salts[1][:]); got != "ddb30e44d3a10425d2db4a019441271da92198944d6668890a7dab641f4771f0" {
		t.Fatalf("response salt %s", got)
	}
	for _, id := range []string{"01A2624F-4401-720F-AD6E-F2C93855BA3F", "01a2624f4401720fad6ef2c93855ba3f", ""} {
		if _, err := ProofSalts(key, id); err == nil || errors.Is(err, ErrProofKey) {
			t.Errorf("%q: %v", id, err)
		}
	}
	for _, other := range []string{key + "=", key[:42], key + "A", key[:42] + "+", ""} {
		if _, err := ProofSalts(other, "01a2624f-4401-720f-ad6e-f2c93855ba3f"); !errors.Is(err, ErrProofKey) {
			t.Errorf("%q: %v", other, err)
		}
	}
	request, stream := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, 128)
	commitments, err := Commitments(&salts, request, stream[:64])
	if err != nil || len(commitments) != 2 {
		t.Fatalf("%d commitments: %v", len(commitments), err)
	}
	other, err := Commitments(&[2][32]byte{salts[1], salts[0]}, request, stream[:64])
	if err != nil || commitments[0] == other[0] || commitments[1] == other[1] || commitments[0] == commitments[1] {
		t.Fatalf("commitments do not depend on their salts: %v", err)
	}
	// The events of a stream have a commitment of their own, although both hide under one salt.
	events, err := Commitments(&salts, request, stream)
	if err != nil || len(events) != 3 || !slices.Equal(events[:2], commitments) || events[2] == events[1] {
		t.Fatalf("%d commitments of a stream: %v", len(events), err)
	}
	for _, digests := range [][2]ContentDigest{{request[:63], stream}, {nil, stream}, {request, nil}, {request, stream[:127]}} {
		if _, err := Commitments(&salts, digests[0], digests[1]); err == nil {
			t.Errorf("committed digests of %d and %d bytes", len(digests[0]), len(digests[1]))
		}
	}
}
