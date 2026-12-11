//go:build cgo

package stogas

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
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
	}
	if err := json.Unmarshal(bytes, &sample); err != nil {
		t.Fatal(err)
	}
	if digest, err := RequestDigest([]byte(sample.Request)); err != nil || hex.EncodeToString(digest[:]) != sample.RequestDigest {
		t.Fatalf("request digest %x: %v", digest, err)
	}
	if digest, err := ResponseDigest([]byte(sample.Response)); err != nil || hex.EncodeToString(digest[:]) != sample.ResponseDigest {
		t.Fatalf("response digest %x: %v", digest, err)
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
	if got, err := content.Digest(); err != nil || got != want {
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
	request, response := ContentDigest{7}, ContentDigest{8}
	commitments, err := Commitments(&salts, request, response)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Commitments(&[2][32]byte{salts[1], salts[0]}, request, response)
	if err != nil || commitments == other || commitments[0] == commitments[1] {
		t.Fatalf("commitments do not depend on their salts: %v", err)
	}
}
