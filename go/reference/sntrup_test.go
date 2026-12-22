package reference

import (
	"bytes"
	"crypto/aes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// NIST's AES-256 CTR DRBG, from which the submission's vectors draw.
type drbg struct {
	key     [32]byte
	counter [16]byte
}

func newDRBG(seed []byte) *drbg {
	d := &drbg{}
	d.update(seed)
	return d
}

func (d *drbg) blocks(length int) []byte {
	block := must(aes.NewCipher(d.key[:]))
	var out []byte
	for len(out) < length {
		low := binary.BigEndian.Uint64(d.counter[8:]) + 1
		binary.BigEndian.PutUint64(d.counter[8:], low)
		if low == 0 {
			binary.BigEndian.PutUint64(d.counter[:], binary.BigEndian.Uint64(d.counter[:])+1)
		}
		var next [16]byte
		block.Encrypt(next[:], d.counter[:])
		out = append(out, next[:]...)
	}
	return out[:length]
}

func (d *drbg) update(input []byte) {
	state := d.blocks(48)
	for i, b := range input {
		state[i] ^= b
	}
	d.key, d.counter = [32]byte(state[:32]), [16]byte(state[32:])
}

// random draws each word of a polynomial on its own, as the submission does.
func (d *drbg) random(length int) []byte {
	size := length
	if length == 4*ntruP {
		size = 4
	}
	var out []byte
	for len(out) < length {
		out = append(out, d.blocks(size)...)
		d.update(nil)
	}
	return out
}

func TestSntrupMatchesTheSubmissionsVectors(t *testing.T) {
	var fixture struct {
		Vectors []struct {
			Seed         string    `json:"seed"`
			Public       string    `json:"public_key_sha512"`
			Ciphertext   string    `json:"ciphertext_sha512"`
			SharedSecret string    `json:"shared_secret"`
			Refused      [2]string `json:"refused"`
		} `json:"vectors"`
	}
	encoded, err := os.ReadFile("../../tests/fixtures/sntrup1277.json")
	if err != nil || json.Unmarshal(encoded, &fixture) != nil || len(fixture.Vectors) != 10 {
		t.Fatal("sntrup1277.json")
	}
	digest := func(value []byte) string {
		sum := sha512.Sum512(value)
		return hex.EncodeToString(sum[:])
	}
	for _, vector := range fixture.Vectors {
		seed, err := hex.DecodeString(vector.Seed)
		if err != nil {
			t.Fatal(err)
		}
		generator := newDRBG(seed)
		key := NewSntrupKey(generator.random)
		ciphertext, secret := SntrupEncapsulate(key.Public, generator.random)
		if digest(key.Public) != vector.Public || digest(ciphertext) != vector.Ciphertext || hex.EncodeToString(secret) != vector.SharedSecret {
			t.Fatal("the reference differs from the submission")
		}
		if hex.EncodeToString(key.Decapsulate(ciphertext)) != vector.SharedSecret {
			t.Fatal("decapsulation")
		}
		for i, place := range []int{0, len(ciphertext) - 1} {
			changed := bytes.Clone(ciphertext)
			changed[place] ^= 1
			if hex.EncodeToString(key.Decapsulate(changed)) != vector.Refused[i] {
				t.Fatal("a refused ciphertext gives another secret")
			}
		}
	}
}
