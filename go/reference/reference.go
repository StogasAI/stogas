// Package reference is an independent implementation of the encrypted sessions, evidence and
// signatures. Only conformance tests and the generator of their vectors use it. It is no
// production transport: nothing in it runs in constant time.
package reference

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
)

const (
	pointBytes           = 97
	x448Bytes            = 56
	mlkemPublicBytes     = 1568
	mlkemCiphertextBytes = 1568
)

// Exchange is the number of a key exchange in the headers of its setup messages.
type Exchange byte

const (
	MLKEM1024 Exchange = 1 + iota
	MLKEM1024P384
	// Full adds X448 and sntrup1277 to every turn, and X448 and FrodoKEM-1344 to the setup.
	Full
)

func (e Exchange) Name() string {
	return [...]string{"mlkem1024", "mlkem1024-p384", "mlkem1024-p384-x448-frodokem1344-sntrup1277"}[e-1]
}

func (e Exchange) protocol() string { return "stogas.e2ee.ratchet.v1/" + e.Name() }

// EncapsulationBytes is the size of the setup's HPKE public key, and of its encapsulation: one of
// ML-KEM-1024, then an uncompressed P-384 point.
func (e Exchange) EncapsulationBytes() int {
	if e == MLKEM1024 {
		return mlkemPublicBytes
	}
	return mlkemPublicBytes + pointBytes
}

// PublicBytes is the size of a turn's public keys: those of ML-KEM-1024, P-384, X448 and
// sntrup1277.
func (e Exchange) PublicBytes() int {
	if e == Full {
		return e.EncapsulationBytes() + x448Bytes + sntrupPublicBytes
	}
	return e.EncapsulationBytes()
}

// CiphertextBytes is the size of a turn's ciphertexts: those of ML-KEM-1024 and sntrup1277.
func (e Exchange) CiphertextBytes() int {
	if e == Full {
		return mlkemCiphertextBytes + sntrupCiphertextBytes
	}
	return mlkemCiphertextBytes
}

// HeaderBytes adds the number of the turn's first request and the tag.
func (e Exchange) HeaderBytes() int { return e.PublicBytes() + e.CiphertextBytes() + 8 + 16 }

func (e Exchange) expand(salt, input []byte, label string, length int) []byte {
	return must(hkdf.Key(sha512.New, input, salt, e.protocol()+label, length))
}

// Random returns secret random bytes.
type Random func(length int) []byte

func SystemRandom(length int) []byte {
	out := make([]byte, length)
	if _, err := rand.Read(out); err != nil {
		panic(err)
	}
	return out
}

// Stream draws from SHA-512 over a seed and a counter of 64-byte blocks. Every draw begins with a
// new block.
func Stream(seed []byte) Random {
	counter := uint64(0)
	return func(length int) []byte {
		var out []byte
		for len(out) < length {
			block := sha512.Sum512(binary.BigEndian.AppendUint64(bytes.Clone(seed), counter))
			out = append(out, block[:]...)
			counter++
		}
		return out[:length]
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func gcm(key []byte) cipher.AEAD {
	return must(cipher.NewGCM(must(aes.NewCipher(key))))
}

// nonce is the standard GCM nonce for one request or record number.
func nonce(number uint64) []byte {
	return binary.BigEndian.AppendUint64(make([]byte, 4), number)
}

// RecordKeys is the one-way chain of the keys of one direction's records.
type RecordKeys struct {
	chain    []byte
	sequence uint64
}

func NewRecordKeys(secret, id []byte, number uint64, direction byte) *RecordKeys {
	info := append([]byte("stogas.e2ee.record.v1\x00"), id...)
	info = binary.BigEndian.AppendUint64(info, number)
	info = append(info, direction)
	return &RecordKeys{chain: must(hkdf.Key(sha512.New, secret, nil, string(info), 64))}
}

func (keys *RecordKeys) Next() (cipher.AEAD, [12]byte) {
	info := binary.BigEndian.AppendUint64([]byte("stogas.e2ee.record-key.v1\x00"), keys.sequence)
	material := must(hkdf.Expand(sha512.New, keys.chain, string(info), 96))
	keys.chain = material[:64]
	sequence := [12]byte(nonce(keys.sequence))
	keys.sequence++
	return gcm(material[64:]), sequence
}

func SealRecord(secret, id []byte, number uint64, direction byte, sequence uint64, header []byte, kind byte, content []byte) []byte {
	keys := NewRecordKeys(secret, id, number, direction)
	aead, nonce := keys.Next()
	for range sequence {
		aead, nonce = keys.Next()
	}
	prefix := make([]byte, 4)
	if sequence == 0 {
		prefix = binary.BigEndian.AppendUint16(prefix, uint16(len(header)))
		prefix = append(prefix, header...)
	}
	binary.BigEndian.PutUint32(prefix, uint32(len(prefix)+len(content)+17))
	return aead.Seal(prefix, nonce[:], append([]byte{kind}, content...), prefix)
}
