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
	"errors"
	"math/bits"
	"slices"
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

func (keys *RecordKeys) next() (cipher.AEAD, []byte) {
	info := binary.BigEndian.AppendUint64([]byte("stogas.e2ee.record-key.v1\x00"), keys.sequence)
	material := must(hkdf.Expand(sha512.New, keys.chain, string(info), 96))
	keys.chain = material[:64]
	sequence := nonce(keys.sequence)
	keys.sequence++
	return gcm(material[64:]), sequence
}

// Open decrypts the next record, whose first bytes, up to the encrypted ones, are authenticated
// only. The kind is the last byte other than the zeros of the padding.
func (keys *RecordKeys) Open(record []byte, authenticated int) (kind byte, content []byte, err error) {
	aead, nonce := keys.next()
	plaintext, err := aead.Open(nil, nonce, record[authenticated:], record[:authenticated])
	if err != nil {
		return 0, nil, err
	}
	last := len(bytes.TrimRight(plaintext, "\x00")) - 1
	if last < 0 {
		return 0, nil, errors.New("a record without a kind")
	}
	return plaintext[last], plaintext[:last], nil
}

const (
	maxRecordBytes   = 64 * 1024
	maxRecordContent = maxRecordBytes - 4 - 1 - 16
	requestDirection = 1
	metadataRecord   = 1
	dataRecord       = 2
)

// Padded is the size that padding gives to content of this size: a whole number of blocks, or of
// the steps of Padmé (https://doi.org/10.2478/popets-2019-0056) where those are larger. Padmé
// keeps the leading bits of a length L, as many as it takes to write the exponent of L, and the
// first bit.
func Padded(size, block int) int {
	if size == 0 {
		return 0
	}
	step := block
	if exponent := bits.Len(uint(size)) - 1; exponent > 0 {
		step = max(step, 1<<max(0, exponent-bits.Len(uint(exponent))))
	}
	return (size + step - 1) / step * step
}

// RecordWriter seals the records of one request or reply in their order.
type RecordWriter struct {
	keys      *RecordKeys
	direction byte
	header    []byte
	body      int
}

func NewRecordWriter(secret, id []byte, number uint64, direction byte, header []byte) *RecordWriter {
	return &RecordWriter{keys: NewRecordKeys(secret, id, number, direction), direction: direction, header: header}
}

// Seal returns the next record: its length, the header in the first record, and the encrypted
// content, kind and padding. The padding completes each content, but the data of a request
// together.
func (w *RecordWriter) Seal(kind byte, content []byte) []byte {
	prefix := make([]byte, 4)
	if w.keys.sequence == 0 {
		prefix = binary.BigEndian.AppendUint16(prefix, uint16(len(w.header)))
		prefix = append(prefix, w.header...)
	}
	padding := Padded(len(content), 512) - len(content)
	if w.direction == requestDirection && kind == dataRecord {
		w.body += len(content)
		padding = Padded(w.body, 4096) - w.body
	}
	aead, nonce := w.keys.next()
	unpadded := len(prefix) + len(content) + 1 + aead.Overhead()
	size := min(unpadded+padding, maxRecordBytes)
	binary.BigEndian.PutUint32(prefix, uint32(size))
	plaintext := append(slices.Clone(content), kind)
	return aead.Seal(prefix, nonce, append(plaintext, make([]byte, size-unpadded)...), prefix)
}

// BodyLengths returns the lengths of the records that carry a body of this size in full records
// and a last one.
func BodyLengths(direction byte, size int) []int {
	secret := make([]byte, 32)
	writer := NewRecordWriter(secret, secret, 0, direction, nil)
	writer.Seal(metadataRecord, []byte("{}"))
	var lengths []int
	for content := range slices.Chunk(make([]byte, size), maxRecordContent) {
		lengths = append(lengths, len(writer.Seal(dataRecord, content)))
	}
	return lengths
}
