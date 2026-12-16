// Package reference is an independent peer used only by
// conformance tests and fixture generation. It is not a production transport.
package reference

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/big"
)

// Suite names the exchanges of each ratchet turn: key exchange 1 has P-384 and ML-KEM-1024, and
// key exchange 2 adds X448.
type Suite bool

const (
	P384MLKEM1024     Suite = false
	P384X448MLKEM1024 Suite = true
)

func (s Suite) Protocol() string {
	if s {
		return "stogas.e2ee.pqdr.v1_P384_X448_MLKEM1024_HKDFSHA512_AES256GCM"
	}
	return "stogas.e2ee.pqdr.v1_P384_MLKEM1024_HKDFSHA512_AES256GCM"
}

// PublicBytes is an uncompressed P-384 point, an ML-KEM-1024 key, then key exchange 2's X448 key.
func (s Suite) PublicBytes() int {
	if s {
		return pointBytes + 1568 + x448Bytes
	}
	return pointBytes + 1568
}
func (s Suite) HeaderBytes() int { return s.PublicBytes() + ciphertextBytes + 16 + 16 }

const ciphertextBytes = 1568
const x448Bytes = 56

type Keys struct {
	DH     *ecdh.PrivateKey
	X448   []byte
	KEM    *mlkem.DecapsulationKey1024
	Public []byte
}

func (s Suite) KDF(salt, input []byte, label string, length int) []byte {
	out, err := hkdf.Key(sha512.New, input, salt, s.Protocol()+label, length)
	if err != nil {
		panic(err)
	}
	return out
}
func (s Suite) KeyPair(seed []byte) *Keys {
	material := s.KDF(nil, seed, ":KeyGeneration", 48+64+x448Bytes)
	// The first 48 bytes become the scalar, reduced by the order of the curve.
	scalar := new(big.Int).Mod(new(big.Int).SetBytes(material[:48]), elliptic.P384().Params().N)
	dh, err := ecdh.P384().NewPrivateKey(scalar.FillBytes(make([]byte, 48)))
	if err != nil {
		panic(err)
	}
	kem, err := mlkem.NewDecapsulationKey1024(material[48:112])
	if err != nil {
		panic(err)
	}
	key := &Keys{DH: dh, KEM: kem, Public: append(dh.PublicKey().Bytes(), kem.EncapsulationKey().Bytes()...)}
	if s {
		key.X448 = material[112:]
		key.Public = append(key.Public, X448(key.X448, X448BasePoint)...)
	}
	return key
}

// Agree returns the P-384 secret, then key exchange 2's X448 secret.
func (k *Keys) Agree(public []byte) []byte {
	remote, err := ecdh.P384().NewPublicKey(public[:pointBytes])
	if err != nil {
		panic(err)
	}
	shared, err := k.DH.ECDH(remote)
	if err != nil {
		panic(err)
	}
	if k.X448 != nil {
		secret := X448(k.X448, public[pointBytes+1568:])
		if bytes.Equal(secret, make([]byte, x448Bytes)) {
			panic("X448 key of low order")
		}
		shared = append(shared, secret...)
	}
	return shared
}
func Encap(public, seed []byte) (ciphertext, shared []byte) {
	key, err := mlkem.NewEncapsulationKey1024(public[pointBytes : pointBytes+1568])
	if err != nil {
		panic(err)
	}
	shared, ciphertext, err = mlkemtest.Encapsulate1024(key, seed)
	if err != nil {
		panic(err)
	}
	return
}
func (k *Keys) Decap(ciphertext []byte) []byte {
	shared, err := k.KEM.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}
	return shared
}
func GCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

// Nonce is the standard GCM nonce for one outer request or record number.
func Nonce(number uint64) []byte {
	return binary.BigEndian.AppendUint64(make([]byte, 4), number)
}

// Message carries its outer request number, which is also the header nonce.
type Message struct {
	Header, Secret []byte
	Request        uint64
}
type Peer struct {
	Suite                                            Suite
	Root, SendChain, ReceiveChain                    []byte
	SendHeader, ReceiveHeader, NextSend, NextReceive []byte
	Local                                            *Keys
	Remote, Ciphertext                               []byte
	Sent, Previous, Received                         uint64
}

// New starts a peer of the suite whose public keys the initial key has.
func New(root []byte, initial *Keys, client bool) *Peer {
	suite := Suite(len(initial.Public) == P384X448MLKEM1024.PublicBytes())
	material := suite.KDF(nil, root, ":Initialization", 96)
	p := &Peer{Suite: suite, Root: material[:32], NextSend: material[32:64], NextReceive: material[64:]}
	if client {
		p.Remote = append([]byte(nil), initial.Public...)
	} else {
		p.NextSend, p.NextReceive = p.NextReceive, p.NextSend
		p.Local = initial
	}
	return p
}

// advance mixes the turn's secrets, both sides' public keys and the ciphertext into the root.
func (p *Peer) advance(curves, kem, sender, receiver, ciphertext []byte) (chain, nextHeader []byte) {
	input := bytes.Join([][]byte{curves, kem, sender, receiver, ciphertext}, nil)
	material := p.Suite.KDF(p.Root, input, ":Root", 96)
	p.Root = material[:32]
	return material[32:64], material[64:]
}
func (s Suite) Chain(chain []byte) (next, secret []byte) {
	material := s.KDF(nil, chain, ":Chain", 64)
	return material[:32], material[32:]
}
func (p *Peer) Send(request uint64, seed, randomness []byte) Message {
	if p.SendChain == nil {
		p.Local = p.Suite.KeyPair(seed)
		ciphertext, shared := Encap(p.Remote, randomness)
		p.Ciphertext = ciphertext
		p.SendHeader = p.NextSend
		p.SendChain, p.NextSend = p.advance(p.Local.Agree(p.Remote), shared, p.Local.Public, p.Remote, ciphertext)
		p.Sent = 0
	}
	header := append([]byte(nil), p.Local.Public...)
	header = append(header, p.Ciphertext...)
	header = binary.BigEndian.AppendUint64(header, p.Previous)
	header = binary.BigEndian.AppendUint64(header, p.Sent)
	next, secret := p.Suite.Chain(p.SendChain)
	p.SendChain = next
	p.Sent++
	return Message{GCM(p.SendHeader).Seal(nil, Nonce(request), header, []byte(p.Suite.Protocol())), secret, request}
}
func (s Suite) OpenHeader(key, encoded []byte, request uint64) ([]byte, error) {
	if len(encoded) != s.HeaderBytes() {
		return nil, errors.New("header length")
	}
	return GCM(key).Open(nil, Nonce(request), encoded, []byte(s.Protocol()))
}
func (p *Peer) Receive(message Message) []byte {
	var header []byte
	var err error
	keys := p.Suite.PublicBytes()
	if p.ReceiveHeader != nil {
		header, err = p.Suite.OpenHeader(p.ReceiveHeader, message.Header, message.Request)
	}
	if header == nil || err != nil {
		header, err = p.Suite.OpenHeader(p.NextReceive, message.Header, message.Request)
		if err != nil {
			panic(err)
		}
		p.Remote = append([]byte(nil), header[:keys]...)
		ciphertext := header[keys : keys+ciphertextBytes]
		p.ReceiveHeader = p.NextReceive
		p.ReceiveChain, p.NextReceive = p.advance(p.Local.Agree(p.Remote), p.Local.Decap(ciphertext), p.Remote, p.Local.Public, ciphertext)
		p.Previous = p.Sent
		p.SendChain = nil
		p.Received = 0
	}
	number := binary.BigEndian.Uint64(header[keys+ciphertextBytes+8:])
	if number < p.Received || number-p.Received > 1<<20 {
		panic("reference counter is out of bounds")
	}
	for p.Received < number {
		p.ReceiveChain, _ = p.Suite.Chain(p.ReceiveChain)
		p.Received++
	}
	next, secret := p.Suite.Chain(p.ReceiveChain)
	p.ReceiveChain = next
	p.Received++
	return secret
}

// RecordKeys is the independent Go model of the one-way record chain.
// The supplied message secret is pseudorandom HKDF output from the ratchet.
type RecordKeys struct {
	chain    []byte
	sequence uint64
}

func NewRecordKeys(secret, id []byte, number uint64, direction byte) *RecordKeys {
	info := append([]byte("stogas.e2ee.record.v1\x00"), id...)
	info = binary.BigEndian.AppendUint64(info, number)
	info = append(info, direction)
	chain, err := hkdf.Key(sha512.New, secret, nil, string(info), 64)
	if err != nil {
		panic(err)
	}
	return &RecordKeys{chain: chain}
}
func (keys *RecordKeys) Next() (cipher.AEAD, [12]byte) {
	info := binary.BigEndian.AppendUint64([]byte("stogas.e2ee.record-key.v1\x00"), keys.sequence)
	material, err := hkdf.Expand(sha512.New, keys.chain, string(info), 96)
	if err != nil {
		panic(err)
	}
	clear(keys.chain)
	keys.chain = material[:64]
	aead := GCM(material[64:])
	clear(material[64:])
	nonce := [12]byte(Nonce(keys.sequence))
	keys.sequence++
	return aead, nonce
}
func SealRecord(secret, id []byte, number uint64, direction byte, sequence uint64, header []byte, kind byte, content []byte) []byte {
	keys := NewRecordKeys(secret, id, number, direction)
	var aead cipher.AEAD
	var nonce [12]byte
	for i := uint64(0); i <= sequence; i++ {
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
