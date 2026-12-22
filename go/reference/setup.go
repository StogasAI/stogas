package reference

import (
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

const (
	frodoCiphertextBytes = 21696

	setupInfoDomain         = "stogas.e2ee.setup.v1\x00"
	setupTranscriptDomain   = "stogas.e2ee.transcript.v1\x00"
	setupRootDomain         = "stogas.e2ee.root.v1\x00"
	setupConfirmationDomain = "stogas.e2ee.confirmation.v1\x00"
)

// SetupPrefixBytes is the size of the server's answer before its confirmation: the header, the
// session ID, the idle seconds, the encapsulation and the ratchet's first keys, then what answers
// a second exchange, a FrodoKEM-1344 ciphertext and an X448 key.
func (e Exchange) SetupPrefixBytes() int {
	size := 6 + 32 + 4 + e.EncapsulationBytes() + e.PublicBytes()
	if e == Full {
		size += frodoCiphertextBytes + x448Bytes
	}
	return size
}

func (e Exchange) kem() hpke.KEM {
	if e == MLKEM1024 {
		return hpke.MLKEM1024()
	}
	return hpke.MLKEM1024P384()
}

// Setup is an independent client hello. Go's HPKE derives the session root that the server keeps
// to itself. Go has no FrodoKEM, so this client cannot begin the full exchange.
type Setup struct {
	Hello    []byte
	exchange Exchange
	key      hpke.PrivateKey
}

// NewSetup derives the private key from a seed: 64 bytes for ML-KEM-1024 alone, else 32.
func NewSetup(exchange Exchange, environment byte, seed []byte) (*Setup, error) {
	if exchange == Full {
		return nil, errors.New("Go has no FrodoKEM")
	}
	key, err := exchange.kem().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	challenge := sha256.Sum256(seed)
	hello := append([]byte("STGS"), byte(exchange), 1, environment)
	hello = append(hello, challenge[:]...)
	return &Setup{Hello: append(hello, key.PublicKey().Bytes()...), exchange: exchange, key: key}, nil
}

// SetupInfo is what HPKE binds, and SetupTranscript what the exports and the quote bind.
func SetupInfo(hello []byte) []byte {
	hash := sha512.Sum512(hello)
	return append([]byte(setupInfoDomain), hash[:]...)
}

func SetupTranscript(hello, prefix []byte, bootHash [64]byte) [64]byte {
	hash := sha512.New()
	hash.Write([]byte(setupTranscriptDomain))
	hash.Write(hello)
	hash.Write(prefix)
	hash.Write(bootHash[:])
	return [64]byte(hash.Sum(nil))
}

// SetupExports are the contexts of the session root and of the public confirmation.
func SetupExports(transcript [64]byte) (root, confirmation string) {
	return setupRootDomain + string(transcript[:]), setupConfirmationDomain + string(transcript[:])
}

// Session is one completed setup.
type Session struct {
	Exchange    Exchange
	ID          [32]byte
	IdleSeconds uint32
	Transcript  [64]byte
	Root        [32]byte
	// Server holds the server's first public keys.
	Server []byte
}

// Client returns a fresh client of the session's ratchet.
func (s *Session) Client() *Client {
	return NewClient(s.Exchange, s.Root[:], s.Server, SystemRandom)
}

// Complete checks the confirmation of a server prefix. bootHash is the boot document's SHA-512
// hash.
func (s *Setup) Complete(prefix []byte, bootHash [64]byte) (*Session, error) {
	end := s.exchange.SetupPrefixBytes()
	if len(prefix) != end+32 || string(prefix[:6]) != "STGS"+string([]byte{byte(s.exchange), 2}) {
		return nil, errors.New("invalid setup prefix")
	}
	keys := 42 + s.exchange.EncapsulationBytes()
	session := &Session{
		Exchange:    s.exchange,
		ID:          [32]byte(prefix[6:38]),
		IdleSeconds: binary.BigEndian.Uint32(prefix[38:42]),
		Transcript:  SetupTranscript(s.Hello, prefix[:end], bootHash),
		Server:      prefix[keys:end:end],
	}
	recipient, err := hpke.NewRecipient(prefix[42:keys], s.key, hpke.HKDFSHA512(), hpke.ExportOnly(), SetupInfo(s.Hello))
	if err != nil {
		return nil, err
	}
	rootContext, confirmationContext := SetupExports(session.Transcript)
	confirmation, err := recipient.Export(confirmationContext, 32)
	if err != nil || !hmac.Equal(confirmation, prefix[end:]) {
		return nil, errors.New("incorrect possession confirmation")
	}
	root, err := recipient.Export(rootContext, 32)
	if err != nil {
		return nil, err
	}
	session.Root = [32]byte(root)
	return session, nil
}
