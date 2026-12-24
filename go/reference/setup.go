package reference

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

const (
	setupTranscriptDomain = "stogas.e2ee.transcript.v1\x00"
	// The header, the session ID and the idle seconds come before the server's public keys.
	setupKeysOffset = 6 + 32 + 4
)

// SetupPrefixBytes is the size of the server's answer before its confirmation: the header, the
// session ID, the idle seconds, the server's public keys and its ciphertexts.
func (e Exchange) SetupPrefixBytes() int {
	return setupKeysOffset + e.PublicBytes() + e.CiphertextBytes()
}

// Setup is the client's side of a setup.
type Setup struct {
	Hello    []byte
	exchange Exchange
	keys     *Keys
}

func NewSetup(exchange Exchange, environment byte, random Random) *Setup {
	keys := exchange.Keys(random)
	hello := append([]byte("STGS"), byte(exchange), 1, environment)
	return &Setup{Hello: append(hello, keys.Public...), exchange: exchange, keys: keys}
}

// Session is one completed setup, as either side has it.
type Session struct {
	Exchange    Exchange
	ID          [32]byte
	IdleSeconds uint32
	Transcript  [64]byte
	setup       step
	// The server's first public keys, with their private halves on the server's side.
	server *Keys
}

// Client returns the client of the session's ratchet, for the side that completed the setup.
func (s *Session) Client(random Random) *Client {
	return NewClient(s.Exchange, s.setup.root, s.setup.headers, s.server.Public, random)
}

// Server returns the server of the session's ratchet, for the side that answered.
func (s *Session) Server(random Random) *Server {
	return NewServer(s.Exchange, s.setup.root, s.setup.headers, s.server, random)
}

func setupTranscript(hello, prefix []byte, bootHash [64]byte) [64]byte {
	return sha512.Sum512(bytes.Join([][]byte{[]byte(setupTranscriptDomain), hello, prefix, bootHash[:]}, nil))
}

// Answer is the server's side: its prefix with the confirmation, and the session. bootHash is the
// boot document's SHA-512 hash.
func Answer(hello []byte, idleSeconds uint32, bootHash [64]byte, random Random) ([]byte, *Session) {
	exchange, client := Exchange(hello[4]), hello[7:]
	session := &Session{Exchange: exchange, ID: [32]byte(random(32)), IdleSeconds: idleSeconds}
	keys, ciphertexts, secrets := exchange.answer(client, random)
	prefix := append([]byte("STGS"), byte(exchange), 2)
	prefix = append(prefix, session.ID[:]...)
	prefix = binary.BigEndian.AppendUint32(prefix, idleSeconds)
	prefix = append(append(prefix, keys.Public...), ciphertexts...)
	session.Transcript = setupTranscript(hello, prefix, bootHash)
	session.setup = exchange.mix(nil, secrets, keys.Public, client, ciphertexts, setupLabel(session.Transcript))
	session.server = keys
	return append(prefix, session.setup.secret...), session
}

func setupLabel(transcript [64]byte) string { return ":Setup" + string(transcript[:]) }

// Complete checks a server's prefix and its confirmation.
func (s *Setup) Complete(prefix []byte, bootHash [64]byte) (*Session, error) {
	end := s.exchange.SetupPrefixBytes()
	if len(prefix) != end+32 || string(prefix[:6]) != "STGS"+string([]byte{byte(s.exchange), 2}) {
		return nil, errors.New("invalid setup prefix")
	}
	keys, ciphertexts := prefix[setupKeysOffset:end][:s.exchange.PublicBytes()], prefix[:end][setupKeysOffset+s.exchange.PublicBytes():]
	session := &Session{
		Exchange:    s.exchange,
		ID:          [32]byte(prefix[6:38]),
		IdleSeconds: binary.BigEndian.Uint32(prefix[38:42]),
		Transcript:  setupTranscript(s.Hello, prefix[:end], bootHash),
		server:      &Keys{Public: bytes.Clone(keys)},
	}
	session.setup = s.exchange.receive(nil, s.keys, keys, ciphertexts, setupLabel(session.Transcript))
	if !hmac.Equal(session.setup.secret, prefix[end:]) {
		return nil, errors.New("incorrect possession confirmation")
	}
	return session, nil
}
