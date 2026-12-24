package reference

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/binary"
	"errors"
)

// Keys are one side's keys for one step of the ratchet.
type Keys struct {
	Public []byte
	mlkem  *mlkem.DecapsulationKey1024
	p384   *ecdh.PrivateKey
	x448   []byte
	sntrup *SntrupKey
}

// Keys draws the keys in the order of their public halves.
func (e Exchange) Keys(random Random) *Keys {
	keys := &Keys{mlkem: must(mlkem.NewDecapsulationKey1024(random(64)))}
	keys.Public = keys.mlkem.EncapsulationKey().Bytes()
	switch e {
	case MLKEM1024P384:
		keys.p384 = must(ecdh.P384().NewPrivateKey(random(48)))
		keys.Public = append(keys.Public, keys.p384.PublicKey().Bytes()...)
	case MLKEM1024X448SNTRUP1277:
		keys.x448 = random(x448Bytes)
		keys.Public = append(keys.Public, X448(keys.x448, X448BasePoint)...)
		keys.sntrup = NewSntrupKey(random)
		keys.Public = append(keys.Public, keys.sntrup.Public...)
	}
	return keys
}

// agree returns the secret of the curve with the other side's keys, or nothing without one.
func (keys *Keys) agree(peer []byte) []byte {
	curve := peer[mlkemPublicBytes:]
	if keys.p384 != nil {
		return must(keys.p384.ECDH(must(ecdh.P384().NewPublicKey(curve))))
	}
	if keys.x448 == nil {
		return nil
	}
	secret := X448(keys.x448, curve[:x448Bytes])
	if bytes.Equal(secret, make([]byte, x448Bytes)) {
		panic("X448 key of low order")
	}
	return secret
}

// step is what one side's step gives to both.
type step struct {
	// The next step's root.
	root []byte
	// The root of the tree of a turn's requests or replies, or the setup's confirmation.
	secret []byte
	// The key of the headers that the step's receiver sends next.
	headers []byte
}

// mix orders its input by role: the secrets, the sender's and the receiver's public keys, then the
// ciphertexts.
func (e Exchange) mix(root, secrets, sender, receiver, ciphertexts []byte, label string) step {
	input := bytes.Join([][]byte{secrets, sender, receiver, ciphertexts}, nil)
	material := e.expand(root, input, label, 96)
	return step{material[:32], material[32:64], material[64:]}
}

// answer returns fresh keys, ciphertexts for the receiver's keys, and the secrets of both.
func (e Exchange) answer(receiver []byte, random Random) (keys *Keys, ciphertexts, secrets []byte) {
	keys = e.Keys(random)
	lattice := must(mlkem.NewEncapsulationKey1024(receiver[:mlkemPublicBytes]))
	secrets, ciphertexts, err := mlkemtest.Encapsulate1024(lattice, random(32))
	if err != nil {
		panic(err)
	}
	secrets = append(secrets, keys.agree(receiver)...)
	if e == MLKEM1024X448SNTRUP1277 {
		ciphertext, secret := SntrupEncapsulate(receiver[mlkemPublicBytes+x448Bytes:], random)
		ciphertexts = append(ciphertexts, ciphertext...)
		secrets = append(secrets, secret...)
	}
	return keys, ciphertexts, secrets
}

func (e Exchange) send(root, receiver []byte, label string, random Random) (*Keys, []byte, step) {
	keys, ciphertexts, secrets := e.answer(receiver, random)
	return keys, ciphertexts, e.mix(root, secrets, keys.Public, receiver, ciphertexts, label)
}

func (e Exchange) receive(root []byte, keys *Keys, sender, ciphertexts []byte, label string) step {
	secrets := must(keys.mlkem.Decapsulate(ciphertexts[:mlkemCiphertextBytes]))
	secrets = append(secrets, keys.agree(sender)...)
	if e == MLKEM1024X448SNTRUP1277 {
		secrets = append(secrets, keys.sntrup.Decapsulate(ciphertexts[mlkemCiphertextBytes:])...)
	}
	return e.mix(root, secrets, sender, keys.Public, ciphertexts, label)
}

// leaf returns the key at a place of a tree, which has 2^20 of them.
func (e Exchange) leaf(node []byte, place uint64) []byte {
	for bit := 19; bit >= 0; bit-- {
		children := e.expand(nil, node, ":Tree", 64)
		node = children[32*(place>>bit&1):][:32]
	}
	return node
}

// header is a step as its sender transmits it.
type header struct {
	public, ciphertexts []byte
	first               uint64
}

func (e Exchange) seal(key []byte, number uint64, h header) []byte {
	fields := bytes.Join([][]byte{h.public, h.ciphertexts, binary.BigEndian.AppendUint64(nil, h.first)}, nil)
	return gcm(key).Seal(nil, nonce(number), fields, []byte(e.protocol()))
}

func (e Exchange) open(key []byte, number uint64, sealed []byte) (header, error) {
	if len(sealed) != e.HeaderBytes() {
		return header{}, errors.New("header length")
	}
	fields, err := gcm(key).Open(nil, nonce(number), sealed, []byte(e.protocol()))
	if err != nil {
		return header{}, err
	}
	end := e.PublicBytes()
	return header{fields[:end], fields[end : end+e.CiphertextBytes()], binary.BigEndian.Uint64(fields[len(fields)-8:])}, nil
}

// Message is the header and the key of a request or a reply.
type Message struct {
	Number         uint64
	Header, Secret []byte
}

// Client sends requests in their order, and reads their replies in any.
type Client struct {
	Exchange Exchange
	random   Random
	number   uint64
	// For the next turn: the root, the key of the headers of its requests and the server's keys.
	root, headers, server []byte
	turns                 []*clientTurn
}

type clientTurn struct {
	header
	// The key of the headers of its requests.
	headers []byte
	keys    *Keys
	step    step
	// The root of the tree of its replies, once the first one arrived.
	replies []byte
}

// NewClient takes what the setup's step gives, and the server's public keys.
func NewClient(exchange Exchange, root, headers, server []byte, random Random) *Client {
	return &Client{Exchange: exchange, random: random, root: root, headers: headers, server: server}
}

// turn is the newest one that began at or before a number.
func (c *Client) turn(number uint64) *clientTurn {
	turn := len(c.turns) - 1
	for c.turns[turn].first > number {
		turn--
	}
	return c.turns[turn]
}

func (c *Client) Request() Message {
	if len(c.turns) == 0 || c.turns[len(c.turns)-1].replies != nil {
		keys, ciphertexts, step := c.Exchange.send(c.root, c.server, ":Requests", c.random)
		c.turns = append(c.turns, &clientTurn{header{keys.Public, ciphertexts, c.number}, c.headers, keys, step, nil})
	}
	turn, number := c.turns[len(c.turns)-1], c.number
	c.number++
	key := c.Exchange.leaf(turn.step.secret, number-turn.first)
	return Message{number, c.Exchange.seal(turn.headers, number, turn.header), key}
}

// Reply returns the key of a reply. The first one of a turn completes it.
func (c *Client) Reply(number uint64, sealed []byte) ([]byte, error) {
	turn := c.turn(number)
	if turn.replies == nil {
		header, err := c.Exchange.open(turn.step.headers, number, sealed)
		if err != nil {
			return nil, err
		}
		if header.first != turn.first {
			return nil, errors.New("another turn")
		}
		step := c.Exchange.receive(turn.step.root, turn.keys, header.public, header.ciphertexts, ":Replies")
		turn.replies = step.secret
		c.root, c.headers, c.server = step.root, step.headers, header.public
	}
	return c.Exchange.leaf(turn.replies, number-turn.first), nil
}

// Server accepts honest requests in any order. It keeps every key, and refuses no replay.
type Server struct {
	Exchange Exchange
	random   Random
	// For the next turn: the root, the key of the headers of its requests and this side's keys.
	root, headers []byte
	keys          *Keys
	turns         []*serverTurn
}

type serverTurn struct {
	header
	// The key of the headers and the root of the tree, of the requests and of the replies.
	requestHeaders, requests, replyHeaders, replies []byte
}

// NewServer takes what the setup's step gives, and the server's keys.
func NewServer(exchange Exchange, root, headers []byte, keys *Keys, random Random) *Server {
	return &Server{Exchange: exchange, random: random, root: root, headers: headers, keys: keys}
}

// Accept returns the key of a request, and the header and key of its reply.
func (s *Server) Accept(number uint64, sealed []byte) ([]byte, Message, error) {
	turn := len(s.turns) - 1
	if turn < 0 || number > s.turns[turn].first {
		opened := errors.New("no turn")
		if turn >= 0 {
			_, opened = s.Exchange.open(s.turns[turn].requestHeaders, number, sealed)
		}
		if opened != nil {
			request, err := s.Exchange.open(s.headers, number, sealed)
			if err != nil {
				return nil, Message{}, err
			}
			client := s.Exchange.receive(s.root, s.keys, request.public, request.ciphertexts, ":Requests")
			keys, ciphertexts, step := s.Exchange.send(client.root, request.public, ":Replies", s.random)
			s.turns = append(s.turns, &serverTurn{header{keys.Public, ciphertexts, request.first}, s.headers, client.secret, client.headers, step.secret})
			s.root, s.headers, s.keys = step.root, step.headers, keys
			turn++
		}
	}
	open := turn
	for s.turns[turn].first > number {
		turn--
	}
	from := s.turns[turn]
	key := s.Exchange.leaf(from.requests, number-from.first)
	reply := Message{Number: number, Secret: s.Exchange.leaf(from.replies, number-from.first)}
	if turn == open {
		reply.Header = s.Exchange.seal(from.replyHeaders, number, from.header)
	} else {
		// The client completed this turn, and reads no header.
		reply.Header = s.random(s.Exchange.HeaderBytes())
	}
	return key, reply, nil
}
