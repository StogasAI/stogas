package reference

import (
	"bytes"
	"testing"
)

// Both roles agree on every key while requests and replies overtake each other and get lost.
func TestTheRatchetsRolesAgree(t *testing.T) {
	for _, exchange := range []Exchange{MLKEM1024, MLKEM1024P384, Full} {
		root := bytes.Repeat([]byte{5}, 32)
		keys := exchange.Keys(SystemRandom)
		client := NewClient(exchange, root, keys.Public, SystemRandom)
		server := NewServer(exchange, root, keys, SystemRandom)
		requests, replies := map[uint64]Message{}, map[uint64]Message{}
		accept := func(number uint64) {
			key, reply, err := server.Accept(number, requests[number].Header)
			if err != nil || !bytes.Equal(key, requests[number].Secret) || len(reply.Header) != exchange.HeaderBytes() {
				t.Fatalf("%s: request %d: %v", exchange.Name(), number, err)
			}
			replies[number] = reply
		}
		read := func(number uint64) {
			key, err := client.Reply(number, replies[number].Header)
			if err != nil || !bytes.Equal(key, replies[number].Secret) {
				t.Fatalf("%s: reply %d: %v", exchange.Name(), number, err)
			}
		}
		for range 5 {
			message := client.Request()
			requests[message.Number] = message
		}
		accept(3)
		accept(0)
		read(0)
		// Request 5 opens a turn, and arrives before the last ones of the first.
		for range 2 {
			message := client.Request()
			requests[message.Number] = message
		}
		accept(6)
		accept(4)
		read(6)
		accept(1)
		accept(5)
		for _, number := range []uint64{1, 3, 4, 5} {
			read(number)
		}
		if len(server.turns) != 2 || len(client.turns) != 2 {
			t.Fatalf("%s: %d and %d turns", exchange.Name(), len(client.turns), len(server.turns))
		}
	}
}
