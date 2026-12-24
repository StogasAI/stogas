package reference

import (
	"bytes"
	"testing"
)

// Both roles agree on every key, from the setup on, while requests and replies overtake each other
// and get lost.
func TestTheRolesAgree(t *testing.T) {
	for _, exchange := range []Exchange{MLKEM1024, MLKEM1024P384, MLKEM1024X448SNTRUP1277} {
		bootHash := [64]byte{7}
		setup := NewSetup(exchange, 1, SystemRandom)
		prefix, answered := Answer(setup.Hello, 600, bootHash, SystemRandom)
		completed, err := setup.Complete(prefix, bootHash)
		if err != nil || completed.ID != answered.ID || completed.IdleSeconds != 600 || completed.Transcript != answered.Transcript {
			t.Fatalf("%s: setup: %v", exchange.Name(), err)
		}
		for _, changed := range []int{6, 41, 42, len(prefix) - 1} {
			other := bytes.Clone(prefix)
			other[changed] ^= 1
			if _, err := setup.Complete(other, bootHash); err == nil {
				t.Fatalf("%s: accepted a change to byte %d", exchange.Name(), changed)
			}
		}
		client, server := completed.Client(SystemRandom), answered.Server(SystemRandom)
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
