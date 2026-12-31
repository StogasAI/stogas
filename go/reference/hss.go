package reference

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
)

// HSS/LMS with SHA-256 (RFC 8554) as a gateway's boot key uses it: three trees above each other, of
// which each signs the key of the one below it, and the lowest the message.

const (
	hssSecretBytes = 32
	// lmsKeyBytes holds both types, the tree's identifier and its root.
	lmsKeyBytes = 4 + 4 + 16 + sha256.Size
)

// lmsTree is one registered pair of parameters. A chain has 2^width - 1 steps, and shift aligns
// the checksum to whole digits.
type lmsTree struct {
	lmsType, otsType             uint32
	height, width, chains, shift int
}

var bootTrees = [...]lmsTree{
	{lmsType: 6, otsType: 4, height: 10, width: 8, chains: 34},
	{lmsType: 6, otsType: 4, height: 10, width: 8, chains: 34},
	{lmsType: 7, otsType: 3, height: 15, width: 4, chains: 67, shift: 4},
}

var errHSS = errors.New("invalid HSS signature")

// lmsHash is SHA-256 over the tree's identifier, the number of a leaf or node, and what follows.
func lmsHash(id []byte, number uint32, parts ...[]byte) []byte {
	hash := sha256.New()
	hash.Write(id)
	hash.Write(binary.BigEndian.AppendUint32(nil, number))
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

// chain takes the steps from one value of a chain to another.
func lmsChain(id []byte, leaf uint32, chain, from, to int, value []byte) []byte {
	for step := from; step < to; step++ {
		value = lmsHash(id, leaf, binary.BigEndian.AppendUint16(nil, uint16(chain)), []byte{byte(step)}, value)
	}
	return value
}

func lmsParent(id []byte, node uint32, left, right []byte) []byte {
	return lmsHash(id, node, []byte{0x83, 0x83}, left, right)
}

// digits splits a hash and its checksum into the steps that a signature takes in each chain.
func (tree lmsTree) digits(hash []byte) []int {
	highest := 1<<tree.width - 1
	var digits []int
	split := func(data []byte) {
		for _, value := range data {
			for shift := 8 - tree.width; shift >= 0; shift -= tree.width {
				digits = append(digits, int(value)>>shift&highest)
			}
		}
	}
	split(hash)
	checksum := 0
	for _, digit := range digits {
		checksum += highest - digit
	}
	split(binary.BigEndian.AppendUint16(nil, uint16(checksum<<tree.shift)))
	return digits[:tree.chains]
}

// verifyHSS follows algorithms 4b, 6a and 6.3 of RFC 8554.
func verifyHSS(public, message, signature []byte) error {
	short := false
	take := func(size int) []byte {
		if short = short || len(signature) < size; short {
			return make([]byte, size)
		}
		part := signature[:size]
		signature = signature[size:]
		return part
	}
	number := func() uint32 { return binary.BigEndian.Uint32(take(4)) }
	if len(public) != 4+lmsKeyBytes || binary.BigEndian.Uint32(public) != uint32(len(bootTrees)) || number() != uint32(len(bootTrees)-1) {
		return errHSS
	}
	key := public[4:]
	for level, tree := range bootTrees {
		leaf, otsType, randomizer := number(), number(), take(sha256.Size)
		values := take(tree.chains * sha256.Size)
		lmsType, path := number(), take(tree.height*sha256.Size)
		signed := message
		if level < len(bootTrees)-1 {
			signed = take(lmsKeyBytes)
		}
		if short || !bytes.Equal(key[:8], tree.types()) || lmsType != tree.lmsType || otsType != tree.otsType || leaf >= 1<<tree.height {
			return errHSS
		}
		id := key[8:24]
		var ends []byte
		for chain, digit := range tree.digits(lmsHash(id, leaf, []byte{0x81, 0x81}, randomizer, signed)) {
			ends = append(ends, lmsChain(id, leaf, chain, digit, 1<<tree.width-1, values[chain*sha256.Size:][:sha256.Size])...)
		}
		node := uint32(1)<<tree.height + leaf
		hash := lmsHash(id, node, []byte{0x82, 0x82}, lmsHash(id, leaf, []byte{0x80, 0x80}, ends))
		for ; node > 1; node /= 2 {
			sibling := path[:sha256.Size]
			path = path[sha256.Size:]
			if node%2 == 1 {
				hash = lmsParent(id, node/2, sibling, hash)
			} else {
				hash = lmsParent(id, node/2, hash, sibling)
			}
		}
		if !bytes.Equal(hash, key[24:]) {
			return errHSS
		}
		key = signed
	}
	if len(signature) != 0 {
		return errHSS
	}
	return nil
}

// types are the registered numbers of the tree's parameters and of its one-time keys'.
func (tree lmsTree) types() []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, tree.lmsType), tree.otsType)
}

// hssPublicKey is the key that a gateway derives from its secret: the root of its first tree, whose
// seed and identifier come from the secret, the tree's parameters and its place, which is level 0 and
// number 0.
func hssPublicKey(secret []byte) []byte {
	tree := bootTrees[0]
	secrets := sha512.Sum512(slices.Concat([]byte("stogas.lms-tree.v1\x00"), secret, tree.types(), make([]byte, 5)))
	seed, id := secrets[:32], secrets[32:48]
	leaves := uint32(1) << tree.height
	nodes := make([][]byte, 2*leaves)
	var working sync.WaitGroup
	for leaf := range leaves {
		working.Go(func() {
			var ends []byte
			for chain := range tree.chains {
				// Appendix A of the RFC makes each chain's start from the seed, with 0xff as its step.
				start := lmsChain(id, leaf, chain, 0xff, 0x100, seed)
				ends = append(ends, lmsChain(id, leaf, chain, 0, 1<<tree.width-1, start)...)
			}
			nodes[leaves+leaf] = lmsHash(id, leaves+leaf, []byte{0x82, 0x82}, lmsHash(id, leaf, []byte{0x80, 0x80}, ends))
		})
	}
	working.Wait()
	for node := leaves - 1; node > 0; node-- {
		nodes[node] = lmsParent(id, node, nodes[2*node], nodes[2*node+1])
	}
	key := binary.BigEndian.AppendUint32(nil, uint32(len(bootTrees)))
	key = binary.BigEndian.AppendUint32(key, tree.lmsType)
	key = binary.BigEndian.AppendUint32(key, tree.otsType)
	return append(append(key, id...), nodes[1]...)
}
