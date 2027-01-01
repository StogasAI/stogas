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

// lmsPrivateTree is one tree with its secrets, which signs a message with each leaf.
type lmsPrivateTree struct {
	lmsTree
	seed, id []byte
	// The root is at 1, the children of n at 2n and 2n+1, and the leaves last.
	nodes [][]byte
	used  uint32
}

// newLMSTree makes the first tree of a level. Its seed and identifier come from the gateway's
// secret, the tree's parameters and its place, which is the level and a number of four bytes.
func newLMSTree(secret []byte, level int) *lmsPrivateTree {
	tree := &lmsPrivateTree{lmsTree: bootTrees[level]}
	place := []byte{byte(level), 0, 0, 0, 0}
	secrets := sha512.Sum512(slices.Concat([]byte("stogas.lms-tree.v1\x00"), secret, tree.types(), place))
	tree.seed, tree.id = secrets[:32], secrets[32:48]
	leaves := uint32(1) << tree.height
	tree.nodes = make([][]byte, 2*leaves)
	var working sync.WaitGroup
	for leaf := range leaves {
		working.Go(func() {
			var ends []byte
			for chain := range tree.chains {
				ends = append(ends, lmsChain(tree.id, leaf, chain, 0, 1<<tree.width-1, tree.start(leaf, chain))...)
			}
			tree.nodes[leaves+leaf] = lmsHash(tree.id, leaves+leaf, []byte{0x82, 0x82}, lmsHash(tree.id, leaf, []byte{0x80, 0x80}, ends))
		})
	}
	working.Wait()
	for node := leaves - 1; node > 0; node-- {
		tree.nodes[node] = lmsParent(tree.id, node, tree.nodes[2*node], tree.nodes[2*node+1])
	}
	return tree
}

// start makes a secret value from the seed, with 0xff as its step: the start of a chain as in
// appendix A of the RFC, or with the number 0xfffd the randomizer of NIST SP 800-208.
func (tree *lmsPrivateTree) start(leaf uint32, chain int) []byte {
	return lmsChain(tree.id, leaf, chain, 0xff, 0x100, tree.seed)
}

func (tree *lmsPrivateTree) publicKey() []byte {
	return slices.Concat(tree.types(), tree.id, tree.nodes[1])
}

// sign follows algorithms 3 and 5 of RFC 8554 with the next leaf.
func (tree *lmsPrivateTree) sign(message []byte) []byte {
	leaf := tree.used
	tree.used++
	if leaf >= 1<<tree.height {
		panic("the tree is used up")
	}
	randomizer := tree.start(leaf, 0xfffd)
	signature := binary.BigEndian.AppendUint32(nil, leaf)
	signature = binary.BigEndian.AppendUint32(signature, tree.otsType)
	signature = append(signature, randomizer...)
	for chain, digit := range tree.digits(lmsHash(tree.id, leaf, []byte{0x81, 0x81}, randomizer, message)) {
		signature = append(signature, lmsChain(tree.id, leaf, chain, 0, digit, tree.start(leaf, chain))...)
	}
	signature = binary.BigEndian.AppendUint32(signature, tree.lmsType)
	for node := uint32(1)<<tree.height + leaf; node > 1; node /= 2 {
		signature = append(signature, tree.nodes[node^1]...)
	}
	return signature
}

// hssSigner signs with the first tree of each level, which lasts for 32,768 messages. The trees
// below the top one take most of the time to make, and the first signature makes them.
type hssSigner struct {
	secret []byte
	lowest *lmsPrivateTree
	// The key of each tree below the top one, after the signature of the tree above it.
	certificates []byte
}

func newHSSSigner(secret []byte) *hssSigner {
	return &hssSigner{secret: secret, lowest: newLMSTree(secret, 0)}
}

// publicKey is that of the top tree, before the first signature.
func (s *hssSigner) publicKey() []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(bootTrees))), s.lowest.publicKey()...)
}

// sign follows algorithm 8 of RFC 8554.
func (s *hssSigner) sign(message []byte) []byte {
	for level := 1; level < len(bootTrees) && s.secret != nil; level++ {
		below := newLMSTree(s.secret, level)
		s.certificates = slices.Concat(s.certificates, s.lowest.sign(below.publicKey()), below.publicKey())
		s.lowest = below
	}
	s.secret = nil
	return slices.Concat(binary.BigEndian.AppendUint32(nil, uint32(len(bootTrees)-1)), s.certificates, s.lowest.sign(message))
}
