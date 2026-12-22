package reference

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"slices"
)

// sntrup1277 of Streamlined NTRU Prime, written from the submission of October 2020
// (https://ntruprime.cr.yp.to/nist/ntruprime-20201007.pdf) with plain polynomial arithmetic, so
// that the vectors have an implementation independent of the Rust crate.

const (
	ntruP                 = 1277
	ntruQ                 = 7879
	ntruW                 = 492
	sntrupPublicBytes     = 2067
	sntrupCiphertextBytes = 1815 + 32
)

type SntrupKey struct {
	Public                []byte
	f, gInverse           []int
	rejection, publicHash []byte
}

// centered is the remainder nearest to zero.
func centered(x, modulus int) int {
	x %= modulus
	if x > modulus/2 {
		return x - modulus
	}
	if x < -(modulus / 2) {
		return x + modulus
	}
	return x
}

// ringMultiply multiplies modulo x^p - x - 1 and modulo a number.
func ringMultiply(a, b []int, modulus int) []int {
	product := make([]int, 2*ntruP-1)
	for i, x := range a {
		for j, y := range b {
			product[i+j] += x * y
		}
	}
	for i := len(product) - 1; i >= ntruP; i-- {
		product[i-ntruP] += product[i]
		product[i-ntruP+1] += product[i]
	}
	for i := range product {
		product[i] = centered(product[i], modulus)
	}
	return product[:ntruP]
}

func inverseNumber(x, modulus int) int {
	inverse := 1
	for exponent := modulus - 2; exponent > 0; exponent >>= 1 {
		if exponent&1 == 1 {
			inverse = inverse * x % modulus
		}
		x = x * x % modulus
	}
	return inverse
}

func degree(a []int) int {
	i := len(a) - 1
	for i >= 0 && a[i] == 0 {
		i--
	}
	return i
}

// ringInverse is Euclid's extended algorithm with x^p - x - 1, over the field of a prime. It
// returns nil when there is no inverse.
func ringInverse(a []int, modulus int) []int {
	r0, r1 := make([]int, ntruP+1), make([]int, ntruP+1)
	r0[0], r0[1], r0[ntruP] = -1, -1, 1
	copy(r1, a)
	s0, s1 := make([]int, ntruP+1), make([]int, ntruP+1)
	s1[0] = 1
	for degree(r1) > 0 {
		for top := degree(r1); degree(r0) >= top; {
			shift := degree(r0) - top
			factor := r0[degree(r0)] * inverseNumber((r1[top]+modulus)%modulus, modulus) % modulus
			for i := 0; i+shift <= ntruP; i++ {
				r0[i+shift] = centered(r0[i+shift]-factor*r1[i], modulus)
				s0[i+shift] = centered(s0[i+shift]-factor*s1[i], modulus)
			}
		}
		r0, r1, s0, s1 = r1, r0, s1, s0
	}
	if degree(r1) < 0 {
		return nil
	}
	scale := inverseNumber((r1[0]+modulus)%modulus, modulus)
	for i := range s1 {
		s1[i] = centered(s1[i]*scale, modulus)
	}
	return s1[:ntruP]
}

func words(random Random) []uint32 {
	drawn := random(4 * ntruP)
	out := make([]uint32, ntruP)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(drawn[4*i:])
	}
	return out
}

func smallPolynomial(random Random) []int {
	small := make([]int, ntruP)
	for i, word := range words(random) {
		small[i] = int((word&0x3fffffff)*3>>30) - 1
	}
	return small
}

func shortPolynomial(random Random) []int {
	drawn := words(random)
	for i := range drawn {
		if i < ntruW {
			drawn[i] &^= 1
		} else {
			drawn[i] = drawn[i]&^3 | 1
		}
	}
	slices.Sort(drawn)
	short := make([]int, ntruP)
	for i, word := range drawn {
		short[i] = int(word&3) - 1
	}
	return short
}

// encodeNumbers and decodeNumbers are Encode and Decode of the submission.
func encodeNumbers(values, limits []int) []byte {
	if len(values) == 1 {
		var out []byte
		for limit, value := limits[0], values[0]; limit > 1; limit, value = (limit+255)/256, value/256 {
			out = append(out, byte(value))
		}
		return out
	}
	var out []byte
	var nextValues, nextLimits []int
	for i := 0; i+1 < len(values); i += 2 {
		value, limit := values[i]+limits[i]*values[i+1], limits[i]*limits[i+1]
		for limit >= 16384 {
			out = append(out, byte(value))
			value, limit = value/256, (limit+255)/256
		}
		nextValues, nextLimits = append(nextValues, value), append(nextLimits, limit)
	}
	if len(values)%2 == 1 {
		nextValues, nextLimits = append(nextValues, values[len(values)-1]), append(nextLimits, limits[len(limits)-1])
	}
	return append(out, encodeNumbers(nextValues, nextLimits)...)
}

func decodeNumbers(encoded []byte, limits []int) []int {
	if len(limits) == 1 {
		value := 0
		for _, b := range slices.Backward(encoded) {
			value = value*256 + int(b)
		}
		return []int{value % limits[0]}
	}
	var low, factors, nextLimits []int
	for i := 0; i+1 < len(limits); i += 2 {
		value, factor, limit := 0, 1, limits[i]*limits[i+1]
		for limit >= 16384 {
			value += int(encoded[0]) * factor
			encoded, factor, limit = encoded[1:], factor*256, (limit+255)/256
		}
		low, factors, nextLimits = append(low, value), append(factors, factor), append(nextLimits, limit)
	}
	if len(limits)%2 == 1 {
		nextLimits = append(nextLimits, limits[len(limits)-1])
	}
	high := decodeNumbers(encoded, nextLimits)
	var out []int
	for i := range low {
		value := low[i] + factors[i]*high[i]
		out = append(out, value%limits[2*i], value/limits[2*i]%limits[2*i+1])
	}
	if len(limits)%2 == 1 {
		out = append(out, high[len(high)-1])
	}
	return out
}

func equalLimits(limit int) []int { return slices.Repeat([]int{limit}, ntruP) }

func ntruHash(prefix byte, parts ...[]byte) []byte {
	sum := sha512.Sum512(append([]byte{prefix}, bytes.Join(parts, nil)...))
	return sum[:32]
}

func encodeSmall(small []int) []byte {
	out := make([]byte, (ntruP+3)/4)
	for i, x := range small {
		out[i/4] |= byte(x+1) << (2 * (i % 4))
	}
	return out
}

// encrypt returns the ciphertext of a short message with its confirmation, and the message's bytes.
func ntruEncrypt(message []int, public, publicHash []byte) (ciphertext, encoded []byte) {
	h := decodeNumbers(public, equalLimits(ntruQ))
	for i := range h {
		h[i] -= ntruQ / 2
	}
	rounded := ringMultiply(h, message, ntruQ)
	for i, x := range rounded {
		// The nearest multiple of 3, counted from the lowest one.
		rounded[i] = (x - centered(x, 3) + ntruQ/2) / 3
	}
	encoded = encodeSmall(message)
	ciphertext = encodeNumbers(rounded, equalLimits((ntruQ+2)/3))
	return append(ciphertext, ntruHash(2, ntruHash(3, encoded), publicHash)...), encoded
}

func NewSntrupKey(random Random) *SntrupKey {
	var g, gInverse []int
	for gInverse == nil {
		g = smallPolynomial(random)
		gInverse = ringInverse(g, 3)
	}
	f := shortPolynomial(random)
	triple := make([]int, ntruP)
	for i := range f {
		triple[i] = 3 * f[i]
	}
	h := ringMultiply(g, ringInverse(triple, ntruQ), ntruQ)
	for i := range h {
		h[i] += ntruQ / 2
	}
	public := encodeNumbers(h, equalLimits(ntruQ))
	return &SntrupKey{public, f, gInverse, random((ntruP + 3) / 4), ntruHash(4, public)}
}

func SntrupEncapsulate(public []byte, random Random) (ciphertext, secret []byte) {
	ciphertext, message := ntruEncrypt(shortPolynomial(random), public, ntruHash(4, public))
	return ciphertext, ntruHash(1, ntruHash(3, message), ciphertext)
}

func (key *SntrupKey) Decapsulate(ciphertext []byte) []byte {
	c := decodeNumbers(ciphertext[:sntrupCiphertextBytes-32], equalLimits((ntruQ+2)/3))
	for i := range c {
		c[i] = 3 * (3*c[i] - ntruQ/2)
	}
	e := ringMultiply(c, key.f, ntruQ)
	message := ringMultiply(e, key.gInverse, 3)
	weight := 0
	for _, x := range message {
		weight += x * x
	}
	if weight != ntruW {
		for i := range message {
			message[i] = 0
			if i < ntruW {
				message[i] = 1
			}
		}
	}
	expected, encoded := ntruEncrypt(message, key.Public, key.publicHash)
	if !bytes.Equal(expected, ciphertext) {
		return ntruHash(0, ntruHash(3, key.rejection), ciphertext)
	}
	return ntruHash(1, ntruHash(3, encoded), ciphertext)
}
