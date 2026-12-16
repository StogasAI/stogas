package reference

import "math/big"

// X448BasePoint is the u-coordinate 5 of RFC 7748, section 4.2, little-endian.
var X448BasePoint = append([]byte{5}, make([]byte, 55)...)

var (
	x448Prime = new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 448), new(big.Int).Lsh(big.NewInt(1), 224)), big.NewInt(1))
	x448A24   = big.NewInt(39081)
)

func littleEndian(b []byte) *big.Int {
	reversed := make([]byte, len(b))
	for i, v := range b {
		reversed[len(b)-1-i] = v
	}
	return new(big.Int).SetBytes(reversed)
}

// X448 is RFC 7748's function, written from section 5's pseudocode with math/big so that the
// vectors have a curve implementation independent of the Rust crates. It is not constant time
// and serves tests only.
func X448(scalar, point []byte) []byte {
	if len(scalar) != 56 || len(point) != 56 {
		panic("X448 inputs have 56 bytes")
	}
	clamped := append([]byte(nil), scalar...)
	clamped[0] &= 252
	clamped[55] |= 128
	k := littleEndian(clamped)
	p := x448Prime
	x1 := new(big.Int).Mod(littleEndian(point), p)
	x2, z2, x3, z3 := big.NewInt(1), big.NewInt(0), new(big.Int).Set(x1), big.NewInt(1)
	mod := func(v *big.Int) *big.Int { return v.Mod(v, p) }
	swap := uint(0)
	for t := 447; t >= 0; t-- {
		bit := k.Bit(t)
		if swap^bit == 1 {
			x2, x3 = x3, x2
			z2, z3 = z3, z2
		}
		swap = bit
		a := mod(new(big.Int).Add(x2, z2))
		aa := mod(new(big.Int).Mul(a, a))
		b := mod(new(big.Int).Sub(x2, z2))
		bb := mod(new(big.Int).Mul(b, b))
		e := mod(new(big.Int).Sub(aa, bb))
		c := mod(new(big.Int).Add(x3, z3))
		d := mod(new(big.Int).Sub(x3, z3))
		da := mod(new(big.Int).Mul(d, a))
		cb := mod(new(big.Int).Mul(c, b))
		sum := mod(new(big.Int).Add(da, cb))
		x3 = mod(new(big.Int).Mul(sum, sum))
		difference := mod(new(big.Int).Sub(da, cb))
		z3 = mod(new(big.Int).Mul(x1, mod(new(big.Int).Mul(difference, difference))))
		x2 = mod(new(big.Int).Mul(aa, bb))
		z2 = mod(new(big.Int).Mul(e, mod(new(big.Int).Add(aa, mod(new(big.Int).Mul(x448A24, e))))))
	}
	if swap == 1 {
		x2, z2 = x3, z3
	}
	inverse := new(big.Int).Exp(z2, new(big.Int).Sub(p, big.NewInt(2)), p)
	u := mod(new(big.Int).Mul(x2, inverse)).FillBytes(make([]byte, 56))
	for i, j := 0, len(u)-1; i < j; i, j = i+1, j-1 {
		u[i], u[j] = u[j], u[i]
	}
	return u
}
