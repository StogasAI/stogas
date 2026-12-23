package reference

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// The signatures of every key that Stogas controls: ML-DSA-87, ECDSA P-384 with SHA-384 and Ed448
// over the whole message, and SLH-DSA-SHA2-256s on records that have to stay valid for decades. The
// first two come from Go's standard library, and the others from CIRCL.

const (
	mldsaSignatureBytes = 4627
	ecdsaSignatureBytes = 96
	// SecretBytes holds the ML-DSA-87 seed, the P-384 scalar, the Ed448 private key and the three
	// seeds of SLH-DSA.
	SecretBytes = 32 + 48 + ed448.SeedSize + 96
	// SignatureBytes is the length of the three parts that every signature holds, as session
	// evidence frames them.
	SignatureBytes = mldsaSignatureBytes + ecdsaSignatureBytes + ed448.SignatureSize
)

var (
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidEd448   = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidSLHDSA  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}
	oidECKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidP384    = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
)

// PublicKey holds a signer's keys, each as DER SubjectPublicKeyInfo.
type PublicKey struct {
	ECDSAP384 []byte `json:"ecdsa_p384"`
	Ed448     []byte `json:"ed448"`
	MLDSA87   []byte `json:"mldsa87"`
	SLHDSA    []byte `json:"slhdsa_sha2_256s"`
}

// Signature holds the parts of one signature. ECDSA is DER.
type Signature struct {
	ECDSAP384 []byte `json:"ecdsa_p384"`
	Ed448     []byte `json:"ed448"`
	MLDSA87   []byte `json:"mldsa87"`
	SLHDSA    []byte `json:"slhdsa_sha2_256s,omitempty"`
}

// Signer holds the private keys of one signer.
type Signer struct {
	Public PublicKey
	mldsa  *mldsa.PrivateKey
	ecdsa  *ecdsa.PrivateKey
	ed448  ed448.PrivateKey
	slhdsa slhdsa.PrivateKey
}

// NewSigner derives the four keys from their secrets.
func NewSigner(secrets []byte) *Signer {
	if len(secrets) != SecretBytes {
		panic("invalid signing secrets")
	}
	lattice, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), secrets[:32])
	if err != nil {
		panic(err)
	}
	curve, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), secrets[32:80])
	if err != nil {
		panic(err)
	}
	point, err := curve.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	edwards := ed448.NewKeyFromSeed(secrets[80:137])
	public, hashes, err := slhdsa.GenerateKey(bytes.NewReader(secrets[137:]), slhdsa.SHA2_256s)
	if err != nil {
		panic(err)
	}
	raw, err := public.MarshalBinary()
	if err != nil {
		panic(err)
	}
	parameters, err := asn1.Marshal(oidP384)
	if err != nil {
		panic(err)
	}
	return &Signer{
		Public: PublicKey{
			MLDSA87:   spki(oidMLDSA87, nil, lattice.PublicKey().Bytes()),
			ECDSAP384: spki(oidECKey, parameters, point),
			Ed448:     spki(oidEd448, nil, edwards.Public().(ed448.PublicKey)),
			SLHDSA:    spki(oidSLHDSA, nil, raw),
		},
		mldsa: lattice, ecdsa: curve, ed448: edwards, slhdsa: hashes,
	}
}

// Sign makes the three parts that every signature holds, and SLH-DSA for a lasting record. Every
// part is deterministic, so the same message gives the same signature.
func (s *Signer) Sign(message []byte, lasting bool) Signature {
	lattice, err := s.mldsa.SignDeterministic(message, nil)
	if err != nil {
		panic(err)
	}
	digest := sha512.Sum384(message)
	curve, err := s.ecdsa.Sign(nil, digest[:], crypto.SHA384)
	if err != nil {
		panic(err)
	}
	r, value := points(curve)
	if order := elliptic.P384().Params().N; value.Cmp(new(big.Int).Rsh(order, 1)) > 0 {
		value.Sub(order, value)
	}
	if curve, err = asn1.Marshal(struct{ R, S *big.Int }{r, value}); err != nil {
		panic(err)
	}
	signature := Signature{MLDSA87: lattice, ECDSAP384: curve, Ed448: ed448.Sign(s.ed448, message, "")}
	if lasting {
		if signature.SLHDSA, err = slhdsa.SignDeterministic(&s.slhdsa, slhdsa.NewMessage(message), nil); err != nil {
			panic(err)
		}
	}
	return signature
}

// Bytes frames the three parts that every signature holds: ML-DSA-87, r and s of ECDSA, and Ed448.
func (s Signature) Bytes() []byte {
	r, value := points(s.ECDSAP384)
	framed := append(append([]byte{}, s.MLDSA87...), make([]byte, ecdsaSignatureBytes)...)
	r.FillBytes(framed[mldsaSignatureBytes:][:48])
	value.FillBytes(framed[mldsaSignatureBytes+48:])
	return append(framed, s.Ed448...)
}

// ParseSignature reads what Bytes writes.
func ParseSignature(framed []byte) (Signature, error) {
	if len(framed) != SignatureBytes {
		return Signature{}, errors.New("invalid signature length")
	}
	parts := framed[mldsaSignatureBytes:]
	curve, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(parts[:48]), new(big.Int).SetBytes(parts[48:ecdsaSignatureBytes]),
	})
	return Signature{MLDSA87: framed[:mldsaSignatureBytes], ECDSAP384: curve, Ed448: parts[ecdsaSignatureBytes:]}, err
}

// Verify requires every part that the signature holds. ECDSA has one accepted encoding: canonical
// DER with the lower s.
func (k PublicKey) Verify(message []byte, signature Signature) error {
	raw, err := publicKey(k.MLDSA87, oidMLDSA87)
	if err != nil {
		return err
	}
	lattice, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(lattice, message, signature.MLDSA87, nil); err != nil {
		return err
	}
	if raw, err = publicKey(k.ECDSAP384, oidECKey); err != nil {
		return err
	}
	curve, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), raw)
	if err != nil {
		return err
	}
	var parts struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(signature.ECDSAP384, &parts); err != nil || len(rest) != 0 {
		return errors.New("invalid ECDSA encoding")
	}
	if canonical, err := asn1.Marshal(parts); err != nil || !bytes.Equal(canonical, signature.ECDSAP384) {
		return errors.New("ECDSA is not canonical DER")
	}
	digest := sha512.Sum384(message)
	half := new(big.Int).Rsh(elliptic.P384().Params().N, 1)
	if parts.S.Cmp(half) > 0 || !ecdsa.Verify(curve, digest[:], parts.R, parts.S) {
		return errors.New("invalid ECDSA signature")
	}
	if raw, err = publicKey(k.Ed448, oidEd448); err != nil {
		return err
	}
	if len(raw) != ed448.PublicKeySize || !ed448.Verify(raw, message, signature.Ed448, "") {
		return errors.New("invalid Ed448 signature")
	}
	if signature.SLHDSA == nil {
		return nil
	}
	if raw, err = publicKey(k.SLHDSA, oidSLHDSA); err != nil {
		return err
	}
	hashes := slhdsa.PublicKey{ID: slhdsa.SHA2_256s}
	if err := hashes.UnmarshalBinary(raw); err != nil {
		return err
	}
	if !slhdsa.Verify(&hashes, slhdsa.NewMessage(message), signature.SLHDSA, nil) {
		return errors.New("invalid SLH-DSA signature")
	}
	return nil
}

type publicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Key       asn1.BitString
}

func spki(algorithm asn1.ObjectIdentifier, parameters, key []byte) []byte {
	der, err := asn1.Marshal(publicKeyInfo{
		pkix.AlgorithmIdentifier{Algorithm: algorithm, Parameters: asn1.RawValue{FullBytes: parameters}},
		asn1.BitString{Bytes: key, BitLength: 8 * len(key)},
	})
	if err != nil {
		panic(err)
	}
	return der
}

func publicKey(der []byte, algorithm asn1.ObjectIdentifier) ([]byte, error) {
	var info publicKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 || !info.Algorithm.Algorithm.Equal(algorithm) {
		return nil, errors.New("invalid public key")
	}
	return info.Key.RightAlign(), nil
}

func points(der []byte) (r, s *big.Int) {
	var parts struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &parts); err != nil {
		panic(err)
	}
	return parts.R, parts.S
}
