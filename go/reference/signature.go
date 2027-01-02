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
	"slices"
)

// The signatures of a gateway's boot key: ML-DSA-87 and ECDSA P-384 with SHA-384 over the whole
// message, both from Go's standard library, and HSS/LMS from hss.go.

const (
	mldsaSignatureBytes = 4627
	ecdsaSignatureBytes = 96
	hssSignatureBytes   = 5848
	// SecretBytes holds the ML-DSA-87 seed, the P-384 scalar and the secret that HSS/LMS starts from.
	SecretBytes = 32 + 48 + hssSecretBytes
	// SignatureBytes is the length of the three parts as session evidence frames them.
	SignatureBytes = mldsaSignatureBytes + ecdsaSignatureBytes + hssSignatureBytes
)

var (
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidHSS     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}
	oidECKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidP384    = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
)

// PublicKey holds a signer's keys, each as DER SubjectPublicKeyInfo. The fields of both types are in
// the order that RFC 8785 gives their names, as every document's bytes need them.
type PublicKey struct {
	ECDSAP384 []byte `json:"ecdsa_p384"`
	HSS       []byte `json:"hss_lms"`
	MLDSA87   []byte `json:"mldsa87"`
}

// Signature holds the parts of one signature. ECDSA is DER.
type Signature struct {
	ECDSAP384 []byte `json:"ecdsa_p384"`
	HSS       []byte `json:"hss_lms"`
	MLDSA87   []byte `json:"mldsa87"`
}

// Signer holds the private keys of one boot, and makes one signature at a time.
type Signer struct {
	Public PublicKey
	mldsa  *mldsa.PrivateKey
	ecdsa  *ecdsa.PrivateKey
	hss    *hssSigner
}

// NewSigner derives the three keys from their secrets.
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
	parameters, err := asn1.Marshal(oidP384)
	if err != nil {
		panic(err)
	}
	hashes := newHSSSigner(secrets[80:])
	return &Signer{
		Public: PublicKey{
			MLDSA87:   spki(oidMLDSA87, nil, lattice.PublicKey().Bytes()),
			ECDSAP384: spki(oidECKey, parameters, point),
			HSS:       spki(oidHSS, nil, hashes.publicKey()),
		},
		mldsa: lattice, ecdsa: curve, hss: hashes,
	}
}

// Sign makes all three parts. The first two are deterministic, and the third depends on how many
// messages the signer signed before, so the same run gives the same signatures.
func (s *Signer) Sign(message []byte) Signature {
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
	return Signature{MLDSA87: lattice, ECDSAP384: curve, HSS: s.hss.sign(message)}
}

// Bytes frames the three parts: ML-DSA-87, then r and s of ECDSA, then HSS/LMS.
func (s Signature) Bytes() []byte {
	r, value := points(s.ECDSAP384)
	curve := make([]byte, ecdsaSignatureBytes)
	r.FillBytes(curve[:48])
	value.FillBytes(curve[48:])
	return slices.Concat(s.MLDSA87, curve, s.HSS)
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
	return Signature{MLDSA87: framed[:mldsaSignatureBytes], ECDSAP384: curve, HSS: parts[ecdsaSignatureBytes:]}, err
}

// Verify requires all three parts. ECDSA has one accepted encoding: canonical DER with the lower s.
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
	if raw, err = publicKey(k.HSS, oidHSS); err != nil {
		return err
	}
	return verifyHSS(raw, message, signature.HSS)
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
