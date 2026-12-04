package reference

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"math/big"
)

// Independent verification of id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073) with an empty
// application context. The ECDSA part has one accepted encoding: canonical DER with the lower s.

const (
	mldsaPublicKeyBytes   = 2592
	mldsaSignatureBytes   = 4627
	pointBytes            = 97
	SigningPublicKeyBytes = mldsaPublicKeyBytes + pointBytes
	MaxSignatureBytes     = mldsaSignatureBytes + 104
	compositeLabel        = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
)

// PlaceholderSignature has the shape of a signature and verifies under no key, for fixtures
// that exercise framing only.
var PlaceholderSignature = append(make([]byte, mldsaSignatureBytes), 0x30, 6, 2, 1, 1, 2, 1, 1)

// SignatureLength reads the length of the signature that starts the bytes from its ECDSA part's
// DER header.
func SignatureLength(encoded []byte) (int, error) {
	if len(encoded) < mldsaSignatureBytes+2 || encoded[mldsaSignatureBytes] != 0x30 {
		return 0, errors.New("invalid composite signature")
	}
	length := mldsaSignatureBytes + 2 + int(encoded[mldsaSignatureBytes+1])
	if length > MaxSignatureBytes || length > len(encoded) {
		return 0, errors.New("invalid composite signature length")
	}
	return length, nil
}

// VerifySignature requires both component signatures over the composite message representative.
func VerifySignature(public, message, signature []byte) error {
	if len(public) != SigningPublicKeyBytes || len(signature) <= mldsaSignatureBytes || len(signature) > MaxSignatureBytes {
		return errors.New("invalid composite key or signature length")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), public[:mldsaPublicKeyBytes])
	if err != nil {
		return err
	}
	digest := sha512.Sum512(message)
	representative := append([]byte("CompositeAlgorithmSignatures2025"+compositeLabel+"\x00"), digest[:]...)
	if err := mldsa.Verify(key, representative, signature[:mldsaSignatureBytes], &mldsa.Options{Context: compositeLabel}); err != nil {
		return err
	}
	point, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), public[mldsaPublicKeyBytes:])
	if err != nil {
		return err
	}
	var parts struct{ R, S *big.Int }
	der := signature[mldsaSignatureBytes:]
	rest, err := asn1.Unmarshal(der, &parts)
	if err != nil || len(rest) != 0 {
		return errors.New("invalid ECDSA component encoding")
	}
	if canonical, err := asn1.Marshal(parts); err != nil || !bytes.Equal(canonical, der) {
		return errors.New("ECDSA component is not canonical DER")
	}
	half := new(big.Int).Rsh(elliptic.P384().Params().N, 1)
	hashed := sha512.Sum384(representative)
	if parts.S.Cmp(half) > 0 || !ecdsa.Verify(point, hashed[:], parts.R, parts.S) {
		return errors.New("invalid ECDSA component signature")
	}
	return nil
}
