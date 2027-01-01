package stogas

import (
	"encoding/json"
	"errors"
)

// VerificationError preserves the core's fixed reason without parsing human-readable messages.
type VerificationError struct {
	Code    string
	Message string
}

func (err *VerificationError) Error() string { return err.Message }

// PublicKey holds a signer's public key of each algorithm: the standard base64 of its DER
// SubjectPublicKeyInfo, which is the text inside a PEM file.
type PublicKey struct {
	MLDSA87   string `json:"mldsa87"`
	ECDSAP384 string `json:"ecdsa_p384"`
	// SLHDSASHA2256s is the key of SLH-DSA-SHA2-256s, which only a root has.
	SLHDSASHA2256s string `json:"slhdsa_sha2_256s,omitempty"`
	// HSSLMS is the key of HSS/LMS, which only a gateway's boot has.
	HSSLMS string `json:"hss_lms,omitempty"`
}

// TrustRoot is a local offline trust seed. Never construct it from downloaded evidence.
type TrustRoot struct {
	KeyID     string    `json:"key_id"`
	PublicKey PublicKey `json:"public_key"`
	// RekorPublicKey is the only key that may log this root's key manifests.
	RekorPublicKey string `json:"rekor_public_key"`
	// RekorV2 is where this root's documents count in Rekor v2.
	RekorV2 RekorV2Scope `json:"rekor_v2"`
}

// RekorV2Scope is where a root's documents count in Rekor v2.
type RekorV2Scope struct {
	// FirstIndexes gives each log, by checkpoint origin, the first index that counts.
	FirstIndexes map[string]uint64 `json:"first_indexes"`
	// OpenedFrom is when the scope opened, in UTC, such as 2026-10-31T00:00:00Z. A log that
	// FirstIndexes does not list counts from its first entry if its key's validity in Sigstore's
	// trusted root starts at or after this time.
	OpenedFrom string `json:"opened_from"`
}

// EvidenceOptions selects the environment. A nil Root selects the compiled Stogas authority.
// Requirements is a JSON object of requirements of your own that every gateway's hardware
// report must meet, on top of what signed evidence requires.
type EvidenceOptions struct {
	Environment  string          `json:"environment"`
	Root         *TrustRoot      `json:"root,omitempty"`
	Requirements json.RawMessage `json:"requirements,omitempty"`
}

// BootIdentity contains fields returned only after hardware and binding verification.
type BootIdentity struct {
	NodeID           string    `json:"node_id"`
	ChipID           string    `json:"chip_id"`
	ReportedTCB      string    `json:"reported_tcb"`
	BootSHA512       string    `json:"boot_sha512"`
	GatewayReleaseID string    `json:"gateway_release_id"`
	SigningPublicKey PublicKey `json:"signing_public_key"`
	// ProvisioningPublicKey receives the boot's secrets. It is in base64url.
	ProvisioningPublicKey string  `json:"provisioning_public_key"`
	TLSSPKISHA512         TLSKeys `json:"tls_spki_sha512"`
	ValidFromUnixMS       int64   `json:"valid_from_unix_ms"`
	ValidUntilUnixMS      int64   `json:"valid_until_unix_ms"`
	LoggedAtUnixMS        *int64  `json:"logged_at_unix_ms"`
}

// TLSKeys holds the SHA-512 of the SubjectPublicKeyInfo of each key that a gateway has a public
// TLS certificate for, in lowercase hexadecimal.
type TLSKeys struct {
	ECDSAP256 string `json:"ecdsa_p256"`
	ECDSAP384 string `json:"ecdsa_p384"`
}

// VerifiedReceipt confirms the metadata, and each side whose digest was given, under a
// hardware-bound boot key. A side left unchecked is signed only as its commitment.
type VerifiedReceipt struct {
	NodeID             string `json:"node_id"`
	BootSHA512         string `json:"boot_sha512"`
	RequestCommitment  string `json:"request_commitment"`
	ResponseCommitment string `json:"response_commitment"`
	// EventsCommitment is the commitment to a Responses stream's events, and empty for any other
	// response.
	EventsCommitment string `json:"events_commitment"`
	RequestVerified  bool   `json:"request_verified"`
	ResponseVerified bool   `json:"response_verified"`
	// EventsVerified reports whether a Responses stream's events were checked, which takes the
	// digest of the stream and not that of its response alone.
	EventsVerified bool `json:"events_verified"`
}

// ContentDigest is the SHA-512 of a request or response in its RFC 8785 form, which a
// receipt commits to under a salt that only the caller receives. It has 64 bytes. That of a
// Responses stream has 128, because the stream's last event alone holds the response: the
// response's digest and then that of the list of the stream's events.
type ContentDigest []byte

var (
	// ErrReceiptContent reports content that is not one JSON object without duplicate keys,
	// or a stream event that does not belong to a response.
	ErrReceiptContent = errors.New("content cannot carry a receipt")
	// ErrInexactInteger reports an integer beyond -9007199254740991 to 9007199254740991,
	// which RFC 8785 cannot write exactly.
	ErrInexactInteger = errors.New("content has an integer beyond -9007199254740991 to 9007199254740991")
	// ErrProofKey reports a proof key in another form than 32 bytes as unpadded base64url.
	ErrProofKey = errors.New("a proof key is 32 bytes in unpadded base64url")
)
