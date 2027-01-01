//go:build cgo && stogas_gateway

package stogas

/*
#include <stddef.h>
#include <stdint.h>
typedef struct StogasNodeKeys StogasNodeKeys;
typedef struct StogasTlsKey StogasTlsKey;
typedef struct StogasBuffer { uint8_t *data; size_t len; } StogasBuffer;
uint32_t stogas_node_keys_new(uint8_t *, uint8_t *, StogasNodeKeys **);
uint32_t stogas_node_report_data(const StogasNodeKeys *, uint8_t, const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *);
uint32_t stogas_node_boot_document(const StogasNodeKeys *, uint8_t, const uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *, size_t, const uint8_t *, StogasBuffer *);
uint32_t stogas_node_sign_boot_request(const StogasNodeKeys *, uint8_t, const uint8_t *, size_t, int64_t, StogasBuffer *);
uint32_t stogas_node_sign_quote_batch(const StogasNodeKeys *, const uint8_t *, uint8_t *);
uint32_t stogas_node_sign_receipt(const StogasNodeKeys *, const uint8_t *, const uint8_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *, size_t, StogasBuffer *);
uint32_t stogas_node_open_provisioning(const StogasNodeKeys *, const uint8_t *, const uint8_t *, size_t, StogasBuffer *);
void stogas_node_keys_free(StogasNodeKeys *);
uint32_t stogas_tls_key_generate(StogasTlsKey **, uint8_t *);
uint32_t stogas_tls_key_sign(const StogasTlsKey *, const uint8_t *, size_t, uint8_t *);
void stogas_tls_key_free(StogasTlsKey *);
void stogas_buffer_free(StogasBuffer);
void stogas_secret_buffer_free(StogasBuffer);
*/
import "C"

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

const (
	// QuoteSignatureBytes is the size of the signature over a quote batch: ML-DSA-87, then r and
	// s of ECDSA P-384, then HSS/LMS.
	QuoteSignatureBytes = 4627 + 96 + 5688
	// The secrets of a boot's three signing keys: ML-DSA-87, ECDSA P-384 and HSS/LMS.
	signingSecretBytes = 32 + 48 + 32
	// ML-DSA-87 alone signs with the per-connection TLS keys.
	tlsPublicKeyBytes = 2592
	tlsSignatureBytes = 4627
)

var (
	ErrGatewayInput               = errors.New("invalid gateway cryptographic input")
	ErrProvisioningAuthentication = errors.New("boot provisioning authentication failed")
	ErrGatewayCrypto              = errors.New("gateway cryptography failed")
)

func gatewayStatus(status C.uint32_t) error {
	switch status {
	case 0:
		return nil
	case 1:
		return ErrGatewayInput
	case 2:
		return ErrProvisioningAuthentication
	default:
		return ErrGatewayCrypto
	}
}

func takeBuffer(buffer C.StogasBuffer) []byte {
	defer C.stogas_buffer_free(buffer)
	return C.GoBytes(unsafe.Pointer(buffer.data), C.int(buffer.len))
}

// BootRequestPurpose selects the domain of a signed request to Control.
type BootRequestPurpose uint8

const (
	BootCertificateRenewal   BootRequestPurpose = 1
	BootRegistrationComplete BootRequestPurpose = 2
)

// NodeKeys holds the boot's signing keys and its provisioning key inside Rust, so no private key
// reaches Go. Its methods sign only boot requests, quote batches, receipts and log batches.
type NodeKeys struct {
	mu     sync.RWMutex
	handle *C.StogasNodeKeys
}

// GenerateNodeKeys derives one boot's keys from 144 bytes of random, which defaults
// to crypto/rand: 112 for the signing keys and 32 for provisioning. Rust
// erases the seeds after deriving the keys, which takes two to three seconds of one processor,
// spread over all of them.
func GenerateNodeKeys(random io.Reader) (*NodeKeys, error) {
	if err := checkNativeABI(); err != nil {
		return nil, err
	}
	if random == nil {
		random = rand.Reader
	}
	seeds := make([]byte, signingSecretBytes+32)
	defer clear(seeds)
	if _, err := io.ReadFull(random, seeds); err != nil {
		return nil, err
	}
	var handle *C.StogasNodeKeys
	if err := gatewayStatus(C.stogas_node_keys_new(bytePointer(seeds[:signingSecretBytes]), bytePointer(seeds[signingSecretBytes:]), &handle)); err != nil {
		return nil, err
	}
	return &NodeKeys{handle: handle}, nil
}

func (k *NodeKeys) call(operation func(*C.StogasNodeKeys) C.uint32_t) error {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.handle == nil {
		return ErrClosed
	}
	return gatewayStatus(operation(k.handle))
}

// TLSKeyDigests is the SHA-512 of the SubjectPublicKeyInfo of each of a gateway's public TLS keys.
type TLSKeyDigests struct{ ECDSAP256, ECDSAP384 [64]byte }

// ReportData commits these keys, the TLS keys and Control's registration challenge.
// Environment is 1 (production) or 2 (staging).
func (k *NodeKeys) ReportData(environment byte, tlsKeys TLSKeyDigests, challenge [32]byte) ([64]byte, error) {
	var data [64]byte
	err := k.call(func(handle *C.StogasNodeKeys) C.uint32_t {
		return C.stogas_node_report_data(handle, C.uint8_t(environment), bytePointer(tlsKeys.ECDSAP256[:]), bytePointer(tlsKeys.ECDSAP384[:]),
			bytePointer(challenge[:]), bytePointer(data[:]))
	})
	return data, err
}

// BootDocument returns the exact logged boot document for a quote over ReportData.
func (k *NodeKeys) BootDocument(environment byte, tlsKeys TLSKeyDigests, challenge [32]byte, report []byte, gatewayReleaseID [64]byte) ([]byte, error) {
	var buffer C.StogasBuffer
	err := k.call(func(handle *C.StogasNodeKeys) C.uint32_t {
		return C.stogas_node_boot_document(handle, C.uint8_t(environment), bytePointer(tlsKeys.ECDSAP256[:]), bytePointer(tlsKeys.ECDSAP384[:]),
			bytePointer(challenge[:]), bytePointer(report), C.size_t(len(report)), bytePointer(gatewayReleaseID[:]), &buffer)
	})
	if err != nil {
		return nil, err
	}
	return takeBuffer(buffer), nil
}

// SignBootRequest authorizes one renewal or registration acknowledgement at issuedAt. It returns
// the signature as a JSON object with one member for each algorithm.
func (k *NodeKeys) SignBootRequest(purpose BootRequestPurpose, nodeID string, issuedAt time.Time) (json.RawMessage, error) {
	var buffer C.StogasBuffer
	id := []byte(nodeID)
	err := k.call(func(handle *C.StogasNodeKeys) C.uint32_t {
		return C.stogas_node_sign_boot_request(handle, C.uint8_t(purpose), bytePointer(id), C.size_t(len(id)), C.int64_t(issuedAt.UnixMilli()), &buffer)
	})
	if err != nil {
		return nil, err
	}
	return takeBuffer(buffer), nil
}

// SignQuoteBatch signs the report data of one quote batch, which binds its sessions to this
// boot under a key that hardware attestation does not hold.
func (k *NodeKeys) SignQuoteBatch(reportData [64]byte) (*[QuoteSignatureBytes]byte, error) {
	signature := new([QuoteSignatureBytes]byte)
	err := k.call(func(handle *C.StogasNodeKeys) C.uint32_t {
		return C.stogas_node_sign_quote_batch(handle, bytePointer(reportData[:]), bytePointer(signature[:]))
	})
	if err != nil {
		return nil, err
	}
	return signature, nil
}

// SignReceipt signs content digests from RequestDigest, ResponseDigest or a StreamContent
// under the salts that ProofSalts derives from the client's proof key, or under fresh salts
// when salts is nil, and the metadata object without its receipt and salts members. It
// returns {"receipt": ..., "salts": ...}. The salts belong in the caller's response only,
// never in a log or an export.
func (k *NodeKeys) SignReceipt(bootSHA512 [64]byte, request, response ContentDigest, salts *[2][32]byte, metadata []byte) ([]byte, error) {
	if len(request) != digestBytes {
		return nil, errors.New("a request digest has 64 bytes")
	}
	var buffer C.StogasBuffer
	var saltsPointer *C.uint8_t
	if salts != nil {
		saltsPointer = bytePointer(salts[0][:])
	}
	err := k.call(func(handle *C.StogasNodeKeys) C.uint32_t {
		return C.stogas_node_sign_receipt(handle, bytePointer(bootSHA512[:]), bytePointer(request),
			bytePointer(response), C.size_t(len(response)), saltsPointer, bytePointer(metadata), C.size_t(len(metadata)), &buffer)
	})
	runtime.KeepAlive(salts)
	if err != nil {
		return nil, err
	}
	return takeBuffer(buffer), nil
}

// OpenProvisioning authenticates and decrypts Control's envelope for this boot.
// The caller owns erasure of the returned plaintext.
func (k *NodeKeys) OpenProvisioning(bootSHA512 [64]byte, envelope []byte) ([]byte, error) {
	var buffer C.StogasBuffer
	err := k.call(func(handle *C.StogasNodeKeys) C.uint32_t {
		return C.stogas_node_open_provisioning(handle, bytePointer(bootSHA512[:]), bytePointer(envelope), C.size_t(len(envelope)), &buffer)
	})
	if err != nil {
		return nil, err
	}
	defer C.stogas_secret_buffer_free(buffer)
	return C.GoBytes(unsafe.Pointer(buffer.data), C.int(buffer.len)), nil
}

// Close erases every key after concurrent calls finish.
func (k *NodeKeys) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.handle != nil {
		C.stogas_node_keys_free(k.handle)
		k.handle = nil
	}
}

// TLSKey is a fresh per-connection ML-DSA-87 key for one native TLS certificate
// and handshake. Rust erases it when the key becomes unreachable.
type TLSKey struct {
	handle *C.StogasTlsKey
	public []byte
}

// GenerateTLSKey creates one per-connection key.
func GenerateTLSKey() (*TLSKey, error) {
	var handle *C.StogasTlsKey
	public := make([]byte, tlsPublicKeyBytes)
	if err := gatewayStatus(C.stogas_tls_key_generate(&handle, bytePointer(public))); err != nil {
		return nil, err
	}
	key := &TLSKey{handle: handle, public: public}
	runtime.AddCleanup(key, func(handle *C.StogasTlsKey) { C.stogas_tls_key_free(handle) }, handle)
	return key, nil
}

// PublicKey returns the FIPS 204 encoded public key.
func (k *TLSKey) PublicKey() []byte { return append([]byte(nil), k.public...) }

// Sign signs a message with pure ML-DSA-87 and an empty context, as TLS 1.3 and X.509 require.
func (k *TLSKey) Sign(message []byte) ([]byte, error) {
	signature := make([]byte, tlsSignatureBytes)
	err := gatewayStatus(C.stogas_tls_key_sign(k.handle, bytePointer(message), C.size_t(len(message)), bytePointer(signature)))
	runtime.KeepAlive(k)
	if err != nil {
		return nil, err
	}
	return signature, nil
}
