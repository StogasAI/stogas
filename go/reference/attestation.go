package reference

import (
	"bytes"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
	"slices"
)

// Independent quote-batch, session-evidence and node-identity decoding. Gateway
// tests use it to check what the Rust producer emits for each channel.

const (
	// Platform names the hardware that makes the reports, AMD SEV-SNP.
	Platform             = "sev_snp"
	ReportBytes          = 1184
	batchSignatureDomain = "stogas.quote-batch-signature.v1\x00"
	MediaType            = "application/vnd.stogas.native-tls.v1"
	maxBatchLeaves       = 1024
	maxProofHashes       = 10
	batchDomain          = "stogas.quote-batch.v1\x00"
	tlsLeafDomain        = "stogas.native-tls.v1\x00"
	e2eeLeafDomain       = "stogas.e2ee-session.v1\x00"
	leafPrefix           = 0
	interiorPrefix       = 1
)

func leaf(domain string, environment byte, fields ...[]byte) [64]byte {
	h := sha512.New()
	h.Write([]byte{leafPrefix})
	h.Write([]byte(domain))
	h.Write([]byte{environment})
	for _, field := range fields {
		h.Write(field)
	}
	return [64]byte(h.Sum(nil))
}

// TLSLeaf binds a boot, the client's challenge and the certificate key, by the SHA-512 hashes of
// the boot document and the key.
func TLSLeaf(environment byte, boot [64]byte, challenge [32]byte, signerSPKI [64]byte) [64]byte {
	return leaf(tlsLeafDomain, environment, boot[:], challenge[:], signerSPKI[:])
}

// E2EELeaf binds a boot and an encrypted setup transcript, both as SHA-512 hashes.
func E2EELeaf(environment byte, boot, transcript [64]byte) [64]byte {
	return leaf(e2eeLeafDomain, environment, boot[:], transcript[:])
}

func parent(left, right [64]byte) [64]byte {
	return sha512.Sum512(append(append([]byte{interiorPrefix}, left[:]...), right[:]...))
}

// VerifyBatchProof checks RFC 9162 inclusion of one leaf in SNP report data.
func VerifyBatchProof(leaf [64]byte, proof []byte, reportData [64]byte) error {
	if len(proof) < 4 || (len(proof)-4)%64 != 0 || len(proof) > 4+maxProofHashes*64 {
		return errors.New("invalid proof length")
	}
	count, index := binary.BigEndian.Uint16(proof), binary.BigEndian.Uint16(proof[2:])
	if count == 0 || count > maxBatchLeaves || index >= count || depth(count, index) != (len(proof)-4)/64 {
		return errors.New("invalid proof shape")
	}
	root, position, last := leaf, uint64(index), uint64(count)-1
	for offset := 4; offset < len(proof); offset += 64 {
		sibling := [64]byte(proof[offset : offset+64])
		if position&1 != 0 || position == last {
			root = parent(sibling, root)
			for position != 0 && position&1 == 0 {
				position >>= 1
				last >>= 1
			}
		} else {
			root = parent(root, sibling)
		}
		position >>= 1
		last >>= 1
	}
	data := append([]byte(batchDomain), byte(count>>8), byte(count))
	if last != 0 || sha512.Sum512(append(data, root[:]...)) != reportData {
		return errors.New("proof does not bind this leaf")
	}
	return nil
}

func depth(count, index uint16) int {
	levels := 0
	for count > 1 {
		split := uint16(1) << (bits.Len16(count-1) - 1)
		if index < split {
			count = split
		} else {
			index -= split
			count -= split
		}
		levels++
	}
	return levels
}

// SessionEvidence is the decoded payload of a certificate or encrypted setup. BootSHA512 is the hash
// of the gateway's boot document, which is public under this name.
type SessionEvidence struct {
	Report        []byte
	BootSHA512    [sha512.Size]byte
	BootSignature []byte
	Proof         []byte
}

// evidencePrefix is the platform's name after its length in one byte, and the report's length in
// four.
func evidencePrefix() []byte {
	prefix := append([]byte{byte(len(Platform))}, Platform...)
	return binary.BigEndian.AppendUint32(prefix, ReportBytes)
}

// Bytes frames evidence. Only the proof has no fixed size, and nothing follows it.
func (e SessionEvidence) Bytes() []byte {
	return slices.Concat(evidencePrefix(), e.Report, e.BootSHA512[:], e.BootSignature, e.Proof)
}

// ParseSessionEvidence reads what Bytes writes. VerifyBatchProof checks the length of the proof.
func ParseSessionEvidence(payload []byte) (SessionEvidence, error) {
	rest, found := bytes.CutPrefix(payload, evidencePrefix())
	if !found || len(rest) < ReportBytes+sha512.Size+SignatureBytes {
		return SessionEvidence{}, errors.New("truncated evidence or another platform")
	}
	report, rest := rest[:ReportBytes], rest[ReportBytes:]
	boot, rest := rest[:sha512.Size], rest[sha512.Size:]
	return SessionEvidence{report, [sha512.Size]byte(boot), rest[:SignatureBytes], rest[SignatureBytes:]}, nil
}

// VerifyBatchSignature checks the boot key's signature over a batch's report data.
func VerifyBatchSignature(bootPublicKey PublicKey, reportData [64]byte, signature []byte) error {
	parsed, err := ParseSignature(signature)
	if err != nil {
		return err
	}
	return bootPublicKey.Verify(append([]byte(batchSignatureDomain), reportData[:]...), parsed)
}

// SignBatch signs a batch's report data as a boot does.
func (s *Signer) SignBatch(reportData [64]byte) []byte {
	return s.Sign(append([]byte(batchSignatureDomain), reportData[:]...)).Bytes()
}

// ParseCertificateExtension decodes the CMW record carried in a native certificate.
func ParseCertificateExtension(value []byte) (SessionEvidence, error) {
	var cmw []byte
	if rest, err := asn1.Unmarshal(value, &cmw); err != nil || len(rest) != 0 {
		return SessionEvidence{}, errors.New("invalid CMW octet string")
	}
	prefix := append([]byte{0x82, 0x78, byte(len(MediaType))}, MediaType...)
	if !bytes.HasPrefix(cmw, prefix) || len(cmw) < len(prefix)+3 || cmw[len(prefix)] != 0x59 ||
		int(binary.BigEndian.Uint16(cmw[len(prefix)+1:])) != len(cmw)-len(prefix)-3 {
		return SessionEvidence{}, errors.New("invalid CMW record")
	}
	return ParseSessionEvidence(cmw[len(prefix)+3:])
}

var nodeAdjectives = [...]string{
	"amber", "bright", "clear", "direct", "early", "firm", "green", "high",
	"inner", "level", "prime", "quiet", "ready", "solid", "steady", "true",
}

var nodeNouns = [...]string{
	"anchor", "beacon", "bridge", "forge", "guard", "harbor", "index", "keystone",
	"ledger", "marker", "nexus", "pivot", "relay", "signal", "vector", "watch",
}

// SNPNodeID names a guest from its report's REPORT_ID.
func SNPNodeID(reportID [32]byte) string {
	return nodeAdjectives[reportID[0]>>4] + "-" + nodeNouns[reportID[0]&15] + "-" + hex.EncodeToString(reportID[:])
}
