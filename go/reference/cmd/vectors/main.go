// Generate independent protocol vectors with the Go standard library, without loading Rust.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"time"

	ref "github.com/StogasAI/stogas/go/reference"
)

func hx(b []byte) string       { return hex.EncodeToString(b) }
func filled(value byte) []byte { return bytes.Repeat([]byte{value}, 32) }
func write(dir, name string, value any) {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), append(encoded, '\n'), 0644); err != nil {
		panic(err)
	}
}
func record(secret, id []byte, number uint64, direction byte, sequence uint64, header []byte, kind byte, content []byte) map[string]any {
	return map[string]any{"kind": kind, "plaintext_hex": hx(content), "encoded_hex": hx(ref.SealRecord(secret, id, number, direction, sequence, header, kind, content))}
}

// ratchet runs one transcript of alternating turns and one-way bursts. It returns the transcript,
// the first request and response and the root after the first request.
func ratchet(suite ref.Suite, root []byte, initial *ref.Keys) (map[string]any, ref.Message, ref.Message, []byte) {
	peers := []*ref.Peer{ref.New(root, initial, true), ref.New(root, initial, false)}
	var messages []map[string]any
	var first, firstResponse ref.Message
	var rootAfterRequest []byte
	counter := uint64(0)
	random := func() []byte {
		input := binary.BigEndian.AppendUint64([]byte{17}, counter)
		counter++
		digest := sha256.Sum256(input)
		return digest[:]
	}
	var requests [2]uint64
	for turn, count := range []int{3, 1, 17, 2, 1, 8, 2, 3} {
		side := turn % 2
		for n := 0; n < count; n++ {
			var seed, randomness []byte
			if n == 0 {
				seed, randomness = random(), random()
			}
			message := peers[side].Send(requests[side], seed, randomness)
			requests[side]++
			if !bytes.Equal(peers[1-side].Receive(message), message.Secret) {
				panic("reference disagreement")
			}
			messages = append(messages, map[string]any{"side": side, "request": message.Request, "seed_hex": hx(seed), "randomness_hex": hx(randomness), "header_hex": hx(message.Header), "secret_hex": hx(message.Secret)})
			if turn == 0 && n == 0 {
				first = message
				rootAfterRequest = append([]byte(nil), peers[0].Root...)
			}
			if turn == 1 && n == 0 {
				firstResponse = message
			}
		}
	}
	name := "p384-mlkem1024"
	if suite == ref.P384X448MLKEM1024 {
		name = "p384-x448-mlkem1024"
	}
	return map[string]any{"suite": name, "root_hex": hx(root), "initial_seed_hex": hx(filled(3)), "initial_public_hex": hx(initial.Public), "messages": messages}, first, firstResponse, rootAfterRequest
}

func main() {
	out := flag.String("out", "../../tests/fixtures", "fixture output directory")
	flag.Parse()
	root, id, initial := filled(5), filled(2), ref.P384MLKEM1024.KeyPair(filled(3))
	transcript, first, firstResponse, rootAfterRequest := ratchet(ref.P384MLKEM1024, root, initial)
	x448Transcript, _, _, _ := ratchet(ref.P384X448MLKEM1024, root, ref.P384X448MLKEM1024.KeyPair(filled(3)))
	write(*out, "channel-ratchet.json", map[string]any{"description": "Independent Go transcripts of both ratchet suites: P-384 and full ML-KEM-1024 from the standard library, and X448 written from RFC 7748's pseudocode; Stogas KDF, key binding and header encoding.", "transcripts": []map[string]any{transcript, x448Transcript}})
	request := []map[string]any{
		record(first.Secret, id, 0, 1, 0, first.Header, 1, []byte("credentials")),
		record(first.Secret, id, 0, 1, 1, nil, 2, []byte("request body")),
		record(first.Secret, id, 0, 1, 2, nil, 3, nil),
	}
	response := []map[string]any{
		record(firstResponse.Secret, id, 0, 2, 0, firstResponse.Header, 4, nil),
		record(firstResponse.Secret, id, 0, 2, 1, nil, 1, []byte("status=200")),
		record(firstResponse.Secret, id, 0, 2, 2, nil, 2, []byte("response body")),
		record(firstResponse.Secret, id, 0, 2, 3, nil, 3, nil),
	}
	seed := sha256.Sum256(binary.BigEndian.AppendUint64([]byte{17}, 0))
	write(*out, "channel-exchange.json", map[string]any{"description": "Independent Go request and response records. Server runtime responses use fresh entropy and are independently decrypted by the Go binding test.", "root_hex": hx(root), "session_id_hex": hx(id), "initial_private_hex": hx(filled(3)), "alice_seed_hex": hx(seed[:]), "after_request_root_hex": hx(rootAfterRequest), "request_number": 0, "request": request, "response": response})
	codec(*out, first.Header)
	setup(*out, initial)
	frodoSetup(*out)
	boot(*out)
	certificate(*out)
	batches(*out)
}

// treeHash is RFC 9162's Merkle tree hash over leaf hashes, with SHA-512.
func treeHash(leaves [][64]byte) [64]byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	split := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	left, right := treeHash(leaves[:split]), treeHash(leaves[split:])
	return sha512.Sum512(append(append([]byte{1}, left[:]...), right[:]...))
}

// inclusionPath is RFC 9162's audit path of one leaf, from the leaf up.
func inclusionPath(index int, leaves [][64]byte) []byte {
	if len(leaves) == 1 {
		return nil
	}
	split := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	if index < split {
		sibling := treeHash(leaves[split:])
		return append(inclusionPath(index, leaves[:split]), sibling[:]...)
	}
	sibling := treeHash(leaves[:split])
	return append(inclusionPath(index-split, leaves[split:]), sibling[:]...)
}

// Quote batches of up to 1,024 leaves, which alternate native TLS and encrypted setup bindings.
func batches(out string) {
	boot, signer := [64]byte(bytes.Repeat([]byte{17}, 64)), [64]byte(bytes.Repeat([]byte{34}, 64))
	leaf := func(index uint16) [64]byte {
		digest := sha512.Sum512(binary.BigEndian.AppendUint16(nil, index))
		if index%2 == 0 {
			return ref.TLSLeaf(1, boot, [32]byte(digest[:32]), signer)
		}
		return ref.E2EELeaf(1, boot, digest)
	}
	var vectors []map[string]any
	for _, count := range []uint16{1, 2, 3, 63, 64, 65, 1023, 1024} {
		leaves := make([][64]byte, count)
		for i := range leaves {
			leaves[i] = leaf(uint16(i))
		}
		root := treeHash(leaves)
		data := sha512.Sum512(append([]byte("stogas.quote-batch.v1\x00"+string([]byte{byte(count >> 8), byte(count)})), root[:]...))
		for index := range count {
			if index != 0 && index != count/2 && index != count-1 {
				continue
			}
			proof := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, count), index)
			proof = append(proof, inclusionPath(int(index), leaves)...)
			if ref.VerifyBatchProof(leaves[index], proof, data) != nil {
				panic("reference disagreement")
			}
			vectors = append(vectors, map[string]any{"count": count, "index": index, "proof": hx(proof), "report_data": hx(data[:])})
		}
	}
	write(out, "attestation-batch-v1.json", vectors)
}

// deterministic makes the certificate the same on every run.
type deterministic struct{ *mldsa.PrivateKey }

func (key deterministic) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return key.SignDeterministic(message, opts)
}

// A native TLS certificate as the gateway issues it, under the public test key of
// mldsa87-v1.json, with a synthetic SNP report, boot and inclusion and a placeholder boot signature.
func certificate(out string) {
	var signer struct {
		Seed string `json:"seed"`
	}
	encoded, err := os.ReadFile(filepath.Join(out, "mldsa87-v1.json"))
	if err != nil || json.Unmarshal(encoded, &signer) != nil {
		panic("mldsa87-v1.json")
	}
	seed, err := hex.DecodeString(signer.Seed)
	if err != nil {
		panic(err)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		panic(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		panic(err)
	}
	boot, inclusion := `{"schema":"synthetic.boot.test"}`, `{"synthetic":true,"not_a_trusted_log_proof":true}`
	signerHash := sha512.Sum512(spki)
	leaf := ref.TLSLeaf(1, sha512.Sum512([]byte(boot)), [32]byte{1}, signerHash)
	batch := sha512.New()
	batch.Write([]byte("stogas.quote-batch.v1\x00"))
	batch.Write([]byte{0, 1})
	batch.Write(leaf[:])
	payload := make([]byte, ref.ReportBytes)
	copy(payload[0x50:0x90], batch.Sum(nil))
	payload = append(payload, ref.PlaceholderSignature...)
	payload = append(payload, 0, 4, 0, 1, 0, 0)
	for _, field := range []string{boot, inclusion} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(field)))
		payload = append(payload, field...)
	}
	cmw := append([]byte{0x82, 0x78, byte(len(ref.MediaType))}, ref.MediaType...)
	cmw = binary.BigEndian.AppendUint16(append(cmw, 0x59), uint16(len(payload)))
	extension, err := asn1.Marshal(append(cmw, payload...))
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"gateway.test"},
		NotBefore: time.Date(2025, 6, 15, 15, 6, 40, 0, time.UTC), NotAfter: time.Date(2031, 10, 17, 10, 40, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 35}, Value: extension}},
	}
	der, err := x509.CreateCertificate(nil, template, template, key.Public(), deterministic{key})
	if err != nil {
		panic(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	write(out, "native-certificate-v1.json", map[string]any{"boot_document": boot, "boot_inclusion": inclusion, "certificate": b64(der), "extension": b64(extension), "signer_spki_sha512": hx(signerHash[:])})
}
func codec(out string, header []byte) {
	root, id := make([]byte, 32), make([]byte, 32)
	for i := range root {
		root[i] = byte(i)
		id[i] = byte(i + 32)
	}
	var streams []map[string]any
	for _, number := range []uint64{0, 1152921504606847042} {
		for _, direction := range []byte{1, 2} {
			kinds := []byte{1, 2, 3}
			contents := [][]byte{[]byte(`{"method":"POST","path":"/v1/chat/completions"}`), {0, 255, 10, '{', '}'}, nil}
			if direction == 2 {
				kinds = []byte{4, 1, 2, 4, 3}
				contents = [][]byte{nil, []byte(`{"status":200}`), []byte("data: {\"ok\":true}\n\n"), nil, nil}
			}
			var records []map[string]any
			for i, kind := range kinds {
				records = append(records, record(root, id, number, direction, uint64(i), header, kind, contents[i]))
			}
			streams = append(streams, map[string]any{"number": fmt.Sprint(number), "direction": direction, "records": records})
		}
	}
	var invalid []map[string]any
	for _, c := range []struct {
		dir, kind byte
		body      []byte
	}{{1, 1, nil}, {1, 2, nil}, {1, 4, nil}, {1, 3, nil}, {2, 1, nil}, {2, 4, []byte{0}}} {
		invalid = append(invalid, map[string]any{"direction": c.dir, "encoded_hex": hx(ref.SealRecord(root, id, 0, c.dir, 0, header, c.kind, c.body))})
	}
	write(out, "channel-records.json", map[string]any{"description": "Independent Go HKDF-SHA512 one-way per-record chains and AES-256-GCM vectors with a fixed encrypted ratchet header; root_hex is the supplied message secret.", "root_hex": hx(root), "session_id_hex": hx(id), "header_hex": hx(header), "streams": streams, "invalid_firsts": invalid})
}
func setup(out string, initial *ref.Keys) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	client, err := ref.NewSetup(1, seed)
	if err != nil {
		panic(err)
	}
	private, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
	if err != nil {
		panic(err)
	}
	hello := client.Hello
	hh := sha512.Sum512(hello)
	enc, sender, err := hpke.NewSender(private.PublicKey(), hpke.HKDFSHA512(), hpke.ExportOnly(), append([]byte("stogas.e2ee.setup.v1\x00"), hh[:]...))
	if err != nil {
		panic(err)
	}
	prefix := append([]byte("STGS\x01\x02"), filled(2)...)
	prefix = binary.BigEndian.AppendUint32(prefix, 600)
	prefix = binary.BigEndian.AppendUint32(prefix, 120)
	prefix = append(prefix, enc...)
	prefix = append(prefix, initial.Public...)
	boot := []byte(`{"fixture":"synthetic boot record"}`)
	inclusion := []byte(`{"fixture":"synthetic inclusion"}`)
	bh := sha512.Sum512(boot)
	transcript := sha512.New()
	transcript.Write([]byte("stogas.e2ee.transcript.v1\x00"))
	transcript.Write(hello)
	transcript.Write(prefix)
	transcript.Write(bh[:])
	th := transcript.Sum(nil)
	root, err := sender.Export("stogas.e2ee.root.v1\x00"+string(th), 32)
	if err != nil {
		panic(err)
	}
	confirmation, err := sender.Export("stogas.e2ee.confirmation.v1\x00"+string(th), 32)
	if err != nil {
		panic(err)
	}
	evidence := sessionEvidence(boot, inclusion, bh, [64]byte(th))
	response := append(prefix, confirmation...)
	response = append(response, evidence...)
	write(out, "channel-setup.json", map[string]any{"description": "Go HPKE MLKEM1024-P384 setup with a synthetic, unsigned SNP report and a placeholder boot signature for transcript framing tests only.", "seed_hex": hx(seed), "hello_hex": hx(hello), "response_hex": hx(response), "root_hex": hx(root), "initial_private_hex": hx(filled(3)), "initial_public_hex": hx(initial.Public)})
}

// Length-prefixed session evidence with a synthetic, unsigned SNP report and a placeholder boot
// signature.
func sessionEvidence(boot, inclusion []byte, bootHash, transcript [64]byte) []byte {
	leaf := ref.E2EELeaf(1, bootHash, transcript)
	batch := sha512.New()
	batch.Write([]byte("stogas.quote-batch.v1\x00"))
	batch.Write([]byte{0, 1})
	batch.Write(leaf[:])
	evidence := make([]byte, ref.ReportBytes)
	binary.LittleEndian.PutUint32(evidence, 3)
	binary.LittleEndian.PutUint32(evidence[0x34:], 1)
	copy(evidence[0x50:0x90], batch.Sum(nil))
	evidence = append(evidence, ref.PlaceholderSignature...)
	evidence = append(evidence, 0, 4, 0, 1, 0, 0)
	for _, field := range [][]byte{boot, inclusion} {
		evidence = binary.BigEndian.AppendUint32(evidence, uint32(len(field)))
		evidence = append(evidence, field...)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(evidence))), evidence...)
}

// An HPKE context with HKDF-SHA512 and no AEAD, by RFC 9180's key schedule. Go's HPKE has
// the base mode only, so the FrodoKEM setup derives its pre-shared key mode here.
type exporter []byte

const hpkeSuite = "HPKE\x00\x51\x00\x03\xff\xff"

func labeledExtract(salt []byte, label string, input []byte) []byte {
	prk, err := hkdf.Extract(sha512.New, append([]byte("HPKE-v1"+hpkeSuite+label), input...), salt)
	if err != nil {
		panic(err)
	}
	return prk
}
func labeledExpand(prk []byte, label string, info []byte, length int) []byte {
	out, err := hkdf.Expand(sha512.New, prk, string(binary.BigEndian.AppendUint16(nil, uint16(length)))+"HPKE-v1"+hpkeSuite+label+string(info), length)
	if err != nil {
		panic(err)
	}
	return out
}
func schedule(mode byte, shared, info, psk, pskID []byte) exporter {
	context := append([]byte{mode}, labeledExtract(nil, "psk_id_hash", pskID)...)
	context = append(context, labeledExtract(nil, "info_hash", info)...)
	return labeledExpand(labeledExtract(shared, "secret", psk), "exp", context, 64)
}
func (e exporter) export(context string) []byte {
	return labeledExpand(e, "sec", []byte(context), 32)
}

// Setup of key exchange 2. The fixture's own FrodoKEM and X448 values stay: they are the FrodoKEM
// team's vector and RFC 7748's, and Go has neither algorithm.
func frodoSetup(out string) {
	path := filepath.Join(out, "channel-setup-frodokem-x448.json")
	var fixture map[string]string
	encoded, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(encoded, &fixture) != nil {
		panic("channel-setup-frodokem-x448.json")
	}
	field := func(name string) []byte {
		value, err := hex.DecodeString(fixture[name])
		if err != nil || len(value) == 0 {
			panic(name)
		}
		return value
	}
	seed, old, ciphertext, secret := field("seed_hex"), field("hello_hex"), field("frodokem_ciphertext_hex"), field("frodokem_shared_secret_hex")
	private, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
	if err != nil {
		panic(err)
	}
	public := private.PublicKey().Bytes()
	clientDH, serverDH, dhSecret := field("x448_client_public_hex"), field("x448_server_public_hex"), field("x448_shared_secret_hex")
	// The challenge of the earlier hello, its FrodoKEM public key and the client's X448 public key.
	hello := append([]byte("STGS\x02\x01\x01"), old[7:39]...)
	hello = append(hello, public...)
	hello = append(hello, old[7+32+len(public):][:21520]...)
	hello = append(hello, clientDH...)
	// MLKEM1024-P384 by hand (draft-ietf-hpke-pq): ML-KEM-1024, then an ephemeral P-384 exchange.
	lattice, err := mlkem.NewEncapsulationKey1024(public[:1568])
	if err != nil {
		panic(err)
	}
	latticeSecret, enc, err := mlkemtest.Encapsulate1024(lattice, filled(7))
	if err != nil {
		panic(err)
	}
	ephemeral, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{9}, 48))
	if err != nil {
		panic(err)
	}
	recipient, err := ecdh.P384().NewPublicKey(public[1568:])
	if err != nil {
		panic(err)
	}
	curveSecret, err := ephemeral.ECDH(recipient)
	if err != nil {
		panic(err)
	}
	enc = append(enc, ephemeral.PublicKey().Bytes()...)
	combined := sha3.New256()
	for _, part := range [][]byte{latticeSecret, curveSecret, ephemeral.PublicKey().Bytes(), public[1568:], []byte("MLKEM1024-P384")} {
		combined.Write(part)
	}
	shared := combined.Sum(nil)
	hh := sha512.Sum512(hello)
	info := append([]byte("stogas.e2ee.setup.v1\x00"), hh[:]...)
	// Go's own HPKE confirms the hand-made key exchange and key schedule in the base mode.
	base, err := hpke.NewRecipient(enc, private, hpke.HKDFSHA512(), hpke.ExportOnly(), info)
	if err != nil {
		panic(err)
	}
	if expected, err := base.Export("check", 32); err != nil || !bytes.Equal(expected, schedule(0, shared, info, nil, nil).export("check")) {
		panic("the hand-made HPKE differs from Go's")
	}
	// What the server sends for the second exchange names the pre-shared key, and HKDF-SHA512's
	// extract step, salted with a domain label, over both of that exchange's secrets, the client's
	// X448 key and what the server sent is the key.
	sent := append(bytes.Clone(ciphertext), serverDH...)
	pskID := sha512.Sum512(append([]byte("stogas.e2ee.psk-id.v1\x00"), sent...))
	psk, err := hkdf.Extract(sha512.New, bytes.Join([][]byte{secret, dhSecret, clientDH, sent}, nil), []byte("stogas.e2ee.psk.v1\x00"))
	if err != nil {
		panic(err)
	}
	context := schedule(1, shared, info, psk, pskID[:])
	initial := ref.P384X448MLKEM1024.KeyPair(field("initial_private_hex"))
	prefix := append([]byte("STGS\x02\x02"), filled(2)...)
	prefix = binary.BigEndian.AppendUint32(prefix, 600)
	prefix = binary.BigEndian.AppendUint32(prefix, 120)
	prefix = append(prefix, enc...)
	prefix = append(prefix, initial.Public...)
	prefix = append(prefix, sent...)
	boot, inclusion := []byte(`{"fixture":"synthetic boot record"}`), []byte(`{"fixture":"synthetic inclusion"}`)
	bh := sha512.Sum512(boot)
	transcript := sha512.New()
	transcript.Write([]byte("stogas.e2ee.transcript.v1\x00"))
	transcript.Write(hello)
	transcript.Write(prefix)
	transcript.Write(bh[:])
	th := [64]byte(transcript.Sum(nil))
	response := append(prefix, context.export("stogas.e2ee.confirmation.v1\x00"+string(th[:]))...)
	response = append(response, sessionEvidence(boot, inclusion, bh, th)...)
	fixture["description"] = "Setup of key exchange 2 (MLKEM1024-P384 with FrodoKEM-1344-AES and X448) with a synthetic, unsigned SNP report. The FrodoKEM key pair, ciphertext and shared secret are vector 0 of the FrodoKEM team's PQCkemKAT_43088.rsp (github.com/microsoft/PQCrypto-LWEKE, commit 6f92cb7bb5e1a060c8b40913a003ed0aa63bd080), and the X448 keys and shared secret are those of RFC 7748, section 6.2, with Alice as the client: the hello ends with the FrodoKEM public key and the client's X448 key, and the server prefix with the FrodoKEM ciphertext and the server's X448 key. Go's standard library derives the pre-shared key, the root and the confirmation from RFC 9180's pre-shared key mode with HKDF-SHA512, and the ratchet key adds X448 to every turn."
	fixture["hello_hex"], fixture["response_hex"] = hx(hello), hx(response)
	fixture["root_hex"] = hx(context.export("stogas.e2ee.root.v1\x00" + string(th[:])))
	write(out, "channel-setup-frodokem-x448.json", fixture)
}

// sign makes an id-MLDSA87-ECDSA-P384-SHA512 signature (RFC 10073) with Go's standard library.
// Both parts are deterministic, and the ECDSA part has the lower s.
func sign(lattice *mldsa.PrivateKey, curve *ecdsa.PrivateKey, message []byte) []byte {
	const label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	digest := sha512.Sum512(message)
	representative := append([]byte("CompositeAlgorithmSignatures2025"+label+"\x00"), digest[:]...)
	signature, err := lattice.SignDeterministic(representative, &mldsa.Options{Context: label})
	if err != nil {
		panic(err)
	}
	hashed := sha512.Sum384(representative)
	der, err := curve.Sign(nil, hashed[:], crypto.SHA384)
	if err != nil {
		panic(err)
	}
	var parts struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &parts); err != nil {
		panic(err)
	}
	order := elliptic.P384().Params().N
	if parts.S.Cmp(new(big.Int).Rsh(order, 1)) > 0 {
		parts.S.Sub(order, parts.S)
	}
	if der, err = asn1.Marshal(parts); err != nil {
		panic(err)
	}
	return append(signature, der...)
}

// canonical is RFC 8785 for the fixtures' objects, whose strings are ASCII with no escapes.
func canonical(value any) []byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}

// A boot record and a certificate renewal that a node with public test keys signs, and a
// provisioning envelope sealed to that node. Rust reads both and Go alone makes them.
func boot(out string) {
	b64 := base64.RawURLEncoding.EncodeToString
	lattice, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), filled(42))
	if err != nil {
		panic(err)
	}
	curve, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), bytes.Repeat([]byte{42}, 48))
	if err != nil {
		panic(err)
	}
	point, err := curve.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	recipient, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
	if err != nil {
		panic(err)
	}
	data := map[string]any{
		"environment": "prod", "schema": "stogas.node-report.v1",
		"hpke_public_key":        b64(recipient.PublicKey().Bytes()),
		"signing_public_key":     b64(append(lattice.PublicKey().Bytes(), point...)),
		"registration_challenge": hx(filled(0x44)), "tls_spki_sha256": hx(filled(0x33)),
	}
	commitment := sha512.Sum512(canonical(data))
	report := make([]byte, ref.ReportBytes)
	copy(report[0x50:0x90], commitment[:])
	record := map[string]any{"schema": "stogas.node-boot.v1", "gateway_release_id": hx(filled(0x11)), "report": b64(report), "report_data": data}
	document := sha256.Sum256(append(canonical(record), '\n'))
	const node, issued = "amber-beacon-0100000000000000000000000000000000000000000000000000000000000000", int64(1789980000000)
	message := append([]byte("stogas.certificate-renewal.v1\x00"+node+"\x00"), binary.BigEndian.AppendUint64(nil, uint64(issued))...)
	write(out, "node-boot-v1.json", map[string]any{
		"description":         "Synthetic unsigned SNP framing, SHA-512 boot commitment and composite ML-DSA-87 and ECDSA P-384 renewal vector, made with Go's standard library; the ML-DSA seed is 32 bytes of 42, the ECDSA secret 48 bytes of 42 and the provisioning seed bytes 0 through 31. This is not hardware appraisal evidence.",
		"record":              record,
		"report_data_sha512":  hx(commitment[:]),
		"document_sha256":     hx(document[:]),
		"certificate_renewal": map[string]any{"node_id": node, "issued_at_ms": issued, "signature": b64(sign(lattice, curve, message))},
	})

	plaintext := map[string]any{
		"certificate_pem": "public test certificate", "region": "US-VA",
		"secrets": []map[string]string{{"key_id": "fixture-key", "name": "DATABASE_URL", "plaintext": "postgres://test:fixture-only@localhost/test", "version": "1"}},
	}
	bootHash := hx(filled(0x42))
	aad := `{"boot_sha256":"` + bootHash + `","schema":"stogas.boot-provisioning.v1"}` + "\n"
	enc, sender, err := hpke.NewSender(recipient.PublicKey(), hpke.HKDFSHA384(), hpke.AES256GCM(), []byte("stogas.secret-release.v1"))
	if err != nil {
		panic(err)
	}
	ciphertext, err := sender.Seal([]byte(aad), canonical(plaintext))
	if err != nil {
		panic(err)
	}
	write(out, "boot-provisioning-v1.json", map[string]any{
		"description": "Boot provisioning that Go's HPKE sealed with MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM; public deterministic recipient seed, never service credentials.",
		"seed_hex":    hx(seed), "plaintext": plaintext,
		"sealed": map[string]string{"schema": "stogas.boot-provisioning.v1", "boot_sha256": bootHash, "encapsulated_key": b64(enc), "ciphertext": b64(ciphertext)},
	})
}
