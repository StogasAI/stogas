// Generate independent protocol vectors in Go, without loading Rust.
package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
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

// digest is a SHA-512 digest whose bytes are all the same.
func digest(value byte) []byte { return bytes.Repeat([]byte{value}, sha512.Size) }

func write(dir, name string, value any) {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), append(encoded, '\n'), 0644); err != nil {
		panic(err)
	}
}

var exchanges = []ref.Exchange{ref.MLKEM1024, ref.MLKEM1024P384, ref.MLKEM1024X448SNTRUP1277}

// ratchet runs both roles of one session. A seeded stream gives every random byte, in the order
// in which the steps ask for them, so another implementation can repeat the transcript.
func ratchet(exchange ref.Exchange) (map[string]any, ref.Message) {
	seed := []byte("ratchet " + exchange.Name())
	random, root, headers := ref.Stream(seed), filled(5), filled(6)
	keys := exchange.Keys(random)
	client, server := ref.NewClient(exchange, root, headers, keys.Public, random), ref.NewServer(exchange, root, headers, keys, random)
	requests, replies := map[uint64]ref.Message{}, map[uint64]ref.Message{}
	var steps []map[string]any
	step := func(name string, message ref.Message) {
		header := sha512.Sum512(message.Header)
		steps = append(steps, map[string]any{name: message.Number, "header_sha512": hx(header[:]), "secret_hex": hx(message.Secret)})
	}
	request := func(count int) {
		for range count {
			message := client.Request()
			requests[message.Number] = message
			step("request", message)
		}
	}
	lose := func(count int) {
		for range count {
			client.Request()
		}
		steps = append(steps, map[string]any{"lost": count})
	}
	accept := func(numbers ...uint64) {
		for _, number := range numbers {
			key, reply, err := server.Accept(number, requests[number].Header)
			if err != nil || !bytes.Equal(key, requests[number].Secret) {
				panic("reference disagreement")
			}
			replies[number] = reply
			step("accept", reply)
		}
	}
	read := func(numbers ...uint64) {
		for _, number := range numbers {
			key, err := client.Reply(number, replies[number].Header)
			if err != nil || !bytes.Equal(key, replies[number].Secret) {
				panic("reference disagreement")
			}
			steps = append(steps, map[string]any{"read": number})
		}
	}
	// The first turn begins out of order, and its first reply is not the first request's.
	request(5)
	accept(2, 0)
	read(2)
	// The second turn begins with a request that overtook many, and one of the first turn is late.
	lose(300)
	request(1)
	accept(305, 1)
	read(1, 0, 305)
	// Turns of one request each, then one whose requests and replies all arrive backwards.
	for number := uint64(306); number < 312; number++ {
		request(1)
		accept(number)
		read(number)
	}
	request(17)
	for number := uint64(328); number >= 312; number-- {
		accept(number)
	}
	for number := uint64(312); number <= 328; number++ {
		read(number)
	}
	return map[string]any{"exchange": exchange.Name(), "root_hex": hx(root), "headers_hex": hx(headers), "seed_hex": hx(seed), "steps": steps}, requests[0]
}

func main() {
	out := flag.String("out", "../../tests/fixtures", "fixture output directory")
	flag.Parse()
	var transcripts []map[string]any
	for _, exchange := range exchanges {
		transcript, first := ratchet(exchange)
		transcripts = append(transcripts, transcript)
		if exchange == ref.MLKEM1024 {
			codec(*out, first.Header)
		}
	}
	write(*out, "channel-ratchet.json", map[string]any{"description": "Transcripts of the ratchet of each key exchange, from an independent implementation: ML-KEM-1024 and P-384 of Go's standard library, X448 and sntrup1277 written from their specifications. One stream gives all random bytes: SHA-512 of the seed and a 64-bit counter, with a new block for each draw. The server draws its first keys, then each step draws what it needs. The root and the key of the first turn's headers stand for the setup's step. A step names the number of its request, and the header and key that it gives.", "transcripts": transcripts})
	setups(*out)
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

// node signs as the boots of the vectors, whose secrets are all bytes of 42.
var node = ref.NewSigner(bytes.Repeat([]byte{42}, ref.SecretBytes))

// A native TLS certificate as the gateway issues it, under the public test key of
// mldsa87-v1.json, with a synthetic SNP report, boot and inclusion.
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
	report, reportData := make([]byte, ref.ReportBytes), [64]byte(batch.Sum(nil))
	copy(report[0x50:0x90], reportData[:])
	payload := append(ref.PlatformReport(report), node.SignBatch(reportData)...)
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
			writer := ref.NewRecordWriter(root, id, number, direction, header)
			for i, kind := range kinds {
				records = append(records, map[string]any{"kind": kind, "plaintext_hex": hx(contents[i]), "encoded_hex": hx(writer.Seal(kind, contents[i]))})
			}
			streams = append(streams, map[string]any{"number": fmt.Sprint(number), "direction": direction, "records": records})
		}
	}
	var invalid []map[string]any
	for _, c := range []struct {
		dir, kind byte
		body      []byte
	}{{1, 1, nil}, {1, 2, nil}, {1, 4, nil}, {1, 3, nil}, {2, 1, nil}, {2, 4, []byte{0}}} {
		invalid = append(invalid, map[string]any{"direction": c.dir, "encoded_hex": hx(ref.NewRecordWriter(root, id, 0, c.dir, header).Seal(c.kind, c.body))})
	}
	// The sizes around each block, each step of Padmé and each full record.
	var bodies []map[string]any
	for _, direction := range []byte{1, 2} {
		for _, size := range []int{1, 511, 512, 513, 4096, 4097, 8193, 16385, 32769, 65514, 65515, 65516, 69612, 131030, 131073, 1048577, 2097153, 5000000} {
			bodies = append(bodies, map[string]any{"direction": direction, "size": size, "record_lengths": ref.BodyLengths(direction, size)})
		}
	}
	write(out, "channel-records.json", map[string]any{"description": "Independent Go HKDF-SHA512 one-way per-record chains and AES-256-GCM vectors with a fixed encrypted ratchet header; root_hex is the supplied message secret. Each body lists the lengths of the records that follow the metadata of its message: its content, the padding of the whole and completion.", "root_hex": hx(root), "session_id_hex": hx(id), "header_hex": hx(header), "streams": streams, "invalid_firsts": invalid, "bodies": bodies})
}

// Length-prefixed session evidence with a synthetic, unsigned SNP report.
func sessionEvidence(boot, inclusion []byte, bootHash, transcript [64]byte) []byte {
	leaf := ref.E2EELeaf(1, bootHash, transcript)
	batch := sha512.New()
	batch.Write([]byte("stogas.quote-batch.v1\x00"))
	batch.Write([]byte{0, 1})
	batch.Write(leaf[:])
	report, reportData := make([]byte, ref.ReportBytes), [64]byte(batch.Sum(nil))
	binary.LittleEndian.PutUint32(report, 3)
	binary.LittleEndian.PutUint32(report[0x34:], 1)
	copy(report[0x50:0x90], reportData[:])
	evidence := append(ref.PlatformReport(report), node.SignBatch(reportData)...)
	evidence = append(evidence, 0, 4, 0, 1, 0, 0)
	for _, field := range [][]byte{boot, inclusion} {
		evidence = binary.BigEndian.AppendUint32(evidence, uint32(len(field)))
		evidence = append(evidence, field...)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(evidence))), evidence...)
}

// An HPKE context in the base mode with HKDF-SHA512, by RFC 9180's key schedule. Go's HPKE draws
// its own randomness, so the vectors derive theirs here.
type hpkeContext struct {
	suite            string
	secret, schedule []byte
}

func labeledExtract(suite string, salt []byte, label string, input []byte) []byte {
	prk, err := hkdf.Extract(sha512.New, append([]byte("HPKE-v1"+suite+label), input...), salt)
	if err != nil {
		panic(err)
	}
	return prk
}
func labeledExpand(suite string, prk []byte, label string, info []byte, length int) []byte {
	out, err := hkdf.Expand(sha512.New, prk, string(binary.BigEndian.AppendUint16(nil, uint16(length)))+"HPKE-v1"+suite+label+string(info), length)
	if err != nil {
		panic(err)
	}
	return out
}
func schedule(kem hpke.KEM, aead hpke.AEAD, shared, info []byte) hpkeContext {
	suite := []byte("HPKE")
	for _, id := range []uint16{kem.ID(), hpke.HKDFSHA512().ID(), aead.ID()} {
		suite = binary.BigEndian.AppendUint16(suite, id)
	}
	name := string(suite)
	context := append([]byte{0}, labeledExtract(name, nil, "psk_id_hash", nil)...)
	context = append(context, labeledExtract(name, nil, "info_hash", info)...)
	return hpkeContext{name, labeledExtract(name, shared, "secret", nil), context}
}

// seal is the context's first message, with AES-256-GCM.
func (c hpkeContext) seal(aad, plaintext []byte) []byte {
	block, err := aes.NewCipher(labeledExpand(c.suite, c.secret, "key", c.schedule, 32))
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead.Seal(nil, labeledExpand(c.suite, c.secret, "base_nonce", c.schedule, 12), plaintext, aad)
}

// encapsulate is ML-KEM-1024 with an ephemeral P-384 exchange (draft-ietf-hpke-pq), with fixed
// randomness.
func encapsulate(public []byte) (enc, shared []byte) {
	lattice, err := mlkem.NewEncapsulationKey1024(public[:1568])
	if err != nil {
		panic(err)
	}
	shared, enc, err = mlkemtest.Encapsulate1024(lattice, filled(7))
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
	curve, err := ephemeral.ECDH(recipient)
	if err != nil {
		panic(err)
	}
	combined := sha3.New256()
	for _, part := range [][]byte{shared, curve, ephemeral.PublicKey().Bytes(), public[1568:], []byte("MLKEM1024-P384")} {
		combined.Write(part)
	}
	return append(enc, ephemeral.PublicKey().Bytes()...), combined.Sum(nil)
}

// One setup of each key exchange, with the first record of the client's first request.
func setups(out string) {
	boot, inclusion := []byte(`{"fixture":"synthetic boot record"}`), []byte(`{"fixture":"synthetic inclusion"}`)
	bootHash := sha512.Sum512(boot)
	var vectors []map[string]any
	for _, exchange := range exchanges {
		clientSeed, serverSeed := []byte("client "+exchange.Name()), []byte("server "+exchange.Name())
		random := ref.Stream(clientSeed)
		setup := ref.NewSetup(exchange, 1, random)
		prefix, answered := ref.Answer(setup.Hello, 600, bootHash, ref.Stream(serverSeed))
		completed, err := setup.Complete(prefix, bootHash)
		if err != nil || completed.Transcript != answered.Transcript {
			panic("reference disagreement")
		}
		request := completed.Client(random).Request()
		if key, _, err := answered.Server(ref.SystemRandom).Accept(0, request.Header); err != nil || !bytes.Equal(key, request.Secret) {
			panic("reference disagreement")
		}
		start := ref.NewRecordWriter(request.Secret, completed.ID[:], 0, 1, request.Header).Seal(1, []byte("credentials"))
		response := append(bytes.Clone(prefix), sessionEvidence(boot, inclusion, bootHash, answered.Transcript)...)
		vectors = append(vectors, map[string]any{
			"exchange": exchange.Name(), "client_seed_hex": hx(clientSeed), "server_seed_hex": hx(serverSeed),
			"hello_hex": hx(setup.Hello), "response_hex": hx(response), "start_hex": hx(start),
		})
	}
	write(out, "channel-setup.json", map[string]any{"description": "One setup of each key exchange, from the same independent implementation as channel-ratchet.json. Each side draws its random bytes from its own seed, as there: the client its keys, and the server the session ID, its keys and the randomness of its ciphertexts. The start is the first record of the client's first request. The SNP report is synthetic and unsigned, so the vectors test the framing and the keys only.", "setups": vectors})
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
		"signing_public_key":     node.Public,
		"registration_challenge": hx(filled(0x44)),
		"tls_spki_sha512":        map[string]string{"ecdsa_p256": hx(digest(0x22)), "ecdsa_p384": hx(digest(0x33))},
	}
	commitment := sha512.Sum512(canonical(data))
	report := make([]byte, ref.ReportBytes)
	copy(report[0x50:0x90], commitment[:])
	record := map[string]any{"schema": "stogas.node-boot.v1", "platform": ref.Platform, "gateway_release_id": hx(digest(0x11)), "report": b64(report), "report_data": data}
	document := sha512.Sum512(append(canonical(record), '\n'))
	const name, issued = "amber-beacon-0100000000000000000000000000000000000000000000000000000000000000", int64(1789980000000)
	message := append([]byte("stogas.certificate-renewal.v1\x00"+name+"\x00"), binary.BigEndian.AppendUint64(nil, uint64(issued))...)
	write(out, "node-boot-v1.json", map[string]any{
		"description":         "Synthetic unsigned SNP framing, SHA-512 boot commitment and signed renewal vector, made by the Go reference implementation; the signing secrets are 112 bytes of 42 and the provisioning seed bytes 0 through 31. This is not hardware appraisal evidence.",
		"record":              record,
		"report_data_sha512":  hx(commitment[:]),
		"document_sha512":     hx(document[:]),
		"certificate_renewal": map[string]any{"node_id": name, "issued_at_ms": issued, "signature": node.Sign(message)},
	})

	plaintext := map[string]any{
		"certificate_pem": "public test certificate", "region": "US-VA",
		"secrets": []map[string]string{{"key_id": "fixture-key", "name": "DATABASE_URL", "plaintext": "postgres://test:fixture-only@localhost/test", "version": "1"}},
	}
	bootHash := hx(digest(0x42))
	aad := `{"boot_sha512":"` + bootHash + `","schema":"stogas.boot-provisioning.v1"}` + "\n"
	info := []byte("stogas.secret-release.v1")
	enc, shared := encapsulate(recipient.PublicKey().Bytes())
	ciphertext := schedule(recipient.KEM(), hpke.AES256GCM(), shared, info).seal([]byte(aad), canonical(plaintext))
	opener, err := hpke.NewRecipient(enc, recipient, hpke.HKDFSHA512(), hpke.AES256GCM(), info)
	if err != nil {
		panic(err)
	}
	if opened, err := opener.Open([]byte(aad), ciphertext); err != nil || !bytes.Equal(opened, canonical(plaintext)) {
		panic("Go's HPKE does not open the provisioning")
	}
	write(out, "boot-provisioning-v1.json", map[string]any{
		"description": "Boot provisioning, sealed by HPKE with MLKEM1024-P384, HKDF-SHA512 and AES-256-GCM, which Go's own HPKE opens; public deterministic recipient seed, never service credentials.",
		"seed_hex":    hx(seed), "plaintext": plaintext,
		"sealed": map[string]string{"schema": "stogas.boot-provisioning.v1", "boot_sha512": bootHash, "encapsulated_key": b64(enc), "ciphertext": b64(ciphertext)},
	})
}
