// Generate independent protocol vectors with the Go standard library, without loading Rust.
package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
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

var exchanges = []ref.Exchange{ref.MLKEM1024, ref.MLKEM1024P384, ref.Full}

// ratchet runs both roles of one session. A seeded stream gives every random byte, in the order
// in which the steps ask for them, so another implementation can repeat the transcript.
func ratchet(exchange ref.Exchange) (map[string]any, ref.Message) {
	seed := []byte("ratchet " + exchange.Name())
	random, root := ref.Stream(seed), filled(5)
	keys := exchange.Keys(random)
	client, server := ref.NewClient(exchange, root, keys.Public, random), ref.NewServer(exchange, root, keys, random)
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
	return map[string]any{"exchange": exchange.Name(), "root_hex": hx(root), "seed_hex": hx(seed), "steps": steps}, requests[0]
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
	write(*out, "channel-ratchet.json", map[string]any{"description": "Transcripts of the ratchet of each key exchange, from an independent implementation: ML-KEM-1024 and P-384 of Go's standard library, X448 and sntrup1277 written from their specifications. One stream gives all random bytes: SHA-512 of the seed and a 64-bit counter, with a new block for each draw. The server draws its first keys, then each step draws what it needs. A step names the number of its request, and the header and key that it gives.", "transcripts": transcripts})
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
	report := make([]byte, ref.ReportBytes)
	copy(report[0x50:0x90], batch.Sum(nil))
	payload := append(ref.PlatformReport(report), ref.PlaceholderSignature...)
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

// Length-prefixed session evidence with a synthetic, unsigned SNP report and a placeholder boot
// signature.
func sessionEvidence(boot, inclusion []byte, bootHash, transcript [64]byte) []byte {
	leaf := ref.E2EELeaf(1, bootHash, transcript)
	batch := sha512.New()
	batch.Write([]byte("stogas.quote-batch.v1\x00"))
	batch.Write([]byte{0, 1})
	batch.Write(leaf[:])
	report := make([]byte, ref.ReportBytes)
	binary.LittleEndian.PutUint32(report, 3)
	binary.LittleEndian.PutUint32(report[0x34:], 1)
	copy(report[0x50:0x90], batch.Sum(nil))
	evidence := append(ref.PlatformReport(report), ref.PlaceholderSignature...)
	evidence = append(evidence, 0, 4, 0, 1, 0, 0)
	for _, field := range [][]byte{boot, inclusion} {
		evidence = binary.BigEndian.AppendUint32(evidence, uint32(len(field)))
		evidence = append(evidence, field...)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(evidence))), evidence...)
}

// An HPKE context with HKDF-SHA512, by RFC 9180's key schedule. Go's HPKE has the base mode only
// and draws its own randomness, so the vectors derive theirs here.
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
func schedule(kem hpke.KEM, aead hpke.AEAD, mode byte, shared, info, psk, pskID []byte) hpkeContext {
	suite := []byte("HPKE")
	for _, id := range []uint16{kem.ID(), hpke.HKDFSHA512().ID(), aead.ID()} {
		suite = binary.BigEndian.AppendUint16(suite, id)
	}
	name := string(suite)
	context := append([]byte{mode}, labeledExtract(name, nil, "psk_id_hash", pskID)...)
	context = append(context, labeledExtract(name, nil, "info_hash", info)...)
	return hpkeContext{name, labeledExtract(name, shared, "secret", psk), context}
}
func (c hpkeContext) export(context string) []byte {
	return labeledExpand(c.suite, labeledExpand(c.suite, c.secret, "exp", c.schedule, 64), "sec", []byte(context), 32)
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

// encapsulate is ML-KEM-1024, alone or with an ephemeral P-384 exchange (draft-ietf-hpke-pq), with
// fixed randomness.
func encapsulate(public []byte) (enc, shared []byte) {
	lattice, err := mlkem.NewEncapsulationKey1024(public[:1568])
	if err != nil {
		panic(err)
	}
	shared, enc, err = mlkemtest.Encapsulate1024(lattice, filled(7))
	if err != nil {
		panic(err)
	}
	if len(public) == 1568 {
		return enc, shared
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

func unhex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}

// One setup of each key exchange. The second exchange of the full one has the FrodoKEM team's
// vector and RFC 7748's: Go has neither algorithm.
func setups(out string) {
	var frodo struct {
		PrivateKey   string `json:"private_key_hex"`
		Ciphertext   string `json:"ciphertext_hex"`
		SharedSecret string `json:"shared_secret_hex"`
	}
	encoded, err := os.ReadFile(filepath.Join(out, "frodokem-1344-aes.json"))
	if err != nil || json.Unmarshal(encoded, &frodo) != nil {
		panic("frodokem-1344-aes.json")
	}
	boot, inclusion := []byte(`{"fixture":"synthetic boot record"}`), []byte(`{"fixture":"synthetic inclusion"}`)
	bootHash := sha512.Sum512(boot)
	var vectors []map[string]any
	for _, exchange := range exchanges {
		kem, size := hpke.MLKEM1024P384(), 32
		if exchange == ref.MLKEM1024 {
			kem, size = hpke.MLKEM1024(), 64
		}
		seed := make([]byte, size)
		for i := range seed {
			seed[i] = byte(i)
		}
		private, err := kem.NewPrivateKey(seed)
		if err != nil {
			panic(err)
		}
		public := private.PublicKey().Bytes()
		hello := append([]byte("STGS"), byte(exchange), 1, 1)
		hello = append(hello, filled(8)...)
		hello = append(hello, public...)
		var mode byte
		var sent, psk, pskID []byte
		vector := map[string]any{}
		if exchange == ref.Full {
			// RFC 7748, section 6.2, with Alice as the client.
			const alice, bob = "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b", "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
			client, server := ref.X448(unhex(alice), ref.X448BasePoint), ref.X448(unhex(bob), ref.X448BasePoint)
			shared := ref.X448(unhex(alice), server)
			hello = append(hello, unhex(frodo.PrivateKey)[32:][:21520]...)
			hello = append(hello, client...)
			sent = append(unhex(frodo.Ciphertext), server...)
			// HKDF-SHA512's extract step, salted with a domain label, over both secrets, the
			// client's X448 key and what the server sent is HPKE's pre-shared key, and a hash of
			// what the server sent names it.
			name := sha512.Sum512(append([]byte("stogas.e2ee.psk-id.v1\x00"), sent...))
			mode, pskID = 1, name[:]
			psk, err = hkdf.Extract(sha512.New, bytes.Join([][]byte{unhex(frodo.SharedSecret), shared, client, sent}, nil), []byte("stogas.e2ee.psk.v1\x00"))
			if err != nil {
				panic(err)
			}
			vector["x448_private_key_hex"], vector["x448_shared_secret_hex"] = alice, hx(shared)
		}
		info := ref.SetupInfo(hello)
		enc, shared := encapsulate(public)
		// Go's own HPKE confirms the encapsulation and the key schedule in the base mode.
		base, err := hpke.NewRecipient(enc, private, hpke.HKDFSHA512(), hpke.ExportOnly(), info)
		if err != nil {
			panic(err)
		}
		if expected, err := base.Export("check", 32); err != nil || !bytes.Equal(expected, schedule(kem, hpke.ExportOnly(), 0, shared, info, nil, nil).export("check")) {
			panic("the setup's HPKE differs from Go's")
		}
		context := schedule(kem, hpke.ExportOnly(), mode, shared, info, psk, pskID)
		ratchetSeed := []byte("setup " + exchange.Name())
		prefix := append([]byte("STGS"), byte(exchange), 2)
		prefix = append(prefix, filled(2)...)
		prefix = binary.BigEndian.AppendUint32(prefix, 600)
		prefix = append(prefix, enc...)
		prefix = append(prefix, exchange.Keys(ref.Stream(ratchetSeed)).Public...)
		prefix = append(prefix, sent...)
		transcript := ref.SetupTranscript(hello, prefix, bootHash)
		root, confirmation := ref.SetupExports(transcript)
		response := append(prefix, context.export(confirmation)...)
		response = append(response, sessionEvidence(boot, inclusion, bootHash, transcript)...)
		vector["exchange"], vector["seed_hex"], vector["ratchet_seed_hex"] = exchange.Name(), hx(seed), hx(ratchetSeed)
		vector["hello_hex"], vector["response_hex"], vector["root_hex"] = hx(hello), hx(response), hx(context.export(root))
		vectors = append(vectors, vector)
	}
	write(out, "channel-setup.json", map[string]any{"description": "One setup of each key exchange, from Go's standard library: HPKE's key schedule with HKDF-SHA512, checked against Go's own HPKE, and the pre-shared key mode of RFC 9180 for the second exchange. That one has the key pair, ciphertext and shared secret of frodokem-1344-aes.json, and the X448 keys of RFC 7748, section 6.2. The ratchet's seed gives the server's first keys, as in channel-ratchet.json. The SNP report is synthetic and unsigned, and the boot signature a placeholder, so the vectors test the framing and the keys only.", "setups": vectors})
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
	record := map[string]any{"schema": "stogas.node-boot.v1", "platform": ref.Platform, "gateway_release_id": hx(filled(0x11)), "report": b64(report), "report_data": data}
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
	info := []byte("stogas.secret-release.v1")
	enc, shared := encapsulate(recipient.PublicKey().Bytes())
	ciphertext := schedule(recipient.KEM(), hpke.AES256GCM(), 0, shared, info, nil, nil).seal([]byte(aad), canonical(plaintext))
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
		"sealed": map[string]string{"schema": "stogas.boot-provisioning.v1", "boot_sha256": bootHash, "encapsulated_key": b64(enc), "ciphertext": b64(ciphertext)},
	})
}
