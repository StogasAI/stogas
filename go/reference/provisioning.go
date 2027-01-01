package reference

import "errors"

// The delivery of a boot's secrets: one step of a key exchange to the keys in the boot's document,
// whose secret encrypts one message.

const provisioningExchange = MLKEM1024X448SNTRUP1277

// ProvisioningKeys derives the keys of a boot from their seed.
func ProvisioningKeys(seed []byte) *Keys { return provisioningExchange.Keys(Stream(seed)) }

func bootSecretsLabel(boot [64]byte) string { return ":BootSecrets" + string(boot[:]) }

// SealBootSecrets seals a message to the public keys of the boot with this hash. It returns the
// sender's public keys with its ciphertexts for the boot's, and the encrypted message.
func SealBootSecrets(public []byte, boot [64]byte, plaintext []byte, random Random) (encapsulated, sealed []byte) {
	keys, ciphertexts, step := provisioningExchange.send(nil, public, bootSecretsLabel(boot), random)
	return append(keys.Public, ciphertexts...), gcm(step.secret).Seal(nil, nonce(0), plaintext, nil)
}

// OpenBootSecrets opens what SealBootSecrets returns.
func OpenBootSecrets(keys *Keys, boot [64]byte, encapsulated, sealed []byte) ([]byte, error) {
	size := provisioningExchange.PublicBytes()
	if len(encapsulated) != size+provisioningExchange.CiphertextBytes() {
		return nil, errors.New("invalid encapsulated key")
	}
	step := provisioningExchange.receive(nil, keys, encapsulated[:size], encapsulated[size:], bootSecretsLabel(boot))
	return gcm(step.secret).Open(nil, nonce(0), sealed, nil)
}
