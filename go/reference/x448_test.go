package reference

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestX448MatchesRFC7748(t *testing.T) {
	decode := func(value string) []byte {
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	// Section 5.2, the first single-step vector.
	if got := X448(
		decode("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"),
		decode("06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"),
	); !bytes.Equal(got, decode("ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f")) {
		t.Fatalf("section 5.2: %x", got)
	}
	// Section 6.2, Alice's key pair and shared secret, as the setup fixture holds them.
	var fixture map[string]string
	encoded, err := os.ReadFile("../../tests/fixtures/channel-setup-frodokem-x448.json")
	if err != nil || json.Unmarshal(encoded, &fixture) != nil {
		t.Fatal("channel-setup-frodokem-x448.json")
	}
	alice := decode(fixture["x448_client_private_key_hex"])
	if got := X448(alice, X448BasePoint); !bytes.Equal(got, decode(fixture["x448_client_public_hex"])) {
		t.Fatalf("public key: %x", got)
	}
	if got := X448(alice, decode(fixture["x448_server_public_hex"])); !bytes.Equal(got, decode(fixture["x448_shared_secret_hex"])) {
		t.Fatalf("shared secret: %x", got)
	}
}
