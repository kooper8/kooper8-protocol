package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// A signature made by the real AWS KMS (ED25519_PH_SHA_512, DIGEST, the
// message's SHA-512), so this cannot drift from what KMS does.
func TestVerifyPrehashedMatchesAWSKMS(t *testing.T) {
	pub, _ := base64.StdEncoding.DecodeString("c0cHULqxWtIWy9s2f6if9iqcuMVuDq51cYADiYxrZxQ=")
	sig, _ := base64.StdEncoding.DecodeString("yEQCc0sTQ0/f8ix+pXSZ7DMl1L9H4xtYR71Pvwjd0UFd2kFqJ99IvKQE/eOt7VG6E3vzWtASXp3aCMpub3UPAg==")
	msg := []byte("oper8 prehash test vector")
	if !VerifyPrehashed(pub, msg, sig) {
		t.Fatal("a KMS signature does not verify")
	}
	if VerifyPrehashed(pub, append(msg, '.'), sig) || ed25519.Verify(pub, msg, sig) {
		t.Fatal("it verifies for another message or as plain Ed25519")
	}
}
