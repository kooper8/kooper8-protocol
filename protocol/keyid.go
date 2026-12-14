package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
)

// KeyID is the short, stable fingerprint of a command signing key: hex of
// the first 8 bytes of SHA-256 over the raw public key. The control plane
// puts it in SignedCommand.KeyID and the agent reports the IDs it trusts
// in Hello.TrustedKeyIDs, so both sides must compute it the same way.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}
