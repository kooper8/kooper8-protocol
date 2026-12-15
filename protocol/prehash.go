package protocol

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
)

// PrehashOptions are the options of a FeaturePrehash signature: Ed25519ph
// (RFC 8032, HashEdDSA in FIPS 186-5) with an empty context.
func PrehashOptions() *ed25519.Options { return &ed25519.Options{Hash: crypto.SHA512} }

// Prehash is the Ed25519ph prehash of a command payload. The message that
// is signed is SHA-512(payload), and Ed25519ph hashes its message, so the
// payload is hashed twice. That is what AWS KMS does with ED25519_PH_SHA_512:
// it takes a digest and hashes it again.
func Prehash(payload []byte) []byte {
	digest := sha512.Sum512(payload)
	ph := sha512.Sum512(digest[:])
	return ph[:]
}

// VerifyPrehashed reports whether sig is pub's FeaturePrehash signature of
// payload. Ed25519ph is domain separated from Ed25519: a signature of one
// kind never verifies as the other.
func VerifyPrehashed(pub ed25519.PublicKey, payload, sig []byte) bool {
	return ed25519.VerifyWithOptions(pub, Prehash(payload), sig, PrehashOptions()) == nil
}
