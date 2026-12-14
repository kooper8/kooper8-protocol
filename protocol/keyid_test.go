package protocol

import (
	"crypto/ed25519"
	"testing"
)

// The format is shared with deployed agents and stored pins: changing it
// would make every rotation look unready.
func TestKeyIDIsStable(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if got, want := KeyID(pub), "139e3940e64b5491"; got != want {
		t.Fatalf("KeyID = %s, want %s", got, want)
	}
}
