package e2e

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// WGKeyPair holds a WireGuard X25519 private and public key pair.
type WGKeyPair struct {
	PrivateKey string // Base64-encoded 32-byte key
	PublicKey  string // Base64-encoded 32-byte key
}

// GenerateWGKeyPair generates a Curve25519 key pair compatible with WireGuard.
func GenerateWGKeyPair() (WGKeyPair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return WGKeyPair{}, fmt.Errorf("read random bytes: %w", err)
	}
	// Standard RFC 7748 clamping
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	key, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return WGKeyPair{}, fmt.Errorf("derive x25519 key: %w", err)
	}

	return WGKeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	}, nil
}
