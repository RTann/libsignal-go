// Package ratchet defines the keys and parameters required to perform
// the Double Ratchet algorithm to send and receive encrypted messages.
package ratchet

import (
	"crypto/hkdf"
	"crypto/sha256"
)

const initRootInfo = "WhisperText"

// DeriveKeys derives a root key and chain key based on the secret input
// for the root KDF chain.
func DeriveKeys(secretInput []byte) (RootKey, ChainKey, error) {
	secrets, err := hkdf.Key(sha256.New, secretInput, nil, initRootInfo, 64)
	if err != nil {
		return RootKey{}, ChainKey{}, err
	}

	rootKey, err := NewRootKey(secrets[:32])
	if err != nil {
		return RootKey{}, ChainKey{}, err
	}

	chainKey, err := NewChainKey(secrets[32:], 0)
	if err != nil {
		return RootKey{}, ChainKey{}, err
	}

	return rootKey, chainKey, nil
}
