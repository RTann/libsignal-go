package message

import (
	"crypto/rand"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/identity"
)

func testSignalMsg(t testing.TB) *Signal {
	t.Helper()
	random := rand.Reader

	macKey := make([]byte, 32)
	_, err := io.ReadFull(random, macKey)
	require.NoError(t, err)

	ciphertext := make([]byte, 20)
	_, err = io.ReadFull(random, ciphertext)
	require.NoError(t, err)

	senderRatchetKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	senderIdentityKeyPair, err := identity.GenerateKeyPair(random)
	require.NoError(t, err)
	receiverIdentityKeyPair, err := identity.GenerateKeyPair(random)
	require.NoError(t, err)

	signal, err := NewSignal(SignalConfig{
		Version:             3,
		MACKey:              macKey,
		SenderRatchetKey:    senderRatchetKeyPair.PublicKey(),
		PreviousCounter:     41,
		Counter:             42,
		Ciphertext:          ciphertext,
		SenderIdentityKey:   senderIdentityKeyPair.IdentityKey(),
		ReceiverIdentityKey: receiverIdentityKeyPair.IdentityKey(),
	})
	require.NoError(t, err)

	return signal.(*Signal)
}

func assertSignalEquals(t *testing.T, a, b *Signal) {
	assert.Equal(t, a.version, b.version)
	assert.True(t, a.senderRatchetKey.Equal(b.senderRatchetKey))
	assert.Equal(t, a.counter, b.counter)
	assert.Equal(t, a.previousCounter, b.previousCounter)
	assert.Equal(t, a.ciphertext, b.ciphertext)
	assert.Equal(t, a.serialized, b.serialized)
}

func TestSignal(t *testing.T) {
	msg1 := testSignalMsg(t)
	msg2, err := NewSignalFromBytes(msg1.Bytes())
	assert.NoError(t, err)
	assertSignalEquals(t, msg1, msg2.(*Signal))
}

// shortSignalMsgs returns one message of each length too short to hold a version and a MAC.
func shortSignalMsgs() [][]byte {
	full := make([]byte, 1+macSize)
	full[0] = CiphertextVersion<<4 | CiphertextVersion
	var msgs [][]byte
	for n := range full {
		msgs = append(msgs, full[:n])
	}
	return msgs
}

func TestNewSignalFromBytes_TooShort(t *testing.T) {
	for _, msg := range shortSignalMsgs() {
		t.Run(fmt.Sprintf("%d bytes", len(msg)), func(t *testing.T) {
			_, err := NewSignalFromBytes(msg)
			assert.ErrorContains(t, err, "message too short")
		})
	}
}

func FuzzNewSignalFromBytes(f *testing.F) {
	f.Add(testSignalMsg(f).Bytes())
	for _, msg := range shortSignalMsgs() {
		f.Add(msg)
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = NewSignalFromBytes(data)
	})
}
