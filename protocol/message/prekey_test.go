package message

import (
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/identity"
)

func testPreKeyMsg(t testing.TB, signalMsg *Signal) *PreKey {
	t.Helper()
	random := rand.Reader

	identityKeyPair, err := identity.GenerateKeyPair(random)
	require.NoError(t, err)
	baseKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)

	preKey, err := NewPreKey(PreKeyConfig{
		Version:        3,
		RegistrationID: 365,
		PreKeyID:       nil,
		SignedPreKeyID: 97,
		BaseKey:        baseKeyPair.PublicKey(),
		IdentityKey:    identityKeyPair.IdentityKey(),
		Message:        signalMsg,
	})
	require.NoError(t, err)

	return preKey.(*PreKey)
}

func TestPreKey(t *testing.T) {
	msg1 := testPreKeyMsg(t, testSignalMsg(t))

	preKey2, err := NewPreKeyFromBytes(msg1.Bytes())
	require.NoError(t, err)

	msg2 := preKey2.(*PreKey)

	assert.Equal(t, msg1.version, msg2.version)
	assert.Equal(t, msg1.registrationID, msg2.registrationID)
	assert.Equal(t, msg1.preKeyID, msg2.preKeyID)
	assert.Equal(t, msg1.signedPreKeyID, msg2.signedPreKeyID)
	assert.True(t, msg1.baseKey.Equal(msg2.baseKey))
	assert.True(t, msg1.identityKey.Equal(msg2.identityKey))
	assertSignalEquals(t, msg1.message, msg2.message)
	assert.Equal(t, msg1.serialized, msg2.serialized)
}

func TestNewPreKeyFromBytes_InnerMessageTooShort(t *testing.T) {
	for _, msg := range shortSignalMsgs() {
		t.Run(fmt.Sprintf("%d bytes", len(msg)), func(t *testing.T) {
			preKey := testPreKeyMsg(t, &Signal{serialized: msg})
			_, err := NewPreKeyFromBytes(preKey.Bytes())
			assert.ErrorContains(t, err, "message too short")
		})
	}
}

func FuzzNewPreKeyFromBytes(f *testing.F) {
	f.Add(testPreKeyMsg(f, testSignalMsg(f)).Bytes())
	for _, msg := range shortSignalMsgs() {
		f.Add(testPreKeyMsg(f, &Signal{serialized: msg}).Bytes())
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = NewPreKeyFromBytes(data)
	})
}
