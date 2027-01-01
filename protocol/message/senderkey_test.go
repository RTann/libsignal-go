package message

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/distribution"
)

func testSenderKeyMsg(t testing.TB) *SenderKey {
	t.Helper()
	signatureKeyPair, err := curve.GenerateKeyPair(rand.Reader)
	require.NoError(t, err)

	senderKey, err := NewSenderKey(rand.Reader, SenderKeyConfig{
		Version:      SenderKeyVersion,
		DistID:       distribution.MustParse("d1d1d1d1-7000-11eb-b32a-33b8a8a487a6"),
		ChainID:      42,
		Iteration:    7,
		Ciphertext:   []byte{1, 2, 3},
		SignatureKey: signatureKeyPair.PrivateKey(),
	})
	require.NoError(t, err)

	return senderKey
}

func TestSenderKey(t *testing.T) {
	senderKey1 := testSenderKeyMsg(t)

	senderKey2, err := NewSenderKeyFromBytes(senderKey1.Bytes())
	require.NoError(t, err)

	assert.Equal(t, senderKey1.version, senderKey2.version)
	assert.Equal(t, senderKey1.distID, senderKey2.distID)
	assert.Equal(t, senderKey1.chainID, senderKey2.chainID)
	assert.Equal(t, senderKey1.iteration, senderKey2.iteration)
	assert.Equal(t, senderKey1.ciphertext, senderKey2.ciphertext)
	assert.Equal(t, senderKey1.serialized, senderKey2.serialized)
}

func FuzzNewSenderKeyFromBytes(f *testing.F) {
	f.Add(testSenderKeyMsg(f).Bytes())
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = NewSenderKeyFromBytes(data)
	})
}

func FuzzNewSenderKeyDistributionFromBytes(f *testing.F) {
	signingKeyPair, err := curve.GenerateKeyPair(rand.Reader)
	require.NoError(f, err)

	msg, err := NewSenderKeyDistribution(SenderKeyDistConfig{
		Version:    SenderKeyVersion,
		DistID:     distribution.MustParse("d1d1d1d1-7000-11eb-b32a-33b8a8a487a6"),
		ChainID:    42,
		Iteration:  7,
		ChainKey:   make([]byte, 32),
		SigningKey: signingKeyPair.PublicKey(),
	})
	require.NoError(f, err)

	f.Add(msg.Bytes())
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = NewSenderKeyDistributionFromBytes(data)
	})
}
