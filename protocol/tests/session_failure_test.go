package tests

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/address"
	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/message"
	"github.com/RTann/libsignal-go/protocol/prekey"
	"github.com/RTann/libsignal-go/protocol/session"
)

var (
	testAliceAddress = address.Address{Name: "+14159999999", DeviceID: 1}
	testBobAddress   = address.Address{Name: "+14158888888", DeviceID: 1}
)

func TestDecryptMessage_BadMAC(t *testing.T) {
	ctx := t.Context()

	aliceRecord, bobRecord := testInitRecordsV3(t, random)
	aliceSession := testSession(t, testBobAddress, aliceRecord)
	bobSession := testSession(t, testAliceAddress, bobRecord)

	plaintext := []byte("attack at dawn")
	valid, err := aliceSession.EncryptMessage(ctx, plaintext)
	require.NoError(t, err)

	// The MAC is at the end of the message.
	serialized := bytes.Clone(valid.Bytes())
	serialized[len(serialized)-1] ^= 1
	badMAC, err := message.NewSignalFromBytes(serialized)
	require.NoError(t, err)

	before := bobRecord.State().Clone().Bytes()
	decrypted, err := bobSession.DecryptMessage(ctx, random, badMAC)
	require.Error(t, err)
	assert.Nil(t, decrypted)
	assert.Equal(t, before, bobRecord.State().Bytes())

	decrypted, err = bobSession.DecryptMessage(ctx, random, valid)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)
}

func TestDecryptMessage_PreviousSession(t *testing.T) {
	ctx := t.Context()

	aliceRecord, bobRecord := testInitRecordsV3(t, random)
	for range 2 {
		_, newer := testInitRecordsV3(t, random)
		bobRecord.PromoteState(newer.State())
	}
	aliceSession := testSession(t, testBobAddress, aliceRecord)
	bobSession := testSession(t, testAliceAddress, bobRecord)

	plaintext := []byte("sent before the newer sessions")
	ciphertext, err := aliceSession.EncryptMessage(ctx, plaintext)
	require.NoError(t, err)

	decrypted, err := bobSession.DecryptMessage(ctx, random, ciphertext)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)

	previous, err := bobRecord.PreviousStates()
	require.NoError(t, err)
	assert.Len(t, previous, 2)
}

func TestProcessPreKey_LowOrderBaseKey(t *testing.T) {
	ctx := t.Context()

	signedPreKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	signedPreKeyID := prekey.ID(22)

	record := session.NewRecord(nil)
	bobSession := testSession(t, testAliceAddress, record)
	require.NoError(t, bobSession.SignedPreKeyStore.Store(ctx, signedPreKeyID, prekey.NewSigned(signedPreKeyID, 42, signedPreKeyPair, nil)))

	lowOrderKey, err := curve.NewPublicKey(append([]byte{byte(curve.DJB)}, make([]byte, curve.PublicKeySize)...))
	require.NoError(t, err)
	msg, err := message.NewPreKey(message.PreKeyConfig{
		Version:        message.CiphertextVersion,
		SignedPreKeyID: signedPreKeyID,
		BaseKey:        lowOrderKey,
		IdentityKey:    testInMemProtocolStore(t, random).IdentityStore().KeyPair(ctx).IdentityKey(),
		Message:        new(message.Signal),
	})
	require.NoError(t, err)

	_, err = bobSession.ProcessPreKey(ctx, record, msg.(*message.PreKey))
	require.Error(t, err)
	assert.Nil(t, record.State())
}
