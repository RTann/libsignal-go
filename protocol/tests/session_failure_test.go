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

func TestDecryptMessage_BadMAC(t *testing.T) {
	ctx := t.Context()

	aliceAddress := address.Address{Name: "+14159999999", DeviceID: 1}
	bobAddress := address.Address{Name: "+14158888888", DeviceID: 1}

	aliceRecord, bobRecord := testInitRecordsV3(t, random)
	aliceStore := testInMemProtocolStore(t, random)
	bobStore := testInMemProtocolStore(t, random)
	require.NoError(t, aliceStore.SessionStore().Store(ctx, bobAddress, aliceRecord))
	require.NoError(t, bobStore.SessionStore().Store(ctx, aliceAddress, bobRecord))

	aliceSession := &session.Session{
		RemoteAddress:    bobAddress,
		SessionStore:     aliceStore.SessionStore(),
		IdentityKeyStore: aliceStore.IdentityStore(),
	}
	bobSession := &session.Session{
		RemoteAddress:    aliceAddress,
		SessionStore:     bobStore.SessionStore(),
		IdentityKeyStore: bobStore.IdentityStore(),
	}

	plaintext := []byte("attack at dawn")
	valid, err := aliceSession.EncryptMessage(ctx, plaintext)
	require.NoError(t, err)

	// The MAC is at the end of the message.
	serialized := bytes.Clone(valid.Bytes())
	serialized[len(serialized)-1] ^= 1
	badMAC, err := message.NewSignalFromBytes(serialized)
	require.NoError(t, err)

	decrypted, err := bobSession.DecryptMessage(ctx, random, badMAC)
	assert.Error(t, err)
	assert.Nil(t, decrypted)

	decrypted, err = bobSession.DecryptMessage(ctx, random, valid)
	require.NoError(t, err, "a rejected message must not affect the session")
	assert.Equal(t, plaintext, decrypted)
}

func TestDecryptMessage_LowOrderBaseKey(t *testing.T) {
	ctx := t.Context()

	aliceAddress := address.Address{Name: "+14159999999", DeviceID: 1}
	bobAddress := address.Address{Name: "+14158888888", DeviceID: 1}

	aliceRecord, _ := testInitRecordsV3(t, random)
	aliceStore := testInMemProtocolStore(t, random)
	bobStore := testInMemProtocolStore(t, random)
	require.NoError(t, aliceStore.SessionStore().Store(ctx, bobAddress, aliceRecord))

	signedPreKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	signedPreKeyID := prekey.ID(22)
	require.NoError(t, bobStore.SignedPreKeyStore().Store(ctx, signedPreKeyID, prekey.NewSigned(signedPreKeyID, 42, signedPreKeyPair, nil)))

	aliceSession := &session.Session{
		RemoteAddress:    bobAddress,
		SessionStore:     aliceStore.SessionStore(),
		IdentityKeyStore: aliceStore.IdentityStore(),
	}
	inner, err := aliceSession.EncryptMessage(ctx, []byte("hello"))
	require.NoError(t, err)

	lowOrderKey, err := curve.NewPublicKey(append([]byte{byte(curve.DJB)}, make([]byte, curve.PublicKeySize)...))
	require.NoError(t, err)
	msg, err := message.NewPreKey(message.PreKeyConfig{
		Version:        message.CiphertextVersion,
		SignedPreKeyID: signedPreKeyID,
		BaseKey:        lowOrderKey,
		IdentityKey:    aliceStore.IdentityStore().KeyPair(ctx).IdentityKey(),
		Message:        inner.(*message.Signal),
	})
	require.NoError(t, err)

	bobSession := &session.Session{
		RemoteAddress:     aliceAddress,
		SessionStore:      bobStore.SessionStore(),
		PreKeyStore:       bobStore.PreKeyStore(),
		SignedPreKeyStore: bobStore.SignedPreKeyStore(),
		IdentityKeyStore:  bobStore.IdentityStore(),
	}
	decrypted, err := bobSession.DecryptMessage(ctx, random, msg)
	assert.Error(t, err)
	assert.Nil(t, decrypted)

	_, exists, err := bobStore.SessionStore().Load(ctx, aliceAddress)
	require.NoError(t, err)
	assert.False(t, exists)
}
