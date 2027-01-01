package tests

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/address"
	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/identity"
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

	before := testLoadRecord(t, bobSession).State().Bytes()
	decrypted, err := bobSession.DecryptMessage(ctx, random, badMAC)
	require.Error(t, err)
	assert.Nil(t, decrypted)
	assert.Equal(t, before, testLoadRecord(t, bobSession).State().Bytes())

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

	previous, err := testLoadRecord(t, bobSession).PreviousStates()
	require.NoError(t, err)
	assert.Len(t, previous, 2)
}

func TestDecryptMessage_PreKey_LowOrderBaseKey(t *testing.T) {
	ctx := t.Context()

	signedPreKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	signedPreKeyID := prekey.ID(22)

	bobSession := testSession(t, testAliceAddress, session.NewRecord(nil))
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

	_, err = bobSession.DecryptMessage(ctx, random, msg)
	require.Error(t, err)
	assert.Nil(t, testLoadRecord(t, bobSession).State())
}

const (
	testPreKeyID       = prekey.ID(31337)
	testSignedPreKeyID = prekey.ID(22)
)

// testSessionsWithBundle returns sessions for Alice and Bob in which
// Alice has processed Bob's pre-key bundle, but has not sent a message yet.
func testSessionsWithBundle(t *testing.T) (alice, bob *session.Session, bundle *prekey.Bundle) {
	t.Helper()
	ctx := t.Context()

	alice = testSession(t, testBobAddress, session.NewRecord(nil))
	bob = testSession(t, testAliceAddress, session.NewRecord(nil))

	preKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	signedPreKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	bobKeyPair := bob.IdentityKeyStore.KeyPair(ctx)
	signature, err := bobKeyPair.PrivateKey().Sign(random, signedPreKeyPair.PublicKey().Bytes())
	require.NoError(t, err)

	require.NoError(t, bob.PreKeyStore.Store(ctx, testPreKeyID, prekey.NewPreKey(testPreKeyID, preKeyPair)))
	require.NoError(t, bob.SignedPreKeyStore.Store(ctx, testSignedPreKeyID, prekey.NewSigned(testSignedPreKeyID, 42, signedPreKeyPair, signature)))

	bundle = &prekey.Bundle{
		RegistrationID:        bob.IdentityKeyStore.LocalRegistrationID(ctx),
		DeviceID:              1,
		PreKeyID:              new(testPreKeyID),
		PreKeyPublic:          preKeyPair.PublicKey(),
		SignedPreKeyID:        testSignedPreKeyID,
		SignedPreKeyPublic:    signedPreKeyPair.PublicKey(),
		SignedPreKeySignature: signature,
		IdentityKey:           bobKeyPair.IdentityKey(),
	}
	require.NoError(t, alice.ProcessPreKeyBundle(ctx, random, bundle))

	return alice, bob, bundle
}

// testForgedPreKey returns a pre-key message that claims the given identity,
// made without the matching private key.
func testForgedPreKey(t *testing.T, claimed, receiver identity.Key) *message.PreKey {
	t.Helper()

	baseKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	signal, err := message.NewSignal(message.SignalConfig{
		Version:             message.CiphertextVersion,
		MACKey:              make([]byte, 32),
		SenderRatchetKey:    baseKeyPair.PublicKey(),
		Ciphertext:          make([]byte, 16),
		SenderIdentityKey:   claimed,
		ReceiverIdentityKey: receiver,
	})
	require.NoError(t, err)

	return testPreKeyMessage(t, baseKeyPair.PublicKey(), claimed, signal.(*message.Signal))
}

func testPreKeyMessage(t *testing.T, baseKey curve.PublicKey, sender identity.Key, signal *message.Signal) *message.PreKey {
	t.Helper()

	msg, err := message.NewPreKey(message.PreKeyConfig{
		Version:        message.CiphertextVersion,
		PreKeyID:       new(testPreKeyID),
		SignedPreKeyID: testSignedPreKeyID,
		BaseKey:        baseKey,
		IdentityKey:    sender,
		Message:        signal,
	})
	require.NoError(t, err)

	return msg.(*message.PreKey)
}

func testLoadRecord(t *testing.T, s *session.Session) *session.Record {
	t.Helper()

	record, exists, err := s.SessionStore.Load(t.Context(), s.RemoteAddress)
	require.NoError(t, err)
	require.True(t, exists)

	return record
}

func testExchange(t *testing.T, from, to *session.Session, plaintext string) message.Ciphertext {
	t.Helper()

	msg, err := from.EncryptMessage(t.Context(), []byte(plaintext))
	require.NoError(t, err)
	decrypted, err := to.DecryptMessage(t.Context(), random, msg)
	require.NoError(t, err)
	require.Equal(t, plaintext, string(decrypted))

	return msg
}

func TestDecryptMessage_ForgedPreKey_NewContact(t *testing.T) {
	ctx := t.Context()

	alice, bob, _ := testSessionsWithBundle(t)
	mallory := testInMemProtocolStore(t, random).IdentityStore().KeyPair(ctx).IdentityKey()

	_, err := bob.DecryptMessage(ctx, random, testForgedPreKey(t, mallory, bob.IdentityKeyStore.KeyPair(ctx).IdentityKey()))
	require.Error(t, err)

	_, exists, err := bob.IdentityKeyStore.Load(ctx, testAliceAddress)
	require.NoError(t, err)
	assert.False(t, exists, "identity key was saved")
	_, exists, err = bob.PreKeyStore.Load(ctx, testPreKeyID)
	require.NoError(t, err)
	assert.True(t, exists, "one-time pre-key was deleted")
	assert.Nil(t, testLoadRecord(t, bob).State())

	testExchange(t, alice, bob, "the real first message")

	_, exists, err = bob.PreKeyStore.Load(ctx, testPreKeyID)
	require.NoError(t, err)
	assert.False(t, exists, "one-time pre-key was kept")
}

func TestDecryptMessage_ForgedPreKey_ExistingSession(t *testing.T) {
	ctx := t.Context()

	alice, bob, _ := testSessionsWithBundle(t)
	first := testExchange(t, alice, bob, "hello")
	testExchange(t, bob, alice, "hi")

	// Restore the one-time pre-key so the forgery is rejected for its MAC.
	preKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	require.NoError(t, bob.PreKeyStore.Store(ctx, testPreKeyID, prekey.NewPreKey(testPreKeyID, preKeyPair)))

	before := testLoadRecord(t, bob).State().Bytes()
	_, err = bob.DecryptMessage(ctx, random, testForgedPreKey(t, first.(*message.PreKey).IdentityKey(), bob.IdentityKeyStore.KeyPair(ctx).IdentityKey()))
	require.Error(t, err)

	after := testLoadRecord(t, bob)
	assert.Equal(t, before, after.State().Bytes())
	previous, err := after.PreviousStates()
	require.NoError(t, err)
	assert.Empty(t, previous)

	testExchange(t, bob, alice, "still readable")
}

func TestDecryptMessage_PreKey_ExistingSessionWrongIdentity(t *testing.T) {
	ctx := t.Context()

	alice, bob, _ := testSessionsWithBundle(t)
	testExchange(t, alice, bob, "hello")

	next, err := alice.EncryptMessage(ctx, []byte("next"))
	require.NoError(t, err)
	valid := next.(*message.PreKey)
	mallory := testInMemProtocolStore(t, random).IdentityStore().KeyPair(ctx).IdentityKey()

	// Without a saved identity, any identity key is trusted.
	require.NoError(t, bob.IdentityKeyStore.Clear())
	before := testLoadRecord(t, bob).State().Bytes()
	_, err = bob.DecryptMessage(ctx, random, testPreKeyMessage(t, valid.BaseKey(), mallory, valid.Message()))
	require.Error(t, err)

	assert.Equal(t, before, testLoadRecord(t, bob).State().Bytes())
	_, exists, err := bob.IdentityKeyStore.Load(ctx, testAliceAddress)
	require.NoError(t, err)
	assert.False(t, exists, "identity key was saved")

	decrypted, err := bob.DecryptMessage(ctx, random, valid)
	require.NoError(t, err)
	assert.Equal(t, "next", string(decrypted))
}

func TestDecryptMessage_PreKey_OnlyMatchingSession(t *testing.T) {
	ctx := t.Context()

	alice, bob, bundle := testSessionsWithBundle(t)
	older := testExchange(t, alice, bob, "older session").(*message.PreKey)

	bundle.PreKeyID, bundle.PreKeyPublic = nil, nil
	require.NoError(t, alice.ProcessPreKeyBundle(ctx, random, bundle))
	testExchange(t, alice, bob, "newer session")

	next, err := alice.EncryptMessage(ctx, []byte("next"))
	require.NoError(t, err)
	valid := next.(*message.PreKey)

	_, err = bob.DecryptMessage(ctx, random, testPreKeyMessage(t, older.BaseKey(), older.IdentityKey(), valid.Message()))
	require.Error(t, err)

	decrypted, err := bob.DecryptMessage(ctx, random, valid)
	require.NoError(t, err)
	assert.Equal(t, "next", string(decrypted))
}

func TestDecryptMessage_PreKey_PreviousSession(t *testing.T) {
	ctx := t.Context()

	alice, bob, bundle := testSessionsWithBundle(t)
	testExchange(t, alice, bob, "older session")
	delayed, err := alice.EncryptMessage(ctx, []byte("delayed"))
	require.NoError(t, err)

	bundle.PreKeyID, bundle.PreKeyPublic = nil, nil
	require.NoError(t, alice.ProcessPreKeyBundle(ctx, random, bundle))
	testExchange(t, alice, bob, "newer session")

	// The older session's one-time pre-key is gone, so this only works with the saved session.
	decrypted, err := bob.DecryptMessage(ctx, random, delayed)
	require.NoError(t, err)
	assert.Equal(t, "delayed", string(decrypted))

	previous, err := testLoadRecord(t, bob).PreviousStates()
	require.NoError(t, err)
	assert.Len(t, previous, 1)
}
