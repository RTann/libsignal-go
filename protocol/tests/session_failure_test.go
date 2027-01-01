package tests

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/address"
	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/identity"
	"github.com/RTann/libsignal-go/protocol/message"
	"github.com/RTann/libsignal-go/protocol/perrors"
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

	before := testStoredStates(t, bobSession)
	decrypted, err := bobSession.DecryptMessage(ctx, random, badMAC)
	require.Error(t, err)
	assert.Nil(t, decrypted)
	assert.Equal(t, before, testStoredStates(t, bobSession))

	decrypted, err = bobSession.DecryptMessage(ctx, random, valid)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)
}

func TestDecryptMessage_UntrustedIdentity(t *testing.T) {
	for _, typ := range []message.CiphertextType{message.PreKeyType, message.WhisperType} {
		t.Run(typ.String(), func(t *testing.T) {
			ctx := t.Context()

			alice, bob, _ := testSessionsWithBundle(t)
			testExchange(t, alice, bob, "hello")
			if typ == message.WhisperType {
				// Alice sends pre-key messages until Bob replies.
				testExchange(t, bob, alice, "hi")
			}

			msg, err := alice.EncryptMessage(ctx, []byte("next"))
			require.NoError(t, err)
			require.Equal(t, typ, msg.Type())

			mallory := testInMemProtocolStore(t, random).IdentityStore().KeyPair(ctx).IdentityKey()
			_, err = bob.IdentityKeyStore.Store(ctx, testAliceAddress, mallory)
			require.NoError(t, err)

			before := testStoredStates(t, bob)
			_, err = bob.DecryptMessage(ctx, random, msg)
			require.True(t, perrors.IsErrUntrustedIdentity(err))
			assert.Equal(t, before, testStoredStates(t, bob))
			saved, _, err := bob.IdentityKeyStore.Load(ctx, testAliceAddress)
			require.NoError(t, err)
			assert.True(t, saved.Equal(mallory))
		})
	}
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

	assert.Len(t, testStoredStates(t, bobSession), 3)
}

func TestDecryptMessage_PreKey_LowOrderBaseKey(t *testing.T) {
	ctx := t.Context()

	signedPreKeyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	signedPreKeyID := prekey.ID(22)

	bobSession := testSession(t, testAliceAddress, nil)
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
	require.ErrorContains(t, err, "low order point")
	assert.Empty(t, testStoredStates(t, bobSession))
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

	alice = testSession(t, testBobAddress, nil)
	bob = testSession(t, testAliceAddress, nil)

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

// testStoredStates returns the stored record's serialized states, with the current one first.
func testStoredStates(t *testing.T, s *session.Session) [][]byte {
	t.Helper()

	record, exists, err := s.SessionStore.Load(t.Context(), s.RemoteAddress)
	require.NoError(t, err)
	if !exists {
		return nil
	}

	states := [][]byte{record.State().Bytes()}
	previous, err := record.PreviousStates()
	require.NoError(t, err)
	for _, state := range previous {
		states = append(states, state.Bytes())
	}

	return states
}

func testHasPreKey(t *testing.T, s *session.Session) bool {
	t.Helper()

	_, exists, err := s.PreKeyStore.Load(t.Context(), testPreKeyID)
	require.NoError(t, err)

	return exists
}

func testHasIdentity(t *testing.T, s *session.Session) bool {
	t.Helper()

	_, exists, err := s.IdentityKeyStore.Load(t.Context(), s.RemoteAddress)
	require.NoError(t, err)

	return exists
}

// testReplacePreKey stores a new one-time pre-key under the ID of the one already used.
func testReplacePreKey(t *testing.T, s *session.Session) {
	t.Helper()

	keyPair, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	require.NoError(t, s.PreKeyStore.Store(t.Context(), testPreKeyID, prekey.NewPreKey(testPreKeyID, keyPair)))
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
	require.ErrorContains(t, err, "MAC verification failed")
	assert.False(t, testHasIdentity(t, bob))
	assert.True(t, testHasPreKey(t, bob))
	assert.Empty(t, testStoredStates(t, bob))

	testExchange(t, alice, bob, "the real first message")
	assert.True(t, testHasIdentity(t, bob))
	assert.False(t, testHasPreKey(t, bob))
	assert.Len(t, testStoredStates(t, bob), 1)
}

func TestDecryptMessage_ForgedPreKey_ExistingSession(t *testing.T) {
	ctx := t.Context()

	alice, bob, _ := testSessionsWithBundle(t)
	first := testExchange(t, alice, bob, "hello")
	testExchange(t, bob, alice, "hi")

	testReplacePreKey(t, bob)

	before := testStoredStates(t, bob)
	_, err := bob.DecryptMessage(ctx, random, testForgedPreKey(t, first.(*message.PreKey).IdentityKey(), bob.IdentityKeyStore.KeyPair(ctx).IdentityKey()))
	require.ErrorContains(t, err, "MAC verification failed")
	assert.Equal(t, before, testStoredStates(t, bob))
	assert.True(t, testHasPreKey(t, bob))

	testExchange(t, bob, alice, "still readable")
}

var errStore = errors.New("store failed")

// The aliases keep an embedded store's field name from clashing with its Store method.
type (
	sessionStore  = session.Store
	identityStore = identity.Store
)

type failingSessionStore struct{ sessionStore }

func (failingSessionStore) Store(context.Context, address.Address, *session.Record) error {
	return errStore
}

type failingIdentityStore struct{ identityStore }

func (failingIdentityStore) Store(context.Context, address.Address, identity.Key) (bool, error) {
	return false, errStore
}

func TestDecryptMessage_PreKey_RetryAfterStoreFailure(t *testing.T) {
	for name, breakStore := range map[string]func(*session.Session){
		"identity": func(s *session.Session) { s.IdentityKeyStore = failingIdentityStore{s.IdentityKeyStore} },
		"session":  func(s *session.Session) { s.SessionStore = failingSessionStore{s.SessionStore} },
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()

			alice, bob, _ := testSessionsWithBundle(t)
			msg, err := alice.EncryptMessage(ctx, []byte("hello"))
			require.NoError(t, err)

			broken := *bob
			breakStore(&broken)
			_, err = broken.DecryptMessage(ctx, random, msg)
			require.ErrorIs(t, err, errStore)
			assert.Empty(t, testStoredStates(t, bob))
			assert.True(t, testHasPreKey(t, bob))

			decrypted, err := bob.DecryptMessage(ctx, random, msg)
			require.NoError(t, err)
			assert.Equal(t, "hello", string(decrypted))
			assert.False(t, testHasPreKey(t, bob))
		})
	}
}

func TestDecryptMessage_PreKey_ExistingSessionWrongIdentity(t *testing.T) {
	ctx := t.Context()

	alice, bob, _ := testSessionsWithBundle(t)
	testExchange(t, alice, bob, "hello")

	next, err := alice.EncryptMessage(ctx, []byte("next"))
	require.NoError(t, err)
	valid := next.(*message.PreKey)
	mallory := testInMemProtocolStore(t, random).IdentityStore().KeyPair(ctx).IdentityKey()

	wrongIdentity := testPreKeyMessage(t, valid.BaseKey(), mallory, valid.Message())
	before := testStoredStates(t, bob)

	_, err = bob.DecryptMessage(ctx, random, wrongIdentity)
	require.ErrorContains(t, err, "identity key does not match the existing session")
	assert.Equal(t, before, testStoredStates(t, bob))

	// Without a saved identity, any identity key is trusted.
	require.NoError(t, bob.IdentityKeyStore.Clear())
	_, err = bob.DecryptMessage(ctx, random, wrongIdentity)
	require.ErrorContains(t, err, "identity key does not match the existing session")
	assert.Equal(t, before, testStoredStates(t, bob))
	assert.False(t, testHasIdentity(t, bob))

	decrypted, err := bob.DecryptMessage(ctx, random, valid)
	require.NoError(t, err)
	assert.Equal(t, "next", string(decrypted))
}

func TestDecryptMessage_PreKey_ExistingSessionWrongVersion(t *testing.T) {
	ctx := t.Context()

	alice, bob, _ := testSessionsWithBundle(t)
	first := testExchange(t, alice, bob, "hello").(*message.PreKey)

	signal, err := message.NewSignal(message.SignalConfig{
		Version:             message.CiphertextVersion + 1,
		MACKey:              make([]byte, 32),
		SenderRatchetKey:    first.Message().SenderRatchetKey(),
		Counter:             1,
		Ciphertext:          make([]byte, 16),
		SenderIdentityKey:   first.IdentityKey(),
		ReceiverIdentityKey: bob.IdentityKeyStore.KeyPair(ctx).IdentityKey(),
	})
	require.NoError(t, err)

	before := testStoredStates(t, bob)
	_, err = bob.DecryptMessage(ctx, random, testPreKeyMessage(t, first.BaseKey(), first.IdentityKey(), signal.(*message.Signal)))
	require.ErrorContains(t, err, "unrecognized message version")
	assert.Equal(t, before, testStoredStates(t, bob))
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

	before := testStoredStates(t, bob)
	_, err = bob.DecryptMessage(ctx, random, testPreKeyMessage(t, older.BaseKey(), older.IdentityKey(), valid.Message()))
	require.ErrorContains(t, err, "MAC verification failed")
	assert.Equal(t, before, testStoredStates(t, bob))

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
	testReplacePreKey(t, bob)
	decrypted, err := bob.DecryptMessage(ctx, random, delayed)
	require.NoError(t, err)
	assert.Equal(t, "delayed", string(decrypted))

	assert.Len(t, testStoredStates(t, bob), 2)
	assert.True(t, testHasPreKey(t, bob))
}
