package tests

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/address"
	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/identity"
	"github.com/RTann/libsignal-go/protocol/protocol"
	"github.com/RTann/libsignal-go/protocol/ratchet"
	"github.com/RTann/libsignal-go/protocol/session"
)

func testInMemProtocolStore(t *testing.T, random io.Reader) protocol.Store {
	identityKeyPair, err := identity.GenerateKeyPair(random)
	require.NoError(t, err)

	registrationID := uint32(5)

	return protocol.NewInMemStore(identityKeyPair, registrationID)
}

// testSession returns a session with the remote address, backed by a new store holding the record.
// The store is empty if the record is nil.
func testSession(t *testing.T, remote address.Address, record *session.Record) *session.Session {
	t.Helper()

	store := testInMemProtocolStore(t, random)
	if record != nil {
		require.NoError(t, store.SessionStore().Store(t.Context(), remote, record))
	}

	return &session.Session{
		RemoteAddress:     remote,
		SessionStore:      store.SessionStore(),
		PreKeyStore:       store.PreKeyStore(),
		SignedPreKeyStore: store.SignedPreKeyStore(),
		IdentityKeyStore:  store.IdentityStore(),
	}
}

func testInitRecordsV3(t *testing.T, random io.Reader) (*session.Record, *session.Record) {
	aliceIdentity, err := identity.GenerateKeyPair(random)
	require.NoError(t, err)
	bobIdentity, err := identity.GenerateKeyPair(random)
	require.NoError(t, err)

	aliceBaseKey, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)

	bobBaseKey, err := curve.GenerateKeyPair(random)
	require.NoError(t, err)
	bobEphemeralKey := bobBaseKey

	aliceParams := &ratchet.AliceParameters{
		OurIdentityKeyPair: aliceIdentity,
		OurBaseKeyPair:     aliceBaseKey,
		TheirIdentityKey:   bobIdentity.IdentityKey(),
		TheirSignedPreKey:  bobBaseKey.PublicKey(),
		TheirOneTimePreKey: nil,
		TheirRatchetKey:    bobEphemeralKey.PublicKey(),
	}
	aliceSession, err := session.InitializeAliceSessionRecord(random, aliceParams)
	require.NoError(t, err)

	bobParams := &ratchet.BobParameters{
		OurIdentityKeyPair:   bobIdentity,
		OurSignedPreKeyPair:  bobBaseKey,
		OurOneTimePreKeyPair: nil,
		OurRatchetKeyPair:    bobEphemeralKey,
		TheirIdentityKey:     aliceIdentity.IdentityKey(),
		TheirBaseKey:         aliceBaseKey.PublicKey(),
	}
	bobSession, err := session.InitializeBobSessionRecord(bobParams)
	require.NoError(t, err)

	return aliceSession, bobSession
}
