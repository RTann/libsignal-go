package session_test

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/RTann/libsignal-go/protocol/address"
	"github.com/RTann/libsignal-go/protocol/curve"
	"github.com/RTann/libsignal-go/protocol/distribution"
	v1 "github.com/RTann/libsignal-go/protocol/generated/v1"
	"github.com/RTann/libsignal-go/protocol/session"
)

var testAddress = address.Address{Name: "+14159999999", DeviceID: 1}

func TestInMemStore_Copies(t *testing.T) {
	ctx := t.Context()
	store := session.NewInMemStore()

	load := func() *session.Record {
		record, exists, err := store.Load(ctx, testAddress)
		require.NoError(t, err)
		require.True(t, exists)
		return record
	}
	change := func(record *session.Record) {
		record.State().SetPreviousCounter(99)
		record.PromoteState(session.NewState(&v1.SessionStructure{PreviousCounter: 100}))
	}
	assertUnchanged := func() {
		t.Helper()
		record := load()
		assert.Equal(t, uint32(2), record.State().PreviousCounter())
		previous, err := record.PreviousStates()
		require.NoError(t, err)
		require.Len(t, previous, 1)
		assert.Equal(t, uint32(1), previous[0].PreviousCounter())
	}

	stored := session.NewRecord(session.NewState(&v1.SessionStructure{PreviousCounter: 1}))
	stored.PromoteState(session.NewState(&v1.SessionStructure{PreviousCounter: 2}))
	require.NoError(t, store.Store(ctx, testAddress, stored))

	change(stored)
	assertUnchanged()

	change(load())
	assertUnchanged()
}

func TestInMemGroupStore_Copies(t *testing.T) {
	ctx := t.Context()
	store := session.NewInMemGroupStore()
	signingKey, err := curve.GenerateKeyPair(rand.Reader)
	require.NoError(t, err)

	newState := func(chainID uint32) *session.GroupState {
		return session.NewGroupState(session.GroupStateConfig{
			ChainID:      chainID,
			ChainKey:     make([]byte, 32),
			SignatureKey: signingKey.PublicKey(),
		})
	}
	load := func() *session.GroupRecord {
		record, exists, err := store.Load(ctx, testAddress, distribution.ID{})
		require.NoError(t, err)
		require.True(t, exists)
		return record
	}
	change := func(record *session.GroupRecord) {
		state := record.StateForChainID(1)
		require.NotNil(t, state)
		state.SetSenderChainKey(state.SenderChainKey().Next())
		require.NoError(t, record.AddState(newState(2)))
	}
	assertUnchanged := func() {
		t.Helper()
		record := load()
		state := record.StateForChainID(1)
		require.NotNil(t, state)
		assert.Zero(t, state.SenderChainKey().Iteration())
		assert.Nil(t, record.StateForChainID(2))
	}

	stored := session.NewGroupRecord()
	require.NoError(t, stored.AddState(newState(1)))
	require.NoError(t, store.Store(ctx, testAddress, distribution.ID{}, stored))

	change(stored)
	assertUnchanged()

	change(load())
	assertUnchanged()
}

func TestInMemStore_Missing(t *testing.T) {
	record, exists, err := session.NewInMemStore().Load(t.Context(), testAddress)
	require.NoError(t, err)
	assert.False(t, exists)
	assert.Nil(t, record)
}

func TestInMemGroupStore_Missing(t *testing.T) {
	record, exists, err := session.NewInMemGroupStore().Load(t.Context(), testAddress, distribution.ID{})
	require.NoError(t, err)
	assert.False(t, exists)
	assert.Nil(t, record)
}
