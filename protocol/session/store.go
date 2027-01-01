package session

import (
	"context"

	"github.com/RTann/libsignal-go/protocol/address"
	"github.com/RTann/libsignal-go/protocol/distribution"
)

// Store defines a session store.
//
// Load must return a copy of the stored record, and Store must save a copy of the given one.
// Callers may modify a record and then drop it without storing it.
type Store interface {
	Load(ctx context.Context, address address.Address) (*Record, bool, error)
	Store(ctx context.Context, address address.Address, record *Record) error
}

// GroupStore defines a group session store.
//
// It must copy records in the same way as Store.
type GroupStore interface {
	Load(ctx context.Context, sender address.Address, distributionID distribution.ID) (*GroupRecord, bool, error)
	Store(ctx context.Context, sender address.Address, distributionID distribution.ID, record *GroupRecord) error
}
