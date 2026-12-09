package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// NewDerivedAddress creates a new address for a given account and key scope.
func (s *Store) NewDerivedAddress(ctx context.Context,
	params db.NewDerivedAddressParams) (*db.AddressInfo, error) {

	// Reuse the durable allocator so a single request also skips unavailable
	// children and preserves terminal counter progress.
	addresses, err := s.NewDerivedAddresses(ctx, params, 1)
	if err != nil {
		return nil, err
	}

	return &addresses[0], nil
}

// NewDerivedAddresses commits batches under the counter lock, skipping owned
// scripts in the same transaction to preserve raw-import metadata.
func (s *Store) NewDerivedAddresses(ctx context.Context,
	params db.NewDerivedAddressParams, count uint32) ([]db.AddressInfo, error) {

	var (
		addresses []db.AddressInfo
		exhausted bool
	)

	write := func(qtx *sqlc.Queries, counters *db.AccountCounters) error {
		var err error

		addresses, exhausted, err = db.NewDerivedAddressesWithOps(
			ctx, params, count,
			newDerivedAddressOps{q: qtx, counters: counters},
			s.deriveAddress,
		)

		return err
	}

	err := s.execCounterWrite(ctx, params.WalletID, write)
	if err != nil {
		return nil, err
	}

	if exhausted {
		return nil, db.ErrMaxAddressIndexReached
	}

	return addresses, nil
}

// OldestUnusedOrNewAddress reads the oldest unused child first so a hit never
// waits on allocation. A miss repeats the lookup in a write transaction that
// LockAccount serializes with allocation, and allocates there when the branch
// is still empty.
func (s *Store) OldestUnusedOrNewAddress(ctx context.Context,
	params db.NewDerivedAddressParams) (*db.AddressInfo, error) {

	var oldest *db.AddressInfo

	err := s.execRead(ctx, func(q *sqlc.Queries) error {
		var err error

		oldest, err = db.OldestUnusedDerivedAddressWithOps(
			ctx, params, newDerivedAddressOps{q: q},
		)

		// A miss is the expected trigger for the write path, not a failed
		// read.
		if errors.Is(err, db.ErrAddressNotFound) {
			return nil
		}

		return err
	})
	if err != nil {
		return nil, err
	}

	if oldest != nil {
		return oldest, nil
	}

	var exhausted bool

	write := func(qtx *sqlc.Queries, counters *db.AccountCounters) error {
		var err error

		oldest, exhausted, err = db.OldestUnusedOrNewDerivedAddressWithOps(
			ctx, params, newDerivedAddressOps{q: qtx, counters: counters},
			s.deriveAddress,
		)

		return err
	}

	err = s.execCounterWrite(ctx, params.WalletID, write)
	if err != nil {
		return nil, err
	}

	if exhausted {
		return nil, db.ErrMaxAddressIndexReached
	}

	return oldest, nil
}

// newDerivedAddressOps adapts PostgreSQL sqlc queries to the shared
// NewDerivedAddress workflow.
type newDerivedAddressOps struct {
	q *sqlc.Queries

	// counters collects the branch counters a write advances. Reads leave
	// it nil.
	counters *db.AccountCounters
}

// Verify newDerivedAddressOps implements db.UnusedDerivedAddressOps.
var _ db.UnusedDerivedAddressOps = newDerivedAddressOps{}

// GetAccount implements db.NewDerivedAddressOps.
func (o newDerivedAddressOps) GetAccount(ctx context.Context,
	key db.AccountLookupKey) (db.DerivedAddressAccount, error) {

	// A numbered selector is resolved under the same transaction as the
	// counter update; renaming the account cannot redirect allocation.
	var (
		row sqlc.GetAccountByWalletScopeAndNameRow
		err error
	)
	if key.AccountNumber != nil {
		var numbered sqlc.GetAccountByWalletScopeAndNumberRow

		numbered, err = o.q.GetAccountByWalletScopeAndNumber(
			ctx, sqlc.GetAccountByWalletScopeAndNumberParams{
				WalletID:      key.WalletID,
				Purpose:       key.Purpose,
				CoinType:      key.CoinType,
				AccountNumber: db.NullableUint32ToSQLInt64(key.AccountNumber),
			},
		)

		row = sqlc.GetAccountByWalletScopeAndNameRow(numbered)
	} else {
		row, err = o.q.GetAccountByWalletScopeAndName(
			ctx, sqlc.GetAccountByWalletScopeAndNameParams{
				WalletID:    key.WalletID,
				Purpose:     key.Purpose,
				CoinType:    key.CoinType,
				AccountName: key.AccountName,
			},
		)
	}

	if errors.Is(err, sql.ErrNoRows) {
		return db.DerivedAddressAccount{}, db.ErrAccountNotFound
	}

	if err != nil {
		return db.DerivedAddressAccount{}, err
	}

	addrSchema, err := db.DerivedAddressAccountSchema(
		row.InternalTypeID, row.ExternalTypeID,
	)
	if err != nil {
		return db.DerivedAddressAccount{}, err
	}

	// Receiving admission uses this same account read before allocating,
	// avoiding a separate policy lookup in the public API.
	return db.DerivedAddressAccount{
		NoChainSync:       row.NoChainSync,
		AccountID:         row.ID,
		AccountNumber:     row.AccountNumber,
		AccountName:       row.AccountName,
		MasterFingerprint: row.MasterFingerprint,
		Purpose:           row.Purpose,
		CoinType:          row.CoinType,
		IsDerived:         row.IsDerived,
		WalletWatchOnly:   row.WalletIsWatchOnly,
		AddrSchema:        addrSchema,
		PubKey:            row.PublicKey,
	}, nil
}

// AddressOwned implements db.NewDerivedAddressOps. The query uses the same
// transaction as index allocation so a collision is consumed without
// overwriting the existing address row.
func (o newDerivedAddressOps) AddressOwned(ctx context.Context, walletID int64,
	scriptPubKey []byte) (bool, error) {

	_, err := o.q.GetAddressByScriptPubKey(
		ctx, sqlc.GetAddressByScriptPubKeyParams{
			WalletID:     walletID,
			ScriptPubKey: scriptPubKey,
		},
	)
	switch {
	case err == nil:
		return true, nil

	case errors.Is(err, sql.ErrNoRows):
		return false, nil

	default:
		return false, err
	}
}

// LockAccount implements db.UnusedDerivedAddressOps. It takes the account row
// lock that address index allocation takes, so a concurrent allocation on the
// account waits for this transaction and the following lookup sees every
// allocation that committed before the lock was granted.
func (o newDerivedAddressOps) LockAccount(ctx context.Context,
	accountID int64) error {

	return o.q.LockAccountForAllocation(ctx, accountID)
}

// OldestUnusedAddress implements db.UnusedDerivedAddressOps.
func (o newDerivedAddressOps) OldestUnusedAddress(ctx context.Context,
	accountID int64, change bool) (*db.AddressInfo, error) {

	var branch int16
	if change {
		branch = 1
	}

	row, err := o.q.GetOldestUnusedAddress(
		ctx, sqlc.GetOldestUnusedAddressParams{
			AccountID:     accountID,
			AddressBranch: branch,
		},
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, db.ErrAddressNotFound
	}

	if err != nil {
		return nil, err
	}

	return addressRowToInfo(row)
}

// NextIndex implements db.NewDerivedAddressOps.
func (o newDerivedAddressOps) NextIndex(ctx context.Context, accountID int64,
	change bool) (int64, error) {

	var (
		index int64
		err   error
	)

	if change {
		index, err = o.q.GetAndIncrementNextInternalIndex(ctx, accountID)
	} else {
		index, err = o.q.GetAndIncrementNextExternalIndex(ctx, accountID)
	}

	if err != nil {
		return 0, err
	}

	return index, o.counters.Record(accountID, change, index+1)
}

// CreateDerivedAddress implements db.NewDerivedAddressOps.
func (o newDerivedAddressOps) CreateDerivedAddress(ctx context.Context,
	req db.CreateDerivedAddressRequest) (db.CreateDerivedAddressRow, error) {

	row, err := o.q.CreateDerivedAddress(
		ctx, buildDerivedAddressParams(
			req.WalletID, req.AccountID, req.AddrType, req.ScriptPubKey,
			req.PubKey,
		),
	)
	if err != nil {
		return db.CreateDerivedAddressRow{}, err
	}

	branchNum, err := db.Uint32ToInt16(req.Branch)
	if err != nil {
		return db.CreateDerivedAddressRow{},
			fmt.Errorf("address branch: %w", err)
	}

	err = o.q.CreateDerivedAddressPath(
		ctx, sqlc.CreateDerivedAddressPathParams{
			AddressID:     row.ID,
			AccountID:     req.AccountID,
			AddressBranch: branchNum,
			AddressIndex:  int64(req.Index),
		},
	)
	if err != nil {
		return db.CreateDerivedAddressRow{}, fmt.Errorf(
			"create derived address path: %w", err,
		)
	}

	return db.CreateDerivedAddressRow{
		ID:        row.ID,
		CreatedAt: row.CreatedAt,
	}, nil
}

// buildDerivedAddressParams maps common derived-address inputs to PostgreSQL
// sqlc insert params.
func buildDerivedAddressParams(walletID int64, accountID int64,
	addrType db.AddressType, scriptPubKey []byte,
	pubKey []byte) sqlc.CreateDerivedAddressParams {

	return sqlc.CreateDerivedAddressParams{
		WalletID:     walletID,
		AccountID:    accountID,
		ScriptPubKey: scriptPubKey,
		ScriptTypeID: int16(addrType),
		PubKey:       pubKey,
	}
}
