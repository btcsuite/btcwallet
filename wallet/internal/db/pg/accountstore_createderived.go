package pg

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/pg/sqlc"
)

// CreateDerivedAccount creates a new derived account with the given name and
// scope. After allocating the account number, the wallet-supplied deriveFn
// callback returns the account material (extended public key, encrypted
// private key, master-key fingerprint, optional address schema) which is
// persisted together with the row. If the key scope does not exist, it is
// created with NULL public/private key fields using the address schema
// provided by the caller.
func (s *Store) CreateDerivedAccount(ctx context.Context,
	params db.CreateDerivedAccountParams,
	deriveFn db.AccountDerivationFunc) (*db.AccountInfo, error) {

	var info *db.AccountInfo

	err := s.execAccountRefresh(ctx, params.WalletID,
		func(qtx *sqlc.Queries) error {
			var err error

			info, err = db.CreateDerivedAccountWithOps(
				ctx, params, createDerivedAccountOps{q: qtx}, deriveFn,
			)
			if err != nil {
				return err
			}

			// Roll back the row, secrets, and allocation on identity refusal.
			return checkAccountIdentity(ctx, qtx, params.WalletID, info)
		},
	)
	if err != nil {
		return nil, err
	}

	return info, nil
}

// CreateDerivedAccounts runs the shared CreateDerivedAccountsWithOps workflow
// in one atomic PostgreSQL write transaction.
func (s *Store) CreateDerivedAccounts(ctx context.Context,
	params db.CreateDerivedAccountsParams,
	deriveFn db.AccountDerivationFunc) ([]db.AccountInfo, error) {

	var results []db.AccountInfo

	err := s.execAccountRefresh(ctx, params.WalletID,
		func(qtx *sqlc.Queries) error {
			var err error

			results, err = db.CreateDerivedAccountsWithOps(
				ctx, params, createDerivedAccountOps{q: qtx}, deriveFn,
			)

			return err
		},
	)
	if err != nil {
		return nil, err
	}

	return results, nil
}

// createDerivedAccountOps adapts PostgreSQL sqlc queries to the shared
// CreateDerivedAccount workflow.
type createDerivedAccountOps struct {
	q *sqlc.Queries
}

// PrepareWalletForAccountCreation implements db.CreateDerivedAccountOps by
// taking the wallet-row lock within the current PostgreSQL write transaction.
func (o createDerivedAccountOps) PrepareWalletForAccountCreation(
	ctx context.Context,
	walletID uint32) (bool, error) {

	return getWalletForAccountCreation(ctx, o.q, walletID)
}

// EnsureScope implements db.CreateDerivedAccountOps.
func (o createDerivedAccountOps) EnsureScope(ctx context.Context,
	walletID uint32, scope db.KeyScope,
	schema *db.ScopeAddrSchema) (int64, db.ScopeAddrSchema, error) {

	return ensureKeyScope(ctx, o.q, walletID, scope, schema)
}

// AllocateAccountNumber implements db.CreateDerivedAccountOps.
func (o createDerivedAccountOps) AllocateAccountNumber(ctx context.Context,
	scopeID int64, accountNumber *uint32) (int64, error) {

	// Both request forms update the same scope row in the account write
	// transaction, serializing allocation and rolling it back on failure.
	if accountNumber != nil {
		number := int64(*accountNumber)
		err := o.q.AdvanceNextAccountNumber(
			ctx, sqlc.AdvanceNextAccountNumberParams{
				MinimumNextAccount: number + 1,
				ScopeID:            scopeID,
			},
		)

		return number, err
	}

	return o.q.GetAndIncrementNextAccountNumber(ctx, scopeID)
}

// CreateDerivedAccount implements db.CreateDerivedAccountOps. The shared
// CreateDerivedAccountWithOps workflow validates derived before invoking
// this method, so derived must be non-nil; defensively reject anyway in case a
// future caller skips that validation. The requested synchronization policy is
// bound verbatim as immutable metadata and deliberately causes no chain action
// in this adapter.
func (o createDerivedAccountOps) CreateDerivedAccount(ctx context.Context,
	scopeID int64, accountNumber int64, name string, noChainSync bool,
	derived *db.DerivedAccountData) (db.CreateDerivedAccountRow, error) {

	if derived == nil {
		return db.CreateDerivedAccountRow{}, db.ErrNilDerivedAccountData
	}

	row, err := o.q.CreateDerivedAccount(
		ctx, sqlc.CreateDerivedAccountParams{
			ScopeID:     scopeID,
			NoChainSync: noChainSync,
			AccountNumber: sql.NullInt64{
				Int64: accountNumber,
				Valid: true,
			},
			AccountName: name,
			PublicKey:   derived.PublicKey,
			MasterFingerprint: sql.NullInt64{
				Int64: int64(derived.MasterKeyFingerprint),
				Valid: true,
			},
		},
	)
	if err != nil {
		return db.CreateDerivedAccountRow{}, err
	}

	if len(derived.EncryptedPrivateKey) > 0 {
		err = o.q.CreateAccountSecret(
			ctx, sqlc.CreateAccountSecretParams{
				AccountID:           row.ID,
				EncryptedPrivateKey: derived.EncryptedPrivateKey,
			},
		)
		if err != nil {
			return db.CreateDerivedAccountRow{},
				fmt.Errorf("create account secret: %w", err)
		}
	}

	return db.CreateDerivedAccountRow{
		AccountID:     row.ID,
		AccountNumber: row.AccountNumber,
		CreatedAt:     row.CreatedAt,
	}, nil
}

// ListWalletAccounts implements db.CreateDerivedAccountsOps.
func (o createDerivedAccountOps) ListWalletAccounts(ctx context.Context,
	walletID uint32) ([]db.AccountInfo, error) {

	return accountListQueries(o).ListAll(
		ctx, db.ListAccountsQuery{
			WalletID:    walletID,
			SkipBalance: true,
		},
	)
}
