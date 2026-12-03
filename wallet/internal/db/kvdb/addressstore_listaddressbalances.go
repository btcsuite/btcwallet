package kvdb

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

// ListAddressBalances sums the account's legacy UTXO listing per script. The
// legacy store has no aggregate read, so this reduces the same account-filtered
// ListUTXOs result the contract is defined against.
func (s *Store) ListAddressBalances(ctx context.Context,
	query db.ListAddressBalancesQuery) (map[string]btcutil.Amount, error) {

	scope := query.Scope
	name := query.AccountName

	utxos, err := s.ListUTXOs(ctx, db.ListUtxosQuery{
		WalletID:    query.WalletID,
		Scope:       &scope,
		AccountName: &name,
	})
	if err != nil {
		return nil, fmt.Errorf("list account utxos: %w", err)
	}

	return db.SumScriptBalances(utxos), nil
}
