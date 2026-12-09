package sqlite

import (
	"context"
	"fmt"

	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

// GetAccount retrieves information about a specific account, identified by its
// name or account number within a given key scope. The account and its
// balance come from the Store cache.
func (s *Store) GetAccount(ctx context.Context,
	query db.GetAccountQuery) (*db.AccountInfo, error) {

	err := s.CheckHealthy()
	if err != nil {
		return nil, fmt.Errorf("check store health: %w", err)
	}

	return s.cache.GetAccount(ctx, query)
}
