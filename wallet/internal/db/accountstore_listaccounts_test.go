package db

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestListAccountsQueryValidate verifies account lists allow at most one
// optional filter.
func TestListAccountsQueryValidate(t *testing.T) {
	t.Parallel()

	scope := KeyScope{Purpose: 84, Coin: 0}
	name := "default"

	tests := []struct {
		name    string
		query   ListAccountsQuery
		wantErr error
	}{
		{
			name:  "no filter",
			query: ListAccountsQuery{},
		},
		{
			name:  "scope filter",
			query: ListAccountsQuery{Scope: &scope},
		},
		{
			name:  "name filter",
			query: ListAccountsQuery{Name: &name},
		},
		{
			name: "both filters",
			query: ListAccountsQuery{
				Scope: &scope,
				Name:  &name,
			},
			wantErr: ErrInvalidAccountQuery,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := test.query.Validate()
			require.ErrorIs(t, err, test.wantErr)
		})
	}
}
