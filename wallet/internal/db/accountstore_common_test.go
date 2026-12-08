package db

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/stretchr/testify/require"
)

// errBackend is a stand-in for a non-ErrNoRows backend failure.
var errBackend = errors.New("backend failure")

// TestMapGetAccountSecretErr verifies a missing row maps to the typed
// not-found error naming the account, while any other failure is wrapped
// unchanged.
func TestMapGetAccountSecretErr(t *testing.T) {
	t.Parallel()

	query := GetAccountSecretQuery{
		WalletID:      2,
		Scope:         KeyScope{Purpose: 84, Coin: 0},
		AccountNumber: 3,
	}

	tests := []struct {
		name    string
		err     error
		wantIs  error
		wantMsg string
	}{
		{
			name:    "missing account",
			err:     sql.ErrNoRows,
			wantIs:  ErrAccountNotFound,
			wantMsg: "account 3 in scope 84/0",
		},
		{
			// A non-ErrNoRows failure is not a missing account and
			// must stay distinguishable from one.
			name:    "other failure passes through",
			err:     fmt.Errorf("wrapped: %w", errBackend),
			wantIs:  errBackend,
			wantMsg: "get account secret",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := MapGetAccountSecretErr(test.err, query)
			require.ErrorIs(t, err, test.wantIs)
			require.ErrorContains(t, err, test.wantMsg)

			if !errors.Is(test.wantIs, ErrAccountNotFound) {
				require.NotErrorIs(t, err, ErrAccountNotFound)
			}
		})
	}
}

// testAccountXPub derives a deterministic serialized extended public key so
// identity-collision tests exercise real BIP32 XPub payload extraction.
func testAccountXPub(t *testing.T, seedByte byte) []byte {
	t.Helper()

	seed := make([]byte, 32)
	seed[0] = seedByte

	master, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	require.NoError(t, err)

	acct, err := master.Derive(0)
	require.NoError(t, err)

	pub, err := acct.Neuter()
	require.NoError(t, err)

	return []byte(pub.String())
}

// TestCheckAccountIdentitiesSuccess verifies that distinct XPubs, disjoint
// branch schemas, and opaque non-xpub keys do not collide.
func TestCheckAccountIdentitiesSuccess(t *testing.T) {
	t.Parallel()

	// Arrange: build an existing account plus non-colliding candidates.
	sharedXPub := testAccountXPub(t, 1)
	witnessSchema := ScopeAddrSchema{
		ExternalAddrType: WitnessPubKey,
		InternalAddrType: WitnessPubKey,
	}
	scope1017 := KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	existing := []AccountInfo{
		{
			KeyScope:   KeyScopeBIP0084,
			AddrSchema: witnessSchema,
			PublicKey:  sharedXPub,
		},
	}
	candidates := []AccountInfo{
		{
			KeyScope: scope1017,
			AddrSchema: ScopeAddrSchema{
				ExternalAddrType: NestedWitnessPubKey,
				InternalAddrType: PubKeyHash,
			},
			PublicKey: sharedXPub,
		},
		{
			KeyScope:   scope1017,
			AddrSchema: witnessSchema,
			PublicKey:  testAccountXPub(t, 2),
		},
		{
			KeyScope:   scope1017,
			AddrSchema: witnessSchema,
			PublicKey:  []byte("opaque-non-xpub"),
		},
	}

	// Act: evaluate all batch candidates against committed wallet accounts.
	err := CheckAccountIdentities(candidates, existing)

	// Assert: none of the non-colliding candidates trigger a conflict.
	require.NoError(t, err)
}

// TestCheckAccountIdentitiesError verifies that overlapping XPub identities
// fail whether the owner already exists or appears earlier in the same batch.
func TestCheckAccountIdentitiesError(t *testing.T) {
	t.Parallel()

	// Arrange: build one shared extended public key and scope-resolved
	// witness schema so the first case tests committed-owner overlap across
	// schemas while the second isolates intra-batch overlap under one schema.
	sharedXPub := testAccountXPub(t, 3)
	scope1017 := KeyScope{
		Purpose: 1017,
		Coin:    0,
	}
	witnessSchema := ScopeAddrSchema{
		ExternalAddrType: WitnessPubKey,
		InternalAddrType: WitnessPubKey,
	}

	tests := []struct {
		name       string
		existing   []AccountInfo
		candidates []AccountInfo
	}{
		{
			name: "collides with existing account",
			existing: []AccountInfo{
				{
					KeyScope:   KeyScopeBIP0084,
					AddrSchema: witnessSchema,
					PublicKey:  sharedXPub,
				},
			},
			candidates: []AccountInfo{
				{
					KeyScope: scope1017,
					AddrSchema: ScopeAddrSchema{
						ExternalAddrType: WitnessPubKey,
						InternalAddrType: TaprootPubKey,
					},
					PublicKey: sharedXPub,
				},
			},
		},
		{
			name: "collides within same batch",
			candidates: []AccountInfo{
				{
					KeyScope:   scope1017,
					AddrSchema: witnessSchema,
					PublicKey:  sharedXPub,
				},
				{
					KeyScope:   scope1017,
					AddrSchema: witnessSchema,
					PublicKey:  sharedXPub,
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Act: check the batch candidates against existing owners.
			err := CheckAccountIdentities(
				test.candidates, test.existing,
			)

			// Assert: both committed-owner collisions and earlier
			// batch candidate collisions return ErrAccountIdentityCollision.
			require.ErrorIs(t, err, ErrAccountIdentityCollision)
		})
	}
}
