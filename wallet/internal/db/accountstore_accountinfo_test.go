package db

import (
	"database/sql"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// TestAccountRowToInfoPopulatesAddrSchema verifies SQL account rows expose the
// effective key-scope address schema on AccountInfo, including the schema
// values returned by AccountRowToInfo.
func TestAccountRowToInfoPopulatesAddrSchema(t *testing.T) {
	t.Parallel()

	// Arrange: build an imported account row with a non-default sync policy
	// and known account number so conversion must preserve both.
	row := AccountInfoRow[int16]{
		RowID:            42,
		AccountNumber:    sql.NullInt64{Int64: 7, Valid: true},
		AccountName:      "strict",
		IsDerived:        false,
		NoChainSync:      true,
		ExternalKeyCount: 1,
		InternalKeyCount: 2,
		CreatedAt:        time.Unix(123, 0).UTC(),
		Purpose:          49,
		CoinType:         0,
		InternalTypeID:   int16(NestedWitnessPubKey),
		ExternalTypeID:   int16(NestedWitnessPubKey),
	}

	// Act: convert the complete row through the same normalization used by SQL
	// get and list operations.
	info, err := AccountRowToInfo(row)

	// Assert: conversion retains the effective schema, internal row identity,
	// and exact synchronization policy without interpreting it.
	require.NoError(t, err)
	require.Equal(t, ScopeAddrSchema{
		ExternalAddrType: NestedWitnessPubKey,
		InternalAddrType: NestedWitnessPubKey,
	}, info.AddrSchema)
	require.Equal(t, int64(42), info.rowID)
	require.True(t, info.NoChainSync)
	require.True(t, info.IsImported)
	require.Equal(t, uint32(7), *info.AccountNumber)
}

// TestOptionalMasterFingerprintPreservesPresence verifies SQL NULL and valid
// values remain distinguishable, including a valid zero fingerprint.
func TestOptionalMasterFingerprintPreservesPresence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value sql.NullInt64
		want  *uint32
	}{
		{
			name: "absent",
		},
		{
			name:  "present zero",
			value: sql.NullInt64{Valid: true},
			want:  ptrUint32(0),
		},
		{
			name: "present nonzero",
			value: sql.NullInt64{
				Int64: 42,
				Valid: true,
			},
			want: ptrUint32(42),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := optionalMasterFingerprint(test.value)

			require.NoError(t, err)
			require.Equal(t, test.want, got)
		})
	}
}

// TestScopeAddrSchemaFromWaddrmgr verifies legacy address-manager schemas are
// converted into the database account schema shape.
func TestScopeAddrSchemaFromWaddrmgr(t *testing.T) {
	t.Parallel()

	schema, err := ScopeAddrSchemaFromWaddrmgr(waddrmgr.ScopeAddrSchema{
		ExternalAddrType: waddrmgr.NestedWitnessPubKey,
		InternalAddrType: waddrmgr.WitnessPubKey,
	})
	require.NoError(t, err)
	require.Equal(t, ScopeAddrSchema{
		ExternalAddrType: NestedWitnessPubKey,
		InternalAddrType: WitnessPubKey,
	}, schema)

	// BIP44 schemas (waddrmgr.PubKeyHash external + waddrmgr.PubKeyHash
	// internal) regression test for the enum-ordinal mismatch.
	schema, err = ScopeAddrSchemaFromWaddrmgr(waddrmgr.ScopeAddrSchema{
		ExternalAddrType: waddrmgr.PubKeyHash,
		InternalAddrType: waddrmgr.PubKeyHash,
	})
	require.NoError(t, err)
	require.Equal(t, ScopeAddrSchema{
		ExternalAddrType: PubKeyHash,
		InternalAddrType: PubKeyHash,
	}, schema)
}

// TestAddrTypeToWaddrmgr verifies every database address type with a
// legacy waddrmgr representation maps explicitly rather than by ordinal.
func TestAddrTypeToWaddrmgr(t *testing.T) {
	t.Parallel()

	// The three legacy values below have different ordinals in the database
	// and waddrmgr enums, which is why this conversion cannot use a cast.
	require.NotEqual(t, uint8(RawPubKey), uint8(waddrmgr.RawPubKey))
	require.NotEqual(t, uint8(PubKeyHash), uint8(waddrmgr.PubKeyHash))
	require.NotEqual(t, uint8(ScriptHash), uint8(waddrmgr.Script))

	testCases := []struct {
		name  string
		input AddressType
		want  waddrmgr.AddressType
	}{
		{
			name:  "raw pubkey",
			input: RawPubKey,
			want:  waddrmgr.RawPubKey,
		},
		{
			name:  "pubkey hash",
			input: PubKeyHash,
			want:  waddrmgr.PubKeyHash,
		},
		{
			name:  "script hash",
			input: ScriptHash,
			want:  waddrmgr.Script,
		},
		{
			name:  "nested witness pubkey",
			input: NestedWitnessPubKey,
			want:  waddrmgr.NestedWitnessPubKey,
		},
		{
			name:  "witness pubkey",
			input: WitnessPubKey,
			want:  waddrmgr.WitnessPubKey,
		},
		{
			name:  "witness script",
			input: WitnessScript,
			want:  waddrmgr.WitnessScript,
		},
		{
			name:  "taproot pubkey",
			input: TaprootPubKey,
			want:  waddrmgr.TaprootPubKey,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := addrTypeToWaddrmgr(testCase.input)

			require.NoError(t, err)
			require.Equal(t, testCase.want, got)
		})
	}
}

// TestAddrTypeToWaddrmgrRejectsUnrepresentable verifies address types that
// have no legacy waddrmgr representation return ErrInvalidParam.
func TestAddrTypeToWaddrmgrRejectsUnrepresentable(t *testing.T) {
	t.Parallel()

	testCases := []AddressType{
		Anchor,
		AddressType(255),
	}
	for _, testCase := range testCases {
		_, err := addrTypeToWaddrmgr(testCase)

		require.ErrorIs(t, err, ErrInvalidParam)
	}
}

// TestScopeAddrSchemaToWaddrmgr verifies database schemas are converted into
// the legacy address-manager shape with branch-specific conversion errors.
func TestScopeAddrSchemaToWaddrmgr(t *testing.T) {
	t.Parallel()

	schema, err := ScopeAddrSchemaToWaddrmgr(
		ScopeAddrSchema{
			ExternalAddrType: PubKeyHash,
			InternalAddrType: PubKeyHash,
		},
	)
	require.NoError(t, err)
	require.Equal(
		t, waddrmgr.ScopeAddrSchema{
			ExternalAddrType: waddrmgr.PubKeyHash,
			InternalAddrType: waddrmgr.PubKeyHash,
		}, schema,
	)

	_, err = ScopeAddrSchemaToWaddrmgr(
		ScopeAddrSchema{
			ExternalAddrType: Anchor,
			InternalAddrType: WitnessPubKey,
		},
	)
	require.ErrorIs(t, err, ErrInvalidParam)
	require.ErrorContains(t, err, "external:")

	_, err = ScopeAddrSchemaToWaddrmgr(
		ScopeAddrSchema{
			ExternalAddrType: WitnessPubKey,
			InternalAddrType: Anchor,
		},
	)
	require.ErrorIs(t, err, ErrInvalidParam)
	require.ErrorContains(t, err, "internal:")
}

// makeOriginAccountRow builds a minimal AccountInfoRow for origin bounds tests.
func makeOriginAccountRow(accountNumber int64,
	isDerived bool) AccountInfoRow[int16] {

	return AccountInfoRow[int16]{
		RowID:          9,
		AccountNumber:  sql.NullInt64{Int64: accountNumber, Valid: true},
		AccountName:    "origin-test",
		IsDerived:      isDerived,
		CreatedAt:      time.Unix(123, 0).UTC(),
		Purpose:        84,
		CoinType:       0,
		InternalTypeID: int16(WitnessPubKey),
		ExternalTypeID: int16(WitnessPubKey),
	}
}

// TestValidateOriginAccountNumberImportedRange verifies imported SQL account
// rows and derived child lookups admit the full 31-bit unhardened account
// range while remaining bounded below HardenedKeyStart.
func TestValidateOriginAccountNumberImportedRange(t *testing.T) {
	t.Parallel()

	// Arrange: Build an imported account row at the maximum unhardened BIP32
	// child number (0x7fffffff / 2147483647), which exceeds MaxAccountNumber.
	maxImported := int64(hdkeychain.HardenedKeyStart - 1)
	row := makeOriginAccountRow(maxImported, false)

	// Act: Decode the account row and extract the derived-address account
	// number under the imported-origin ceiling.
	info, errRow := AccountRowToInfo(row)
	gotChild, errChild := DerivedAddressAccountNumber(
		row.AccountNumber, false,
	)

	// Assert: Both decoders preserve the maximum imported account number.
	require.NoError(t, errRow)
	require.NoError(t, errChild)
	require.NotNil(t, info.AccountNumber)
	require.Equal(t, uint32(maxImported), *info.AccountNumber)
	require.Equal(t, uint32(maxImported), gotChild)
}

// TestValidateOriginAccountNumberCeilingErrors verifies derived rows still
// enforce MaxAccountNumber and imported rows still reject numbers at or above
// HardenedKeyStart.
func TestValidateOriginAccountNumberCeilingErrors(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		accountNumber int64
		isDerived     bool
	}{
		{
			name:          "derived rejects reserved imported slot",
			accountNumber: int64(hdkeychain.HardenedKeyStart - 1),
			isDerived:     true,
		},
		{
			name:          "imported rejects hardened boundary",
			accountNumber: int64(hdkeychain.HardenedKeyStart),
			isDerived:     false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange: Build a normalized account row exercising the
			// origin ceiling under test.
			row := makeOriginAccountRow(tc.accountNumber, tc.isDerived)

			// Act: Decode via both the account row converter and
			// DerivedAddressAccountNumber.
			_, errRow := AccountRowToInfo(row)
			_, errChild := DerivedAddressAccountNumber(
				row.AccountNumber, tc.isDerived,
			)

			// Assert: Both reject the out-of-range account number.
			require.ErrorIs(t, errRow, ErrMaxAccountNumberReached)
			require.ErrorIs(t, errChild, ErrMaxAccountNumberReached)
		})
	}
}
