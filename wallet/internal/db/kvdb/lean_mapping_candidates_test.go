package kvdb

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/stretchr/testify/require"
)

// The types and functions below are the Goose-translatable candidates for a
// kvdb to SQL importer that the Lean model (Formal/Migration/Mapping.lean)
// specifies. They use plain structs and no interfaces so Goose can translate
// them. No importer exists in the tree; these pin the intended semantics.

// KvdbFpLayout is the kvdb state that decides an imported fingerprint.
type KvdbFpLayout struct {
	Native     uint32
	HasBucket  bool
	BucketData []byte
	Omitted    bool
}

// KvdbAccountRecord is one kvdb account as an importer would read it.
type KvdbAccountRecord struct {
	Purpose     uint32
	Coin        uint32
	Slot        uint32
	Name        string
	Imported    bool
	Fp          KvdbFpLayout
	HasDeclared bool
	Declared    uint32
	XPubDepth   uint8
	XPubChild   uint32
}

// SQLAccountRow is the accounts row an importer would write.
type SQLAccountRow struct {
	Purpose              uint32
	Coin                 uint32
	Name                 string
	IsDerived            bool
	HasAccountNumber     bool
	AccountNumber        uint32
	HasMasterFingerprint bool
	MasterFingerprint    uint32
}

// ResolveImportedFingerprint applies the NEW (lf=false) or ADR 0021 (lf=true)
// fingerprint rule. ok=false means an unexpected side-bucket width.
func ResolveImportedFingerprint(l KvdbFpLayout, lf bool) (uint32, bool,
	bool) {

	if l.HasBucket {
		if len(l.BucketData) != 4 {
			return 0, false, false
		}

		return binary.BigEndian.Uint32(l.BucketData), true, true
	}

	if lf {
		if l.Omitted {
			return 0, false, true
		}

		return l.Native, true, true
	}

	if l.Native != 0 {
		return l.Native, true, true
	}

	return 0, false, true
}

// MapAccount maps one kvdb account to its SQL row. Derived accounts take the
// wallet root fingerprint and their slot as number; imported accounts take
// the declared number or the depth-3 hardened index.
func MapAccount(r KvdbAccountRecord, root uint32, lf bool) (SQLAccountRow,
	bool) {

	row := SQLAccountRow{
		Purpose: r.Purpose, Coin: r.Coin, Name: r.Name,
		IsDerived: !r.Imported,
	}

	if !r.Imported {
		row.HasAccountNumber, row.AccountNumber = true, r.Slot
		row.HasMasterFingerprint, row.MasterFingerprint = true, root

		return row, true
	}

	fp, known, ok := ResolveImportedFingerprint(r.Fp, lf)
	if !ok {
		return SQLAccountRow{}, false
	}

	row.HasMasterFingerprint, row.MasterFingerprint = known, fp

	switch {
	case r.HasDeclared:
		row.HasAccountNumber, row.AccountNumber = true, r.Declared

	case r.XPubDepth == 3 && r.XPubChild >= hdkeychain.HardenedKeyStart:
		row.HasAccountNumber = true
		row.AccountNumber = r.XPubChild - hdkeychain.HardenedKeyStart
	}

	return row, true
}

// MapTxStatus maps the kvdb db-tx-status entry to the SQL status code.
func MapTxStatus(hasEntry bool, entry uint8) (uint8, bool) {
	if !hasEntry {
		return 1, true
	}

	if entry > 4 {
		return 0, false
	}

	return entry, true
}

// leanMappingVector is one mapping vector.
type leanMappingVector struct {
	Record struct {
		Purpose  uint32 `json:"purpose"`
		Coin     uint32 `json:"coin"`
		Slot     uint32 `json:"slot"`
		Name     string `json:"name"`
		Imported bool   `json:"imported"`
		Fp       struct {
			Native   uint32  `json:"native"`
			FpBucket []uint8 `json:"fpBucket"`
			Omitted  bool    `json:"omitted"`
		} `json:"fp"`
		Declared  *uint32 `json:"declared"`
		XPubDepth uint8   `json:"xpubDepth"`
		XPubChild uint32  `json:"xpubChild"`
	} `json:"record"`
	Root   uint32        `json:"root"`
	MapNew leanMapResult `json:"mapNew"`
	MapLF  leanMapResult `json:"mapLF"` //nolint:tagliatelle // Lean key.
}

// leanMapResult is ok with a row or a named error.
type leanMapResult struct {
	Ok *struct {
		Purpose           uint32  `json:"purpose"`
		Coin              uint32  `json:"coin"`
		Name              string  `json:"name"`
		IsDerived         bool    `json:"isDerived"`
		AccountNumber     *uint32 `json:"accountNumber"`
		MasterFingerprint *uint32 `json:"masterFingerprint"`
	} `json:"ok"`
	Err string `json:"err"`
}

// requireLeanMapping checks one MapAccount result against the model's
// mapping result: a refusal when the model has an error, otherwise every
// field of the row, with nil model values matching unset Has flags.
func requireLeanMapping(t *testing.T, want leanMapResult, got SQLAccountRow,
	ok bool, msg string) {

	t.Helper()

	if want.Err != "" {
		require.False(t, ok, msg)

		return
	}

	require.True(t, ok, msg)
	require.Equal(t, want.Ok.Purpose, got.Purpose, msg)
	require.Equal(t, want.Ok.Coin, got.Coin, msg)
	require.Equal(t, want.Ok.Name, got.Name, msg)
	require.Equal(t, want.Ok.IsDerived, got.IsDerived, msg)
	require.Equal(t, want.Ok.AccountNumber != nil, got.HasAccountNumber, msg)

	if want.Ok.AccountNumber != nil {
		require.Equal(t, *want.Ok.AccountNumber, got.AccountNumber, msg)
	}

	require.Equal(t, want.Ok.MasterFingerprint != nil,
		got.HasMasterFingerprint, msg)

	if want.Ok.MasterFingerprint != nil {
		require.Equal(t, *want.Ok.MasterFingerprint,
			got.MasterFingerprint, msg)
	}
}

// TestLeanMappingCandidates checks the Go candidates against the Lean
// mapping and status vectors.
func TestLeanMappingCandidates(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(leanVectorsPath)
	require.NoError(t, err)

	var v struct {
		Mapping  []leanMappingVector `json:"mapping"`
		TxStatus []struct {
			Entry  *uint8 `json:"entry"`
			Status struct {
				Ok  *uint8 `json:"ok"`
				Err string `json:"err"`
			} `json:"status"`
		} `json:"txStatus"`
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	require.NotEmpty(t, v.Mapping)

	for i, vec := range v.Mapping {
		rec := KvdbAccountRecord{
			Purpose: vec.Record.Purpose, Coin: vec.Record.Coin,
			Slot: vec.Record.Slot, Name: vec.Record.Name,
			Imported: vec.Record.Imported,
			Fp: KvdbFpLayout{
				Native:     vec.Record.Fp.Native,
				HasBucket:  vec.Record.Fp.FpBucket != nil,
				BucketData: vec.Record.Fp.FpBucket,
				Omitted:    vec.Record.Fp.Omitted,
			},
			XPubDepth: vec.Record.XPubDepth, XPubChild: vec.Record.XPubChild,
		}
		if vec.Record.Declared != nil {
			rec.HasDeclared, rec.Declared = true, *vec.Record.Declared
		}

		for _, lf := range []bool{false, true} {
			want := vec.MapNew
			if lf {
				want = vec.MapLF
			}

			got, ok := MapAccount(rec, vec.Root, lf)
			requireLeanMapping(
				t, want, got, ok, fmt.Sprintf("vector %d lf=%v", i, lf),
			)
		}
	}

	for _, vec := range v.TxStatus {
		var entry uint8
		if vec.Entry != nil {
			entry = *vec.Entry
		}

		got, ok := MapTxStatus(vec.Entry != nil, entry)
		if vec.Status.Err != "" {
			require.False(t, ok)
			continue
		}

		require.True(t, ok)
		require.Equal(t, *vec.Status.Ok, got)
	}
}
