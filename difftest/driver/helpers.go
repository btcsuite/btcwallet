//go:build walletdiff_old || walletdiff_new

package main

import (
	"encoding/hex"
	"errors"
	"sort"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lnwallet"
)

// txOut builds an output from pk_script and value.
func (a *args) txOut() (*wire.TxOut, error) {
	script, err := hex.DecodeString(a.PkScript)
	if err != nil {
		return nil, err
	}

	return wire.NewTxOut(a.Value, script), nil
}

// tapscript builds a one-leaf full-tree tapscript from pubkey (the internal
// key, 32 or 33 bytes) and pk_script (the leaf).
func (a *args) tapscript() (*waddrmgr.Tapscript, error) {
	raw, err := hex.DecodeString(a.PubKey)
	if err != nil {
		return nil, err
	}

	var internal *btcec.PublicKey
	switch len(raw) {
	case 32:
		internal, err = schnorr.ParsePubKey(raw)
	case 33:
		internal, err = btcec.ParsePubKey(raw)
	default:
		err = errors.New("internal key must be 32 or 33 bytes")
	}
	if err != nil {
		return nil, err
	}

	leafScript, err := hex.DecodeString(a.PkScript)
	if err != nil {
		return nil, err
	}

	leaf := txscript.NewBaseTapLeaf(leafScript)

	return input.TapscriptFullTree(internal, leaf), nil
}

// addrStrings renders addresses.
func addrStrings(addrs []address.Address) []string {
	result := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		result = append(result, addr.String())
	}

	return result
}

// addressListJSON attaches an account's address list to its description,
// sorted by address so map order cannot leak into the comparison.
func addressListJSON(account map[string]any,
	addrs []lnwallet.AddressProperty) map[string]any {

	list := make([]map[string]any, 0, len(addrs))
	for _, p := range addrs {
		entry := map[string]any{
			"addr":     p.Address,
			"internal": p.Internal,
			"balance":  int64(p.Balance),
			"path":     p.DerivationPath,
		}
		if p.PublicKey != nil {
			entry["pubkey"] = hex.EncodeToString(
				p.PublicKey.SerializeCompressed(),
			)
		}
		list = append(list, entry)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i]["addr"].(string) < list[j]["addr"].(string)
	})

	account["addresses"] = list

	return account
}
