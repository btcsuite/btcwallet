package db

import "github.com/btcsuite/btcd/btcutil/v2"

// SumScriptBalances reduces a ListUTXOs result to per-script balances keyed
// by string(PkScript), skipping credits marked HasConflictingTx. It is the
// reduction ListAddressBalances is defined against, so stores without an
// aggregate read and callers holding a wallet-wide listing share one rule.
func SumScriptBalances(utxos []UtxoInfo) map[string]btcutil.Amount {
	balances := make(map[string]btcutil.Amount, len(utxos))
	for i := range utxos {
		// Competing unconfirmed branches cannot both fund the same script.
		if utxos[i].HasConflictingTx {
			continue
		}

		balances[string(utxos[i].PkScript)] += utxos[i].Amount
	}

	return balances
}
