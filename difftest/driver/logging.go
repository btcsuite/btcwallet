//go:build walletdiff_old || walletdiff_new

package main

import (
	"os"

	"github.com/btcsuite/btclog"
	"github.com/btcsuite/btcwallet/chain"
	base "github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// init sends the wallet, chain client and transaction store logs to stderr
// at the level WALLETDIFF_LOG names, such as debug or trace. Logging stays
// off when it is unset.
func init() {
	level, ok := btclog.LevelFromString(os.Getenv("WALLETDIFF_LOG"))
	if !ok || os.Getenv("WALLETDIFF_LOG") == "" {
		return
	}

	backend := btclog.NewBackend(os.Stderr)
	for tag, use := range map[string]func(btclog.Logger){
		"BTWL": base.UseLogger,
		"CHIO": chain.UseLogger,
		"TMGR": wtxmgr.UseLogger,
	} {
		logger := backend.Logger(tag)
		logger.SetLevel(level)
		use(logger)
	}
}
