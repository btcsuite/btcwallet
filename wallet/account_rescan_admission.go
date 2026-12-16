// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

// ErrNoChainSyncRecoveryTarget is returned when a targeted rescan names an
// account stored with NoChainSync. Such accounts are excluded from recovery,
// so Rescan rejects them instead of deriving or watching their addresses.
// KVDB ignores NoChainSync and never returns this error.
var ErrNoChainSyncRecoveryTarget = errors.New(
	"account is excluded from chain synchronization",
)

// resolveRescanTargets reads one account snapshot and resolves targets
// against it. NoChainSync rows are included so an explicit target is reported
// as excluded rather than missing.
func (w *Wallet) resolveRescanTargets(ctx context.Context,
	targets []AccountSelector) ([]scanTarget, error) {

	accounts, err := w.cache.ListAccounts(ctx, db.ListAccountsQuery{
		WalletID:    w.id,
		SkipBalance: true,
	})
	if err != nil {
		return nil, fmt.Errorf("list rescan accounts: %w", err)
	}

	return resolveScanTargets(accounts, targets)
}

// resolveScanTargets returns the durable accounts targets select from
// accounts, without duplicates and in first-seen order. Any unresolvable or
// NoChainSync target rejects the whole request.
func resolveScanTargets(accounts []db.AccountInfo,
	targets []AccountSelector) ([]scanTarget, error) {

	byNumber := indexScanAccountsByNumber(accounts)
	byName := indexScanAccountsByName(accounts)

	resolved := make([]scanTarget, 0, len(targets))
	seen := make(map[scanAccountIDKey]struct{}, len(targets))

	for _, target := range targets {
		info, err := selectRescanTarget(target, byNumber, byName)
		if err != nil {
			return nil, err
		}

		if info.NoChainSync {
			return nil, fmt.Errorf("rescan target %s: %w",
				target.describe(), ErrNoChainSyncRecoveryTarget)
		}

		accountID := *info.AccountID

		key := scanAccountIDKey{scope: target.keyScope, id: accountID}
		if _, ok := seen[key]; ok {
			continue
		}

		seen[key] = struct{}{}

		resolved = append(resolved, scanTarget{
			Scope:     target.keyScope,
			AccountID: &accountID,
		})
	}

	return resolved, nil
}

// selectRescanTarget finds the account target names. Numbers select only
// wallet-derived accounts, and the keyless raw-import alias is never a target.
func selectRescanTarget(target AccountSelector,
	byNumber map[waddrmgr.AccountScope]db.AccountInfo,
	byName map[scanAccountNameKey]db.AccountInfo) (db.AccountInfo, error) {

	notFound := fmt.Errorf("rescan target %s: %w", target.describe(),
		ErrAccountNotFound)

	// KVDB can resolve the alias by name, but it has no account key and
	// so cannot seed a recovery horizon.
	if isImportedAddrAccountSelector(target) {
		return db.AccountInfo{}, notFound
	}

	var (
		info db.AccountInfo
		ok   bool
	)

	if target.accountNumber != nil {
		info, ok = byNumber[waddrmgr.AccountScope{
			Scope:   target.keyScope,
			Account: uint32(*target.accountNumber),
		}]
	} else {
		info, ok = byName[scanAccountNameKey{
			scope: target.keyScope,
			name:  *target.accountName,
		}]
	}

	if !ok {
		return db.AccountInfo{}, notFound
	}

	return info, nil
}

// indexScanAccountsByNumber indexes wallet-derived accounts by scope and BIP44
// number. Imported accounts are left out so a number never selects one.
func indexScanAccountsByNumber(
	accounts []db.AccountInfo) map[waddrmgr.AccountScope]db.AccountInfo {

	byNumber := make(map[waddrmgr.AccountScope]db.AccountInfo, len(accounts))
	for i := range accounts {
		info := accounts[i]
		if info.IsImported || info.AccountNumber == nil {
			continue
		}

		key := waddrmgr.AccountScope{
			Scope:   waddrmgr.KeyScope(info.KeyScope),
			Account: *info.AccountNumber,
		}
		byNumber[key] = info
	}

	return byNumber
}

// indexScanAccountsByName indexes accounts by their scope-unique name.
func indexScanAccountsByName(
	accounts []db.AccountInfo) map[scanAccountNameKey]db.AccountInfo {

	byName := make(map[scanAccountNameKey]db.AccountInfo, len(accounts))
	for i := range accounts {
		key := scanAccountNameKey{
			scope: waddrmgr.KeyScope(accounts[i].KeyScope),
			name:  accounts[i].AccountName,
		}
		byName[key] = accounts[i]
	}

	return byName
}
