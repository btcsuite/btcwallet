package kvdb

import (
	"fmt"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// removeUnanchoredForeignTxns removes the unmined foreign records whose anchor
// has ended, as the SQL stores' deleteUnanchoredForeignTxns does. A foreign
// record has no credits and no debits, so the watch set covers its inputs only
// while it is on the owned branch or spends an input a branch transaction
// spends. Every transaction-graph write calls this in its own walletdb update
// after its other changes. When a write ends such an anchor, the record is
// removed with it instead of staying unmined after it confirms, which no
// backend would deliver.
func (s *Store) removeUnanchoredForeignTxns(ns walletdb.ReadWriteBucket) error {
	txs, err := s.txStore.UnminedTxs(ns)
	if err != nil {
		return fmt.Errorf("list unmined txs: %w", err)
	}

	// Find the foreign records first, so a store without one pays only for
	// its unmined records.
	foreign, err := s.foreignUnminedTxns(ns, txs)
	if err != nil {
		return err
	}

	if len(foreign) == 0 {
		return nil
	}

	credits, err := s.txStore.OutputsToWatch(ns)
	if err != nil {
		return fmt.Errorf("read watch outputs: %w", err)
	}

	owned := make(map[wire.OutPoint]struct{}, len(credits))
	for i := range credits {
		owned[credits[i].OutPoint] = struct{}{}
	}

	branch := ownedBranch(txs, owned)
	claimed := branchClaims(txs, branch)

	for _, details := range foreign {
		if _, ok := branch[details.Hash]; ok {
			continue
		}

		if spendsAny(&details.MsgTx, claimed) {
			continue
		}

		err := s.removeForeignTx(ns, details)
		if err != nil {
			return err
		}
	}

	return nil
}

// foreignUnminedTxns returns the details of the unmined records in txs that
// have no credits and no debits.
func (s *Store) foreignUnminedTxns(ns walletdb.ReadWriteBucket,
	txs []*wire.MsgTx) ([]*wtxmgr.TxDetails, error) {

	foreign := make([]*wtxmgr.TxDetails, 0, len(txs))
	for _, tx := range txs {
		hash := tx.TxHash()

		details, err := s.txStore.TxDetails(ns, &hash)
		if err != nil {
			return nil, fmt.Errorf("lookup tx %v: %w", hash, err)
		}

		// UnminedTxs and TxDetails run inside the same write transaction
		// before any deletion, so details is guaranteed non-nil when
		// err == nil.
		if len(details.Credits) != 0 || len(details.Debits) != 0 {
			continue
		}

		foreign = append(foreign, details)
	}

	return foreign, nil
}

// branchClaims returns the inputs of the branch transactions in txs. A record
// that spends one of them is a direct conflicter of the branch, which watches
// that input.
func branchClaims(txs []*wire.MsgTx,
	branch map[chainhash.Hash]struct{}) map[wire.OutPoint]struct{} {

	claimed := make(map[wire.OutPoint]struct{})
	for _, tx := range txs {
		if _, ok := branch[tx.TxHash()]; !ok {
			continue
		}

		for _, txIn := range tx.TxIn {
			claimed[txIn.PreviousOutPoint] = struct{}{}
		}
	}

	return claimed
}

// removeForeignTx removes one unanchored foreign record and its status entry.
// A record an earlier removal already took with it is skipped.
//
// wtxmgr also removes the record's unmined descendants. None of them is owned,
// since an owned descendant would have put the record on the owned branch. A
// descendant can still be anchored through an input it shares with a branch
// transaction, and SQL keeps such a row (with its parent missing) where kvdb
// removes it. That is a known kvdb divergence, like its hard delete of
// Replaced rows: the branch still watches the shared input, so the removed
// descendant is recorded again if it confirms.
func (s *Store) removeForeignTx(ns walletdb.ReadWriteBucket,
	details *wtxmgr.TxDetails) error {

	current, err := s.txStore.TxDetails(ns, &details.Hash)
	if err != nil {
		return fmt.Errorf("lookup tx %v: %w", details.Hash, err)
	}

	if current == nil {
		return nil
	}

	err = s.txStore.RemoveUnminedTx(ns, &current.TxRecord)
	if err != nil {
		return fmt.Errorf("remove unanchored foreign tx %v: %w",
			details.Hash, err)
	}

	return deleteLegacyTxStatus(ns, details.Hash)
}

// spendsAny reports whether tx spends any outpoint in set.
func spendsAny(tx *wire.MsgTx, set map[wire.OutPoint]struct{}) bool {
	for _, txIn := range tx.TxIn {
		if _, ok := set[txIn.PreviousOutPoint]; ok {
			return true
		}
	}

	return false
}
