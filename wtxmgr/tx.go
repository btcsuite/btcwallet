// Copyright (c) 2013-2017 The btcsuite developers
// Copyright (c) 2015-2016 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wtxmgr

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/lightningnetwork/lnd/clock"
)

const (
	// TxLabelLimit is the length limit we impose on transaction labels.
	TxLabelLimit = 500
)

var (
	// ErrEmptyLabel is returned when an attempt to write a label that is
	// empty is made.
	ErrEmptyLabel = errors.New("empty transaction label not allowed")

	// ErrLabelTooLong is returned when an attempt to write a label that is
	// to long is made.
	ErrLabelTooLong = errors.New("transaction label exceeds limit")

	// ErrNoLabelBucket is returned when the bucket holding optional
	// transaction labels is not found. This occurs when no transactions
	// have been labelled yet.
	ErrNoLabelBucket = errors.New("labels bucket does not exist")

	// ErrTxLabelNotFound is returned when no label is found for a
	// transaction hash.
	ErrTxLabelNotFound = errors.New("label for transaction not found")

	// ErrUnknownOutput is an error returned when an output not known to the
	// wallet is attempted to be locked.
	ErrUnknownOutput = errors.New("unknown output")

	// ErrOutputAlreadyLocked is an error returned when an output has
	// already been locked to a different ID.
	ErrOutputAlreadyLocked = errors.New("output already locked")

	// ErrOutputUnlockNotAllowed is an error returned when an output unlock
	// is attempted with a different ID than the one which locked it.
	ErrOutputUnlockNotAllowed = errors.New("output unlock not allowed")

	// ErrDuplicateTx is returned when attempting to record a mined or
	// unmined transaction that is already recorded.
	ErrDuplicateTx = errors.New("transaction already exists")
)

// Block contains the minimum amount of data to uniquely identify any block on
// either the best or side chain.
type Block struct {
	Hash   chainhash.Hash
	Height int32
}

// BlockMeta contains the unique identification for a block and any metadata
// pertaining to the block.  At the moment, this additional metadata only
// includes the block time from the block header.
type BlockMeta struct {
	Block
	Time time.Time
}

// blockRecord is an in-memory representation of the block record saved in the
// database.
type blockRecord struct {
	Block
	Time         time.Time
	transactions []chainhash.Hash
}

// incidence records the block hash and blockchain height of a mined transaction.
// Since a transaction hash alone is not enough to uniquely identify a mined
// transaction (duplicate transaction hashes are allowed), the incidence is used
// instead.
type incidence struct {
	txHash chainhash.Hash
	block  Block
}

// indexedIncidence records the transaction incidence and an input or output
// index.
type indexedIncidence struct {
	incidence
	index uint32
}

// debit records the debits a transaction record makes from previous wallet
// transaction credits.
type debit struct {
	txHash chainhash.Hash
	index  uint32
	amount btcutil.Amount
	spends indexedIncidence
}

// credit describes a transaction output which was or is spendable by wallet.
type credit struct {
	outPoint wire.OutPoint
	block    Block
	amount   btcutil.Amount
	change   bool
	spentBy  indexedIncidence // Index == ^uint32(0) if unspent
}

// TxRecord represents a transaction managed by the Store.
type TxRecord struct {
	MsgTx        wire.MsgTx
	Hash         chainhash.Hash
	Received     time.Time
	SerializedTx []byte // Optional: may be nil
}

// LockedOutput is a type that contains an outpoint of an UTXO and its lock
// lease information.
type LockedOutput struct {
	Outpoint wire.OutPoint
	LockID   LockID

	// Expiration controls a wall-clock lease. Confirmation-controlled leases
	// retain this value for storage compatibility but do not apply it.
	Expiration time.Time

	// ReleaseAfterSpendConfs is the confirmation depth that controls release
	// instead of Expiration. A value of zero selects wall-clock expiry.
	ReleaseAfterSpendConfs uint32

	// ConfirmedSpendHeight records spend confirmation progress. Zero means
	// no confirmed spend has been observed, -1 means an observed spend was
	// disconnected, and a positive value is its current confirmation
	// height.
	ConfirmedSpendHeight int32
}

// LockOutputOption configures the lifetime of an output lock.
type LockOutputOption func(*lockOutputOptions)

type lockOutputOptions struct {
	releaseAfterSpendConfs    uint32
	releaseAfterSpendConfsSet bool
}

// WithReleaseAfterSpend keeps an output locked until its spend reaches the
// requested confirmation count or the owner explicitly releases it. A
// confirmation-controlled lease ignores wall-clock expiry, including before its
// first confirmed spend. A reorganization that disconnects the spend resets its
// confirmation progress and keeps the lock active. A zero confirmation count
// selects normal wall-clock expiry. Older software reads the record as a
// time-only lease, so do not downgrade while a confirmation-controlled lease is
// active. On an active same-owner renewal, omitting this option preserves the
// existing depth; passing it replaces that depth.
func WithReleaseAfterSpend(confirmations uint32) LockOutputOption {
	return func(opts *lockOutputOptions) {
		opts.releaseAfterSpendConfs = confirmations
		opts.releaseAfterSpendConfsSet = true
	}
}

// CreditEntry specifies a transaction output that should be recorded as a
// credit (spendable output) for the wallet.
type CreditEntry struct {
	Index  uint32
	Change bool
}

// NewTxRecord creates a new transaction record that may be inserted into the
// store.  It uses memoization to save the transaction hash and the serialized
// transaction.
func NewTxRecord(serializedTx []byte, received time.Time) (*TxRecord, error) {
	rec := &TxRecord{
		Received:     received,
		SerializedTx: serializedTx,
	}
	err := rec.MsgTx.Deserialize(bytes.NewReader(serializedTx))
	if err != nil {
		str := "failed to deserialize transaction"
		return nil, storeError(ErrInput, str, err)
	}
	copy(rec.Hash[:], chainhash.DoubleHashB(serializedTx))
	return rec, nil
}

// NewTxRecordFromMsgTx creates a new transaction record that may be inserted
// into the store.
func NewTxRecordFromMsgTx(msgTx *wire.MsgTx, received time.Time) (*TxRecord, error) {
	buf := bytes.NewBuffer(make([]byte, 0, msgTx.SerializeSize()))
	err := msgTx.Serialize(buf)
	if err != nil {
		str := "failed to serialize transaction"
		return nil, storeError(ErrInput, str, err)
	}
	rec := &TxRecord{
		MsgTx:        *msgTx,
		Received:     received,
		SerializedTx: buf.Bytes(),
		Hash:         msgTx.TxHash(),
	}

	return rec, nil
}

// Credit is the type representing a transaction output which was spent or
// is still spendable by wallet.  A UTXO is an unspent Credit, but not all
// Credits are UTXOs.
type Credit struct {
	wire.OutPoint
	BlockMeta
	Amount       btcutil.Amount
	PkScript     []byte
	Received     time.Time
	FromCoinBase bool

	// Locked indicates whether the output is locked by the wallet.
	Locked bool
}

// LockID represents a unique context-specific ID assigned to an output lock.
type LockID [32]byte

// Store implements a transaction store for storing and managing wallet
// transactions.
type Store struct {
	chainParams *chaincfg.Params

	// clock is used to determine when outputs locks have expired.
	clock clock.Clock

	// Event callbacks.  These execute in the same goroutine as the wtxmgr
	// caller.
	NotifyUnspent func(hash *chainhash.Hash, index uint32)
}

// A compile-time assertion to ensure that Store implements the TxStore
// interface.
var _ TxStore = (*Store)(nil)

// Open opens the wallet transaction store from a walletdb namespace.  If the
// store does not exist, ErrNoExist is returned. `lockDuration` represents how
// long outputs are locked for.
func Open(ns walletdb.ReadBucket, chainParams *chaincfg.Params) (*Store, error) {

	// Open the store.
	err := openStore(ns)
	if err != nil {
		return nil, err
	}
	s := &Store{chainParams, clock.NewDefaultClock(), nil} // TODO: set callbacks
	return s, nil
}

// Create creates a new persistent transaction store in the walletdb namespace.
// Creating the store when one already exists in this namespace will error with
// ErrAlreadyExists.
func Create(ns walletdb.ReadWriteBucket) error {
	return createStore(ns)
}

// updateMinedBalance updates the mined balance within the store, if changed,
// after processing the given transaction record.
func (s *Store) updateMinedBalance(ns walletdb.ReadWriteBucket, rec *TxRecord,
	block *BlockMeta) error {

	// Fetch the mined balance in case we need to update it.
	minedBalance, err := fetchMinedBalance(ns)
	if err != nil {
		return err
	}

	// Add a debit record for each unspent credit spent by this transaction.
	// The index is set in each iteration below.
	spender := indexedIncidence{
		incidence: incidence{
			txHash: rec.Hash,
			block:  block.Block,
		},
	}

	newMinedBalance := minedBalance
	for i, input := range rec.MsgTx.TxIn {
		unspentKey, credKey := existsUnspent(ns, &input.PreviousOutPoint)
		if credKey == nil {
			// Debits for unmined transactions are not explicitly
			// tracked.  Instead, all previous outputs spent by any
			// unmined transaction are added to a map for quick
			// lookups when it must be checked whether a mined
			// output is unspent or not.
			//
			// Tracking individual debits for unmined transactions
			// could be added later to simplify (and increase
			// performance of) determining some details that need
			// the previous outputs (e.g. determining a fee), but at
			// the moment that is not done (and a db lookup is used
			// for those cases instead).  There is also a good
			// chance that all unmined transaction handling will
			// move entirely to the db rather than being handled in
			// memory for atomicity reasons, so the simplist
			// implementation is currently used.
			continue
		}

		// If this output is relevant to us, we'll mark the it as spent
		// and remove its amount from the store.
		spender.index = uint32(i)
		amt, err := spendCredit(ns, credKey, &spender)
		if err != nil {
			return err
		}
		err = putDebit(
			ns, &rec.Hash, uint32(i), amt, &block.Block, credKey,
		)
		if err != nil {
			return err
		}
		if err := deleteRawUnspent(ns, unspentKey); err != nil {
			return err
		}

		newMinedBalance -= amt
	}

	// For each output of the record that is marked as a credit, if the
	// output is marked as a credit by the unconfirmed store, remove the
	// marker and mark the output as a credit in the db.
	//
	// Moved credits are added as unspents, even if there is another
	// unconfirmed transaction which spends them.
	cred := credit{
		outPoint: wire.OutPoint{Hash: rec.Hash},
		block:    block.Block,
		spentBy:  indexedIncidence{index: ^uint32(0)},
	}

	it := makeUnminedCreditIterator(ns, &rec.Hash)
	for it.next() {
		// TODO: This should use the raw apis.  The credit value (it.cv)
		// can be moved from unmined directly to the credits bucket.
		// The key needs a modification to include the block
		// height/hash.
		index, err := fetchRawUnminedCreditIndex(it.ck)
		if err != nil {
			return err
		}
		amount, change, err := fetchRawUnminedCreditAmountChange(it.cv)
		if err != nil {
			return err
		}

		cred.outPoint.Index = index
		cred.amount = amount
		cred.change = change

		if err := putUnspentCredit(ns, &cred); err != nil {
			return err
		}
		err = putUnspent(ns, &cred.outPoint, &block.Block)
		if err != nil {
			return err
		}

		newMinedBalance += amount
	}
	if it.err != nil {
		return it.err
	}

	// Update the balance if it has changed.
	if newMinedBalance != minedBalance {
		return putMinedBalance(ns, newMinedBalance)
	}

	return nil
}

// deleteUnminedTx deletes an unmined transaction from the store.
//
// NOTE: This should only be used once the transaction has been mined.
func (s *Store) deleteUnminedTx(ns walletdb.ReadWriteBucket, rec *TxRecord) error {
	for _, input := range rec.MsgTx.TxIn {
		prevOut := input.PreviousOutPoint
		k := canonicalOutPoint(&prevOut.Hash, prevOut.Index)
		if err := deleteRawUnminedInput(ns, k, rec.Hash); err != nil {
			return err
		}
	}
	for i := range rec.MsgTx.TxOut {
		k := canonicalOutPoint(&rec.Hash, uint32(i))
		if err := deleteRawUnminedCredit(ns, k); err != nil {
			return err
		}
	}

	return deleteRawUnmined(ns, rec.Hash[:])
}

// InsertTx records a transaction as belonging to a wallet's transaction
// history.  If block is nil, the transaction is considered unspent, and the
// transaction's index must be unset.
func (s *Store) InsertTx(ns walletdb.ReadWriteBucket, rec *TxRecord,
	block *BlockMeta) error {
	_, err := s.InsertTxCheckIfExists(ns, rec, block)
	return err
}

// InsertTxCheckIfExists records a transaction as belonging to a wallet's
// transaction history.  If block is nil, the transaction is considered unspent,
// and the transaction's index must be unset. It will return true if the
// transaction was already recorded prior to the call.
func (s *Store) InsertTxCheckIfExists(ns walletdb.ReadWriteBucket,
	rec *TxRecord, block *BlockMeta) (bool, error) {

	var err error
	if block == nil {
		if err = s.insertMemPoolTx(ns, rec); err == ErrDuplicateTx {
			return true, nil
		}
		return false, err
	}
	if err = s.insertMinedTx(ns, rec, block); err == ErrDuplicateTx {
		return true, nil
	}
	return false, err
}

// InsertConfirmedTx records a mined transaction and its associated credits in
// a single operation. This is more efficient than calling InsertTx followed by
// AddCredit for each output.
func (s *Store) InsertConfirmedTx(ns walletdb.ReadWriteBucket, rec *TxRecord,
	block *BlockMeta, credits []CreditEntry) error {

	if err := s.insertMinedTx(ns, rec, block); err != nil && err != ErrDuplicateTx {
		return err
	}

	for _, c := range credits {
		isNew, err := s.addCredit(ns, rec, block, c.Index, c.Change)
		if err != nil {
			return err
		}
		if isNew && s.NotifyUnspent != nil {
			s.NotifyUnspent(&rec.Hash, c.Index)
		}
	}
	return nil
}

// InsertUnconfirmedTx records an unmined transaction and its associated credits
// in a single operation. This is more efficient than calling InsertTx followed
// by AddCredit for each output.
func (s *Store) InsertUnconfirmedTx(ns walletdb.ReadWriteBucket, rec *TxRecord,
	credits []CreditEntry) error {

	if err := s.insertMemPoolTx(ns, rec); err != nil && err != ErrDuplicateTx {
		return err
	}

	for _, c := range credits {
		isNew, err := s.addCredit(ns, rec, nil, c.Index, c.Change)
		if err != nil {
			return err
		}
		if isNew && s.NotifyUnspent != nil {
			s.NotifyUnspent(&rec.Hash, c.Index)
		}
	}
	return nil
}

// RemoveUnminedTx attempts to remove an unmined transaction from the
// transaction store. This is to be used in the scenario that a transaction
// that we attempt to rebroadcast, turns out to double spend one of our
// existing inputs. This function we remove the conflicting transaction
// identified by the tx record, and also recursively remove all transactions
// that depend on it.
func (s *Store) RemoveUnminedTx(ns walletdb.ReadWriteBucket, rec *TxRecord) error {
	// As we already have a tx record, we can directly call the
	// removeConflict method. This will do the job of recursively removing
	// this unmined transaction, and any transactions that depend on it.
	return s.removeConflict(ns, rec)
}

// insertMinedTx inserts a new transaction record for a mined transaction into
// the database under the confirmed bucket. It guarantees that, if the
// tranasction was previously unconfirmed, then it will take care of cleaning up
// the unconfirmed state. All other unconfirmed double spend attempts will be
// removed as well.
func (s *Store) insertMinedTx(ns walletdb.ReadWriteBucket, rec *TxRecord,
	block *BlockMeta) error {

	// If a transaction record for this hash and block already exists, we
	// can exit early.
	if _, v := existsTxRecord(ns, &rec.Hash, &block.Block); v != nil {
		return ErrDuplicateTx
	}

	// If a block record does not yet exist for any transactions from this
	// block, insert a block record first. Otherwise, update it by adding
	// the transaction hash to the set of transactions from this block.
	var err error
	blockKey, blockValue := existsBlockRecord(ns, block.Height)
	if blockValue == nil {
		err = putBlockRecord(ns, block, &rec.Hash)
	} else {
		// A height can only describe one block. The caller must roll
		// back the old block before inserting its replacement.
		var stored blockRecord

		err = readRawBlockRecord(blockKey, blockValue, &stored)
		if err != nil {
			return err
		}

		if stored.Hash != block.Hash {
			str := fmt.Sprintf("block %v at height %d conflicts with "+
				"recorded block %v", block.Hash, block.Height,
				stored.Hash)

			return storeError(ErrInput, str, nil)
		}

		blockValue, err = appendRawBlockRecord(blockValue, &rec.Hash)
		if err != nil {
			return err
		}
		err = putRawBlockRecord(ns, blockKey, blockValue)
	}
	if err != nil {
		return err
	}
	if err := putTxRecord(ns, rec, &block.Block); err != nil {
		return err
	}

	// Determine if this transaction has affected our balance, and if so,
	// update it.
	if err := s.updateMinedBalance(ns, rec, block); err != nil {
		return err
	}

	// If this transaction previously existed within the store as unmined,
	// we'll need to remove it from the unmined bucket.
	if v := existsRawUnmined(ns, rec.Hash[:]); v != nil {
		log.Infof("Marking unconfirmed transaction %v mined in block %d",
			&rec.Hash, block.Height)

		if err := s.deleteUnminedTx(ns, rec); err != nil {
			return err
		}
	}

	// Confirmation can omit ownership already stored in the unmined set.
	// Reconcile those promoted credits after balance and unmined cleanup.
	for i := range rec.MsgTx.TxOut {
		output := int64(i)
		if output < 0 || output > math.MaxUint32 {
			return storeError(ErrInput, "transaction output index "+
				"overflows uint32", nil)
		}

		index := uint32(output)

		_, value := existsCredit(ns, &rec.Hash, index, &block.Block)
		if value == nil {
			continue
		}

		outPoint := wire.OutPoint{Hash: rec.Hash, Index: index}

		_, err := s.spendCreditByRecordedChild(
			ns, outPoint, block.Height,
		)
		if err != nil {
			return fmt.Errorf("reconcile promoted credit: %w", err)
		}
	}

	// As there may be unconfirmed transactions that are invalidated by this
	// transaction (either being duplicates, or double spends), remove them
	// from the unconfirmed set.  This also handles removing unconfirmed
	// transaction spend chains if any other unconfirmed transactions spend
	// outputs of the removed double spend.
	if err := s.removeDoubleSpends(ns, rec); err != nil {
		return err
	}

	// Clear normal output locks after a confirmed spend. Maturity-tracked
	// locks record the spend height and remain until enough blocks bury it.
	for _, txIn := range rec.MsgTx.TxIn {
		lockID, expiry, releaseAfterSpendConfs, _, exists :=
			fetchLockedOutput(
				ns, txIn.PreviousOutPoint,
			)
		if exists && releaseAfterSpendConfs > 0 {
			if err := lockOutput(
				ns, lockID, txIn.PreviousOutPoint, expiry,
				releaseAfterSpendConfs, block.Height,
			); err != nil {
				return err
			}
			continue
		}

		if err := unlockOutput(ns, txIn.PreviousOutPoint); err != nil {
			return err
		}
	}

	return s.DeleteMaturedLockedOutputs(ns, block.Height)
}

// AddCredit marks a transaction record as containing a transaction output
// spendable by wallet. An already-recorded confirmed child marks the output
// spent immediately; otherwise it remains unspent until its spender is added.
//
// TODO(jrick): This should not be necessary.  Instead, pass the indexes
// that are known to contain credits when a transaction or merkleblock is
// inserted into the store.
func (s *Store) AddCredit(ns walletdb.ReadWriteBucket, rec *TxRecord, block *BlockMeta, index uint32, change bool) error {
	if int(index) >= len(rec.MsgTx.TxOut) {
		str := "transaction output does not exist"
		return storeError(ErrInput, str, nil)
	}

	isNew, err := s.addCredit(ns, rec, block, index, change)
	if err == nil && isNew && s.NotifyUnspent != nil {
		s.NotifyUnspent(&rec.Hash, index)
	}
	return err
}

// addCredit is an AddCredit helper that runs in an update transaction.  The
// bool return reports a newly unspent output; duplicates and credits already
// spent by a recorded confirmed child return false.
func (s *Store) addCredit(ns walletdb.ReadWriteBucket, rec *TxRecord, block *BlockMeta, index uint32, change bool) (bool, error) {
	txOutAmt := btcutil.Amount(rec.MsgTx.TxOut[index].Value)

	if block == nil {
		// If the outpoint that we should mark as credit already exists
		// within the store, either as unconfirmed or confirmed, then we
		// have nothing left to do and can exit.
		k := canonicalOutPoint(&rec.Hash, index)
		if existsRawUnminedCredit(ns, k) != nil {
			log.Tracef("Ignoring credit for outpoint %v:%v",
				rec.Hash.String(), index)

			return false, nil
		}
		if _, tv := latestTxRecord(ns, &rec.Hash); tv != nil {
			log.Tracef("Ignoring credit for existing confirmed transaction %v",
				rec.Hash.String())
			return false, nil
		}
		v := valueUnminedCredit(txOutAmt, change)

		log.Debugf("Add unmined credit=%v for outpoint %v:%v", txOutAmt,
			rec.Hash, index)

		return true, putRawUnminedCredit(ns, k, v)
	}

	k, v := existsCredit(ns, &rec.Hash, index, &block.Block)
	if v != nil {
		log.Tracef("Ignoring exsiting credit for outpoint %v:%v",
			rec.Hash.String(), index)

		return false, nil
	}

	log.Debugf("Add mined credit=%v for outpoint %v:%v", txOutAmt, rec.Hash,
		index)

	cred := credit{
		outPoint: wire.OutPoint{
			Hash:  rec.Hash,
			Index: index,
		},
		block:   block.Block,
		amount:  txOutAmt,
		change:  change,
		spentBy: indexedIncidence{index: ^uint32(0)},
	}
	v = valueUnspentCredit(&cred)
	err := putRawCredit(ns, k, v)
	if err != nil {
		return false, err
	}

	minedBalance, err := fetchMinedBalance(ns)
	if err != nil {
		return false, err
	}
	err = putMinedBalance(ns, minedBalance+txOutAmt)
	if err != nil {
		return false, err
	}

	err = putUnspent(ns, &cred.outPoint, &block.Block)
	if err != nil {
		return false, err
	}

	// A child can be committed before a later payload reveals this credit.
	// Reuse mined debit accounting before reporting a newly unspent output.
	spent, err := s.spendCreditByRecordedChild(
		ns, cred.outPoint, cred.block.Height,
	)
	if err != nil {
		return false, fmt.Errorf("reconcile recorded spend: %w", err)
	}

	return !spent, nil
}

// spendCreditByRecordedChild reconciles a late credit against confirmed inputs
// from its block onward, keeping debit, balance and unspent updates together.
func (s *Store) spendCreditByRecordedChild(ns walletdb.ReadWriteBucket,
	outPoint wire.OutPoint, height int32) (bool, error) {

	// The mined-only traversal treats -1 as the upper bound. It finds children
	// in the same block or a later block without adding another spend index.
	return s.rangeBlockTransactions(
		ns, height, -1,
		func(details []TxDetails) (bool, error) {
			for i := range details {
				child := &details[i]
				for _, input := range child.MsgTx.TxIn {
					if input.PreviousOutPoint != outPoint {
						continue
					}

					// Replaying existing accounting spends the new credit;
					// recorded inputs without an unspent credit are skipped.
					err := s.updateMinedBalance(
						ns, &child.TxRecord, &child.Block,
					)

					return true, err
				}
			}

			return false, nil
		},
	)
}

// Rollback removes all blocks at height onwards, moving any transactions within
// each block to the unconfirmed pool.
func (s *Store) Rollback(ns walletdb.ReadWriteBucket, height int32) error {
	return s.rollback(ns, height)
}

func (s *Store) rollback(ns walletdb.ReadWriteBucket, height int32) error {
	if err := resetLockedOutputSpendHeights(ns, height); err != nil {
		return err
	}

	minedBalance, err := fetchMinedBalance(ns)
	if err != nil {
		return err
	}

	// Keep track of all credits that were removed from coinbase
	// transactions.  After detaching all blocks, if any transaction record
	// exists in unmined that spends these outputs, remove them and their
	// spend chains.
	//
	// It is necessary to keep these in memory and fix the unmined
	// transactions later since blocks are removed in increasing order.
	var coinBaseCredits []wire.OutPoint
	var heightsToRemove []int32

	it := makeReverseBlockIterator(ns)
	for it.prev() {
		b := &it.elem
		if it.elem.Height < height {
			break
		}

		heightsToRemove = append(heightsToRemove, it.elem.Height)

		log.Infof("Rolling back %d transactions from block %v height %d",
			len(b.transactions), b.Hash, b.Height)

		for i := range b.transactions {
			txHash := &b.transactions[i]

			recKey := keyTxRecord(txHash, &b.Block)
			recVal := existsRawTxRecord(ns, recKey)
			var rec TxRecord
			err = readRawTxRecord(txHash, recVal, &rec)
			if err != nil {
				return err
			}

			err = deleteTxRecord(ns, txHash, &b.Block)
			if err != nil {
				return err
			}

			// Handle coinbase transactions specially since they are
			// not moved to the unconfirmed store.  A coinbase cannot
			// contain any debits, but all credits should be removed
			// and the mined balance decremented.
			if blockchain.IsCoinBaseTx(&rec.MsgTx) {
				op := wire.OutPoint{Hash: rec.Hash}
				for i, output := range rec.MsgTx.TxOut {
					k, v := existsCredit(ns, &rec.Hash,
						uint32(i), &b.Block)
					if v == nil {
						continue
					}
					op.Index = uint32(i)

					coinBaseCredits = append(coinBaseCredits, op)

					unspentKey, credKey := existsUnspent(ns, &op)
					if credKey != nil {
						minedBalance -= btcutil.Amount(output.Value)
						err = deleteRawUnspent(ns, unspentKey)
						if err != nil {
							return err
						}
					}
					err = deleteRawCredit(ns, k)
					if err != nil {
						return err
					}
				}

				continue
			}

			err = putRawUnmined(ns, txHash[:], recVal)
			if err != nil {
				return err
			}

			// For each debit recorded for this transaction, mark
			// the credit it spends as unspent (as long as it still
			// exists) and delete the debit.  The previous output is
			// recorded in the unconfirmed store for every previous
			// output, not just debits.
			for i, input := range rec.MsgTx.TxIn {
				prevOut := &input.PreviousOutPoint
				prevOutKey := canonicalOutPoint(&prevOut.Hash,
					prevOut.Index)
				err = putRawUnminedInput(ns, prevOutKey, rec.Hash[:])
				if err != nil {
					return err
				}

				// If this input is a debit, remove the debit
				// record and mark the credit that it spent as
				// unspent, incrementing the mined balance.
				debKey, credKey, err := existsDebit(ns,
					&rec.Hash, uint32(i), &b.Block)
				if err != nil {
					return err
				}
				if debKey == nil {
					continue
				}

				// unspendRawCredit does not error in case the
				// no credit exists for this key, but this
				// behavior is correct.  Since blocks are
				// removed in increasing order, this credit
				// may have already been removed from a
				// previously removed transaction record in
				// this rollback.
				var amt btcutil.Amount
				amt, err = unspendRawCredit(ns, credKey)
				if err != nil {
					return err
				}
				err = deleteRawDebit(ns, debKey)
				if err != nil {
					return err
				}

				// If the credit was previously removed in the
				// rollback, the credit amount is zero.  Only
				// mark the previously spent credit as unspent
				// if it still exists.
				if amt == 0 {
					continue
				}
				unspentVal, err := fetchRawCreditUnspentValue(credKey)
				if err != nil {
					return err
				}
				minedBalance += amt
				err = putRawUnspent(ns, prevOutKey, unspentVal)
				if err != nil {
					return err
				}
			}

			// For each detached non-coinbase credit, move the
			// credit output to unmined.  If the credit is marked
			// unspent, it is removed from the utxo set and the
			// mined balance is decremented.
			//
			// TODO: use a credit iterator
			for i, output := range rec.MsgTx.TxOut {
				k, v := existsCredit(ns, &rec.Hash, uint32(i),
					&b.Block)
				if v == nil {
					continue
				}

				amt, change, err := fetchRawCreditAmountChange(v)
				if err != nil {
					return err
				}
				outPointKey := canonicalOutPoint(&rec.Hash, uint32(i))
				unminedCredVal := valueUnminedCredit(amt, change)
				err = putRawUnminedCredit(ns, outPointKey, unminedCredVal)
				if err != nil {
					return err
				}

				err = deleteRawCredit(ns, k)
				if err != nil {
					return err
				}

				credKey := existsRawUnspent(ns, outPointKey)
				if credKey != nil {
					minedBalance -= btcutil.Amount(output.Value)
					err = deleteRawUnspent(ns, outPointKey)
					if err != nil {
						return err
					}
				}
			}
		}

		// reposition cursor before deleting this k/v pair and advancing to the
		// previous.
		it.reposition(it.elem.Height)

		// Avoid cursor deletion until bolt issue #620 is resolved.
		// err = it.delete()
		// if err != nil {
		// 	return err
		// }
	}
	if it.err != nil {
		return it.err
	}

	// Delete the block records outside of the iteration since cursor deletion
	// is broken.
	for _, h := range heightsToRemove {
		err = deleteBlockRecord(ns, h)
		if err != nil {
			return err
		}
	}

	for _, op := range coinBaseCredits {
		opKey := canonicalOutPoint(&op.Hash, op.Index)
		unminedSpendTxHashKeys := fetchUnminedInputSpendTxHashes(ns, opKey)
		for _, unminedSpendTxHashKey := range unminedSpendTxHashKeys {
			unminedVal := existsRawUnmined(ns, unminedSpendTxHashKey[:])

			// If the spending transaction spends multiple outputs
			// from the same transaction, we'll find duplicate
			// entries within the store, so it's possible we're
			// unable to find it if the conflicts have already been
			// removed in a previous iteration.
			if unminedVal == nil {
				continue
			}

			var unminedRec TxRecord
			unminedRec.Hash = unminedSpendTxHashKey
			err = readRawTxRecord(&unminedRec.Hash, unminedVal, &unminedRec)
			if err != nil {
				return err
			}

			log.Debugf("Transaction %v spends a removed coinbase "+
				"output -- removing as well", unminedRec.Hash)
			err = s.removeConflict(ns, &unminedRec)
			if err != nil {
				return err
			}
		}
	}

	return putMinedBalance(ns, minedBalance)
}

// TODO(yy): The fetchCredits method suffers from several architectural and
// performance issues that should be addressed in a future refactoring:
//
//  1. **N+1 Query Problem:** The function iterates through all unspent outputs
//     and performs a separate database lookup (`fetchTxRecord`) for each one to
//     retrieve its full details. For a wallet with a large number of UTXOs,
//     this results in an excessive number of database reads, leading to poor
//     performance.
//
//  2. **Inefficient Data Storage:** The root cause of the N+1 problem is that
//     the `unspent` bucket only stores a reference to the transaction, not the
//     critical data (Amount, PkScript) itself. The schema should be
//     denormalized to include this data directly in the `unspent` value, which
//     would turn the N+1 query into a single, efficient bucket scan.
//
//  3. **Code Duplication:** The logic for iterating over mined and unmined
//     credits is nearly identical, leading to significant code duplication. This
//     should be consolidated into a more generic helper function.
//
//  4. **Leaky Abstraction:** The use of multiple boolean flags
//     (`includeLocked`, `populateFullDetails`) to control behavior is a sign of
//     a leaky abstraction. A better API would provide more specific query
//     functions rather than a single, complex function with many toggles.
//
//  5. **Lack of Pagination:** The function loads all results into a single
//     in-memory slice, which can be memory-intensive for wallets with a large
//     UTXO set. A more scalable approach would use an iterator pattern.
//
// fetchCredits retrieves credits from the store based on the provided filters.
// It iterates over both mined (unspent) and unmined credits.
//
// Parameters:
//   - ns: The database bucket to read from.
//   - includeLocked: If true, credits locked by LockOutput are included.
//   - includeSpentByUnmined: If true, credits spent by unmined transactions
//     are included.
//   - populateFullDetails: If true, all fields of the Credit struct are
//     populated. Otherwise, only OutPoint and PkScript are populated.
func (s *Store) fetchCredits(ns walletdb.ReadBucket, includeLocked bool,
	includeSpentByUnmined bool,
	populateFullDetails bool) ([]Credit, error) {

	var credits []Credit
	now := s.clock.Now() // Cache current time for lock checks

	// Iterate over mined unspent credits (bucketUnspent).
	unspentBucket := ns.NestedReadBucket(bucketUnspent)
	if unspentBucket != nil {
		err := unspentBucket.ForEach(func(k, v []byte) error {
			var op wire.OutPoint
			err := readCanonicalOutPoint(k, &op)
			if err != nil {
				return err
			}

			// We check if this output is actually locked and set
			// the Locked field.
			_, _, isLocked := isLockedOutput(ns, op, now)

			// Check if locked, skip if necessary.
			if isLocked && !includeLocked {
				return nil
			}

			// Check if spent by unmined, skip if necessary.
			if !includeSpentByUnmined {
				if existsRawUnminedInput(ns, k) != nil {
					return nil
				}
			}

			// Fetch the transaction record to get PkScript and
			// potentially other details.
			var block Block
			err = readUnspentBlock(v, &block)
			if err != nil {
				return err
			}

			// TODO(jrick): reading the entire transaction should
			// be avoidable. Creating the credit only requires the
			// output amount and pkScript.
			rec, err := fetchTxRecord(ns, &op.Hash, &block)
			if err != nil {
				// Wrap the error for context.
				return fmt.Errorf("unable to retrieve tx %v "+
					"for mined credit: %w", op.Hash, err)
			}

			txOut := rec.MsgTx.TxOut[op.Index]
			cred := Credit{
				OutPoint: op,
				PkScript: txOut.PkScript,
				Locked:   isLocked,
			}

			// Populate full details if requested.
			if populateFullDetails {
				blockTime, err := fetchBlockTime(
					ns, block.Height,
				)
				if err != nil {
					// Wrap the error for context.
					return fmt.Errorf("unable to fetch "+
						"block time for height %d: %w",
						block.Height, err)
				}

				cred.BlockMeta = BlockMeta{
					Block: block,
					Time:  blockTime,
				}
				cred.Amount = btcutil.Amount(txOut.Value)
				cred.Received = rec.Received
				cred.FromCoinBase = blockchain.IsCoinBaseTx(
					&rec.MsgTx,
				)
			}

			credits = append(credits, cred)
			return nil
		})
		if err != nil {
			// Check if it's already a storeError, otherwise wrap
			// it.
			if _, ok := err.(Error); ok {
				return nil, err
			}

			str := "failed iterating unspent bucket"
			return nil, storeError(ErrDatabase, str, err)
		}
	}

	// Iterate over unmined credits (bucketUnminedCredits).
	unminedCreditsBucket := ns.NestedReadBucket(bucketUnminedCredits)
	if unminedCreditsBucket != nil {
		err := unminedCreditsBucket.ForEach(func(k, v []byte) error {
			var op wire.OutPoint
			if err := readCanonicalOutPoint(k, &op); err != nil {
				return err
			}

			// We check if this output is actually locked and set
			// the Locked field.
			_, _, isLocked := isLockedOutput(ns, op, now)

			// Check if locked, skip if necessary.
			if isLocked && !includeLocked {
				return nil
			}

			// Check if spent by unmined, skip if necessary.
			if !includeSpentByUnmined {
				if existsRawUnminedInput(ns, k) != nil {
					return nil
				}
			}

			// Fetch the transaction record to get PkScript and
			// potentially other details.
			recVal := existsRawUnmined(ns, op.Hash[:])

			// existsRawUnmined should always return a value for a
			// key in bucketUnminedCredits, but check defensively.
			if recVal == nil {
				log.Warnf("Unmined credit %v points to "+
					"non-existent unmined tx record %v", op,
					op.Hash)

				// Skip this credit as its tx record is missing.
				return nil
			}

			var rec TxRecord
			err := readRawTxRecord(&op.Hash, recVal, &rec)
			if err != nil {
				// Wrap the error for context.
				return fmt.Errorf("unable to retrieve raw tx "+
					"%v for unmined credit: %w", op.Hash,
					err)
			}

			txOut := rec.MsgTx.TxOut[op.Index]
			cred := Credit{
				OutPoint: op,
				PkScript: txOut.PkScript,
				Locked:   isLocked,
			}

			// Populate full details if requested.
			if populateFullDetails {
				cred.BlockMeta = BlockMeta{
					// Unmined height.
					Block: Block{Height: -1},
				}
				cred.Amount = btcutil.Amount(txOut.Value)
				cred.Received = rec.Received
				cred.FromCoinBase = blockchain.IsCoinBaseTx(
					&rec.MsgTx,
				)
			}

			credits = append(credits, cred)
			return nil
		})
		if err != nil {
			// Check if it's already a storeError, otherwise wrap
			// it.
			if _, ok := err.(Error); ok {
				return nil, err
			}
			str := "failed iterating unmined credits bucket"
			return nil, storeError(ErrDatabase, str, err)
		}
	}

	return credits, nil
}

// OutputsToWatch returns a list of outputs to monitor during the wallet's
// startup. The returned items are similar to UnspentOutputs, exccept the
// locked outputs and unmined credits are also returned here. In addition, we
// only set the field `OutPoint` and `PkScript` for the `Credit`, as these are
// the only fields used during the rescan.
func (s *Store) OutputsToWatch(ns walletdb.ReadBucket) ([]Credit, error) {
	// OutputsToWatch needs all known outputs (mined and unmined),
	// including locked ones and those spent by other unmined txs,
	// but only requires minimal details (OutPoint, PkScript).
	return s.fetchCredits(ns, true, true, false)
}

// UnspentOutputs returns all unspent received transaction outputs.
// The order is undefined.
func (s *Store) UnspentOutputs(ns walletdb.ReadBucket) ([]Credit, error) {
	// UnspentOutputs needs outputs that are actually spendable:
	// - Not locked.
	// - Not spent by an unmined transaction.
	// It requires full credit details.
	return s.fetchCredits(ns, false, false, true)
}

// UnspentOutputsIncludingLocked returns all unspent received transaction
// outputs, including outputs currently held by an active output lease.
// Callers that report a wallet balance to external consumers should use
// this entrypoint so the balance reflects the wallet's total UTXO value
// independent of leasing state; spendable-only walks should keep using
// UnspentOutputs.
func (s *Store) UnspentOutputsIncludingLocked(
	ns walletdb.ReadBucket) ([]Credit, error) {

	return s.fetchCredits(ns, true, false, true)
}

// Balance returns the spendable wallet balance (total value of all unspent
// transaction outputs) given a minimum of minConf confirmations, calculated
// at a current chain height of curHeight.  Coinbase outputs are only included
// in the balance if maturity has been reached.
//
// Balance may return unexpected results if syncHeight is lower than the block
// height of the most recent mined transaction in the store.
func (s *Store) Balance(ns walletdb.ReadBucket, minConf int32, syncHeight int32) (btcutil.Amount, error) {
	bal, err := fetchMinedBalance(ns)
	if err != nil {
		return 0, err
	}

	// Subtract the balance for each credit that is spent by an unmined
	// transaction.
	var op wire.OutPoint
	var block Block
	err = ns.NestedReadBucket(bucketUnspent).ForEach(func(k, v []byte) error {
		err := readCanonicalOutPoint(k, &op)
		if err != nil {
			return err
		}
		err = readUnspentBlock(v, &block)
		if err != nil {
			return err
		}

		// Subtract the output's amount if it's locked.
		_, _, isLocked := isLockedOutput(ns, op, s.clock.Now())
		if isLocked {
			_, v := existsCredit(ns, &op.Hash, op.Index, &block)
			amt, err := fetchRawCreditAmount(v)
			if err != nil {
				return err
			}
			bal -= amt

			// To prevent decrementing the balance twice if the
			// output has an unconfirmed spend, return now.
			return nil
		}

		if existsRawUnminedInput(ns, k) != nil {
			_, v := existsCredit(ns, &op.Hash, op.Index, &block)
			amt, err := fetchRawCreditAmount(v)
			if err != nil {
				return err
			}
			bal -= amt
		}

		return nil
	})
	if err != nil {
		if _, ok := err.(Error); ok {
			return 0, err
		}
		str := "failed iterating unspent outputs"
		return 0, storeError(ErrDatabase, str, err)
	}

	// Decrement the balance for any unspent credit with less than
	// minConf confirmations and any (unspent) immature coinbase credit.
	coinbaseMaturity := int32(s.chainParams.CoinbaseMaturity)
	stopConf := minConf
	if coinbaseMaturity > stopConf {
		stopConf = coinbaseMaturity
	}
	lastHeight := syncHeight - stopConf
	blockIt := makeReadReverseBlockIterator(ns)
	for blockIt.prev() {
		block := &blockIt.elem

		if block.Height < lastHeight {
			break
		}

		for i := range block.transactions {
			txHash := &block.transactions[i]
			rec, err := fetchTxRecord(ns, txHash, &block.Block)
			if err != nil {
				return 0, err
			}
			numOuts := uint32(len(rec.MsgTx.TxOut))
			for i := uint32(0); i < numOuts; i++ {
				// Avoid double decrementing the credit amount
				// if it was already removed for being spent by
				// an unmined tx or being locked.
				op = wire.OutPoint{Hash: *txHash, Index: i}
				_, _, isLocked := isLockedOutput(
					ns, op, s.clock.Now(),
				)
				if isLocked {
					continue
				}
				opKey := canonicalOutPoint(txHash, i)
				if existsRawUnminedInput(ns, opKey) != nil {
					continue
				}

				_, v := existsCredit(ns, txHash, i, &block.Block)
				if v == nil {
					continue
				}
				amt, spent, err := fetchRawCreditAmountSpent(v)
				if err != nil {
					return 0, err
				}
				if spent {
					continue
				}
				confs := syncHeight - block.Height + 1
				if confs < minConf || (blockchain.IsCoinBaseTx(&rec.MsgTx) &&
					confs < coinbaseMaturity) {
					bal -= amt
				}
			}
		}
	}
	if blockIt.err != nil {
		return 0, blockIt.err
	}

	// If unmined outputs are included, increment the balance for each
	// output that is unspent.
	if minConf == 0 {
		err = ns.NestedReadBucket(bucketUnminedCredits).ForEach(func(k, v []byte) error {
			if err := readCanonicalOutPoint(k, &op); err != nil {
				return err
			}

			// Skip adding the balance for this output if it's
			// locked.
			_, _, isLocked := isLockedOutput(ns, op, s.clock.Now())
			if isLocked {
				return nil
			}

			if existsRawUnminedInput(ns, k) != nil {
				// Output is spent by an unmined transaction.
				// Skip to next unmined credit.
				return nil
			}

			amount, err := fetchRawUnminedCreditAmount(v)
			if err != nil {
				return err
			}
			bal += amount
			return nil
		})
		if err != nil {
			if _, ok := err.(Error); ok {
				return 0, err
			}
			str := "failed to iterate over unmined credits bucket"
			return 0, storeError(ErrDatabase, str, err)
		}
	}

	return bal, nil
}

// PutTxLabel writes a label for a tx to the bucket provided. Note that it does
// not perform any validation on the label provided, or check whether there is
// an existing label for the txid.
func PutTxLabel(labelBucket walletdb.ReadWriteBucket, txid chainhash.Hash,
	label string) error {

	// We expect the label length to be limited on creation, so we can
	// store the label's length as a uint16.
	labelLen := uint16(len(label))

	var buf bytes.Buffer

	var b [2]byte
	binary.BigEndian.PutUint16(b[:], labelLen)
	if _, err := buf.Write(b[:]); err != nil {
		return err
	}

	if _, err := buf.WriteString(label); err != nil {
		return err
	}

	return labelBucket.Put(txid[:], buf.Bytes())
}

// FetchTxLabel reads a transaction label from the tx labels bucket. If a label
// with 0 length was written, we return an error, since this is unexpected.
func (s *Store) FetchTxLabel(ns walletdb.ReadBucket, txid chainhash.Hash) (string, error) {
	labelBucket := ns.NestedReadBucket(bucketTxLabels)
	if labelBucket == nil {
		return "", ErrNoLabelBucket
	}

	v := labelBucket.Get(txid[:])
	if v == nil {
		return "", ErrTxLabelNotFound
	}

	return DeserializeLabel(v)
}

// DeserializeLabel reads a deserializes a length-value encoded label from the
// byte array provided.
func DeserializeLabel(v []byte) (string, error) {
	// If the label is empty, return an error.
	length := binary.BigEndian.Uint16(v[0:2])
	if length == 0 {
		return "", ErrEmptyLabel
	}

	// Read the remainder of the bytes into a label string.
	label := string(v[2:])
	return label, nil
}

// isKnownOutput returns whether the output is known to the transaction store
// either as confirmed or unconfirmed.
func isKnownOutput(ns walletdb.ReadWriteBucket, op wire.OutPoint) bool {
	k := canonicalOutPoint(&op.Hash, op.Index)
	if existsRawUnminedCredit(ns, k) != nil {
		return true
	}
	if existsRawUnspent(ns, k) != nil {
		return true
	}
	return false
}

// LockOutput locks an output to the given ID, preventing it from being
// available for coin selection. It returns the lock as stored, including the
// absolute wall-clock expiration and any release depth kept by a same-owner
// renewal. Successive calls can extend that time. A confirmation-controlled
// lock stores the time for compatibility but ignores it until the owner
// explicitly releases the lock or its spend reaches the requested depth.
//
// Outputs can be unlocked before their expiration through `UnlockOutput`.
// Otherwise, they are unlocked lazily through calls which iterate through all
// known outputs, e.g., `Balance`, `UnspentOutputs`.
//
// If the output is not known, ErrUnknownOutput is returned. If the output has
// already been locked to a different ID, then ErrOutputAlreadyLocked is
// returned.
func (s *Store) LockOutput(ns walletdb.ReadWriteBucket, id LockID,
	op wire.OutPoint, duration time.Duration,
	optFuncs ...LockOutputOption) (*LockedOutput, error) {

	var opts lockOutputOptions
	for _, optFunc := range optFuncs {
		optFunc(&opts)
	}

	// Make sure the output is known.
	if !isKnownOutput(ns, op) {
		return nil, ErrUnknownOutput
	}

	// Make sure the output hasn't already been locked to some other ID.
	lockedID, _, isLocked := isLockedOutput(ns, op, s.clock.Now())
	if isLocked && lockedID != id {
		return nil, ErrOutputAlreadyLocked
	}

	// A renewal by the same owner must not discard confirmation progress.
	// Preserve its release depth as well unless the caller explicitly
	// replaces it.
	var (
		releaseAfterSpendConfs = opts.releaseAfterSpendConfs
		spendHeight            int32
	)

	if isLocked && lockedID == id {
		_, _, existingReleaseConfs, existingSpendHeight, _ :=
			fetchLockedOutput(ns, op)
		spendHeight = existingSpendHeight

		if !opts.releaseAfterSpendConfsSet {
			releaseAfterSpendConfs = existingReleaseConfs
		}
	}

	expiry := s.clock.Now().Add(duration)
	if err := lockOutput(
		ns, id, op, expiry, releaseAfterSpendConfs, spendHeight,
	); err != nil {
		return nil, err
	}

	return &LockedOutput{
		Outpoint:               op,
		LockID:                 id,
		Expiration:             expiry,
		ReleaseAfterSpendConfs: releaseAfterSpendConfs,
		ConfirmedSpendHeight:   spendHeight,
	}, nil
}

// UnlockOutput unlocks an output, allowing it to be available for coin
// selection if it remains unspent. The ID should match the one used to
// originally lock the output.
func (s *Store) UnlockOutput(ns walletdb.ReadWriteBucket, id LockID,
	op wire.OutPoint) error {

	// Retained locks can outlive the confirmed spend of their output. Check
	// the lock before whether the output is currently known so the owner can
	// explicitly release it while it is spent.
	lockedID, _, isLocked := isLockedOutput(ns, op, s.clock.Now())
	if !isLocked {
		if !isKnownOutput(ns, op) {
			return ErrUnknownOutput
		}

		return nil
	}

	// Make sure the output was locked to the same ID.
	if lockedID != id {
		return ErrOutputUnlockNotAllowed
	}

	return unlockOutput(ns, op)
}

// DeleteExpiredLockedOutputs iterates through all existing locked outputs and
// deletes those which have already expired.
func (s *Store) DeleteExpiredLockedOutputs(ns walletdb.ReadWriteBucket) error {
	// Collect all expired output locks first to remove them later on. This
	// is necessary as deleting while iterating would invalidate the
	// iterator.
	var expiredOutputs []wire.OutPoint
	err := forEachLockedOutput(
		ns, func(op wire.OutPoint, _ LockID, expiration time.Time) {
			_, _, releaseAfterSpendConfs, _, _ :=
				fetchLockedOutput(ns, op)
			if releaseAfterSpendConfs > 0 {
				return
			}

			if !s.clock.Now().Before(expiration) {
				expiredOutputs = append(expiredOutputs, op)
			}
		},
	)
	if err != nil {
		return err
	}

	for _, op := range expiredOutputs {
		if err := unlockOutput(ns, op); err != nil {
			return err
		}
	}

	return nil
}

// DeleteMaturedLockedOutputs removes confirmation-controlled leases whose
// spending transaction has reached its requested release depth. These leases
// ignore wall-clock expiration throughout their lifetime and otherwise require
// explicit release.
func (s *Store) DeleteMaturedLockedOutputs(ns walletdb.ReadWriteBucket,
	chainHeight int32) error {

	var maturedOutputs []wire.OutPoint
	lockedOutputs := ns.NestedReadBucket(bucketLockedOutputs)
	if lockedOutputs == nil {
		return nil
	}

	err := lockedOutputs.ForEach(func(k, v []byte) error {
		_, _, releaseAfterSpendConfs, spendHeight :=
			deserializeLockedOutput(v)
		if releaseAfterSpendConfs == 0 || spendHeight <= 0 ||
			chainHeight < spendHeight {

			return nil
		}

		confirmations := uint32(chainHeight-spendHeight) + 1
		if confirmations < releaseAfterSpendConfs {
			return nil
		}

		var op wire.OutPoint
		if err := readCanonicalOutPoint(k, &op); err != nil {
			return err
		}
		maturedOutputs = append(maturedOutputs, op)

		return nil
	})
	if err != nil {
		return err
	}

	for _, op := range maturedOutputs {
		if err := unlockOutput(ns, op); err != nil {
			return err
		}
	}

	return nil
}

// resetLockedOutputSpendHeights clears confirmation progress for spends in a
// block being disconnected by a rollback. A negative height records that a
// spend has already been observed and is waiting to confirm again.
func resetLockedOutputSpendHeights(ns walletdb.ReadWriteBucket,
	rollbackHeight int32) error {

	type lockToReset struct {
		op                     wire.OutPoint
		id                     LockID
		expiry                 time.Time
		releaseAfterSpendConfs uint32
	}

	var locks []lockToReset
	lockedOutputs := ns.NestedReadBucket(bucketLockedOutputs)
	if lockedOutputs == nil {
		return nil
	}

	err := lockedOutputs.ForEach(func(k, v []byte) error {
		id, expiry, releaseAfterSpendConfs, spendHeight :=
			deserializeLockedOutput(v)
		if spendHeight == 0 || spendHeight < rollbackHeight {
			return nil
		}

		var op wire.OutPoint
		if err := readCanonicalOutPoint(k, &op); err != nil {
			return err
		}
		locks = append(locks, lockToReset{
			op:                     op,
			id:                     id,
			expiry:                 expiry,
			releaseAfterSpendConfs: releaseAfterSpendConfs,
		})

		return nil
	})
	if err != nil {
		return err
	}

	for _, lock := range locks {
		if err := lockOutput(
			ns, lock.id, lock.op, lock.expiry,
			lock.releaseAfterSpendConfs, -1,
		); err != nil {
			return err
		}
	}

	return nil
}

// ListLockedOutputs returns a list of objects representing the currently locked
// utxos.
func (s *Store) ListLockedOutputs(ns walletdb.ReadBucket) ([]*LockedOutput,
	error) {

	var outputs []*LockedOutput
	err := forEachLockedOutput(
		ns, func(op wire.OutPoint, id LockID, expiration time.Time) {
			_, _, releaseAfterSpendConfs, spendHeight, _ :=
				fetchLockedOutput(ns, op)

			// Skip expired wall-clock leases. Confirmation-controlled
			// leases remain visible until maturity or explicit release.
			if !s.clock.Now().Before(expiration) &&
				releaseAfterSpendConfs == 0 {

				return
			}

			outputs = append(outputs, &LockedOutput{
				Outpoint:               op,
				LockID:                 id,
				Expiration:             expiration,
				ReleaseAfterSpendConfs: releaseAfterSpendConfs,
				ConfirmedSpendHeight:   spendHeight,
			})
		},
	)
	if err != nil {
		return nil, err
	}

	return outputs, nil
}

// RollbackBlockHistory removes orphaned records and replays canonical records
// and their valid unmined coinbase descendants. It returns the original
// snapshots of restored unmined descendants so callers can compare final
// spentness and queue notifications after commit. Replay itself suppresses
// notifications. Pass ordered snapshots from PartitionBlockHistory in this
// same write transaction.
func (s *Store) RollbackBlockHistory(ns walletdb.ReadWriteBucket,
	canonical, orphaned []TxDetails) ([]TxDetails, error) {

	if len(orphaned) == 0 {
		return nil, nil
	}

	// Rollback removes coinbase spends recursively. Save the spend chains
	// of canonical coinbases before temporarily removing their parents.
	unmined, err := s.preserveCoinbaseSpends(ns, canonical, orphaned)
	if err != nil {
		return nil, err
	}

	err = s.Rollback(ns, orphaned[0].Block.Height)
	if err != nil {
		return nil, err
	}

	// Store holds only chain parameters, a clock and this callback. Use a
	// private copy so replay cannot announce temporarily unspent credits
	// or change notification behavior for other users of the shared store.
	replay := *s
	replay.NotifyUnspent = nil

	// Restore unmined records first, so replaying canonical transactions
	// also removes any conflicting unmined spends through InsertTx.
	for i := range unmined {
		err := restoreHistoryTx(&replay, ns, &unmined[i], nil)
		if err != nil {
			return nil, err
		}
	}

	// The saved records retain block and transaction order. Restore credits
	// before inserting their spenders so debit accounting is rebuilt too.
	for i := range canonical {
		detail := &canonical[i]

		err := restoreHistoryTx(&replay, ns, detail, &detail.Block)
		if err != nil {
			return nil, err
		}
	}

	return unmined, nil
}

// restoreHistoryTx restores a transaction and its recorded credit metadata.
// The caller supplies a store with replay notifications disabled.
func restoreHistoryTx(store *Store, ns walletdb.ReadWriteBucket,
	detail *TxDetails, block *BlockMeta) error {

	err := store.InsertTx(ns, &detail.TxRecord, block)
	if err != nil {
		return err
	}

	for _, credit := range detail.Credits {
		err := store.AddCredit(
			ns, &detail.TxRecord, block, credit.Index, credit.Change,
		)
		if err != nil {
			return err
		}
	}

	return nil
}

// preserveCoinbaseSpends saves transactions that Rollback would remove solely
// because their canonical coinbase ancestor is temporarily detached. Spends of
// orphaned coinbases must remain removed, including their descendants.
func (s *Store) preserveCoinbaseSpends(ns walletdb.ReadBucket,
	canonical, orphaned []TxDetails) ([]TxDetails, error) {

	retained := make(map[chainhash.Hash]bool)
	for _, detail := range canonical {
		if blockchain.IsCoinBaseTx(&detail.MsgTx) {
			retained[detail.Hash] = true
		}
	}

	if len(retained) == 0 {
		return nil, nil
	}

	details := make(map[chainhash.Hash]TxDetails)

	mined := make(map[chainhash.Hash]bool)

	for _, detail := range orphaned {
		if blockchain.IsCoinBaseTx(&detail.MsgTx) {
			retained[detail.Hash] = false
		}

		details[detail.Hash] = detail
	}

	err := s.RangeTransactions(ns, -1, -1,
		func(unmined []TxDetails) (bool, error) {
			for _, detail := range unmined {
				details[detail.Hash] = detail
			}

			return false, nil
		})
	if err != nil {
		return nil, err
	}

	for _, detail := range canonical {
		details[detail.Hash] = detail
		mined[detail.Hash] = true
	}

	return retainedCoinbaseDescendants(details, retained, mined), nil
}

// retainedCoinbaseDescendants follows spends in dependency order. A spend of
// any orphaned coinbase ancestor remains invalid even if other inputs survive.
func retainedCoinbaseDescendants(details map[chainhash.Hash]TxDetails,
	retained, mined map[chainhash.Hash]bool) []TxDetails {

	txs := make(map[chainhash.Hash]*wire.MsgTx)

	for hash, detail := range details {
		txs[hash] = &detail.MsgTx
	}

	var unmined []TxDetails
	for _, tx := range DependencySort(txs) {
		if blockchain.IsCoinBaseTx(tx) {
			continue
		}

		hash := tx.TxHash()
		for _, input := range tx.TxIn {
			keep, affected := retained[input.PreviousOutPoint.Hash]
			if affected {
				retained[hash] = keep
				if !keep {
					break
				}
			}
		}

		if retained[hash] && !mined[hash] {
			unmined = append(unmined, details[hash])
		}
	}

	return unmined
}
