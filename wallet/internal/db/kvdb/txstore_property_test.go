package kvdb

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// propBlock is one block of the model chain and the transactions it holds.
type propBlock struct {
	block db.Block
	txs   []*wire.MsgTx
}

// propModel is the reference model a kvdb Store is checked against: the
// chain of blocks it was given, and every transaction it was offered.
type propModel struct {
	chain   []propBlock
	offered map[chainhash.Hash]*wire.MsgTx
	nextID  uint32
}

// confirmedSpends maps every outpoint spent by a transaction in the model
// chain to its spender.
func (m *propModel) confirmedSpends() map[wire.OutPoint]chainhash.Hash {
	spends := make(map[wire.OutPoint]chainhash.Hash)
	for _, b := range m.chain {
		for _, tx := range b.txs {
			for _, in := range tx.TxIn {
				spends[in.PreviousOutPoint] = tx.TxHash()
			}
		}
	}

	return spends
}

// confirmedCoins returns every wallet output created by a transaction in the
// model chain, in chain order. Every output of every offered transaction pays
// the wallet.
func (m *propModel) confirmedCoins() []wire.OutPoint {
	var coins []wire.OutPoint
	for _, b := range m.chain {
		for _, tx := range b.txs {
			for i := range tx.TxOut {
				coins = append(coins, wire.OutPoint{
					Hash: tx.TxHash(), Index: uint32(i),
				})
			}
		}
	}

	return coins
}

// allCoins returns every wallet output of every offered transaction, in a
// deterministic order.
func (m *propModel) allCoins() []wire.OutPoint {
	hashes := make([]chainhash.Hash, 0, len(m.offered))
	for h := range m.offered {
		hashes = append(hashes, h)
	}

	slices.SortFunc(hashes, func(a, b chainhash.Hash) int {
		return slices.Compare(a[:], b[:])
	})

	var coins []wire.OutPoint
	for _, h := range hashes {
		for i := range m.offered[h].TxOut {
			coins = append(coins, wire.OutPoint{Hash: h, Index: uint32(i)})
		}
	}

	return coins
}

// newTx builds a transaction spending ins and paying one wallet output per
// value. A funding transaction gets a unique external input so each one is
// distinct.
func (m *propModel) newTx(ins []wire.OutPoint, values []int64,
	script []byte) *wire.MsgTx {

	tx := &wire.MsgTx{Version: 2}
	if len(ins) == 0 {
		var ext chainhash.Hash
		binary.BigEndian.PutUint32(ext[:], m.nextID)
		ext[31] = 0xee
		ins = []wire.OutPoint{{Hash: ext}}
	}

	for _, in := range ins {
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: in})
	}

	for _, v := range values {
		tx.AddTxOut(&wire.TxOut{Value: v, PkScript: script})
	}

	// Vary the lock time so a respend of the same coins is a distinct
	// transaction.
	tx.LockTime = m.nextID
	m.nextID++

	return tx
}

// nextBlock returns the block that extends the model chain.
func (m *propModel) nextBlock() db.Block {
	height := uint32(100 + len(m.chain))

	var hash chainhash.Hash
	binary.BigEndian.PutUint32(hash[:], m.nextID)
	binary.BigEndian.PutUint32(hash[4:], height)
	hash[31] = 0xbb
	m.nextID++

	return db.Block{
		Hash:      hash,
		Height:    height,
		Timestamp: time.Unix(1_700_000_000+int64(height)*600, 0),
	}
}

// TestTxStoreConfirmedSpendProperties drives a kvdb Store through random
// histories of funding blocks, confirmed spends, late mempool spends and tip
// disconnects, and checks after every step that the store agrees with a
// chain model on which wallet coins are spent.
//
// The syncer may apply a mempool notification after the block that
// confirmed a competing spend, and relies on the store to reject it (see
// TestApplyTxBatchRejectsUnminedCompetitorOfConfirmedSpend). The properties
// checked are: an unmined transaction never spends a coin a confirmed
// transaction spends; a late spend of such a coin is rejected with
// db.ErrTxInputConflict; and a confirmed coin is a UTXO exactly when no
// transaction the store holds spends it.
func TestTxStoreConfirmedSpendProperties(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(rt *rapid.T) {
		dbConn, cleanup := newTestDB(t)
		defer cleanup()

		mgr := newSpendableAddrMgr(t, dbConn)
		store := NewStore(dbConn, newTxStore(t, dbConn), mgr)
		ctx := context.Background()

		addr, err := store.NewDerivedAddress(
			ctx, db.NewDerivedAddressParams{
				AccountName: "default",
				Scope:       db.KeyScopeBIP0084,
			},
		)
		require.NoError(rt, err)

		script := addr.ScriptPubKey

		m := &propModel{offered: make(map[chainhash.Hash]*wire.MsgTx)}
		credits := func(tx *wire.MsgTx) map[uint32]address.Address {
			c := make(map[uint32]address.Address, len(tx.TxOut))
			for i := range tx.TxOut {
				c[uint32(i)] = nil
			}

			return c
		}

		confirm := func(txs ...*wire.MsgTx) {
			block := m.nextBlock()

			params := db.TxBatchParams{SyncedTo: &block}
			for _, tx := range txs {
				params.Transactions = append(params.Transactions,
					db.CreateTxParams{
						Tx: tx, Received: block.Timestamp,
						Block: &block, Status: db.TxStatusPublished,
						Credits: credits(tx),
					})
				m.offered[tx.TxHash()] = tx
			}

			require.NoError(rt, store.ApplyTxBatch(ctx, params))

			m.chain = append(m.chain, propBlock{block: block, txs: txs})
		}

		// Start with one funding block so there is always a coin.
		confirm(m.newTx(nil, []int64{100_000, 50_000}, script))

		rt.Repeat(map[string]func(*rapid.T){
			"fund": func(rt *rapid.T) {
				n := rapid.IntRange(1, 3).Draw(rt, "outputs")
				vals := make([]int64, n)
				for i := range vals {
					vals[i] = 10_000 * int64(i+1)
				}
				confirm(m.newTx(nil, vals, script))
			},
			"confirm spend": func(rt *rapid.T) {
				spent := m.confirmedSpends()
				var free []wire.OutPoint
				for _, c := range m.confirmedCoins() {
					if _, ok := spent[c]; !ok {
						free = append(free, c)
					}
				}
				if len(free) == 0 {
					rt.Skip("no confirmed unspent coin")
				}
				coin := rapid.SampledFrom(free).Draw(rt, "coin")
				confirm(m.newTx(
					[]wire.OutPoint{coin}, []int64{1_000}, script,
				))
			},
			"mempool spend": func(rt *rapid.T) {
				coins := m.allCoins()
				coin := rapid.SampledFrom(coins).Draw(rt, "coin")
				tx := m.newTx(
					[]wire.OutPoint{coin}, []int64{900}, script,
				)
				err := store.ApplyTxBatch(ctx, db.TxBatchParams{
					Transactions: []db.CreateTxParams{{
						Tx: tx, Received: time.Unix(1, 0),
						Status:  db.TxStatusPending,
						Credits: credits(tx),
					}},
				})

				// Only a coin that a confirmed transaction spends
				// and whose funding is confirmed may be rejected.
				_, spent := m.confirmedSpends()[coin]
				switch {
				case spent:
					require.ErrorIs(rt, err, db.ErrTxInputConflict,
						"late spend of %v accepted", coin)
				default:
					require.NoError(rt, err)
					m.offered[tx.TxHash()] = tx
				}
			},
			"disconnect tip": func(rt *rapid.T) {
				if len(m.chain) < 2 {
					rt.Skip("keep the first block")
				}
				tip := m.chain[len(m.chain)-1].block
				prev := m.chain[len(m.chain)-2].block
				err := store.DisconnectBlock(
					ctx, 0, tip, &prev,
					map[uint32]*chainhash.Hash{tip.Height: nil},
				)
				require.NoError(rt, err)
				m.chain = m.chain[:len(m.chain)-1]
			},
			"": func(rt *rapid.T) {
				checkConfirmedSpendProperties(rt, ctx, store, m)
			},
		})
	})
}

// checkConfirmedSpendProperties asserts the store agrees with the model on
// confirmed spends.
func checkConfirmedSpendProperties(rt *rapid.T, ctx context.Context,
	store *Store, m *propModel) {

	spends := m.confirmedSpends()

	// No unmined transaction may spend a coin a confirmed one spends.
	unminedSpends := make(map[wire.OutPoint]bool)
	for hash, tx := range m.offered {
		info, err := store.GetTx(ctx, db.GetTxQuery{Txid: hash})
		if errors.Is(err, db.ErrTxNotFound) {
			continue
		}

		require.NoError(rt, err)

		if info.Block != nil {
			continue
		}

		for _, in := range tx.TxIn {
			winner, ok := spends[in.PreviousOutPoint]
			require.False(rt, ok, "unmined %v spends %v, "+
				"already spent by confirmed %v", hash,
				in.PreviousOutPoint, winner)

			unminedSpends[in.PreviousOutPoint] = true
		}
	}

	// A confirmed coin is a UTXO exactly when nothing the store holds
	// spends it: a confirmed spender removes it for good, and a pending
	// spender reserves it.
	for _, coin := range m.confirmedCoins() {
		_, err := store.GetUtxo(ctx, db.GetUtxoQuery{OutPoint: coin})

		_, confirmedSpent := spends[coin]
		switch {
		case confirmedSpent:
			require.ErrorIs(rt, err, db.ErrUtxoNotFound,
				"confirmed-spent %v still a utxo", coin)

		case unminedSpends[coin]:
			require.ErrorIs(rt, err, db.ErrUtxoNotFound,
				"pending-spent %v still a utxo", coin)

		default:
			require.NoError(rt, err, "confirmed coin %v missing", coin)
		}
	}
}
