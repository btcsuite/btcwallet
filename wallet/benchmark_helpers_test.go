package wallet

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/stretchr/testify/require"
)

var errAccountNotFound = errors.New("account not found")

// growthFunc defines how a benchmark parameter should scale with iteration
// index. It takes an iteration index i (0-based) and returns the parameter
// value for that iteration. This allows flexible configuration of benchmark
// data sizes with different growth patterns (linear, exponential, logarithmic,
// etc.).
type growthFunc func(i int) int

// constantGrowth returns a constant value regardless of iteration.
//
// Use when: The parameter is a control variable not under test and should
// remain fixed across all iterations.
//
// Example: accountGrowth when testing transaction complexity (not account
// scaling).
//
// Note: Ideal for CI as it produces predictable, stable results for regression
// detection.
//
// Result: 5, 5, 5, 5, 5...
func constantGrowth(i int) int {
	return 5
}

// linearGrowth scales the parameter value linearly with arithmetic progression.
//
// Use when: Testing gradual scaling behavior, O(n) or O(n²) algorithms, or
// when detailed granularity is needed across a moderate range.
//
// Example: Transaction I/O counts, address counts, or database record counts
// where you want to see how performance degrades proportionally.
//
// Note: Safe for CI when used with limited range (e.g., i = 0..9 yields 5..50)
// for regression detection. Avoid for O(log n) algorithms as x grows linearly
// while y grows logarithmically, making regressions harder to detect.
//
// Result: 5, 10, 15, 20, 25, 30, 35...
func linearGrowth(i int) int {
	return 5 + (i * 5)
}

// exponentialGrowth scales the parameter value exponentially (powers of 2).
//
// Use when: Stress testing scalability limits, testing concurrency levels, or
// quickly covering a wide range from small to large values. Works well for
// algorithms with O(log n) complexity as it creates a linear relationship when
// plotted (e.g., y = log₂(x) when x grows exponentially, y grows linearly).
//
// Example: Concurrent worker counts, cache sizes, or finding performance
// breaking points.
//
// Note: Avoid running in CI due to large values and long execution times. Use
// for local performance analysis only.
//
// Result: 1, 2, 4, 8, 16, 32, 64, 128, 256...
func exponentialGrowth(i int) int {
	return 1 << i
}

// InterleavePattern defines how to interleave two slices of any type.
type InterleavePattern int

const (

	// Alternating pattern interleaves elements one-by-one from each slice.
	//
	// Use when: Testing iteration logic that needs to handle mixed element
	// types or simulating varied element ordering.
	//
	// Pattern: A B A B A B ...
	//
	// Example: Testing APIs that filter or group elements by type during
	// iteration.
	Alternating InterleavePattern = iota

	// Sequential pattern concatenates all elements from first slice
	// followed by all elements from second slice.
	//
	// Use when: Testing best/worst case scenarios where elements are
	// perfectly sorted by type, or when element order doesn't affect the
	// algorithm being tested.
	//
	// Pattern: A ... B ...
	Sequential

	// Grouped pattern interleaves elements in batches of specified size.
	//
	// Use when: Testing batch processing scenarios or simulating elements
	// that arrive in groups.
	//
	// Pattern (groupSize=2): A B A B ...
	//
	// Example: Testing batch transaction processing or cache locality
	// effects.
	Grouped

	// Random pattern shuffles elements from both slices randomly.
	//
	// Use when: Testing performance with unpredictable ordering or
	// verifying that algorithms handle arbitrary element arrangements.
	//
	// Pattern: B A B A ...
	//
	// Note: Uses simple pseudo-random shuffle, not cryptographically
	// secure.
	Random
)

// Interleave combines two slices according to the specified pattern.
func Interleave[T any](pattern InterleavePattern, groupSize int, a, b []T) []T {
	switch pattern {
	case Sequential:
		return sequentialInterleave(a, b)
	case Alternating:
		return alternatingInterleave(a, b)
	case Grouped:
		return groupedInterleave(groupSize, a, b)
	case Random:
		return randomInterleave(a, b)
	default:
		return alternatingInterleave(a, b)
	}
}

// sequentialInterleave concatenates all elements from a followed by all
// elements from b.
func sequentialInterleave[T any](a, b []T) []T {
	result := make([]T, 0, len(a)+len(b))
	result = append(result, a...)
	result = append(result, b...)

	return result
}

// alternatingInterleave interleaves elements one-by-one from a and b.
func alternatingInterleave[T any](a, b []T) []T {
	result := make([]T, 0, len(a)+len(b))
	aIdx, bIdx := 0, 0

	for aIdx < len(a) || bIdx < len(b) {
		if aIdx < len(a) {
			result = append(result, a[aIdx])
			aIdx++
		}

		if bIdx < len(b) {
			result = append(result, b[bIdx])
			bIdx++
		}
	}

	return result
}

// groupedInterleave interleaves elements in batches of groupSize from a and b.
func groupedInterleave[T any](groupSize int, a, b []T) []T {
	if groupSize <= 0 {
		groupSize = 1
	}

	result := make([]T, 0, len(a)+len(b))
	aIdx, bIdx := 0, 0

	for aIdx < len(a) || bIdx < len(b) {
		// Add batch from a.
		for i := 0; i < groupSize && aIdx < len(a); i++ {
			result = append(result, a[aIdx])
			aIdx++
		}

		// Add batch from b.
		for i := 0; i < groupSize && bIdx < len(b); i++ {
			result = append(result, b[bIdx])
			bIdx++
		}
	}

	return result
}

// randomInterleave combines elements from a and b in pseudo-random order.
func randomInterleave[T any](a, b []T) []T {
	result := make([]T, 0, len(a)+len(b))
	result = append(result, a...)
	result = append(result, b...)

	rand.Shuffle(len(result), func(i, j int) {
		result[i], result[j] = result[j], result[i]
	})

	return result
}

// mapRange maps fn over indices [start..end] (inclusive) and returns the
// results. This provides functional-style array generation for benchmarks.
//
//nolint:unparam // Different benchmarks may intentionally use different values
func mapRange(start, end int, fn growthFunc) []int {
	result := make([]int, end-start+1)
	for i := range result {
		result[i] = fn(start + i)
	}

	return result
}

// decimalWidth returns the number of characters in the decimal representation
// of given value.
func decimalWidth(value int) int {
	return len(strconv.Itoa(value))
}

// benchmarkWalletConfig holds configuration for benchmark wallet setup.
type benchmarkWalletConfig struct {
	// chainSource selects publication and registration before owner assembly.
	chainSource chain.Interface

	// scopes is the key scopes to create accounts in.
	scopes []waddrmgr.KeyScope

	// numAccounts is the number of accounts to create.
	numAccounts int

	// numWalletTxs is the number of wallet transactions to create.
	numWalletTxs int

	// numAddresses is the number of addresses to create.
	numAddresses int

	// numTxInputs is the number of inputs per transaction. If 0, defaults
	// to 1 input per transaction.
	numTxInputs int

	// numTxOutputs is the number of outputs per transaction. If 0,
	// defaults to 1 output per transaction.
	numTxOutputs int

	// txInterleavePattern specifies the interleaving pattern for organizing
	// transactions with different states (confirmed vs unconfirmed).
	txInterleavePattern InterleavePattern
}

// benchmarkWallet holds a wallet and its created wallet transactions.
type benchmarkWallet struct {
	*Wallet

	// confirmedTxs contains confirmed wallet transactions created during
	// benchmark setup. These are spending transactions with both debits
	// (inputs) and credits (outputs) that have been mined in blocks.
	confirmedTxs []*wire.MsgTx

	// unconfirmedTxs contains unconfirmed wallet transactions created
	// during benchmark setup. These are spending transactions with both
	// debits (inputs) and credits (outputs) that are in the mempool.
	unconfirmedTxs []*wire.MsgTx

	// allTxs contains all wallet transactions (both confirmed and
	// unconfirmed) combined.
	allTxs []*wire.MsgTx
}

// setupBenchmarkWallet creates a wallet with test data based on the provided
// configuration. It distributes accounts evenly across the specified scopes
// and returns the wallet along with the outpoints of all created UTXOs. If
// config.miner is provided, the wallet is connected to the btcd node via RPC.
func setupBenchmarkWallet(tb testing.TB,
	cfg benchmarkWalletConfig) *benchmarkWallet {

	tb.Helper()

	// Since testWallet requires a *testing.T, we can't pass the benchmark's
	// *testing.B. Instead, we create a setup *testing.T and manually fail
	// the benchmark if the setup fails.
	setupT := &testing.T{}
	w := testWallet(setupT)
	require.False(tb, setupT.Failed(), "testWallet setup failed")

	// Backfill Config and State for benchmarks comparing new APIs.
	// Legacy testWallet does not populate these.
	if w.cfg.DB == nil {
		w.cfg = Config{
			DB:          w.db,
			ChainParams: w.chainParams,
			Chain:       w.chainClient,
		}
	}

	// Select the backend before the owner captures it, so subscription and
	// publication cannot silently use different sources.
	if cfg.chainSource != nil {
		w.cfg.Chain = cfg.chainSource
	}

	if w.sync == nil {
		w.sync = newSyncer(
			w.cfg, w.addrStore, w.txStore, w, w.store, w.id,
		)
	}

	require.NotNil(tb, w.store)

	// Initialize controller channels and timer.
	if w.requestChan == nil {
		w.requestChan = make(chan any)
	}

	if w.lockTimer == nil {
		w.lockTimer = time.NewTimer(0)
		if !w.lockTimer.Stop() {
			<-w.lockTimer.C
		}
	}

	// Legacy benchmark setup lacks the maintained lifetime. Initialize it so
	// routed calls and mainLoop share production shutdown semantics.
	if w.lifetimeCtx == nil {
		w.lifetimeCtx, w.cancel = context.WithCancel(context.Background())
	}

	// Force state to Started to satisfy validateStarted() in new APIs.
	err := w.state.toStarting()
	if err == nil {
		err = w.state.toStarted()
		require.NoError(tb, err)
	}

	// Start mainLoop for routed calls. Cleanup also stops legacy goroutines
	// whose synthetic testing.T hooks never run because all share w.wg.
	w.wg.Add(1)

	go w.mainLoop()

	tb.Cleanup(func() {
		w.cancel()
		w.StopDeprecated()
		w.WaitForShutdown()
	})

	// Transition to Unlocked so signing operations are permitted.
	w.state.toUnlocked()

	addresses := createTestAccounts(
		tb, w, cfg.scopes, cfg.numAccounts, cfg.numAddresses,
	)

	var txsResult *testWalletTxsResult
	if cfg.numWalletTxs > 0 {
		txsResult = createTestWalletTxs(
			tb, w, addresses, cfg.numWalletTxs, cfg.numTxInputs,
			cfg.numTxOutputs,
		)
	} else {
		// Return empty result if no transactions requested.
		txsResult = &testWalletTxsResult{
			confirmed:   []*wire.MsgTx{},
			unconfirmed: []*wire.MsgTx{},
		}
	}

	// Combine confirmed and unconfirmed transactions using the specified
	// pattern. This ensures diverse transaction states in allTxs even with
	// small dataset sizes (e.g., when using constantGrowth which defaults
	// to 5 elements), allowing benchmarks to test iteration logic that
	// handles mixed confirmation states.
	allTxs := Interleave(
		cfg.txInterleavePattern, 0, txsResult.confirmed,
		txsResult.unconfirmed,
	)

	return &benchmarkWallet{
		Wallet:         w,
		confirmedTxs:   txsResult.confirmed,
		unconfirmedTxs: txsResult.unconfirmed,
		allTxs:         allTxs,
	}
}

// setSyncedToHeight updates the wallet's synced block height. This is useful
// for benchmark tests to ensure confirmation calculations work correctly.
func setSyncedToHeight(tb testing.TB, w *Wallet, height int32,
	hash chainhash.Hash) {

	tb.Helper()

	err := walletdb.Update(w.cfg.DB, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		return w.addrStore.SetSyncedTo(addrmgrNs, &waddrmgr.BlockStamp{
			Height: height,
			Hash:   hash,
		})
	})
	require.NoError(tb, err, "failed to set synced height to %d", height)
}

// createTestAccounts creates test accounts across the specified key scopes
// and returns all generated addresses.
func createTestAccounts(tb testing.TB, w *Wallet, scopes []waddrmgr.KeyScope,
	numAccounts, numAddresses int) []waddrmgr.ManagedAddress {

	tb.Helper()

	var allAddresses []waddrmgr.ManagedAddress

	err := walletdb.Update(w.cfg.DB, func(tx walletdb.ReadWriteTx) error {
		// Distribute accounts across the specified key scopes.
		accountsPerScope := numAccounts / len(scopes)
		remainder := numAccounts % len(scopes)

		for i, scope := range scopes {
			scopeAccounts := accountsPerScope
			if i < remainder {
				// Distribute remainder accounts.
				scopeAccounts++
			}

			err := createAccountsInScope(
				w, tx, scope, scopeAccounts, numAddresses,
				i*accountsPerScope, &allAddresses,
			)
			if err != nil {
				return err
			}
		}

		return nil
	})

	require.NoError(tb, err, "failed to create test accounts: %v", err)

	return allAddresses
}

// createAccountsInScope creates accounts within a specific scope with unique
// naming across scopes.
func createAccountsInScope(w *Wallet, tx walletdb.ReadWriteTx,
	scope waddrmgr.KeyScope, numAccounts, numAddresses, offset int,
	allAddresses *[]waddrmgr.ManagedAddress) error {

	manager, err := w.addrStore.FetchScopedKeyManager(scope)
	if err != nil {
		return err
	}

	addrmgrNs := tx.ReadWriteBucket(waddrmgrNamespaceKey)

	for i := range numAccounts {
		name := fmt.Sprintf("bench-scope-%d-%d-account-%d",
			scope.Purpose, scope.Coin, offset+i)

		account, err := manager.NewAccount(addrmgrNs, name)
		if err != nil {
			return err
		}

		addrs, err := manager.NextExternalAddresses(
			addrmgrNs, account, uint32(numAddresses),
		)
		if err != nil {
			return err
		}

		*allAddresses = append(*allAddresses, addrs...)
	}

	return nil
}

// testWalletTxsResult holds the result of creating test wallet transactions.
type testWalletTxsResult struct {
	// confirmed contains confirmed spending transactions.
	confirmed []*wire.MsgTx

	// unconfirmed contains unconfirmed spending transactions.
	unconfirmed []*wire.MsgTx

	// highestBlockMeta is the metadata for the highest block containing
	// confirmed transactions.
	highestBlockMeta wtxmgr.BlockMeta
}

// createTestWalletTxs creates diverse test wallet transactions with both
// confirmed and unconfirmed transaction history. The goal is diversity for more
// comprehensive benchmark testing. The function creates four passes of
// transactions:
//  1. Initial confirmed UTXOs for confirmed spending txs (credits only)
//  2. Confirmed spending transactions (debits + credits, mined in blocks)
//  3. Initial confirmed UTXOs for unconfirmed spending txs (credits only)
//  4. Unconfirmed spending transactions (debits + credits, unmined/mempool)
//
// Each set of spending transactions uses separate UTXOs to avoid double-spend
// conflicts. numInputs and numOutputs control transaction complexity. Returns
// both confirmed and unconfirmed spending transactions.
func createTestWalletTxs(tb testing.TB, w *Wallet,
	addresses []waddrmgr.ManagedAddress, numTxs,
	numInputs, numOutputs int) *testWalletTxsResult {

	tb.Helper()

	var (
		txsConfirmed     []*wire.MsgTx
		txsUnconfirmed   []*wire.MsgTx
		highestBlockMeta wtxmgr.BlockMeta
	)

	err := walletdb.Update(w.cfg.DB, func(tx walletdb.ReadWriteTx) error {
		txmgrNs := tx.ReadWriteBucket(wtxmgrNamespaceKey)
		addrmgrNs := tx.ReadWriteBucket(waddrmgrNamespaceKey)
		msgTx := TstTx.MsgTx()

		var (
			initialCreditsConfirmed []*wire.MsgTx
			prevOutpointsConfirmed  []wire.OutPoint
		)

		var (
			baseBlockHeight int32 = 1
			mined                 = true
		)

		// First pass: Create initial UTXOs (credits only, no debits).
		initialCreditsConfirmed, highestBlockMeta = createTxBatch(
			tb, w, txmgrNs, addrmgrNs, addresses, numTxs,
			msgTx.Version, baseBlockHeight, 200000, nil, 0,
			numOutputs, mined,
		)

		prevOutpointsConfirmed = txsToOutpoints(
			initialCreditsConfirmed,
		)

		// Second pass: Create confirmed spending transactions
		baseBlockHeight = highestBlockMeta.Height + 1
		txsConfirmed, highestBlockMeta = createTxBatch(
			tb, w, txmgrNs, addrmgrNs, addresses, numTxs,
			msgTx.Version, baseBlockHeight, 100000,
			prevOutpointsConfirmed, numInputs, numOutputs, mined,
		)

		// Third pass: Create initial UTXOs for unconfirmed spending
		// txs.
		baseBlockHeight = highestBlockMeta.Height + 1
		initialCreditsConfirmed, highestBlockMeta = createTxBatch(
			tb, w, txmgrNs, addrmgrNs, addresses, numTxs,
			msgTx.Version, baseBlockHeight, 200000, nil, 0,
			numOutputs, mined,
		)

		prevOutpointsConfirmed = txsToOutpoints(initialCreditsConfirmed)

		// Fourth pass: Create unconfirmed spending transactions.
		baseBlockHeight = -1
		mined = false
		txsUnconfirmed, _ = createTxBatch(
			tb, w, txmgrNs, addrmgrNs, addresses, numTxs,
			msgTx.Version, baseBlockHeight, 110000,
			prevOutpointsConfirmed, numInputs, numOutputs, mined,
		)

		return nil
	})

	require.NoError(tb, err, "failed to create test wallet txs: %v", err)

	// Sync wallet to the highest block containing confirmed transactions.
	setSyncedToHeight(
		tb, w, highestBlockMeta.Height,
		highestBlockMeta.Hash,
	)

	return &testWalletTxsResult{
		confirmed:        txsConfirmed,
		unconfirmed:      txsUnconfirmed,
		highestBlockMeta: highestBlockMeta,
	}
}

// txsToOutpoints converts all transaction outputs to outpoints. For X txs with
// Y outputs per tx outputs, returns X*Y outpoints.
func txsToOutpoints(txs []*wire.MsgTx) []wire.OutPoint {
	var outpoints []wire.OutPoint
	for _, tx := range txs {
		txHash := tx.TxHash()
		for j := range tx.TxOut {
			outpoints = append(
				outpoints, wire.OutPoint{
					Hash:  txHash,
					Index: uint32(j),
				},
			)
		}
	}

	return outpoints
}

// createTxBatch is a helper that creates a batch of transactions.
// If prevOutpoints is nil, creates receiving transactions (credits only).
// If prevOutpoints is provided, creates spending transactions
// (debits + credits). If mined is true, each transaction is placed in its own
// block (blockHeight + i). If mined is false, transactions are unmined
// (unconfirmed). numInputs and numOutputs control transaction complexity; if 0,
// defaults to 1 input and 1 output per transaction. Returns the created
// transactions and the block metadata for the highest block (only meaningful if
// mined is true).
func createTxBatch(tb testing.TB, w *Wallet, txmgrNs,
	addrmgrNs walletdb.ReadWriteBucket, addresses []waddrmgr.ManagedAddress,
	count int, txVersion int32, startBlockHeight int32, baseAmount int64,
	prevOutpoints []wire.OutPoint, numInputs, numOutputs int,
	mined bool) ([]*wire.MsgTx, wtxmgr.BlockMeta) {

	tb.Helper()

	// Default to 1 input and 1 output if not specified.
	if numInputs == 0 {
		numInputs = 1
	}

	if numOutputs == 0 {
		numOutputs = 1
	}

	var (
		transactions  []*wire.MsgTx
		lastBlockMeta wtxmgr.BlockMeta
	)

	for i := 0; i < count && i < len(addresses); i++ {
		var blockMeta *wtxmgr.BlockMeta
		if mined {
			// Each transaction goes in its own block with unique
			// hash.
			blockHash := chainhash.Hash{}
			blockHash[0] = byte(startBlockHeight + int32(i))
			blockHash[1] = byte((startBlockHeight + int32(i)) >> 8)

			blockMeta = &wtxmgr.BlockMeta{
				Block: wtxmgr.Block{
					Hash:   blockHash,
					Height: startBlockHeight + int32(i),
				},
				Time: time.Now(),
			}
			lastBlockMeta = *blockMeta
		}

		tx := buildTxForBatch(
			tb, addresses, txVersion, i, baseAmount,
			prevOutpoints, numInputs, numOutputs,
		)

		rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
		require.NoError(tb, err)

		err = w.txStore.InsertTx(txmgrNs, rec, blockMeta)
		require.NoError(tb, err)

		// Add credits for all outputs belonging to our wallet.
		for j := range numOutputs {
			err = w.txStore.AddCredit(
				txmgrNs, rec, blockMeta, uint32(j), false,
			)
			require.NoError(tb, err)
		}

		// Mark all addresses as used.
		for j := range numOutputs {
			addr := addresses[(i+j)%len(addresses)]
			err = w.addrStore.MarkUsed(addrmgrNs, addr.Address())
			require.NoError(tb, err)
		}

		transactions = append(transactions, tx)
	}

	return transactions, lastBlockMeta
}

// buildTxForBatch creates a single transaction with the specified inputs and
// outputs.
func buildTxForBatch(tb testing.TB, addresses []waddrmgr.ManagedAddress,
	txVersion int32, i int, baseAmount int64, prevOutpoints []wire.OutPoint,
	numInputs, numOutputs int) *wire.MsgTx {

	tb.Helper()

	tx := wire.NewMsgTx(txVersion)

	// Add multiple outputs to our wallet (creates credits).
	for j := range numOutputs {
		addr := addresses[(i+j)%len(addresses)]
		pkScript, err := txscript.PayToAddrScript(addr.Address())
		require.NoError(tb, err)

		// Add random jitter based on timestamp to ensure unique
		// transaction hashes across benchmark runs, preventing
		// duplicate transaction errors when the same test data is
		// created multiple times. This is necessary for
		// representative benchmarking.
		randomJitter := time.Now().UnixNano() % 1000
		amount := btcutil.Amount(
			baseAmount + int64(i*1000+j*100) + randomJitter,
		)
		txOut := wire.NewTxOut(int64(amount), pkScript)
		tx.AddTxOut(txOut)
	}

	// Add multiple inputs - either external or from our wallet.
	for j := range numInputs {
		outpointIdx := i*numInputs + j
		if prevOutpoints != nil && outpointIdx < len(prevOutpoints) {
			// Spend from our previous UTXO (creates debit).
			txIn := wire.NewTxIn(
				&prevOutpoints[outpointIdx], nil, nil,
			)
			tx.AddTxIn(txIn)
		} else {
			// External input (no debit). Needed for tx to be
			// syntactically valid.
			prevHash := chainhash.Hash{}
			prevHash[0] = byte(i)
			prevHash[1] = byte(j)
			txIn := wire.NewTxIn(
				wire.NewOutPoint(&prevHash, uint32(j)), nil,
				nil,
			)
			tx.AddTxIn(txIn)
		}
	}

	return tx
}

// generateAccountName generates a consistent account name and number for
// benchmarking based on the given number of accounts and scopes. It returns
// the first account name and number in the last scope, which provides a good
// heuristic case for evaluating search performance.
func generateAccountName(numAccounts int,
	scopes []waddrmgr.KeyScope) (string, uint32) {

	accountsPerScope := numAccounts / len(scopes)

	lastScopeIndex := len(scopes) - 1
	lastScope := scopes[lastScopeIndex]
	lastScopeOffset := lastScopeIndex * accountsPerScope

	accountName := fmt.Sprintf("bench-scope-%d-%d-account-%d",
		lastScope.Purpose, lastScope.Coin, lastScopeOffset)

	// Account numbers start from 1, not 0. Account 0 is reserved for
	// "default".
	accountNumber := uint32(lastScopeOffset + 1)

	return accountName, accountNumber
}

// generateTestExtendedKey generates a test extended public key for benchmarking
// ImportAccount operations. It uses a deterministic seed based on the
// seed index to ensure consistent and unique results across benchmark runs.
func generateTestExtendedKey(tb testing.TB,
	seedIndex int) (*hdkeychain.ExtendedKey, uint32, waddrmgr.AddressType) {

	tb.Helper()

	// Use a simple deterministic seed based on seed index.
	seed := make([]byte, 32)
	for j := range seed {
		seed[j] = byte(seedIndex + j)
	}

	// Create master key from seed.
	masterKey, err := hdkeychain.NewMaster(seed, &chaincfg.TestNet3Params)
	require.NoError(tb, err)

	// Derive account key for BIP0084 (m/84'/1'/seedIndex').
	purpose, err := masterKey.Derive(hdkeychain.HardenedKeyStart + 84)
	require.NoError(tb, err)

	coin, err := purpose.Derive(hdkeychain.HardenedKeyStart + 1)
	require.NoError(tb, err)

	account, err := coin.Derive(
		hdkeychain.HardenedKeyStart + uint32(seedIndex),
	)
	require.NoError(tb, err)

	accountPubKey, err := account.Neuter()
	require.NoError(tb, err)

	return accountPubKey, uint32(seedIndex), waddrmgr.WitnessPubKey
}

// getMedianTestAddress returns a median address from a median account for
// benchmarking purposes.
func getTestAddress(tb testing.TB, w *Wallet, numAccounts int) address.Address {
	tb.Helper()

	medianAccount := uint32(numAccounts / 2)
	addresses, err := w.AccountAddresses(medianAccount)
	require.NoError(tb, err)

	return addresses[len(addresses)/2]
}

// markAddressAsUsed marks an address as used in the wallet database. This is
// useful for making benchmark iterations idempotent.
func markAddressAsUsed(b *testing.B, w *Wallet, addr address.Address) {
	b.Helper()

	err := walletdb.Update(w.cfg.DB, func(tx walletdb.ReadWriteTx) error {
		addrmgrNs := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		manager, err := w.addrStore.FetchScopedKeyManager(
			waddrmgr.KeyScopeBIP0044,
		)
		if err != nil {
			return err
		}

		return manager.MarkUsed(addrmgrNs, addr)
	})
	require.NoError(b, err)
}

// getTestUtxoOutpoint returns a median UTXO outpoint from the provided list
// for benchmarking purposes. It returns the outpoint from the middle of the
// list to provide a representative test case.
func getTestUtxoOutpoint(outpoints []wire.OutPoint) wire.OutPoint {
	medianIndex := len(outpoints) / 2
	return outpoints[medianIndex]
}

// generateTestTapscript generates a test tapscript for benchmarking purposes.
// It creates a simple script that checks a signature against the provided
// public key, wraps it in a tap leaf, and returns a complete Tapscript
// structure ready for import.
func generateTestTapscript(tb testing.TB,
	pubKey *btcec.PublicKey) waddrmgr.Tapscript {

	tb.Helper()

	script, err := txscript.NewScriptBuilder().
		AddData(pubKey.SerializeCompressed()).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	require.NoError(tb, err)

	leaf := txscript.NewTapLeaf(txscript.BaseLeafVersion, script)

	return waddrmgr.Tapscript{
		Type: waddrmgr.TapscriptTypeFullTree,
		ControlBlock: &txscript.ControlBlock{
			InternalKey: pubKey,
		},
		Leaves: []txscript.TapLeaf{leaf},
	}
}

// generateTestTxOut generates a test TxOut for benchmarking purposes.
// It creates a TxOut with the provided address as the PkScript.
func generateTestTxOut(tb testing.TB, addr address.Address) wire.TxOut {
	tb.Helper()

	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(tb, err)

	return wire.TxOut{
		Value:    1e8,
		PkScript: pkScript,
	}
}

// leaseAllOutputs leases all outputs in the wallet with unique lock IDs. This
// is used to set up benchmarks for ListLeasedOutputs where we want to maximize
// the N+1 query impact when comparing the new vs deprecated ListLeasedOutputs
// APIs.
func leaseAllOutputs(tb testing.TB, w *Wallet, outpoints []wire.OutPoint,
	duration time.Duration) {

	tb.Helper()

	for i, outpoint := range outpoints {
		lockID := wtxmgr.LockID{byte(i)}
		_, err := w.LeaseOutput(
			tb.Context(), lockID, outpoint, duration,
		)
		require.NoError(tb, err, "failed to lease output %v", outpoint)
	}
}

// signMultipleInputs is a helper function that signs multiple transaction
// inputs using ComputeUnlockingScript. This is useful for benchmarks that test
// multi-input transaction signing performance.
//
// IMPORTANT: sigHashes should be pre-computed outside the benchmark loop to
// avoid measuring setup time. The caller should create a single sigHashes
// instance using all prevOuts before the benchmark loop, then pass it here.
func signMultipleInputs(tb testing.TB, w *Wallet, tx *wire.MsgTx,
	prevOuts []*wire.TxOut, sigHashes *txscript.TxSigHashes,
	hashType txscript.SigHashType) {

	tb.Helper()

	for j := range prevOuts {
		params := &UnlockingScriptParams{
			Tx:         tx,
			InputIndex: j,
			Output:     prevOuts[j],
			SigHashes:  sigHashes,
			HashType:   hashType,
		}

		unlockingScript, err := w.ComputeUnlockingScript(
			tb.Context(), params,
		)
		require.NoError(tb, err)
		require.NotNil(tb, unlockingScript)
	}
}

// listAccountsDeprecated wraps the deprecated Accounts API to satisfy the same
// contract as ListAccounts by calling Accounts across all active key scopes
// and aggregating the results.
func listAccountsDeprecated(w *Wallet) ([]db.AccountInfo, error) {
	var (
		allAccounts   []db.AccountInfo
		scopeManagers = w.addrStore.ActiveScopedKeyManagers()
	)

	for _, scopeMgr := range scopeManagers {
		scope := scopeMgr.Scope()

		result, err := w.Accounts(scope)
		if err != nil {
			return nil, err
		}

		for _, account := range result.Accounts {
			allAccounts = append(
				allAccounts, accountResultToInfo(w, account),
			)
		}
	}

	return allAccounts, nil
}

// listAccountsByNameDeprecated wraps the deprecated Accounts API to satisfy the
// same contract as ListAccountsByName by calling Accounts API across all active
// key scopes, filtering by account name, and aggregating the results.
func listAccountsByNameDeprecated(w *Wallet,
	name string) ([]db.AccountInfo, error) {

	var (
		matchingAccounts []db.AccountInfo
		scopeManagers    = w.addrStore.ActiveScopedKeyManagers()
	)

	for _, scopeMgr := range scopeManagers {
		scope := scopeMgr.Scope()

		result, err := w.Accounts(scope)
		if err != nil {
			return nil, err
		}

		// Filter accounts by name from this scope's results.
		for _, account := range result.Accounts {
			if account.AccountName == name {
				matchingAccounts = append(
					matchingAccounts,
					accountResultToInfo(w, account),
				)
			}
		}
	}

	return matchingAccounts, nil
}

// getAccountDeprecated wraps the deprecated Accounts API to satisfy the same
// contract as GetAccount by calling Accounts API across all active key scopes
// and filtering by account name.
func getAccountDeprecated(w *Wallet, scope waddrmgr.KeyScope,
	accountName string) (*db.AccountInfo, error) {

	result, err := w.Accounts(scope)
	if err != nil {
		return nil, err
	}

	for _, account := range result.Accounts {
		if account.AccountName == accountName {
			info := accountResultToInfo(w, account)

			return &info, nil
		}
	}

	return nil, fmt.Errorf("%w: %s", errAccountNotFound, accountName)
}

// accountResultToInfo converts the deprecated account result shape into the
// account-info shape used by the replacement read APIs.
func accountResultToInfo(w *Wallet, account AccountResult) db.AccountInfo {
	isImported := account.AccountNumber == waddrmgr.ImportedAddrAccount

	return propertiesToAccountInfo(
		&account.AccountProperties, account.TotalBalance, isImported,
		w.addrStore.WatchOnly(), w.masterFingerprint,
	)
}

// legacyAddressProperty pairs a managed address with its current balance.
type legacyAddressProperty struct {
	ManagedAddress waddrmgr.ManagedAddress
	Balance        btcutil.Amount
}

// listAddressesDeprecated lists the managed addresses for one account and
// pairs them with their current balances from the wallet's unspent outputs.
func listAddressesDeprecated(w *Wallet, scope waddrmgr.KeyScope,
	accountID uint32) ([]legacyAddressProperty, error) {

	// Group the wallet-wide unspent results by address so assigning the
	// current balances to this account requires only one unspent read.
	outputs, err := w.ListUnspentDeprecated(0, math.MaxInt32, "")
	if err != nil {
		return nil, fmt.Errorf("list wallet unspent outputs: %w", err)
	}

	balances := make(map[string]btcutil.Amount)
	for _, output := range outputs {
		amount, err := btcutil.NewAmount(output.Amount)
		if err != nil {
			return nil, fmt.Errorf("convert unspent amount: %w", err)
		}

		balances[output.Address] += amount
	}

	addresses, err := w.AccountManagedAddresses(scope, accountID)
	if err != nil {
		return nil, fmt.Errorf("list scoped managed addresses: %w", err)
	}

	// Keep the managed objects intact so callers can access their existing
	// metadata alongside the current balance.
	allProperties := make([]legacyAddressProperty, len(addresses))
	for i, managedAddr := range addresses {
		allProperties[i] = legacyAddressProperty{
			ManagedAddress: managedAddr,
			Balance:        balances[managedAddr.Address().String()],
		}
	}

	return allProperties, nil
}

// getUtxoDeprecated wraps the deprecated FetchOutpointInfo API to satisfy the
// same contract as GetUtxo by calling FetchOutpointInfo and performing
// additional lookups to construct a complete Utxo struct. This demonstrates
// the inefficiency of the old API which returns raw data requiring the caller
// to perform multiple additional lookups.
func getUtxoDeprecated(w *Wallet, prevOut wire.OutPoint) (*Utxo, error) {
	_, txOut, confs, err := w.FetchOutpointInfo(&prevOut)
	if err != nil {
		return nil, err
	}

	// Additional lookup 1: Extract address from pkScript.
	addr := extractAddrFromPKScript(txOut.PkScript, w.cfg.ChainParams)
	if addr == nil {
		return nil, ErrNotMine
	}

	// Additional lookup 2: Get address details (spendability, account,
	// address type) from the address manager.
	var (
		spendable bool
		account   string
		addrType  waddrmgr.AddressType
	)

	err = walletdb.View(w.cfg.DB, func(tx walletdb.ReadTx) error {
		addrmgrNs := tx.ReadBucket(waddrmgrNamespaceKey)
		spendable, account, addrType = w.addrStore.AddressDetails(
			addrmgrNs, addr,
		)

		return nil
	})
	if err != nil {
		return nil, err
	}

	// Additional lookup 3: Check if the output is locked.
	locked := w.LockedOutpoint(prevOut)

	return &Utxo{
		OutPoint:      prevOut,
		Amount:        btcutil.Amount(txOut.Value),
		PkScript:      txOut.PkScript,
		Confirmations: int32(confs),
		Spendable:     spendable,
		Address:       addr,
		Account:       account,
		AddressType:   addrType,
		Locked:        locked,
	}, nil
}

// nodeBenchmarkKVDBPath returns a private closed database for either runtime.
// Docker supplies a versioned fixture directory; direct Go invocations use a
// temporary one. The cached original is never opened for writes.
func nodeBenchmarkKVDBPath(tb testing.TB,
	workload bwtest.NodeBenchmarkWorkload) string {

	tb.Helper()

	path := testKVDBPath(tb)

	fixtureDir := os.Getenv("BTCWALLET_BENCH_FIXTURE_DIR")
	if fixtureDir == "" {
		// Match SQL's isolated cache for direct runs without a shared volume.
		fixtureDir = tb.TempDir()
	}

	fixture := filepath.Join(fixtureDir, "kvdb", workload.ID+".db")

	// Each invocation owns a new file, so startup and cleanup cannot mutate
	// the persisted snapshot used by later legacy or maintained processes.
	restoreStarted := time.Now()

	data, err := os.ReadFile(filepath.Clean(fixture))
	if err == nil {
		require.NoError(tb, os.WriteFile(path, data, 0o600))
		tb.Logf("fixture restoration: %s", time.Since(restoreStarted))

		return path
	}

	if !errors.Is(err, os.ErrNotExist) {
		tb.Fatalf("read node fixture: %v", err)
	}

	// Reuse normal creation and Store seeding only on a miss. Stop joins
	// workers and closes the database before any file bytes are copied.
	preparationStarted := time.Now()
	params := CreateWalletParams{
		Name:              "list-unspent-benchmark",
		Mode:              ModeImportSeed,
		Seed:              workload.Seed,
		Birthday:          workload.Birthday,
		PubPassphrase:     []byte(InsecurePubPassphrase),
		PrivatePassphrase: []byte("private"),
	}
	manager := testKVDBManagerAt(tb, path)
	w := createNodeBenchmarkWallet(tb, manager, params)

	// Borrow the backend-owned handle for legacy bulk address allocation;
	// Manager still owns its shutdown before the snapshot is saved.
	backend, ok := manager.backend.(*kvdbManagerBackend)
	require.True(tb, ok)

	seedNodeBenchmarkKVDB(tb, w, backend.db, workload)
	require.NoError(tb, manager.Stop())

	saveKVDBBenchmarkFixture(tb, path, fixture)

	tb.Logf("fixture preparation: %s", time.Since(preparationStarted))

	return path
}

// saveKVDBBenchmarkFixture publishes the closed source only after its
// entire copy is written. Both read and startup preparation stop Manager first.
func saveKVDBBenchmarkFixture(tb testing.TB, path, fixture string) {
	tb.Helper()

	data, err := os.ReadFile(filepath.Clean(path))
	require.NoError(tb, err)
	require.NoError(tb, os.MkdirAll(filepath.Dir(fixture), 0o700))

	// Serial runs publish only complete snapshots. An interrupted write
	// leaves a disposable sibling, never a cache entry for the next run.
	pending := fixture + ".partial"
	defer func() { _ = os.Remove(pending) }()

	require.NoError(tb, os.WriteFile(pending, data, 0o600))
	require.NoError(tb, os.Rename(pending, fixture))
}

// createNodeBenchmarkWallet uses normal Manager publication and an
// indefinite unlock so cryptographic setup and automatic relocking cannot
// enter the read-only measurement.
func createNodeBenchmarkWallet(tb testing.TB, manager *Manager,
	params CreateWalletParams) *Wallet {

	tb.Helper()

	w, err := manager.Create(params)
	require.NoError(tb, err)
	err = w.Unlock(tb.Context(), UnlockRequest{
		Passphrase: params.PrivatePassphrase,
		Timeout:    -1,
	})
	require.NoError(tb, err)

	return w
}

// seedNodeBenchmarkKVDB applies read history after reusable native metadata
// allocation; real-chain startup preparation needs only the unsynced inventory.
func seedNodeBenchmarkKVDB(tb testing.TB, w *Wallet,
	dbConn walletdb.DB, workload bwtest.NodeBenchmarkWorkload) {

	tb.Helper()

	scripts := allocateNodeBenchmarkKVDB(tb, w, dbConn, workload)

	phaseStarted := time.Now()

	// Legacy sync metadata needs each confirmed predecessor tip. The shared
	// builder leaves force-close records unconfirmed without adding credits;
	// later confirmed sweep credits preserve the observed resolved endpoint.
	batch := workload.Batch(w.id, scripts)
	for _, transaction := range batch.Transactions {
		require.NoError(tb, w.store.ApplyTxBatch(
			tb.Context(), db.TxBatchParams{
				WalletID:     w.id,
				Transactions: []db.CreateTxParams{transaction},
				SyncedTo:     transaction.Block,
			},
		))
	}

	tb.Logf("fixture history: %s", time.Since(phaseStarted))

	// Both runtimes reuse this snapshot, so check its committed totals once.
	bwtest.AssertNodeBenchmarkWallet(tb, w.store, w.id, workload)
}

// allocateNodeBenchmarkKVDB derives the established inventory without
// applying history, so a real-chain fixture can save an unsynced baseline.
func allocateNodeBenchmarkKVDB(tb testing.TB, w *Wallet,
	dbConn walletdb.DB, workload bwtest.NodeBenchmarkWorkload) [][]byte {

	tb.Helper()

	phaseStarted := time.Now()
	keyScope := bwtest.NodeBenchmarkChannelScope()
	schema := waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084]
	families := workload.NumAccounts - uint32(len(waddrmgr.DefaultKeyScopes))

	// Kvdb already owns ordinary defaults. The scoped manager creates its
	// internal default/imported accounts; subsequent account numbers match lnd.
	err := walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)

		internal, err := w.addrStore.NewScopedKeyManager(ns, keyScope, schema)
		if err != nil {
			return err
		}

		// Explicit family numbers preserve default0 even when the new scope
		// has no last-account metadata for sequential account creation.
		for account := uint32(1); account < families; account++ {
			err := internal.NewRawAccount(ns, account)
			if err != nil {
				return err
			}
		}

		return nil
	})
	require.NoError(tb, err)
	tb.Logf("fixture accounts: %s", time.Since(phaseStarted))
	phaseStarted = time.Now()

	// Bulk native derivation avoids rebuilding all existing account address
	// metadata for each key. Internal keys stay unused because history only
	// credits the ordinary receiving/change/closing branches.
	var scripts [][]byte
	for _, batch := range workload.AddressBatches() {
		manager, err := w.addrStore.FetchScopedKeyManager(batch.Scope)
		require.NoError(tb, err)

		var addresses []waddrmgr.ManagedAddress

		err = walletdb.Update(dbConn, func(tx walletdb.ReadWriteTx) error {
			ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)
			if batch.Internal {
				addresses, err = manager.NextInternalAddresses(
					ns, batch.Account, batch.Count,
				)
			} else {
				addresses, err = manager.NextExternalAddresses(
					ns, batch.Account, batch.Count,
				)
			}

			return err
		})
		require.NoError(tb, err)

		if batch.Scope == keyScope {
			// Channel keys fill internal families, not payment addresses.
			// Keep them out of Batch's receiving/change/closing script order.
			continue
		}

		for _, addr := range addresses {
			script, err := txscript.PayToAddrScript(addr.Address())
			require.NoError(tb, err)

			scripts = append(scripts, script)
		}
	}

	tb.Logf("fixture allocation: %s", time.Since(phaseStarted))

	return scripts
}

// prepareSyncBenchmarkKVDB reuses native metadata allocation, stopping at the
// shared base tip. Both native runtimes restore this same closed baseline.
func prepareSyncBenchmarkKVDB(tb testing.TB,
	scenario bwtest.SyncBenchmarkCase) (string, string) {

	tb.Helper()

	ctx, cancel := context.WithTimeout(tb.Context(), 20*time.Minute)
	defer cancel()

	workload := scenario.Workload
	target := bwtest.PrepareSyncBenchmarkTarget(ctx, tb, scenario)
	fixture := filepath.Join(
		os.Getenv("BTCWALLET_BENCH_FIXTURE_DIR"),
		"kvdb", scenario.ID+".db",
	)

	_, err := os.Stat(fixture)
	if !errors.Is(err, os.ErrNotExist) {
		require.NoError(tb, err)
		return fixture, target
	}

	// Prepare through a real source, never the read fixture's chain mock.
	started := time.Now()
	base := bwtest.PrepareSyncBenchmarkBase(ctx, tb)
	_, node, _, stopNode := bwtest.RestoreSyncBenchmarkNode(ctx, tb, base)
	source, stopSource := bwtest.NewSyncBenchmarkClient(ctx, tb, node)
	path := testKVDBPath(tb)
	manager, err := NewManager(ctx, ManagerConfig{
		Backend: DBBackendKVDB, DataSource: path,
		ChainParams: chaincfg.RegressionNetParams, ChainSource: source,
		SyncMethod:              SyncMethodFullBlocks,
		WalletSyncRetryInterval: 10 * time.Millisecond,
		KVDBPubPassphrase:       []byte(InsecurePubPassphrase),
	})
	require.NoError(tb, err)
	tb.Cleanup(func() {
		// Preparation closes this Manager before saving metadata; the
		// fixture disposer also handles an earlier startup failure.
		require.NoError(tb, stopManagerForTest(tb, manager))
	})

	_, err = manager.Start(ctx)
	require.NoError(tb, err)

	params := CreateWalletParams{
		Name:              "start-to-synced-benchmark",
		Mode:              ModeImportSeed,
		Seed:              workload.Seed,
		Birthday:          workload.Birthday,
		PubPassphrase:     []byte(InsecurePubPassphrase),
		PrivatePassphrase: []byte("private"),
	}
	w := createNodeBenchmarkWallet(tb, manager, params)
	backend, ok := manager.backend.(*kvdbManagerBackend)
	require.True(tb, ok)

	_ = allocateNodeBenchmarkKVDB(tb, w, backend.db, workload)

	// Exact-base observation fixes the durable scan origin before shutdown.
	hash, height, err := source.GetBestBlock()
	require.NoError(tb, err)

	for {
		info, err := w.SyncInfo(ctx)
		require.NoError(tb, err)

		if info.Synced && info.SyncedTo.Height == height &&
			info.SyncedTo.Hash.IsEqual(hash) {

			break
		}

		require.NoError(tb, ctx.Err())
		runtime.Gosched()
	}

	// Confirm the committed key inventory and absence of wallet history
	// before publishing the unfunded baseline.
	baseline := workload
	baseline.NumTransactions = 0
	baseline.NumUTXOs = 0
	bwtest.AssertNodeBenchmarkWallet(tb, w.store, w.id, baseline)

	require.NoError(tb, manager.Stop())
	stopSource()
	stopNode()

	saveKVDBBenchmarkFixture(tb, path, fixture)
	tb.Logf("fixture preparation: %s; base=%d:%s",
		time.Since(started), height, hash)

	return fixture, target
}

// syncBenchmarkKVDBPath gives each sample a private file without rebuilding
// keys or history, using the same closed-copy mechanism as the read suite.
func syncBenchmarkKVDBPath(tb testing.TB, fixture string) string {
	tb.Helper()

	started := time.Now()
	path := testKVDBPath(tb)
	data, err := os.ReadFile(filepath.Clean(fixture))
	require.NoError(tb, err)
	require.NoError(tb, os.WriteFile(path, data, 0o600))
	tb.Logf("fixture restoration: %s", time.Since(started))

	return path
}

// RunKVDBBenchmark reopens each shared snapshot through its native runtime and
// prepares a read before common measurement. A nil legacy factory marks a
// semantically unmatched baseline unavailable before any Wallet startup.
func RunKVDBBenchmark(b *testing.B,
	before, after func(*testing.B, *Wallet,
		bwtest.NodeBenchmarkWorkload) func() error) {

	b.Helper()

	for _, workload := range bwtest.NodeBenchmarkCases() {
		b.Run(workload.ID+"/0-Before", func(b *testing.B) {
			if before == nil {
				b.Skip("legacy baseline unavailable for this request")
			}

			// openLegacyBenchmarkWallet manages the legacy runtime
			// and its database shutdown on a private file copy.
			w := openLegacyBenchmarkWallet(b, workload)

			bwtest.BenchmarkRead(b, before(b, w, workload))
		})
		b.Run(workload.ID+"/1-After", func(b *testing.B) {
			// Manager starts only after a private closed file is ready;
			// its existing fixture owns cleanup and worker shutdown.
			path := nodeBenchmarkKVDBPath(b, workload)
			manager := testKVDBManagerAt(b, path)
			// Startup has settled, and this nil-source fixture receives no
			// requests that could change the published Wallet set.
			w := manager.wallets[""]
			require.NoError(b, w.Unlock(b.Context(), UnlockRequest{
				Passphrase: []byte("private"),
				Timeout:    -1,
			}))

			bwtest.BenchmarkRead(b, after(b, w, workload))
		})
	}
}

// openLegacyBenchmarkWallet opens, unlocks, and registers cleanup for a
// private legacy Wallet copy of workload's saved KVDB snapshot.
func openLegacyBenchmarkWallet(b *testing.B,
	workload bwtest.NodeBenchmarkWorkload) *Wallet {

	b.Helper()

	path := nodeBenchmarkKVDBPath(b, workload)
	loader := NewLoader(
		&chainParams, filepath.Dir(path), false,
		defaultDBTimeout, 0,
	)
	w, err := loader.OpenExistingWallet(
		[]byte(InsecurePubPassphrase), false,
	)
	require.NoError(b, err)

	b.Cleanup(func() {
		require.NoError(b, loader.UnloadWallet())
	})
	require.NoError(b, w.UnlockDeprecated([]byte("private"), nil))

	return w
}

// attachLegacyBenchmarkChainClient wires client into w's internal DB and chain
// client handle and detaches it on benchmark cleanup before wallet unload.
func attachLegacyBenchmarkChainClient(b *testing.B, w *Wallet,
	client chain.Interface) {

	b.Helper()

	w.cfg.DB = w.db
	w.chainClientLock.Lock()
	w.chainClient = client
	w.chainClientLock.Unlock()

	b.Cleanup(func() {
		w.chainClientLock.Lock()
		w.chainClient = nil
		w.chainClientLock.Unlock()
	})
}

// attachLegacyBenchmarkWriteChain attaches chainSource to a legacy Wallet so
// legacy Broadcast and TxCreator calls see a synced fake mempool backend.
func attachLegacyBenchmarkWriteChain(b *testing.B, w *Wallet,
	chainSource *bwtest.NodeBenchmarkChain) {

	b.Helper()

	require.NoError(b, chainSource.Start(b.Context()))
	b.Cleanup(chainSource.Stop)

	attachLegacyBenchmarkChainClient(b, w, chainSource)
}

// prepareKVDBBroadcastTx constructs a deterministic 1-in/2-out spend tx from
// the first two cooperative UTXOs, fetching legacy prevout metadata as needed.
func prepareKVDBBroadcastTx(b *testing.B, w *Wallet,
	legacy bool) *wire.MsgTx {

	b.Helper()

	const targetCount = 2

	targets := benchmarkPointReadTargets(b, w, legacy, targetCount)
	prevValue := int64(targets[0].Amount)
	changeScript := targets[1].PkScript

	// Legacy point targets carry only outpoints and addresses, so fetch full
	// output value and pkScript from wtxmgr before building the spend tx.
	if legacy {
		_, prevTxOut, _, err := w.FetchOutpointInfo(&targets[0].OutPoint)
		require.NoError(b, err)

		_, changeTxOut, _, err := w.FetchOutpointInfo(
			&targets[1].OutPoint,
		)
		require.NoError(b, err)

		prevValue = prevTxOut.Value
		changeScript = changeTxOut.PkScript
	}

	return bwtest.BuildNodeBenchmarkSpendTx(
		b, targets[0].OutPoint, prevValue, changeScript,
	)
}

// removeLegacyUnminedTx removes tx from legacy wtxmgr unconfirmed storage so
// repeated Broadcast calls observe an identical database baseline.
func removeLegacyUnminedTx(w *Wallet, tx *wire.MsgTx) error {
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Now())
	if err != nil {
		return err
	}

	return walletdb.Update(
		w.db,
		func(dbTx walletdb.ReadWriteTx) error {
			ns := dbTx.ReadWriteBucket(wtxmgrNamespaceKey)

			return w.txStore.RemoveUnminedTx(ns, rec)
		},
	)
}

// RunKVDBWriteBenchmark reopens each shared snapshot for legacy (0-Before) and
// maintained (1-After) KVDB write benchmarks, attaching NodeBenchmarkChain and
// skipping 0-Before when before is nil.
func RunKVDBWriteBenchmark(b *testing.B,
	before, after func(*testing.B, *Wallet, *bwtest.NodeBenchmarkChain,
		bwtest.NodeBenchmarkWorkload) bwtest.WriteBenchmarkOps) {

	b.Helper()

	for _, workload := range bwtest.NodeBenchmarkCases() {
		b.Run(workload.ID+"/0-Before", func(b *testing.B) {
			if before == nil {
				b.Skip("legacy baseline unavailable for this request")
			}

			w := openLegacyBenchmarkWallet(b, workload)

			chainSource := bwtest.NewNodeBenchmarkChain(workload)
			attachLegacyBenchmarkWriteChain(b, w, chainSource)

			ops := before(b, w, chainSource, workload)
			bwtest.BenchmarkWrite(b, ops)
		})
		b.Run(workload.ID+"/1-After", func(b *testing.B) {
			chainSource := bwtest.NewNodeBenchmarkChain(workload)
			path := nodeBenchmarkKVDBPath(b, workload)

			manager, err := NewManager(b.Context(), ManagerConfig{
				Backend:           DBBackendKVDB,
				DataSource:        path,
				ChainParams:       chainParams,
				ChainSource:       chainSource,
				KVDBPubPassphrase: []byte(InsecurePubPassphrase),
			})
			require.NoError(b, err)

			b.Cleanup(func() {
				_ = stopManagerForTest(b, manager)
			})

			_, err = manager.Start(b.Context())
			require.NoError(b, err)

			w := manager.wallets[""]
			require.NoError(b, w.Unlock(b.Context(), UnlockRequest{
				Passphrase: []byte("private"),
				Timeout:    -1,
			}))

			// Wait for the syncer's first live block-event poll so
			// startup rollback checks and rebroadcast finish
			// before workload preparation touches mempool or DB.
			waitTimeout := bwtest.NodeBenchmarkLiveWaitTimeout

			waitCtx, cancel := context.WithTimeout(
				b.Context(), waitTimeout,
			)
			defer cancel()

			require.NoError(b, chainSource.WaitLive(waitCtx))
			ops := after(b, w, chainSource, workload)
			bwtest.BenchmarkWrite(b, ops)
		})
	}
}

// runKVDBPointReads runs the matched variants with distinct keys for the
// first untimed call and each measured call. Select the native lookup and
// its miss predicate before entering the common timing loop.
func runKVDBPointReads(b *testing.B, missing bool,
	prepare func(*testing.B, *Wallet, bwtest.NodeBenchmarkWorkload,
		int, bool, bool) (func(int) error, func(error) bool)) {

	b.Helper()

	native := func(legacy bool) func(*testing.B, *Wallet,
		bwtest.NodeBenchmarkWorkload) func() error {

		return func(b *testing.B, w *Wallet,
			workload bwtest.NodeBenchmarkWorkload) func() error {

			b.Helper()

			lookup, isMiss := prepare(b, w, workload,
				bwtest.BenchmarkReadCount(b)+1, legacy, missing)
			index := 0

			// Consume each prepared key once. Accept the selected
			// native miss and propagate other lookup failures.
			return func() error {
				key := index
				index++

				err := lookup(key)
				if !missing {
					return err
				}

				if isMiss(err) {
					return nil
				}

				return errors.Join(
					errors.New("expected not-found response"), err,
				)
			}
		}
	}

	b.Run("matched", func(b *testing.B) {
		RunKVDBBenchmark(b, native(true), native(false))
	})
}

// benchmarkReadTargets selects the prepared UTXO keys for the three kvdb
// point reads backed by cooperative returns or missing counterparts.
func benchmarkReadTargets(b *testing.B, w *Wallet, count int, legacy,
	missing bool) []*Utxo {

	b.Helper()

	if missing {
		return benchmarkMissingReadTargets(b, count)
	}

	return benchmarkPointReadTargets(b, w, legacy, count)
}

// KVDBBenchmarkTarget returns the first cooperative output for a repeated
// read so it uses the same native selection as different-item reads.
func KVDBBenchmarkTarget(tb testing.TB, w *Wallet, legacy bool) *Utxo {
	tb.Helper()

	return benchmarkPointReadTargets(tb, w, legacy, 1)[0]
}

// benchmarkPointReadTargets normalizes request keys from native kvdb listings.
// Shared selection keeps the output order equal to the SQL suite.
func benchmarkPointReadTargets(tb testing.TB, w *Wallet,
	legacy bool, count int) []*Utxo {

	tb.Helper()

	if legacy {
		utxos, err := w.ListUnspentDeprecated(0, math.MaxInt32, "")
		require.NoError(tb, err)

		// Select native JSON results by shared policy before decoding only
		// the request fields needed by the legacy point reads.
		selected := bwtest.SelectNodeBenchmarkTargets(
			tb, utxos, count,
			func(utxo *btcjson.ListUnspentResult) (btcutil.Amount,
				string, uint32) {

				amount, err := btcutil.NewAmount(utxo.Amount)
				require.NoError(tb, err)

				return amount, utxo.TxID, utxo.Vout
			},
		)
		targets := make([]*Utxo, len(selected))

		for i, utxo := range selected {
			hash, err := chainhash.NewHashFromStr(utxo.TxID)
			require.NoError(tb, err)
			addr, err := address.DecodeAddress(
				utxo.Address, w.cfg.ChainParams,
			)
			require.NoError(tb, err)

			targets[i] = &Utxo{
				OutPoint: wire.OutPoint{
					Hash:  *hash,
					Index: utxo.Vout,
				},
				Address: addr,
			}
		}

		return targets
	}

	utxos, err := w.ListUnspent(tb.Context(), UtxoQuery{
		MaxConfs: math.MaxInt32,
	})
	require.NoError(tb, err)

	// Maintained kvdb keeps its native result type through selection.
	return bwtest.SelectNodeBenchmarkTargets(
		tb, utxos, count, func(utxo *Utxo) (btcutil.Amount, string, uint32) {
			return utxo.Amount, utxo.OutPoint.Hash.String(),
				utxo.OutPoint.Index
		},
	)
}

// benchmarkMissingReadTargets prepares the same absent keys as the SQL suite.
// Deterministic public keys keep address requests valid without fixture writes.
func benchmarkMissingReadTargets(tb testing.TB, count int) []*Utxo {
	tb.Helper()

	// The shared generator owns keys and order; this adapter retains the
	// native request shape used by the three point APIs in this suite.
	return bwtest.NodeBenchmarkMissingReadTargets(
		tb, count, func(point wire.OutPoint, addr address.Address) *Utxo {
			return &Utxo{
				OutPoint: point,
				Address:  addr,
			}
		},
	)
}
