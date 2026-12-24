package wallet

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

// recoveryAddressDeriver derives a recovery lookahead address for one account
// branch child. KVDB satisfies this with its scoped key manager; SQL satisfies
// it with account public material loaded from db.Store.
type recoveryAddressDeriver interface {
	DeriveAddr(account uint32, branch uint32, index uint32) (
		address.Address, []byte, error)
}

// storeRecoveryDeriver derives recovery lookahead addresses from SQL-loaded
// account metadata without touching walletdb or a waddrmgr.Manager.
type storeRecoveryDeriver struct {
	chainParams   *chaincfg.Params
	scope         waddrmgr.KeyScope
	accountPubKey []byte
	addrSchema    waddrmgr.ScopeAddrSchema

	// derivedAccountNumber is the known BIP44 component, separate from the
	// recovery key. Nil denotes a numberless import; a known imported number
	// does not mean the wallet derived the key. Lookahead uses accountPubKey.
	derivedAccountNumber *uint32
}

// DeriveAddr derives one recovery lookahead address using the same pure helper
// SQL address generation uses.
//
// The account argument is the recovery state's own map key, which an untargeted
// full scan sets to the store row ID; derivation records the real account
// number instead, so the two identities never blur.
func (d *storeRecoveryDeriver) DeriveAddr(_ uint32, branch uint32,
	index uint32) (address.Address, []byte, error) {

	addrType, err := recoveryAddrType(d.addrSchema, branch)
	if err != nil {
		return nil, nil, err
	}

	params := db.AddressDerivationParams{
		Scope:                db.KeyScope(d.scope),
		DerivedAccountNumber: d.derivedAccountNumber,
		Branch:               branch,
		Index:                index,
		AddrType:             addrType,
		AccountPubKey:        d.accountPubKey,
	}

	addr, script, _, err := deriveStoreAddress(params, d.chainParams)
	if err != nil {
		return nil, nil, err
	}

	return addr, script, nil
}

// recoveryAddrType returns the store address type used for a recovery branch.
func recoveryAddrType(schema waddrmgr.ScopeAddrSchema,
	branch uint32) (db.AddressType, error) {

	storeSchema, err := db.ScopeAddrSchemaFromWaddrmgr(schema)
	if err != nil {
		return 0, err
	}

	switch branch {
	case waddrmgr.ExternalBranch:
		return storeSchema.ExternalAddrType, nil

	case waddrmgr.InternalBranch:
		return storeSchema.InternalAddrType, nil

	default:
		return 0, fmt.Errorf("recovery branch %d: %w", branch,
			db.ErrInvalidParam)
	}
}

// RecoveryState manages the initialization and lookup of ScopeRecoveryStates
// for any actively used key scopes.
//
// In order to ensure that all addresses are properly recovered, the window
// should be sized as the sum of maximum possible inter-block and intra-block
// gap between used addresses of a particular branch.
//
// These are defined as:
//   - Inter-Block Gap: The maximum difference between the derived child indexes
//     of the last addresses used in any block and the next address consumed
//     by a later block.
//   - Intra-Block Gap: The maximum difference between the derived child indexes
//     of the first address used in any block and the last address used in the
//     same block.
type RecoveryState struct {
	// recoveryWindow defines the key-derivation lookahead used when
	// attempting to recover the set of used addresses. This value will be
	// used to instantiate a new RecoveryState for each requested scope.
	recoveryWindow uint32

	// scopes maintains a map of each requested key scope to its active
	// RecoveryState. Used for legacy compatibility.
	//
	// TODO(yy): Deprecated, remove.
	scopes map[waddrmgr.KeyScope]*ScopeRecoveryState

	// branchStates maintains the recovery state for every branch, keyed by
	// (scope + account key + branch). The account key is whatever the
	// loader chose: the caller's BIP44 number for a targeted scan, and the
	// durable store row ID for an untargeted full scan, where an imported
	// account would otherwise collide with a derived account sharing that
	// number. This is the source of truth.
	branchStates map[waddrmgr.BranchScope]*BranchRecoveryState

	// accountDerivers holds store-native derivation adapters for accounts
	// whose lookahead can be derived from SQL-loaded public account
	// metadata, keyed by the same account key as branchStates. KVDB
	// recovery leaves this empty and derives through addrMgr instead.
	accountDerivers map[waddrmgr.AccountScope]recoveryAddressDeriver

	// accountNames maps the recovery key to the account's observed name so
	// emitted horizons retain display metadata. Names can change, so SQL
	// resolves those horizons by their stamped AccountID rather than a name
	// or a number that can be unknown for an imported account.
	accountNames map[waddrmgr.AccountScope]string

	// accountIDs maps the recovery account key to the account's stable store
	// row identity. The two differ on the targeted path, where the key is
	// the account number the caller named while the value is the durable row
	// ID; only an untargeted full scan keys on the row ID itself. The syncer
	// stamps that identity onto ScanHorizon at emission, so a later account
	// rename cannot break horizon extension.
	accountIDs map[waddrmgr.AccountScope]*uint32

	// watchedOutPoints contains the set of all outpoints known to the
	// wallet. This is updated iteratively as new outpoints are found during
	// a rescan.
	//
	// TODO(yy): Deprecated, remove.
	watchedOutPoints map[wire.OutPoint]address.Address

	// chainParams are the parameters that describe the chain we're trying
	// to recover funds on. These are set at initialization and remain
	// constant.
	chainParams *chaincfg.Params

	// addrMgr is the address manager used to derive new keys and manage
	// account state.
	addrMgr waddrmgr.AddrStore

	// outpoints tracks unspent outpoints to detect spends. The value is
	// the PkScript of the outpoint. This map is transient, initialized by
	// InitScanState at the beginning of a batch scan and pruned by Prune()
	// at the end to manage memory.
	outpoints map[wire.OutPoint][]byte

	// unscripted lists the outpoints Initialize added to outpoints without
	// a script: foreign inputs whose spent script the store could not
	// derive. No compact filter can select the block that spends one, so
	// a filter scan reads every block while one of them is watched.
	unscripted []wire.OutPoint

	// outpointUndo logs the changes filterTx makes to outpoints while one
	// block is filtered, so ProcessBlock can restore the pre-block set
	// before a same-block rerun.
	outpointUndo []outpointChange

	// addrFilters maps canonical witness scripts and other encoded addresses
	// to their derivation info. Initialize prepares it for a batch scan.
	addrFilters map[string]AddrEntry
}

// NewRecoveryState creates a new RecoveryState using the provided
// recoveryWindow. Each RecoveryState that is subsequently initialized for a
// particular key scope will receive the same recoveryWindow.
func NewRecoveryState(recoveryWindow uint32,
	chainParams *chaincfg.Params,
	addrMgr waddrmgr.AddrStore) *RecoveryState {

	return &RecoveryState{
		recoveryWindow: recoveryWindow,
		scopes: make(
			map[waddrmgr.KeyScope]*ScopeRecoveryState,
		),
		branchStates: make(
			map[waddrmgr.BranchScope]*BranchRecoveryState,
		),
		accountDerivers: make(
			map[waddrmgr.AccountScope]recoveryAddressDeriver,
		),
		accountNames:     make(map[waddrmgr.AccountScope]string),
		accountIDs:       make(map[waddrmgr.AccountScope]*uint32),
		watchedOutPoints: make(map[wire.OutPoint]address.Address),
		chainParams:      chainParams,
		addrMgr:          addrMgr,
	}
}

// StateForScope returns the recovery state for the default account of the
// provided key scope. This exists for backward compatibility with legacy
// recovery logic which only supports the default account.
//
// TODO(yy): Deprecated, remove.
func (rs *RecoveryState) StateForScope(
	keyScope waddrmgr.KeyScope) *ScopeRecoveryState {

	// If the account recovery state already exists, return it.
	if scopeState, ok := rs.scopes[keyScope]; ok {
		return scopeState
	}

	// Otherwise, initialize the recovery state for this scope with the
	// chosen recovery window.
	rs.scopes[keyScope] = NewScopeRecoveryState(rs.recoveryWindow)

	return rs.scopes[keyScope]
}

// WatchedOutPoints returns the global set of outpoints that are known to belong
// to the wallet during recovery.
//
// TODO(yy): Deprecated, remove.
func (rs *RecoveryState) WatchedOutPoints() map[wire.OutPoint]address.Address {
	return rs.watchedOutPoints
}

// AddWatchedOutPoint updates the recovery state's set of known outpoints that
// we will monitor for spends during recovery.
//
// TODO(yy): Deprecated, remove.
func (rs *RecoveryState) AddWatchedOutPoint(outPoint *wire.OutPoint,
	addr address.Address) {

	rs.watchedOutPoints[*outPoint] = addr
}

// String returns a summary of the recovery state.
func (rs *RecoveryState) String() string {
	return fmt.Sprintf("RecoveryState(addrs=%d, outpoints=%d)",
		len(rs.addrFilters), len(rs.outpoints))
}

// Empty returns true if there are no addresses or outpoints to watch.
func (rs *RecoveryState) Empty() bool {
	return len(rs.addrFilters) == 0 && len(rs.outpoints) == 0
}

// WatchListSize returns the total number of items (addresses + outpoints)
// in the current watchlist.
func (rs *RecoveryState) WatchListSize() int {
	return len(rs.addrFilters) + len(rs.outpoints)
}

// AccountName returns the durable name of the account at the given scope and
// recovery account key, as loaded into the recovery state. The bool reports
// whether the account was found; callers that fail to find a name MUST fall
// back to that key rather than emitting an empty name, since an empty name
// would resolve to no account at the backend.
func (rs *RecoveryState) AccountName(scope waddrmgr.KeyScope,
	account uint32) (string, bool) {

	name, ok := rs.accountNames[waddrmgr.AccountScope{
		Scope:   scope,
		Account: account,
	}]

	return name, ok
}

// AccountID returns the stable store row identity recorded for the given scope
// and recovery account key. On the targeted path the key is the caller's
// account number and the returned row ID differs from it. The bool reports
// whether an identity was recorded.
func (rs *RecoveryState) AccountID(scope waddrmgr.KeyScope,
	account uint32) (*uint32, bool) {

	id, ok := rs.accountIDs[waddrmgr.AccountScope{
		Scope:   scope,
		Account: account,
	}]
	if !ok || id == nil {
		return nil, false
	}

	idCopy := *id

	return &idCopy, true
}

// GetBranchState returns the recovery state for the provided branch scope.
// It acts as the source of truth for branch states by either retrieving an
// existing in-memory BranchRecoveryState for the branch scope or creating a new
// one.
//
// When a new state is created, it resolves the branch's derivation source from
// either store-native account metadata or the legacy address manager. This
// keeps SQL recovery walletdb-free while preserving KVDB's scoped-manager
// behavior.
func (rs *RecoveryState) GetBranchState(bs waddrmgr.BranchScope) (
	*BranchRecoveryState, error) {

	if s, ok := rs.branchStates[bs]; ok {
		return s, nil
	}

	deriver, err := rs.recoveryDeriver(bs)
	if err != nil {
		return nil, err
	}

	s := NewBranchRecoveryState(rs.recoveryWindow, deriver)
	rs.branchStates[bs] = s

	return s, nil
}

// recoveryDeriver resolves the derivation implementation for a branch scope.
func (rs *RecoveryState) recoveryDeriver(
	bs waddrmgr.BranchScope) (recoveryAddressDeriver, error) {

	accountScope := waddrmgr.AccountScope{
		Scope:   bs.Scope,
		Account: bs.Account,
	}

	if deriver, ok := rs.accountDerivers[accountScope]; ok {
		return deriver, nil
	}

	if rs.addrMgr == nil {
		return nil, fmt.Errorf("missing recovery deriver for %v/%d",
			bs.Scope, bs.Account)
	}

	deriver, err := rs.addrMgr.FetchScopedKeyManager(bs.Scope)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch manager for "+
			"scope %v: %w", bs.Scope, err)
	}

	return deriver, nil
}

// AddrEntry holds the derivation info for an address to support
// reverse lookups during filtering.
type AddrEntry struct {
	// Address is the cached address for script generation.
	Address address.Address

	// Credit records the transaction credit metadata (index, change)
	// when this address matches a transaction output.
	Credit wtxmgr.CreditEntry

	// IsLookahead indicates whether this address is part of the current
	// lookahead window. If true, finding this address *in the block*
	// triggers horizon expansion.
	IsLookahead bool

	// addrScope identifies the specific address derivation path.
	addrScope waddrmgr.AddrScope
}

// addrFilterKey encodes the three canonical witness templates once when the
// watch set changes. Other addresses keep their existing lookup identity.
func (rs *RecoveryState) addrFilterKey(addr address.Address) string {
	var witness *address.AddressSegWit

	opcode := byte(txscript.OP_0)

	// Only these address types have a corresponding exact output fast path.
	switch a := addr.(type) {
	case *address.AddressWitnessPubKeyHash:
		witness = &a.AddressSegWit

	case *address.AddressWitnessScriptHash:
		witness = &a.AddressSegWit

	case *address.AddressTaproot:
		witness = &a.AddressSegWit
		opcode = txscript.OP_1

	default:
		return addr.EncodeAddress()
	}

	// Preserve network identity for addresses supplied to Initialize.
	if !strings.EqualFold(witness.Hrp(), rs.chainParams.Bech32HRPSegwit) {
		return addr.EncodeAddress()
	}

	// The address type fixes the program length. OP_0 and the OP_1 direct
	// push of 32 bytes produce keys outside the encoded address alphabet.
	program := witness.WitnessProgram()
	script := append([]byte{opcode, byte(len(program))}, program...)

	return string(script)
}

// Initialize prepares the recovery state for a new batch scan by syncing
// horizons, populating history/UTXOs, and expanding the lookahead window.
//
// TODO(yy): Once RecoveryManager is removed, privatize this method and call
// it directly from NewRecoveryState to simplify the initialization flow.
func (rs *RecoveryState) Initialize(accounts []*waddrmgr.AccountProperties,
	initialAddrs []address.Address, initialUnspent []wtxmgr.Credit) error {

	rs.outpoints = make(map[wire.OutPoint][]byte)
	rs.unscripted = nil
	rs.addrFilters = make(map[string]AddrEntry)

	// 1. Sync Horizons & Derive Lookahead.
	//
	// We iterate over all accounts loaded from the database (horizonData)
	// to sync the recovery horizons. This loop will also populate the
	// rs.branchStates map with all active branches. For each branch, it
	// will derive addresses up to the recovery window size and add them to
	// rs.addrFilters.
	for _, props := range accounts {
		err := rs.initAccountState(props)
		if err != nil {
			return err
		}
	}

	// 2. Populate the filter with "History" - addresses that are already
	// active/used in the wallet database. We monitor these to detect any
	// new payments to existing keys.
	for _, addr := range initialAddrs {
		entry := AddrEntry{
			Address:     addr,
			IsLookahead: false,
		}
		rs.addrFilters[rs.addrFilterKey(addr)] = entry
	}

	// 3. Populate the set of unspent outputs (UTXOs) to watch. We monitor
	// these outpoints to detect when they are spent by a transaction in a
	// block.
	for _, u := range initialUnspent {
		// Preserve an already known non-empty script when multiple
		// unmined claimants watch the same outpoint, and record
		// scriptless entries so compact-filter scans fall back to
		// per-block reads until they are spent.
		if len(u.PkScript) == 0 {
			if len(rs.outpoints[u.OutPoint]) > 0 {
				continue
			}

			rs.unscripted = append(rs.unscripted, u.OutPoint)
		}

		rs.outpoints[u.OutPoint] = u.PkScript
	}

	return nil
}

// watchesUnscripted reports whether any watched outpoint still lacks a
// script. Once a processed block spends an outpoint, filterTx deletes it
// from rs.outpoints, ending compact-filter fallback reads automatically.
func (rs *RecoveryState) watchesUnscripted() bool {
	for _, op := range rs.unscripted {
		if script, ok := rs.outpoints[op]; ok && len(script) == 0 {
			return true
		}
	}

	return false
}

// BuildCFilterData constructs the list of scripts (addresses + outpoints) used
// for CFilter matching. This is an expensive operation (script derivation) and
// should only be called when filters are actually used.
func (rs *RecoveryState) BuildCFilterData() ([][]byte, error) {
	// Calculate size: addrFilters (Addrs) + outpoints (UTXOs).
	size := len(rs.addrFilters) + len(rs.outpoints)
	watchList := make([][]byte, 0, size)

	for _, entry := range rs.addrFilters {
		script, err := txscript.PayToAddrScript(entry.Address)
		if err != nil {
			return nil, fmt.Errorf("failed to gen script for %s: "+
				"%w", entry.Address, err)
		}

		watchList = append(watchList, script)
	}

	// Outpoints without a script cannot match a BIP 158 filter, so omit
	// empty entries from the watchlist; the scan falls back to reading
	// blocks while any scriptless outpoint remains watched.
	for _, script := range rs.outpoints {
		if len(script) == 0 {
			continue
		}

		watchList = append(watchList, script)
	}

	return watchList, nil
}

// TxEntry pairs a transaction record with its extracted address entries.
type TxEntry struct {
	Rec     *wtxmgr.TxRecord
	Entries []AddrEntry
}

// TxEntries is a list of matched transaction entries, preserving the order of
// transactions.
type TxEntries []TxEntry

// BlockProcessResult contains the results of processing a block for recovery.
type BlockProcessResult struct {
	// RelevantTxs is a slice of transactions within the block that are
	// relevant to the wallet (i.e., they spend one of our watched
	// outpoints or send funds to one of our addresses).
	RelevantTxs []*btcutil.Tx

	// FoundHorizons maps the BranchScope to the highest child index found
	// in this block. This is used for persistent horizon expansion.
	FoundHorizons map[waddrmgr.BranchScope]uint32

	// RelevantOutputs holds the details of transaction outputs that
	// matched the wallet's filters. This allows efficient access to
	// derivation information without re-parsing scripts or re-fetching
	// addresses.
	RelevantOutputs TxEntries

	// Expanded indicates whether any new addresses were derived and added
	// to the address filters as a result of processing this block (i.e., a
	// lookahead horizon expansion was triggered).
	Expanded bool
}

// ProcessBlock filters a block for relevant transactions and expands the
// recovery horizons if new addresses are found. It handles the "Filter ->
// Expand -> Retry" loop internally and returns the relevant transactions,
// found horizons (for state update), relevant matches (for efficient
// ingestion), and a boolean indicating if any expansion occurred.
func (rs *RecoveryState) ProcessBlock(block *wire.MsgBlock) (
	*BlockProcessResult, error) {

	var (
		expanded        bool
		relevantTxs     []*btcutil.Tx
		foundScopes     map[waddrmgr.AddrScope]struct{}
		relevantOutputs TxEntries
		foundHorizons   map[waddrmgr.BranchScope]uint32
	)

	// A same-block lookahead rerun happens when this block pays to an
	// already-watched lookahead address and expandHorizons derives more
	// addresses before the block is filtered again. filterTx mutates
	// rs.outpoints in place during each pass and logs each change, so a
	// rerun first restores the pre-block set. Otherwise a spent watched
	// outpoint deleted during the first pass would be missing from the
	// second pass, and a spend-only transaction could be dropped from the
	// final overwritten result. Logging only the changes avoids copying the
	// whole set for every block.
	rs.outpointUndo = rs.outpointUndo[:0]

	for {
		relevantTxs, foundScopes, relevantOutputs = rs.filterBlock(
			block,
		)

		foundHorizons = rs.reportFound(foundScopes)
		if len(foundHorizons) == 0 {
			break
		}

		expandedNow, err := rs.expandHorizons()
		if err != nil {
			return nil, fmt.Errorf("expand horizons: %w", err)
		}

		if !expandedNow {
			break
		}

		expanded = true

		rs.undoOutpoints()
	}

	return &BlockProcessResult{
		RelevantTxs:     relevantTxs,
		FoundHorizons:   foundHorizons,
		RelevantOutputs: relevantOutputs,
		Expanded:        expanded,
	}, nil
}

// setAccountID records the stable store account ID for an account loaded into
// the recovery state.
func (rs *RecoveryState) setAccountID(scope waddrmgr.KeyScope,
	account uint32, accountID *uint32) {

	if accountID == nil {
		return
	}

	id := *accountID
	rs.accountIDs[waddrmgr.AccountScope{
		Scope:   scope,
		Account: account,
	}] = &id
}

// outpointChange is the state one watched outpoint had before filterTx
// changed it during the current block.
type outpointChange struct {
	// op is the changed watched outpoint.
	op wire.OutPoint

	// script is the outpoint's previous script when it was watched.
	script []byte

	// existed reports whether the outpoint was watched before the change.
	existed bool
}

// logOutpoint records op's current watched state before filterTx changes it.
func (rs *RecoveryState) logOutpoint(op wire.OutPoint) {
	script, ok := rs.outpoints[op]
	rs.outpointUndo = append(rs.outpointUndo, outpointChange{
		op:      op,
		script:  script,
		existed: ok,
	})
}

// undoOutpoints restores the watched outpoints to their state before the
// current block was filtered and clears the change log.
func (rs *RecoveryState) undoOutpoints() {
	for i := len(rs.outpointUndo) - 1; i >= 0; i-- {
		change := rs.outpointUndo[i]
		if change.existed {
			rs.outpoints[change.op] = change.script
		} else {
			delete(rs.outpoints, change.op)
		}
	}

	rs.outpointUndo = rs.outpointUndo[:0]
}

// initAccountState initializes the recovery state for a specific account by
// setting up branch recovery states for both external and internal branches.
// It iterates through the known address counts (from the provided account
// properties) to sync the horizons and populate the address filters with
// derived addresses up to the recovery window.
func (rs *RecoveryState) initAccountState(
	props *waddrmgr.AccountProperties) error {

	// Record the account name so emitted horizons can carry the durable,
	// backend-agnostic identity rather than relying on the account number,
	// which both store backends mask to 0 for imported accounts.
	rs.accountNames[waddrmgr.AccountScope{
		Scope:   props.KeyScope,
		Account: props.AccountNumber,
	}] = props.AccountName

	initBranch := func(branch uint32, lastKnownIndex uint32) error {
		bs := waddrmgr.BranchScope{
			Scope:   props.KeyScope,
			Account: props.AccountNumber,
			Branch:  branch,
		}

		branchState, err := rs.GetBranchState(bs)
		if err != nil {
			return err
		}

		entries, err := branchState.buildAddrFilters(bs, lastKnownIndex)
		if err != nil {
			return err
		}

		for _, entry := range entries {
			rs.addrFilters[rs.addrFilterKey(entry.Address)] = entry
		}

		return nil
	}

	err := initBranch(waddrmgr.ExternalBranch, props.ExternalKeyCount)
	if err != nil {
		return fmt.Errorf("derive external addrs for %s/%d': %w",
			props.KeyScope, props.AccountNumber, err)
	}

	err = initBranch(waddrmgr.InternalBranch, props.InternalKeyCount)
	if err != nil {
		return fmt.Errorf("derive internal addrs for %s/%d': %w",
			props.KeyScope, props.AccountNumber, err)
	}

	return nil
}

// setStoreAccount records the store identities for one account loaded through
// the Store, and must run before Initialize because initialization derives the
// lookahead window.
//
// accountID is the durable store row identity stamped onto emitted horizons.
// accountNumber is the known BIP44 component, nil only for a numberless
// import. Its presence does not mean the wallet derived the account key.
// props.AccountNumber carries the recovery account key the loader
// chose: the caller's account number for a targeted scan, and the row ID for an
// untargeted full scan, where an imported account would otherwise collide with
// a derived account sharing its BIP44 number.
//
// KVDB recovery keeps addrMgr set and resolves derivation lazily from the
// scoped manager, so it needs no per-account adapter here.
func (rs *RecoveryState) setStoreAccount(props *waddrmgr.AccountProperties,
	accountID *uint32, accountNumber *uint32) error {

	rs.setAccountID(props.KeyScope, props.AccountNumber, accountID)

	if rs.addrMgr != nil {
		return nil
	}

	if props.AccountPubKey == nil || props.AddrSchema == nil {
		return fmt.Errorf("account %s/%d missing recovery metadata",
			props.KeyScope, props.AccountNumber)
	}

	rs.accountDerivers[waddrmgr.AccountScope{
		Scope:   props.KeyScope,
		Account: props.AccountNumber,
	}] = &storeRecoveryDeriver{
		chainParams:          rs.chainParams,
		scope:                props.KeyScope,
		accountPubKey:        []byte(props.AccountPubKey.String()),
		addrSchema:           *props.AddrSchema,
		derivedAccountNumber: accountNumber,
	}

	return nil
}

// reportFound updates the recovery state with any addresses found in the
// current block. It returns the set of found horizons (max index per branch).
func (rs *RecoveryState) reportFound(
	found map[waddrmgr.AddrScope]struct{}) map[waddrmgr.BranchScope]uint32 {

	foundHorizons := make(map[waddrmgr.BranchScope]uint32)

	// Group by branch and find max index.
	for addrScope := range found {
		bs := addrScope.BranchScope

		idx := addrScope.Index
		if currentMax, ok := foundHorizons[bs]; !ok ||
			idx > currentMax {

			foundHorizons[bs] = idx
		}
	}

	// Update memory state.
	for bs, maxIdx := range foundHorizons {
		state, err := rs.GetBranchState(bs)
		if err != nil {
			// This should theoretically not happen if the found
			// map was populated correctly from filters that
			// correspond to valid branch states. Log this as an
			// error for debugging.
			log.Errorf("Failed to get branch state for %v: %v", bs,
				err)

			continue
		}

		state.ReportFound(maxIdx)
	}

	return foundHorizons
}

// filterBlock checks a block for any transactions relevant to the wallet.
// It returns the relevant transactions and the set of found addresses (by
// branch scope and index).
//
// NOTE: This method mutates the recovery state's outpoints in-place by
// removing spent inputs and adding new relevant outputs. This handles
// intra-block chains correctly.
func (rs *RecoveryState) filterBlock(block *wire.MsgBlock) ([]*btcutil.Tx,
	map[waddrmgr.AddrScope]struct{}, TxEntries) {

	var relevant []*btcutil.Tx

	foundScopes := make(map[waddrmgr.AddrScope]struct{})

	var relevantOutputs TxEntries
	for _, tx := range block.Transactions {
		isRelevant, entries := rs.filterTx(tx, foundScopes)
		if isRelevant {
			relevant = append(relevant, btcutil.NewTx(tx))

			// We create a temporary record here. The timestamp
			// will be updated during commitment.
			rec, _ := wtxmgr.NewTxRecordFromMsgTx(
				tx, time.Time{},
			)

			relevantOutputs = append(relevantOutputs, TxEntry{
				Rec:     rec,
				Entries: entries,
			})
		}
	}

	return relevant, foundScopes, relevantOutputs
}

// filterTx checks a single transaction for relevance and returns any matching
// address entries.
func (rs *RecoveryState) filterTx(tx *wire.MsgTx,
	foundScopes map[waddrmgr.AddrScope]struct{}) (bool, []AddrEntry) {

	var (
		isRelevant bool
		entries    []AddrEntry
	)

	// Check if the transaction spends any of our watched outpoints. If so,
	// it's relevant (a debit).
	for _, txIn := range tx.TxIn {
		if _, ok := rs.outpoints[txIn.PreviousOutPoint]; ok {
			isRelevant = true

			rs.logOutpoint(txIn.PreviousOutPoint)
			delete(rs.outpoints, txIn.PreviousOutPoint)
		}
	}

	// Check if the transaction pays to any of our watched addresses. If
	// so, it's relevant (a credit).
	for i, txOut := range tx.TxOut {
		for _, entry := range rs.matchingOutputEntries(txOut.PkScript) {
			isRelevant = true

			if entry.IsLookahead {
				foundScopes[entry.addrScope] = struct{}{}
			}

			// Output index fits in uint32.
			idx := uint32(i)

			// Create result entry with Credit populated.
			entry.Credit.Index = idx
			entries = append(entries, entry)

			// Add new output to map immediately to catch
			// intra-block spends.
			op := wire.OutPoint{Hash: tx.TxHash(), Index: idx}
			rs.logOutpoint(op)
			rs.outpoints[op] = txOut.PkScript
		}
	}

	return isRelevant, entries
}

// matchingOutputEntries returns the watched addresses paid by pkScript, in
// the same order as address extraction for scripts with multiple addresses.
func (rs *RecoveryState) matchingOutputEntries(pkScript []byte) []AddrEntry {
	// These exact templates each pay to one witness program. Misses can
	// skip extraction and address encoding as well as hits.
	if txscript.IsPayToWitnessPubKeyHash(pkScript) ||
		txscript.IsPayToWitnessScriptHash(pkScript) ||
		txscript.IsPayToTaproot(pkScript) {

		if entry, ok := rs.addrFilters[string(pkScript)]; ok {
			return []AddrEntry{entry}
		}

		return nil
	}

	// Legacy output scripts may match through an extracted address even
	// when they differ from the script for a single watched address.
	_, addrs, _, err := txscript.ExtractPkScriptAddrs(pkScript, rs.chainParams)
	if err != nil {
		log.Debugf("Could not extract addresses from script %x: %v",
			pkScript, err)

		return nil
	}

	var matches []AddrEntry
	for _, addr := range addrs {
		if entry, ok := rs.addrFilters[addr.EncodeAddress()]; ok {
			matches = append(matches, entry)
		}
	}

	return matches
}

// expandHorizons ensures that the recovery state's lookahead horizon is
// sufficient by deriving new addresses if needed, and then updates the
// internal batch artifacts (addrFilters) with the lookahead addresses.
func (rs *RecoveryState) expandHorizons() (bool, error) {
	// We iterate over all active branch states and ensure their lookahead
	// windows are sufficiently expanded.
	//
	// NOTE: rs.branchStates contains the set of all active branches
	// determined at initialization. This set remains static for the
	// duration of the batch scan, even as the internal state of each
	// branch (horizon) evolves.
	var expanded bool
	for bs, branchState := range rs.branchStates {
		// Passing 0 for lastKnownIndex means we don't want to update
		// the found status based on historical data, just ensure the
		// lookahead is sufficient based on the current state.
		newEntries, err := branchState.buildAddrFilters(bs, 0)
		if err != nil {
			return false, err
		}

		if len(newEntries) > 0 {
			expanded = true

			for _, entry := range newEntries {
				key := rs.addrFilterKey(entry.Address)
				rs.addrFilters[key] = entry
			}
		}
	}

	return expanded, nil
}

// BranchRecoveryState maintains the required state in-order to properly
// recover addresses derived from a particular account's internal or external
// derivation branch.
//
// A branch recovery state supports operations for:
//   - Expanding the look-ahead horizon based on which indexes have been found.
//   - Registering derived addresses with indexes within the horizon.
//   - Reporting an invalid child index that falls into the horizon.
//   - Reporting that an address has been found.
//   - Retrieving all currently derived addresses for the branch.
//   - Looking up a particular address by its child index.
//
// TODO(yy): Privatize this struct and all its methods.
type BranchRecoveryState struct {
	// recoveryWindow defines the key-derivation lookahead used when
	// attempting to recover the set of addresses on this branch.
	recoveryWindow uint32

	// horizion records the highest child index watched by this branch.
	horizon uint32

	// nextUnfound maintains the child index of the successor to the highest
	// index that has been found during recovery of this branch.
	nextUnfound uint32

	// addresses is a map of child index to address for all actively watched
	// addresses belonging to this branch.
	addresses map[uint32]address.Address

	// invalidChildren records the set of child indexes that derive to
	// invalid keys.
	invalidChildren map[uint32]struct{}

	// deriver derives addresses for this branch using either a scoped key
	// manager or store-native account metadata.
	deriver recoveryAddressDeriver
}

// NewBranchRecoveryState creates a new BranchRecoveryState that can be used to
// track either the external or internal branch of an account's derivation path.
func NewBranchRecoveryState(recoveryWindow uint32,
	deriver recoveryAddressDeriver) *BranchRecoveryState {

	return &BranchRecoveryState{
		recoveryWindow:  recoveryWindow,
		addresses:       make(map[uint32]address.Address),
		invalidChildren: make(map[uint32]struct{}),
		deriver:         deriver,
	}
}

// ExtendHorizon returns the current horizon and the number of addresses that
// must be derived in order to maintain the desired recovery window.
func (brs *BranchRecoveryState) ExtendHorizon() (uint32, uint32) {

	// Compute the new horizon, which should surpass our last found address
	// by the recovery window.
	curHorizon := brs.horizon

	nInvalid := brs.NumInvalidInHorizon()
	minValidHorizon := brs.nextUnfound + brs.recoveryWindow + nInvalid

	// If the current horizon is sufficient, we will not have to derive any
	// new keys.
	if curHorizon >= minValidHorizon {
		return curHorizon, 0
	}

	// Otherwise, the number of addresses we should derive corresponds to
	// the delta of the two horizons, and we update our new horizon.
	delta := minValidHorizon - curHorizon
	brs.horizon = minValidHorizon

	return curHorizon, delta
}

// AddAddr adds a freshly derived address from our lookahead into the map of
// known addresses for this branch.
func (brs *BranchRecoveryState) AddAddr(index uint32, addr address.Address) {
	brs.addresses[index] = addr
}

// GetAddr returns the address derived from a given child index.
//
//nolint:ireturn
func (brs *BranchRecoveryState) GetAddr(index uint32) address.Address {
	return brs.addresses[index]
}

// ReportFound updates the last found index if the reported index exceeds the
// current value.
func (brs *BranchRecoveryState) ReportFound(index uint32) {
	if index >= brs.nextUnfound {
		brs.nextUnfound = index + 1

		// Prune all invalid child indexes that fall below our last
		// found index. We don't need to keep these entries any longer,
		// since they will not affect our required look-ahead.
		for childIndex := range brs.invalidChildren {
			if childIndex < index {
				delete(brs.invalidChildren, childIndex)
			}
		}
	}
}

// MarkInvalidChild records that a particular child index results in deriving an
// invalid address. In addition, the branch's horizon is increment, as we expect
// the caller to perform an additional derivation to replace the invalid child.
// This is used to ensure that we are always have the proper lookahead when an
// invalid child is encountered.
func (brs *BranchRecoveryState) MarkInvalidChild(index uint32) {
	brs.invalidChildren[index] = struct{}{}
	brs.horizon++
}

// NextUnfound returns the child index of the successor to the highest found
// child index.
func (brs *BranchRecoveryState) NextUnfound() uint32 {
	return brs.nextUnfound
}

// Addrs returns a map of all currently derived child indexes to the their
// corresponding addresses.
func (brs *BranchRecoveryState) Addrs() map[uint32]address.Address {
	return brs.addresses
}

// NumInvalidInHorizon computes the number of invalid child indexes that lie
// between the last found and current horizon. This informs how many additional
// indexes to derive in order to maintain the proper number of valid addresses
// within our horizon.
func (brs *BranchRecoveryState) NumInvalidInHorizon() uint32 {
	var nInvalid uint32
	for childIndex := range brs.invalidChildren {
		if brs.nextUnfound <= childIndex && childIndex < brs.horizon {
			nInvalid++
		}
	}

	return nInvalid
}

// buildAddrFilters is a helper method that maintains the address lookahead
// window for this branch. It performs two main tasks:
//  1. Syncs the branch state to the provided `lastKnownIndex` (if non-zero),
//     ensuring the state reflects what is known from disk or previous scans.
//  2. Extends the lookahead window if necessary, deriving new addresses and
//     creating filter entries for them.
//
// The returned entries are used to populate the batch-wide address filter.
func (brs *BranchRecoveryState) buildAddrFilters(bs waddrmgr.BranchScope,
	lastKnownIndex uint32) ([]AddrEntry, error) {

	// 1. Sync State.
	// If a last known index is provided (e.g., from DB during
	// initialization), we update our state to reflect that we've found
	// addresses up to this point.
	if lastKnownIndex > 0 {
		brs.ReportFound(lastKnownIndex - 1)
	}

	// 2. Compute Extension.
	// Determine the current horizon and how many new addresses are needed
	// to maintain the required lookahead window (recoveryWindow) beyond
	// the last found address.
	curHorizon, windowToDerive := brs.ExtendHorizon()
	count, childIndex := uint32(0), curHorizon

	var newEntries []AddrEntry

	// 3. Derive & Cache.
	// Iterate to derive the required number of new addresses.
	for count < windowToDerive {
		if brs.deriver == nil {
			return nil, errors.New("derive addr: missing " +
				"recovery deriver")
		}

		addr, _, err := brs.deriver.DeriveAddr(
			bs.Account, bs.Branch, childIndex,
		)
		if err != nil {
			// Handle invalid children (rare in HD, but possible).
			// We skip the invalid index, mark it, and continue to
			// ensure we still generate the full window of *valid*
			// addresses.
			if errors.Is(err, hdkeychain.ErrInvalidChild) {
				brs.MarkInvalidChild(childIndex)
				childIndex++

				continue
			}

			return nil, fmt.Errorf("derive addr: %w", err)
		}

		// Cache the valid address in the branch state for future
		// lookups.
		brs.AddAddr(childIndex, addr)

		// Create a filter entry for the new address. This entry
		// contains the metadata (Scope, Account, Branch, Index) needed
		// to map a future hit back to this specific derivation path.
		as := waddrmgr.AddrScope{BranchScope: bs, Index: childIndex}
		entry := AddrEntry{
			Address:     addr,
			addrScope:   as,
			IsLookahead: true,
		}
		newEntries = append(newEntries, entry)

		childIndex++
		count++
	}

	return newEntries, nil
}
