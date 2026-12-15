// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package wallet provides the AddressManager interface for generating and
// inspecting wallet addresses and scripts.
//
//nolint:wrapcheck
package wallet

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/db/page"
	dbruntime "github.com/btcsuite/btcwallet/wallet/internal/db/runtime"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
)

// MaxBulkAddressCount bounds one atomic allocation and registration request.
const MaxBulkAddressCount uint32 = 100

var (
	// ErrAddressDerivationExhausted means too few normal children remain to
	// fill a batch. All attempted indexes, including valid candidates, are
	// consumed without inserting or returning any batch addresses.
	ErrAddressDerivationExhausted = errors.New("address derivation exhausted")

	// errMissingAccountPubKey is returned by deriveAddressData when the
	// AddressDerivationParams arrive without the account-level extended public
	// key required to derive an address. The wallet's account loader is
	// expected to fill this in for every SQL-store account before address
	// derivation.
	errMissingAccountPubKey = errors.New(
		"missing account public key for derivation",
	)

	// ErrDerivationPathNotFound is returned when the derivation path for a
	// given script cannot be found. This may be because the script does
	// not belong to the wallet, is imported, or is not a pubkey-based
	// script.
	ErrDerivationPathNotFound = errors.New("derivation path not found")

	// ErrAddressNotFound is returned when an address is not known to the
	// wallet.
	ErrAddressNotFound = errors.New("address not found")

	// ErrUnknownAddrType is an error returned when a wallet function is
	// called with an unknown address type.
	ErrUnknownAddrType = errors.New("unknown address type")

	// ErrImportedAccountNoAddrGen is an error returned when a new address
	// is requested for the default imported account within the wallet.
	ErrImportedAccountNoAddrGen = errors.New("addresses cannot be " +
		"generated for the default imported account")

	// ErrNotPubKeyAddress is an error returned when a function requires a
	// public key address, but a different type of address is provided.
	ErrNotPubKeyAddress = errors.New(
		"address is not a p2wkh or np2wkh address",
	)

	// ErrUnableToExtractAddress is returned when an address cannot be
	// extracted from a pkscript.
	ErrUnableToExtractAddress = errors.New("unable to extract address")
)

// addressManagerPageLimit sets the number of addresses per store page. SQL
// fetches up to 2,001 rows, including one to detect the next page. Raising
// the limit from 500 to 2,000 cut a 20,200-address detailed listing from
// 41 pages to 11. Across the full call, the larger pages allocated about
// 8.5 MiB more on SQLite and 7.7 MiB more on PostgreSQL.
// TODO(yy): Make this configurable once the address store is fully wired.
const addressManagerPageLimit = 2000

// AddressQuery specifies filters for listing managed wallet addresses.
type AddressQuery struct {
	// Scope optionally selects the HD key scope (including NoChainSync
	// scopes like purpose 1017). Ignored for "imported".
	Scope *waddrmgr.KeyScope

	// AccountName optionally names the account ("imported" for raw
	// imports). Empty lists all matching accounts (and raw imports when
	// Scope is nil).
	AccountName string

	// AddrType optionally filters returned addresses. With nil Scope and a
	// named account, it resolves only the scope so BIP-0049+ lists both
	// branches.
	AddrType *waddrmgr.AddressType

	// IncludeDetails requests metadata and the current balance.
	IncludeDetails bool
}

// GetAddressInfoQuery selects an address and controls its balance lookup.
type GetAddressInfoQuery struct {
	// Addr identifies the wallet address to look up.
	Addr address.Address

	// SkipBalance omits the credit sum and leaves Balance zero.
	SkipBalance bool
}

// AddressInfo describes a managed address and any requested balance.
type AddressInfo struct {
	// Addr is the bitcoin address itself.
	Addr address.Address

	// AddrType identifies the wallet-managed address type for this concrete
	// address.
	AddrType waddrmgr.AddressType

	// Imported reports whether the address was imported instead of derived
	// from a wallet scope.
	Imported bool

	// Internal reports whether the address belongs to the wallet's internal
	// branch.
	Internal bool

	// Compressed reports whether the underlying pubkey address uses
	// compressed keys.
	Compressed bool

	// Used reports whether the address has been credited by a wallet
	// transaction.
	Used bool

	// PubKey is set for managed pubkey addresses.
	PubKey *btcec.PublicKey

	// Derivation is set when the account path is known. Complete BIP32
	// origin callers must additionally verify MasterKeyFingerprint != nil.
	Derivation *AddressDerivation

	// Balance sums the address's listed unspent outputs, excluding
	// outputs affected by conflicting transactions. It is zero when
	// the caller omits balance calculation.
	Balance btcutil.Amount

	// accountImported records whether the owning account holds external or
	// watch-only key material even when the child derives along an HD path.
	accountImported bool
}

// AddressDerivation captures the wallet derivation metadata for one address.
type AddressDerivation struct {
	// KeyScope identifies the scope that owns the address.
	KeyScope waddrmgr.KeyScope

	// Account is the BIP-32 account within the scope.
	Account uint32

	// Branch is the BIP-32 branch within the scope.
	Branch uint32

	// Index is the child index within the branch.
	Index uint32

	// MasterKeyFingerprint is the optional root fingerprint used by
	// hardware-wallet-aware flows. Nil indicates an omitted fingerprint.
	MasterKeyFingerprint *MasterFingerprint
}

// KeyOrigin records a known fingerprint and derived or declared account path.
// Child coordinates belong to AllocatedKey so they are not repeated here.
type KeyOrigin struct {
	// KeyScope identifies the account's purpose and coin type.
	KeyScope waddrmgr.KeyScope

	// Account is the BIP44 account number within KeyScope.
	Account uint32

	// MasterKeyFingerprint preserves the account's stored root fingerprint.
	MasterKeyFingerprint uint32
}

// AllocatedKey contains a persisted child key and its position in the account.
// Imported xpubs retain child coordinates without claiming a wallet-root path.
type AllocatedKey struct {
	// PubKey is the public key of the allocated child.
	PubKey *btcec.PublicKey

	// Branch identifies the external or internal account branch.
	Branch uint32

	// Index is the allocated child index within Branch.
	Index uint32

	// Origin is nil when the account number or root fingerprint is unknown.
	// Callers can use their account selector with Branch and Index to derive
	// the same child again even when Origin is nil.
	Origin *KeyOrigin
}

// OutputScriptInfo captures the address metadata and scripts needed to spend a
// wallet-controlled output.
type OutputScriptInfo struct {
	AddressInfo

	// WitnessProgram is the script passed as the witness subscript for witness
	// signing. For native P2WPKH and P2TR spends, this is the output pkScript
	// itself. For nested P2WPKH-in-P2SH spends, this is the inner witness
	// program, for example `OP_0 <20-byte-key-hash>`.
	WitnessProgram []byte

	// RedeemScript is the redeem script committed to by the outer P2SH output.
	// For nested P2WPKH-in-P2SH spends, this is the inner witness program, for
	// example `OP_0 <20-byte-key-hash>`. Native witness spends, such as P2WPKH
	// and P2TR, leave this nil.
	RedeemScript []byte

	// SigScript is the final scriptSig wrapper needed to spend outputs that are
	// wrapped in P2SH.
	// For nested P2WPKH-in-P2SH spends, this is a single push of RedeemScript.
	// Native witness spends leave this nil.
	SigScript []byte

	// Script is the plaintext redeem or witness script for a script-based
	// output (P2SH multisig, P2WSH, taproot script-path). It is decrypted
	// from the address's stored encrypted script and, for taproot
	// script-path imports, is the single revealed leaf script. It is nil
	// for single-key (pubkey-spend) outputs, whose subscript is derived
	// from the public key instead.
	Script []byte
}

// AddressManager provides an interface for generating and inspecting wallet
// addresses and scripts.
type AddressManager interface {
	// AllocateNextKey creates and persists the next child key and returns
	// its public key, child coordinates and available wallet-root origin.
	AllocateNextKey(ctx context.Context, selector AccountSelector,
		internal bool) (*AllocatedKey, error)

	// NewBulkAddresses allocates 1..MaxBulkAddressCount addresses for the
	// selected account and branch (internal when true). SQL backends skip
	// already-owned scripts to allocate fresh addresses; kvdb advances
	// legacy waddrmgr derivation without skipping colliding raw imports,
	// so a colliding child returns that script and reassigns its recorded
	// owner to the derived account. The wallet registers the committed
	// addresses before delivery. Errors return no batch but may leave
	// durable allocation progress, so retrying can advance to subsequent
	// children. NoChainSync is unsupported.
	NewBulkAddresses(ctx context.Context, selector AccountSelector,
		internal bool, count uint32) ([]AddressInfo, error)

	// NewAddress returns a receiving address for the selected account and
	// branch (internal when true). SQL wallets return the oldest unused
	// child, allocating exactly one only when none exists, and register it
	// before returning. Kvdb allocates the next child on every call.
	// NoChainSync accounts return ErrAccountOperationUnsupported. Use
	// NewBulkAddresses for deliberate fresh allocation.
	NewAddress(ctx context.Context, selector AccountSelector,
		internal bool) (AddressInfo, error)

	// GetAddressInfo returns metadata and, unless skipped, the balance of a
	// managed address. An unknown address returns ErrAddressNotFound.
	GetAddressInfo(ctx context.Context,
		query GetAddressInfoQuery) (AddressInfo, error)

	// ListAddresses sets Addr for each match. IncludeDetails adds metadata
	// and balance. If a named non-imported account is absent from the
	// resolved scope, the error wraps ErrAccountNotFound. With neither
	// Scope nor AddrType, it checks all scopes. Empty accounts yield no rows.
	ListAddresses(ctx context.Context,
		query AddressQuery) ([]AddressInfo, error)

	// ImportPublicKey imports a public key for tracking in either root mode.
	// SQL keeps the raw address accountless, with no HD derivation path or
	// local signing authority supplied by the imported public material.
	// Success includes chain-watch registration using the Wallet lifetime.
	// Registration failure preserves committed data for a repeated import.
	// Neutrino retains its existing notification rescan behavior.
	// A nil key returns ErrNilArguments.
	ImportPublicKey(ctx context.Context, pubKey *btcec.PublicKey,
		addrType waddrmgr.AddressType) error

	// ImportTaprootScript imports a taproot script for tracking in either root
	// mode. SQL keeps the raw address accountless without an HD path. Script
	// storage describes spending conditions and supplies no signing authority.
	// Imports matching an existing Wallet/output script retain its first
	// tapscript. Later reveals are not merged or substituted, and a key-only
	// import is not upgraded by a later script-bearing request.
	// Success includes chain-watch registration using the Wallet lifetime
	// and returns canonical stored metadata. Failed registration returns no
	// address and preserves committed data for a repeated import. Neutrino
	// retains its existing notification rescan behavior.
	ImportTaprootScript(ctx context.Context,
		tapscript waddrmgr.Tapscript) (AddressInfo, error)

	// ScriptForOutput returns the wallet metadata and spending scripts for a
	// given UTXO.
	ScriptForOutput(ctx context.Context, output wire.TxOut) (
		OutputScriptInfo, error)

	// GetDerivationInfo returns the BIP-32 derivation record for a given
	// address in PSBT representation. Its fingerprint is the little-endian
	// interpretation of the four BIP-32 fingerprint bytes.
	GetDerivationInfo(ctx context.Context,
		addr address.Address) (*psbt.Bip32Derivation, error)
}

// A compile time check to ensure that Wallet implements the interface.
var _ AddressManager = (*Wallet)(nil)

// addressInfoFromManagedAddress converts one legacy managed address into the
// wallet-owned metadata shape used by the prep work.
//
//nolint:unparam // Preserve the legacy caller error shape during migration.
func addressInfoFromManagedAddress(
	managedAddr waddrmgr.ManagedAddress) (AddressInfo, error) {

	info := AddressInfo{
		Addr:       managedAddr.Address(),
		AddrType:   managedAddr.AddrType(),
		Imported:   managedAddr.Imported(),
		Internal:   managedAddr.Internal(),
		Compressed: managedAddr.Compressed(),
	}

	pubKeyAddr, ok := managedAddr.(waddrmgr.ManagedPubKeyAddress)
	if !ok {
		return info, nil
	}

	info.PubKey = pubKeyAddr.PubKey()

	keyScope, derivationPath, ok := pubKeyAddr.DerivationInfo()
	if !ok {
		return info, nil
	}

	fingerprint := MasterFingerprint(derivationPath.MasterKeyFingerprint)

	// A managed address that exposes DerivationInfo is wallet-seed derived
	// and always has a real BIP44 account number, so it is safe to expose
	// as a public derivation path.
	info.Derivation = &AddressDerivation{
		KeyScope:             keyScope,
		Account:              derivationPath.Account,
		Branch:               derivationPath.Branch,
		Index:                derivationPath.Index,
		MasterKeyFingerprint: &fingerprint,
	}

	return info, nil
}

// addressPageRequest returns the standard page request used by address-manager
// iteration helpers.
func addressPageRequest() (page.Request[uint32], error) {
	return page.NewRequest[uint32](addressManagerPageLimit)
}

// addressInfoFromStoreAddress converts one db-native address record into the
// wallet-owned address metadata shape, using the caller's public-key decoder.
func addressInfoFromStoreAddress(storeAddr *db.AddressInfo,
	chainParams *chaincfg.Params,
	parsePubKey func([]byte) (*btcec.PublicKey, error)) (AddressInfo, error) {

	addr := extractAddrFromPKScript(storeAddr.ScriptPubKey, chainParams)
	if addr == nil {
		return AddressInfo{}, fmt.Errorf("%w: from pkscript %x",
			ErrUnableToExtractAddress, storeAddr.ScriptPubKey)
	}

	addrType, err := addresstype.ToWallet(
		storeAddr.AddrType, storeAddr.HasScript,
	)
	if err != nil {
		return AddressInfo{}, fmt.Errorf("%w: %v", ErrUnknownAddrType,
			storeAddr.AddrType)
	}

	internal := storeAddr.HasDerivationPath && storeAddr.Branch == 1

	info := AddressInfo{
		Addr:            addr,
		AddrType:        addrType,
		Imported:        !storeAddr.HasDerivationPath,
		Internal:        internal,
		Compressed:      storeAddressPubKeyCompressed(storeAddr.PubKey),
		Used:            storeAddr.IsUsed,
		Balance:         storeAddr.Balance,
		accountImported: storeAddr.HasDerivationPath && storeAddr.IsImported,
	}

	if len(storeAddr.PubKey) == 0 {
		return info, nil
	}

	pubKey, err := parsePubKey(storeAddr.PubKey)
	if err != nil {
		return AddressInfo{}, fmt.Errorf("parse pubkey: %w", err)
	}

	info.PubKey = pubKey

	// Raw keys and numberless imported XPub accounts have no BIP44 account
	// index, so leave Derivation nil.
	if !storeAddr.HasDerivationPath || storeAddr.AccountNumber == nil {
		return info, nil
	}

	var masterFingerprint *MasterFingerprint
	if storeAddr.MasterKeyFingerprint != nil {
		fp := MasterFingerprint(*storeAddr.MasterKeyFingerprint)
		masterFingerprint = &fp
	}

	info.Derivation = &AddressDerivation{
		KeyScope:             waddrmgr.KeyScope(storeAddr.KeyScope),
		Account:              *storeAddr.AccountNumber,
		Branch:               storeAddr.Branch,
		Index:                storeAddr.Index,
		MasterKeyFingerprint: masterFingerprint,
	}

	return info, nil
}

// deriveStoreAddress derives one address, its pkScript, and the leaf compressed
// public key from account public material, using only in-memory HD math and the
// account's address schema — no walletdb and no walletdb-backed
// waddrmgr.Manager. It is the single encoder shared by SQL address generation
// (deriveAddressData) and SQL recovery lookahead, so both produce identical
// addresses for a given (account, branch, index).
func deriveStoreAddress(params db.AddressDerivationParams,
	chainParams *chaincfg.Params) (address.Address, []byte, []byte, error) {

	if len(params.AccountPubKey) == 0 {
		account := "none"
		if params.DerivedAccountNumber != nil {
			account = strconv.FormatUint(
				uint64(*params.DerivedAccountNumber), 10,
			)
		}

		return nil, nil, nil, fmt.Errorf("%w: scope=%v account=%s",
			errMissingAccountPubKey, params.Scope, account)
	}

	accountPubKey, err := hdkeychain.NewKeyFromString(
		string(params.AccountPubKey),
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse account "+
			"pubkey: %w", err)
	}

	branchKey, err := keyvault.DeriveChild(accountPubKey, params.Branch)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("derive branch: %w", err)
	}
	defer branchKey.Zero()

	addrKey, err := deriveStoreAddressChild(branchKey, params.Index)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("derive address "+
			"index: %w", err)
	}
	defer addrKey.Zero()

	pubKey, err := addrKey.ECPubKey()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("derive address "+
			"pubkey: %w", err)
	}

	pubKeyBytes := pubKey.SerializeCompressed()

	walletAddrType, err := addresstype.ToWallet(params.AddrType, false)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("address type: %w", err)
	}

	addr, err := walletAddrType.AddrFromPubKeyBytes(
		pubKeyBytes, chainParams,
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("derive address: %w", err)
	}

	scriptPubKey, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("pay to addr: %w", err)
	}

	return addr, scriptPubKey, pubKeyBytes, nil
}

// deriveStoreAddressChild marks invalid leaf derivations as consumed children
// while preserving the HD cause used by recovery to skip invalid indexes.
func deriveStoreAddressChild(branchKey *hdkeychain.ExtendedKey,
	index uint32) (*hdkeychain.ExtendedKey, error) {

	key, err := keyvault.DeriveChild(branchKey, index)
	if errors.Is(err, hdkeychain.ErrInvalidChild) {
		return nil, fmt.Errorf("%w: %w", db.ErrAddressChildUnavailable, err)
	}

	return key, err
}

// deriveAddressData derives one SQL-store address from account public material
// for the configured network.
func deriveAddressData(chainParams *chaincfg.Params,
	params db.AddressDerivationParams) (*db.DerivedAddressData, error) {

	_, scriptPubKey, pubKeyBytes, err := deriveStoreAddress(
		params, chainParams,
	)
	if err != nil {
		return nil, err
	}

	return &db.DerivedAddressData{
		ScriptPubKey: scriptPubKey,
		PubKey:       pubKeyBytes,
	}, nil
}

// deriveAddressData derives one SQL-store address from account public material.
func (w *Wallet) deriveAddressData(_ context.Context,
	params db.AddressDerivationParams) (*db.DerivedAddressData, error) {

	return deriveAddressData(w.cfg.ChainParams, params)
}

// storeAddressPubKeyCompressed reports whether store pubkey bytes use the
// compressed secp256k1 encoding.
func storeAddressPubKeyCompressed(pubKey []byte) bool {
	return len(pubKey) == btcec.PubKeyBytesLenCompressed
}

// listAddressBalances returns the balances of the addresses that query lists,
// keyed by pkScript. A by-account listing reads only that account's credits
// through the Store aggregate. The reserved imported alias has no account row,
// so it sums the wallet-wide credit listing instead.
func (w *Wallet) listAddressBalances(ctx context.Context,
	query db.ListAddressesQuery) (map[string]btcutil.Amount, error) {

	if query.AccountName == nil {
		return w.addrBalances(ctx)
	}

	balances, err := w.store.ListAddressBalances(
		ctx, db.ListAddressBalancesQuery{
			WalletID:    query.WalletID,
			Scope:       *query.Scope,
			AccountName: *query.AccountName,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("list address balances: %w", err)
	}

	return balances, nil
}

// addrBalances sums the backend's listed credits per output script with the
// same reduction that defines ListAddressBalances. Keys are raw pkScript bytes,
// so callers look up a listed address by its own ScriptPubKey without encoding
// an address string for every credit.
// SQL discovery omits Pending creators while factual account reads retain them.
func (w *Wallet) addrBalances(ctx context.Context) (map[string]btcutil.Amount,
	error) {

	utxos, err := w.store.ListUTXOs(ctx, db.ListUtxosQuery{
		WalletID: w.id,
	})
	if err != nil {
		return nil, fmt.Errorf("list utxos: %w", err)
	}

	return db.SumScriptBalances(utxos), nil
}

// allocateNextKeyReq keeps key allocation inside existing Wallet admission
// and reuses the address metadata response without creating a receiving path.
type allocateNextKeyReq struct {
	reqCtx

	selector AccountSelector
	internal bool
	respChan chan allocateNextKeyResp
}

// allocateNextKeyResp delivers the committed child even without a root origin.
type allocateNextKeyResp struct {
	key *AllocatedKey
	err error
}

// newBulkAddressesReq joins allocation and registration to Wallet shutdown.
type newBulkAddressesReq struct {
	reqCtx

	params   db.NewDerivedAddressParams
	count    uint32
	respChan chan bulkAddressesResp
}

// bulkAddressesResp publishes a complete watched batch or only its error.
type bulkAddressesResp struct {
	addresses []AddressInfo
	err       error
}

// newAddressReq keeps selection, fallback allocation, and registration in one
// admission.
type newAddressReq struct {
	reqCtx

	selector AccountSelector
	internal bool
	respChan chan addressInfoResp
}

// getAddressInfoReq borrows the destination until the accepted lookup ends.
type getAddressInfoReq struct {
	reqCtx

	query    GetAddressInfoQuery
	respChan chan addressInfoResp
}

// addressInfoResp returns metadata once the accepted lookup completes.
type addressInfoResp struct {
	info AddressInfo
	err  error
}

// listAddressesReq keeps balance and address iteration under one admission.
type listAddressesReq struct {
	reqCtx

	query    AddressQuery
	respChan chan listAddressesResp
}

// listAddressesResp returns the list after balance and address iteration end.
type listAddressesResp struct {
	addresses []AddressInfo
	err       error
}

// importPublicKeyReq borrows the key through persistence and registration.
type importPublicKeyReq struct {
	reqCtx

	pubKey      *btcec.PublicKey
	addrType    waddrmgr.AddressType
	respErrChan chan error
}

// importTaprootScriptReq retains the supplied script through vault encryption.
type importTaprootScriptReq struct {
	reqCtx

	tapscript waddrmgr.Tapscript
	respChan  chan addressInfoResp
}

// scriptForOutputReq borrows script bytes until spending lookups complete.
type scriptForOutputReq struct {
	reqCtx

	output   wire.TxOut
	respChan chan outputScriptResp
}

// outputScriptResp returns spending metadata after dependency access ends.
type outputScriptResp struct {
	info OutputScriptInfo
	err  error
}

// getDerivationInfoReq borrows its destination until path lookup completes.
type getDerivationInfoReq struct {
	reqCtx

	addr     address.Address
	respChan chan derivationInfoResp
}

// derivationInfoResp preserves a path result across cancellation and shutdown.
type derivationInfoResp struct {
	info *psbt.Bip32Derivation
	err  error
}

// NewAddress returns a receiving address for the selected account and branch.
// Internal selects the change branch. The address type always comes from the
// stored account schema.
//
// SQL wallets return the unused child with the lowest derivation index on the
// selected branch, so repeated calls reuse the same address until the wallet
// records it as used. Only when the branch has no unused child is exactly one
// fresh child allocated, using the same atomic path as NewBulkAddresses. Once
// admitted, registration completes even if the caller cancels, and every error
// returns a zero AddressInfo. A failed or canceled delivery leaves the
// committed child unused, so a later call selects it again instead of
// allocating another. ErrIndeterminateCommit never implies that a child is
// reusable.
//
// Kvdb wallets allocate the next child on every call.
//
// For both backends, when a live chain subscription is active, the selected
// address is registered on it before returning (Neutrino keeps its existing
// history behavior); while catching up or rewinding without a live
// subscription, the persisted address is registered when the live subscription
// opens at the chain tip.
//
// NoChainSync accounts return ErrAccountOperationUnsupported before any
// address is selected, allocated, or registered, because their address use is
// not tracked automatically. Callers that deliberately need fresh addresses
// should use NewBulkAddresses; large unused gaps can hinder seed recovery.
func (w *Wallet) NewAddress(ctx context.Context, selector AccountSelector,
	internal bool) (AddressInfo, error) {

	err := selector.validate()
	if err != nil {
		return AddressInfo{}, fmt.Errorf("%w: %w", ErrInvalidParam, err)
	}

	// The reserved import bucket holds raw addresses, not an account xpub.
	// Reject it with the other input checks, as bulk allocation does.
	if isImportedAddrAccountSelector(selector) {
		return AddressInfo{}, ErrImportedAccountNoAddrGen
	}

	err = w.state.validateStarted()
	if err != nil {
		return AddressInfo{}, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := newAddressReq{
		reqCtx:   reqCtx{ctx: ctx},
		selector: selector,
		internal: internal,
		respChan: make(chan addressInfoResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return AddressInfo{}, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.info, result.err
}

// AllocateNextKey creates and persists the next child key and returns its
// public key, child coordinates and available wallet-root origin.
func (w *Wallet) AllocateNextKey(ctx context.Context, selector AccountSelector,
	internal bool) (*AllocatedKey, error) {

	// Validate the selector and lifecycle before admitting allocation work.
	err := selector.validate()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidParam, err)
	}

	err = w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// Carry the selector into the serialized handler so the Store can resolve
	// and validate the account inside its allocation transaction.
	r := allocateNextKeyReq{
		reqCtx:   reqCtx{ctx: ctx},
		selector: selector,
		internal: internal,
		respChan: make(chan allocateNextKeyResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Join admitted work even after cancellation so shutdown cannot close
	// the Store before allocation finishes and its outcome is returned.
	result := <-r.respChan

	if result.err != nil {
		return nil, bulkAddressErr(result.err)
	}

	return result.key, nil
}

// handleAllocateNextKey returns a committed child's existing metadata without
// entering the receiving handler's chain-registration path.
func (w *Wallet) handleAllocateNextKey(r allocateNextKeyReq) {
	// Resolve and validate the selector inside the allocator's transaction.
	params := db.NewDerivedAddressParams{
		WalletID:      w.id,
		Scope:         db.KeyScope(r.selector.keyScope),
		AccountNumber: (*uint32)(r.selector.accountNumber),
		Change:        r.internal,
	}
	if r.selector.accountName != nil {
		params.AccountName = *r.selector.accountName
	}

	stored, err := w.store.NewDerivedAddress(r.ctx, params)
	if err != nil {
		r.respChan <- allocateNextKeyResp{err: err}

		return
	}

	// Reuse ordinary lookup conversion for the public key and known root
	// origin. Imported xpub children still retain their stored coordinates.
	info, err := addressInfoFromStoreAddress(
		stored, w.cfg.ChainParams, btcec.ParsePubKey,
	)
	if err != nil {
		r.respChan <- allocateNextKeyResp{err: err}

		return
	}

	key := &AllocatedKey{
		PubKey: info.PubKey,
		Branch: stored.Branch,
		Index:  stored.Index,
	}

	// Attach only known root-account metadata; a missing origin does not
	// discard the imported child's committed branch or index.
	if path := info.Derivation; path != nil &&
		path.MasterKeyFingerprint != nil {

		key.Origin = &KeyOrigin{
			KeyScope:             path.KeyScope,
			Account:              path.Account,
			MasterKeyFingerprint: uint32(*path.MasterKeyFingerprint),
		}
	}

	r.respChan <- allocateNextKeyResp{key: key}
}

// isImportedAddrAccountSelector reports whether the selector names the reserved
// raw-import bucket, which has no account key to derive addresses from.
func isImportedAddrAccountSelector(selector AccountSelector) bool {
	return selector.accountName != nil &&
		*selector.accountName == waddrmgr.ImportedAddrAccountName
}

// newDerivedAddressParams copies a validated semantic selector into Store
// allocation parameters. The Store resolves it inside the write transaction,
// including the receiving-policy guard.
func (w *Wallet) newDerivedAddressParams(selector AccountSelector,
	internal bool) db.NewDerivedAddressParams {

	params := db.NewDerivedAddressParams{
		WalletID:         w.id,
		Scope:            db.KeyScope(selector.keyScope),
		AccountNumber:    (*uint32)(selector.accountNumber),
		Change:           internal,
		RequireChainSync: true,
	}
	if selector.accountName != nil {
		params.AccountName = *selector.accountName
	}

	return params
}

// NewBulkAddresses allocates 1..MaxBulkAddressCount addresses instead of
// reusing unused children. Large unused gaps can hinder seed recovery; internal
// selects the change branch. Both SQL and KVDB commit the batch atomically:
// SQL backends skip already-owned scripts to allocate fresh addresses, whereas
// KVDB advances legacy waddrmgr derivation without skipping colliding raw
// imports (so a colliding child can return an already-imported script and
// reassign its recorded owner to the derived account). The wallet registers
// committed addresses on the active live subscription when synced (Neutrino
// keeps its existing history behavior) or defers watch installation until the
// live subscription opens at tip when catching up or rewinding. NoChainSync
// accounts are unsupported. Errors return a nil batch even when allocation
// committed. Cancellation cannot abandon admitted registration.
// ErrIndeterminateCommit never implies that children are reusable. On SQL
// backends, terminal exhaustion inserts no batch addresses but consumes all
// attempted indexes, including valid candidates.
func (w *Wallet) NewBulkAddresses(ctx context.Context, selector AccountSelector,
	internal bool, count uint32) ([]AddressInfo, error) {

	if count == 0 || count > MaxBulkAddressCount {
		return nil, fmt.Errorf("%w: count must be 1..%d",
			ErrInvalidParam, MaxBulkAddressCount)
	}

	err := selector.validate()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidParam, err)
	}

	// The reserved import bucket holds raw addresses, not an account xpub.
	// Reject it with the other input checks, as NewAddress does.
	if isImportedAddrAccountSelector(selector) {
		return nil, ErrImportedAccountNoAddrGen
	}

	err = w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	r := newBulkAddressesReq{
		reqCtx:   reqCtx{ctx: ctx},
		params:   w.newDerivedAddressParams(selector, internal),
		count:    count,
		respChan: make(chan bulkAddressesResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, join all dependency access even if the caller cancels.
	result := <-r.respChan

	return result.addresses, result.err
}

// handleNewBulkAddresses commits a batch before registering its destinations.
// Only the Wallet lifetime can cancel registration of already committed rows.
func (w *Wallet) handleNewBulkAddresses(r newBulkAddressesReq) {
	stored, err := w.allocateDerivedAddresses(r.ctx, r.params, r.count)
	if err != nil {
		r.respChan <- bulkAddressesResp{err: err}

		return
	}

	batch, err := w.deliverStoreAddresses(r.ctx, stored)
	r.respChan <- bulkAddressesResp{addresses: batch, err: err}
}

// allocateDerivedAddresses allocates count fresh children and exposes
// wallet-owned error identities.
func (w *Wallet) allocateDerivedAddresses(ctx context.Context,
	params db.NewDerivedAddressParams, count uint32) ([]db.AddressInfo,
	error) {

	stored, err := w.store.NewDerivedAddresses(ctx, params, count)
	if err != nil {
		return nil, bulkAddressErr(err)
	}

	return stored, nil
}

// deliverStoreAddresses converts committed addresses to public metadata and
// registers them on the active live subscription before the caller may observe
// them; when no live subscription is open during catch-up or rewind, watch
// registration is deferred until the subscription opens at the chain tip. Only
// the Wallet lifetime can cancel registration; caller cancellation is checked
// afterwards so committed destinations are never left half-registered.
func (w *Wallet) deliverStoreAddresses(ctx context.Context,
	stored []db.AddressInfo) ([]AddressInfo, error) {

	// Reuse the public metadata conversion, including imported-xpub semantics.
	batch := make([]AddressInfo, 0, len(stored))

	addrs := make([]address.Address, 0, len(stored))
	for i := range stored {
		info, err := addressInfoFromStoreAddress(
			&stored[i], w.cfg.ChainParams, btcec.ParsePubKey,
		)
		if err != nil {
			return nil, err
		}

		batch = append(batch, info)
		addrs = append(addrs, info.Addr)
	}

	//nolint:contextcheck // Only the Wallet lifetime may cancel registration.
	err := w.sync.watchAddrs(w.lifetimeCtx, addrs)
	if err != nil {
		return nil, err
	}

	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	return batch, nil
}

// bulkAddressErr exposes wallet-owned allocation identities. Ambiguity wins
// over cancellation because it represents potentially committed child indexes.
func bulkAddressErr(err error) error {
	switch {
	case errors.Is(err, dbruntime.ErrAmbiguousTxCommit):
		return fmt.Errorf("%w: %s", ErrIndeterminateCommit, err.Error())
	case errors.Is(err, db.ErrMaxAddressIndexReached):
		return publicAccountErr(err, ErrAddressDerivationExhausted)
	case errors.Is(err, db.ErrAccountOperationUnsupported):
		return publicAccountErr(err, ErrAccountOperationUnsupported)
	case isAccountMissing(err):
		return publicAccountErr(err, ErrAccountNotFound)
	default:
		return publicAccountErr(err, nil)
	}
}

// handleNewAddress delivers the result of an accepted component request.
func (w *Wallet) handleNewAddress(r newAddressReq) {
	info, err := w.newAddress(r.ctx, r.selector, r.internal)
	r.respChan <- addressInfoResp{info: info, err: err}
}

// newAddress resolves the receiving account, then selects or allocates one
// address through the backend-specific path inside its accepted request.
func (w *Wallet) newAddress(ctx context.Context, selector AccountSelector,
	internal bool) (AddressInfo, error) {

	// A ready receiver must not start dependency work for a canceled caller.
	err := ctx.Err()
	if err != nil {
		return AddressInfo{}, err
	}

	accountName, err := w.receivingAccountName(ctx, selector)
	if err != nil {
		return AddressInfo{}, err
	}

	if w.addrStore != nil {
		return w.newKVDBAddress(ctx, selector, accountName, internal)
	}

	stored, err := w.oldestUnusedOrNewAddress(ctx, selector, internal)
	if err != nil {
		return AddressInfo{}, err
	}

	delivered, err := w.deliverStoreAddresses(ctx, []db.AddressInfo{stored})
	if err != nil {
		return AddressInfo{}, err
	}

	return delivered[0], nil
}

// receivingAccountName resolves the selector to its account name and enforces
// the receiving policy before any address is read, allocated, or watched.
func (w *Wallet) receivingAccountName(ctx context.Context,
	selector AccountSelector) (string, error) {

	query := db.GetAccountQuery{
		WalletID:      w.id,
		Scope:         db.KeyScope(selector.keyScope),
		Name:          selector.accountName,
		AccountNumber: (*uint32)(selector.accountNumber),
		SkipBalance:   true,
	}

	account, err := w.cache.GetAccount(ctx, query)
	if err != nil {
		// A missing scope also means the requested account is absent.
		var publicErr error
		if isAccountMissing(err) {
			publicErr = ErrAccountNotFound
		}

		return "", publicAccountErr(err, publicErr)
	}

	// A numbered selector may still resolve to the raw-import bucket.
	if account.AccountName == waddrmgr.ImportedAddrAccountName {
		return "", ErrImportedAccountNoAddrGen
	}

	if account.NoChainSync {
		return "", fmt.Errorf("%w: account %q has chain "+
			"synchronization disabled", ErrAccountOperationUnsupported,
			account.AccountName)
	}

	return account.AccountName, nil
}

// oldestUnusedOrNewAddress returns the unused SQL child with the lowest index
// on the selected branch, or allocates exactly one when none exists. The Store
// makes the check and the allocation atomic, so concurrent callers on an empty
// branch return the same child without wallet-side locking.
func (w *Wallet) oldestUnusedOrNewAddress(ctx context.Context,
	selector AccountSelector, internal bool) (db.AddressInfo, error) {

	// Keep the original selector so the Store resolves the same account the
	// public batch API would, including numbered selectors.
	stored, err := w.store.OldestUnusedOrNewAddress(
		ctx, w.newDerivedAddressParams(selector, internal),
	)
	if err != nil {
		return db.AddressInfo{}, bulkAddressErr(err)
	}

	return *stored, nil
}

// newKVDBAddress allocates and notifies the next kvdb child. Kvdb has no
// address-use tracking to reuse, so it always moves forward.
func (w *Wallet) newKVDBAddress(ctx context.Context, selector AccountSelector,
	accountName string, internal bool) (AddressInfo, error) {

	// Require receiving admission during the allocation's existing account
	// read, so excluded accounts consume no child.
	storeAddr, err := w.store.NewDerivedAddress(
		ctx, db.NewDerivedAddressParams{
			WalletID:         w.id,
			AccountName:      accountName,
			Scope:            db.KeyScope(selector.keyScope),
			Change:           internal,
			RequireChainSync: true,
		},
	)
	if err != nil {
		return AddressInfo{}, bulkAddressErr(err)
	}

	info, err := addressInfoFromStoreAddress(
		storeAddr, w.cfg.ChainParams, btcec.ParsePubKey,
	)
	if err != nil {
		return AddressInfo{}, err
	}

	// Register the newly derived address on the active subscription when
	// synced; persisted addresses are covered by catch-up and tip watches.
	//
	//nolint:contextcheck // Only the Wallet lifetime may cancel registration.
	err = w.sync.watchAddrs(w.lifetimeCtx, []address.Address{info.Addr})
	if err != nil {
		return AddressInfo{}, err
	}

	return info, nil
}

// GetAddressInfo returns a managed address's metadata and, unless skipped,
// balance. An unknown address returns an error wrapping ErrAddressNotFound.
func (w *Wallet) GetAddressInfo(ctx context.Context,
	query GetAddressInfoQuery) (AddressInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return AddressInfo{}, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := getAddressInfoReq{
		reqCtx:   reqCtx{ctx: ctx},
		query:    query,
		respChan: make(chan addressInfoResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return AddressInfo{}, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.info, result.err
}

// handleGetAddressInfo delivers the result of an accepted component request.
func (w *Wallet) handleGetAddressInfo(r getAddressInfoReq) {
	info, err := w.getAddressInfo(r.ctx, r.query.Addr, !r.query.SkipBalance)
	r.respChan <- addressInfoResp{info: info, err: err}
}

// getAddressInfo resolves the address within the admitted Store request.
func (w *Wallet) getAddressInfo(ctx context.Context, a address.Address,
	includeBalance bool) (AddressInfo, error) {

	scriptPubKey, err := txscript.PayToAddrScript(a)
	if err != nil {
		return AddressInfo{}, fmt.Errorf("pay to addr script: %w", err)
	}

	info, err := w.getAddressInfoByScript(ctx, scriptPubKey, includeBalance)
	if errors.Is(err, ErrAddressNotFound) {
		return AddressInfo{}, fmt.Errorf("%w: addr=%v",
			ErrAddressNotFound, a)
	}

	return info, err
}

// getAddressInfoByScript resolves a wallet address by script while its outer
// request owns Store access. A Store miss returns ErrAddressNotFound.
func (w *Wallet) getAddressInfoByScript(ctx context.Context,
	scriptPubKey []byte, includeBalance bool) (AddressInfo, error) {

	storeAddr, err := w.store.GetAddress(
		ctx, db.GetAddressQuery{
			WalletID:       w.id,
			ScriptPubKey:   scriptPubKey,
			IncludeBalance: includeBalance,
		},
	)
	if err != nil {
		// Store implementations normalize backend-specific misses before
		// this boundary. Translate only that normalized form so raw legacy
		// manager errors remain unexpected errors.
		if errors.Is(err, db.ErrAddressNotFound) {
			return AddressInfo{}, ErrAddressNotFound
		}

		return AddressInfo{}, err
	}

	return addressInfoFromStoreAddress(
		storeAddr, w.cfg.ChainParams, w.cache.parseAddressPubKey,
	)
}

// ListAddresses lists matching addresses with only Addr set unless
// IncludeDetails is true. When query.AccountName names a non-imported account
// and no matching account exists in the resolved scope (or across all scopes
// when both Scope and AddrType are nil), the returned error wraps
// ErrAccountNotFound. An existing account with no addresses yields an empty
// list. Balances use listed UTXOs and can differ from account balances.
func (w *Wallet) ListAddresses(ctx context.Context,
	query AddressQuery) ([]AddressInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := listAddressesReq{
		reqCtx:   reqCtx{ctx: ctx},
		query:    query,
		respChan: make(chan listAddressesResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.addresses, result.err
}

// handleListAddresses reads addresses and balances within one accepted request.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleListAddresses(r listAddressesReq) {
	req, err := addressPageRequest()
	if err != nil {
		r.respChan <- listAddressesResp{err: err}

		return
	}

	// Resolve store queries and check named-account existence before
	// loading balances so missing accounts fail fast.
	queries, storeAddrType, err := w.listAddressQueries(
		r.ctx, req, r.query,
	)
	if err != nil {
		r.respChan <- listAddressesResp{err: err}

		return
	}

	var balances map[string]btcutil.Amount
	if r.query.IncludeDetails {
		// Reuse the indexed aggregate for a single resolved account.
		if len(queries) == 1 {
			balances, err = w.listAddressBalances(r.ctx, queries[0])
		} else {
			balances, err = w.addrBalances(r.ctx)
		}

		if err != nil {
			r.respChan <- listAddressesResp{err: err}

			return
		}
	}

	properties := make([]AddressInfo, 0)
	for _, query := range queries {
		properties, err = w.appendListedAddresses(
			r.ctx, query, storeAddrType, r.query.IncludeDetails,
			balances, properties,
		)
		if err != nil {
			r.respChan <- listAddressesResp{err: err}

			return
		}
	}

	r.respChan <- listAddressesResp{addresses: properties}
}

// appendListedAddresses streams and filters one store address query, then
// appends the addresses with details when requested.
func (w *Wallet) appendListedAddresses(ctx context.Context,
	query db.ListAddressesQuery, addrTypeFilter *addresstype.StoreType,
	includeDetails bool, balances map[string]btcutil.Amount,
	properties []AddressInfo) ([]AddressInfo, error) {

	// The Store only needs scripts and filter fields for address-only
	// results, so native SQL can skip the metadata joins and usage probe.
	query.ScriptsOnly = !includeDetails

	for storeAddr, err := range w.store.IterAddresses(ctx, query) {
		if err != nil {
			return nil, listAddressesErr(err)
		}

		if addrTypeFilter != nil &&
			!walletAddressTypeMatches(storeAddr, *addrTypeFilter) {

			continue
		}

		// An address-only listing needs only the script's address, so
		// skip the stored public-key parsing and origin conversion.
		if !includeDetails {
			addr := extractAddrFromPKScript(
				storeAddr.ScriptPubKey, w.cfg.ChainParams,
			)
			if addr == nil {
				continue
			}

			properties = append(properties, AddressInfo{Addr: addr})

			continue
		}

		// Decode complete address metadata from the store row so
		// callers receive derivation, pubkey, and usage fields without
		// extra per-address lookups.
		info, err := addressInfoFromStoreAddress(
			&storeAddr, w.cfg.ChainParams, w.cache.parseAddressPubKey,
		)
		if errors.Is(err, ErrUnableToExtractAddress) {
			continue
		}

		if err != nil {
			return nil, err
		}

		info.Balance = balances[string(storeAddr.ScriptPubKey)]
		properties = append(properties, info)
	}

	return properties, nil
}

// checkListAccount rejects a by-account listing whose account is absent from
// the query's scope. SQL lists an unknown account as empty while kvdb fails
// with its legacy error, so resolving the account first gives both one public
// identity. The reserved imported alias has no account row and is skipped.
// Only existence matters here, so the lookup skips the account balance scan.
func (w *Wallet) checkListAccount(ctx context.Context,
	query db.ListAddressesQuery) error {

	if query.AccountName == nil {
		return nil
	}

	_, err := w.cache.GetAccount(ctx, db.GetAccountQuery{
		WalletID:    w.id,
		Scope:       *query.Scope,
		Name:        query.AccountName,
		SkipBalance: true,
	})
	if err != nil {
		return listAddressesErr(err)
	}

	return nil
}

// listAddressesErr maps a missing account or scope to ErrAccountNotFound and
// passes every other error through unchanged, so existing wallet-owned errors
// keep their identity.
func listAddressesErr(err error) error {
	if isAccountMissing(err) {
		return publicAccountErr(err, ErrAccountNotFound)
	}

	return err
}

// walletAddressTypeMatches reports whether a store address row matches a
// wallet-facing address type selector.
func walletAddressTypeMatches(info db.AddressInfo,
	addrType addresstype.StoreType) bool {

	return info.AddrType == addrType.Type &&
		info.HasScript == addrType.HasScript
}

// listAddressQueries expands AddressQuery into store queries plus an optional
// concrete address-type filter, validating named-account existence.
func (w *Wallet) listAddressQueries(ctx context.Context,
	req page.Request[uint32], q AddressQuery) ([]db.ListAddressesQuery,
	*addresstype.StoreType, error) {

	// Validate optional AddrType up front for consistent error reporting.
	var addrTypeFilter *addresstype.StoreType
	if q.AddrType != nil {
		storeType, err := addresstype.FromWallet(*q.AddrType)
		if err != nil {
			return nil, nil, fmt.Errorf(
				"%w: %v", ErrUnknownAddrType, *q.AddrType,
			)
		}

		addrTypeFilter = &storeType
	}

	rawQuery := db.ListAddressesQuery{WalletID: w.id, Page: req}

	// Imported alias targets raw imports without an account row.
	if q.AccountName == db.DefaultImportedAccountName {
		return []db.ListAddressesQuery{rawQuery}, addrTypeFilter, nil
	}

	// Cross-account or unscoped named queries fan out via ListAccounts.
	if q.AccountName == "" || (q.Scope == nil && q.AddrType == nil) {
		queries, err := w.listMultiAccountQueries(ctx, req, q)

		return queries, addrTypeFilter, err
	}

	// Explicit Scope keeps optional AddrType filtering; AddrType-only
	// resolves scope without filtering branches for BIP-0049+ accounts.
	var keyScope waddrmgr.KeyScope
	if q.Scope != nil {
		keyScope = *q.Scope
	} else {
		var err error

		keyScope, err = q.AddrType.KeyScope()
		if err != nil {
			return nil, nil, fmt.Errorf(
				"%w: %v", ErrUnknownAddrType, *q.AddrType,
			)
		}

		addrTypeFilter = nil
	}

	scope, name := db.KeyScope(keyScope), q.AccountName
	rawQuery.AccountName, rawQuery.Scope = &name, &scope

	err := w.checkListAccount(ctx, rawQuery)
	if err != nil {
		return nil, nil, err
	}

	return []db.ListAddressesQuery{rawQuery}, addrTypeFilter, nil
}

// listMultiAccountQueries resolves store queries via ListAccounts for
// cross-account or unscoped named listings, adding raw imports when unscoped.
func (w *Wallet) listMultiAccountQueries(ctx context.Context,
	req page.Request[uint32],
	q AddressQuery) ([]db.ListAddressesQuery, error) {

	acctQuery := db.ListAccountsQuery{WalletID: w.id, SkipBalance: true}
	if q.Scope != nil {
		scope := db.KeyScope(*q.Scope)
		acctQuery.Scope = &scope
	}

	if q.AccountName != "" {
		acctQuery.Name = &q.AccountName
	}

	accounts, err := w.store.ListAccounts(ctx, acctQuery)
	if err != nil {
		return nil, listAddressesErr(err)
	}

	if q.AccountName != "" && len(accounts) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrAccountNotFound, q.AccountName)
	}

	queries := make([]db.ListAddressesQuery, 0, len(accounts)+1)
	for i := range accounts {
		scope, name := accounts[i].KeyScope, accounts[i].AccountName
		queries = append(queries, db.ListAddressesQuery{
			WalletID: w.id, AccountName: &name, Scope: &scope,
			Page: req,
		})
	}

	if q.Scope == nil && q.AccountName == "" {
		queries = append(queries, db.ListAddressesQuery{
			WalletID: w.id, Page: req,
		})
	}

	return queries, nil
}

// ImportPublicKey imports a public key for tracking in either Wallet root mode.
// SQL stores it as an accountless raw address without an HD derivation path.
// When a live subscription is active, success includes registering the address
// on it using the Wallet lifetime context; when catching up or rewinding
// without an active subscription, the persisted address is registered when the
// live subscription opens at the chain tip. Registration failure retains the
// committed address and repeating the import retries its watch without
// changing stored data. Full nodes install live watches; Neutrino retains its
// notification rescan. Historical recovery continues to follow ADR 0005.
// ErrIndeterminateCommit returns no success and does not automatically retry
// an uncertain SQL commit. A nil key returns ErrNilArguments.
func (w *Wallet) ImportPublicKey(ctx context.Context, pubKey *btcec.PublicKey,
	addrType waddrmgr.AddressType) error {

	err := w.state.validateStarted()
	if err != nil {
		return err
	}

	// Reject a nil key before admission. The request handler runs on its own
	// goroutine, where a nil key would crash the process.
	if pubKey == nil {
		return fmt.Errorf("%w: public key is nil", ErrNilArguments)
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := importPublicKeyReq{
		reqCtx:      reqCtx{ctx: ctx},
		pubKey:      pubKey,
		addrType:    addrType,
		respErrChan: make(chan error, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	return <-r.respErrChan
}

// handleImportPublicKey persists and registers an accepted public-key import.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleImportPublicKey(r importPublicKeyReq) {
	storeAddrType, err := addresstype.FromWallet(r.addrType)
	if err != nil {
		r.respErrChan <- fmt.Errorf("%w: %v", ErrUnknownAddrType, r.addrType)

		return
	}

	serializedPubKey := r.pubKey.SerializeCompressed()

	addr, err := r.addrType.AddrFromPubKeyBytes(
		serializedPubKey, w.cfg.ChainParams,
	)
	if err != nil {
		r.respErrChan <- fmt.Errorf("derive imported address: %w", err)

		return
	}

	scriptPubKey, err := txscript.PayToAddrScript(addr)
	if err != nil {
		r.respErrChan <- fmt.Errorf("pay to addr script: %w", err)

		return
	}

	// Storage supplies canonical metadata for new and repeated imports so
	// registration can be retried without replacing committed data.
	storeInfo, err := w.importRawAddress(
		r.ctx, db.NewImportedAddressParams{
			WalletID:     w.id,
			AddressType:  storeAddrType.Type,
			ScriptPubKey: scriptPubKey,
			PubKey:       serializedPubKey,
		},
	)
	if err != nil {
		r.respErrChan <- err

		return
	}

	// Register the canonical record only after persistence completes. The
	// Wallet lifetime keeps registration joined even if the caller cancels.
	_, err = w.deliverStoreAddresses(r.ctx, []db.AddressInfo{*storeInfo})
	r.respErrChan <- err
}

// importRawAddress delegates admission and duplicate resolution to storage,
// exposing only the Wallet's existing public indeterminate-commit identity.
func (w *Wallet) importRawAddress(ctx context.Context,
	params db.NewImportedAddressParams) (*db.AddressInfo, error) {

	// The Store owns the durable outcome. Unknown commits return no success
	// and cannot be resolved by a Wallet lookup or another mutation.
	info, err := w.store.NewImportedAddress(ctx, params)
	if errors.Is(err, db.ErrIndeterminateCommit) {
		return nil, fmt.Errorf("%w: %s", ErrIndeterminateCommit,
			err.Error())
	}

	return info, err
}

// ImportTaprootScript imports a taproot script for tracking in either root
// mode. Script presence describes spending conditions, not private signing
// authority. SQL stores an accountless raw address without an HD path.
// Imports matching an existing Wallet/output script retain its first
// tapscript. Later reveals are not merged or substituted, and a key-only
// import is not upgraded by a later script-bearing request.
// When a live subscription is active, success includes registering the address
// on it using the Wallet lifetime context and returns stored metadata for
// duplicates; when catching up or rewinding without an active subscription,
// the persisted address is registered when the live subscription opens at the
// chain tip. Registration failure returns no address but preserves committed
// data for a repeated import. Full nodes install live watches; Neutrino
// retains its notification rescan. Historical recovery continues to follow
// ADR 0005. ErrIndeterminateCommit returns no success and does not
// automatically retry an uncertain SQL commit.
func (w *Wallet) ImportTaprootScript(ctx context.Context,
	tapscript waddrmgr.Tapscript) (AddressInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return AddressInfo{}, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := importTaprootScriptReq{
		reqCtx:    reqCtx{ctx: ctx},
		tapscript: tapscript,
		respChan:  make(chan addressInfoResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return AddressInfo{}, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.info, result.err
}

// handleImportTaprootScript encrypts and registers the accepted script
// import.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleImportTaprootScript(r importTaprootScriptReq) {
	taprootKey, err := r.tapscript.TaprootKey()
	if err != nil {
		r.respChan <- addressInfoResp{err: err}

		return
	}

	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(taprootKey), w.cfg.ChainParams,
	)
	if err != nil {
		r.respChan <- addressInfoResp{
			err: fmt.Errorf("taproot address: %w", err),
		}

		return
	}

	scriptPubKey, err := txscript.PayToAddrScript(addr)
	if err != nil {
		r.respChan <- addressInfoResp{
			err: fmt.Errorf("pay to addr script: %w", err),
		}

		return
	}

	encryptedScript, err := encryptTaprootScript(w.keyVault, &r.tapscript)
	if err != nil {
		r.respChan <- addressInfoResp{err: err}

		return
	}

	// Encryption remains outside persistence; duplicate records keep their
	// original secrets even when a repeat encrypts another representation.
	storeInfo, err := w.importRawAddress(
		r.ctx, db.NewImportedAddressParams{
			WalletID:        w.id,
			AddressType:     db.TaprootPubKey,
			ScriptPubKey:    scriptPubKey,
			EncryptedScript: encryptedScript,
		},
	)
	if err != nil {
		r.respChan <- addressInfoResp{err: err}

		return
	}

	// Committed delivery returns canonical metadata only after chain
	// registration and the caller-context check. Errors expose no address.
	batch, err := w.deliverStoreAddresses(
		r.ctx, []db.AddressInfo{*storeInfo},
	)
	if err != nil {
		r.respChan <- addressInfoResp{err: err}

		return
	}

	r.respChan <- addressInfoResp{info: batch[0]}
}

// encryptTaprootScript encodes and encrypts taproot script data before the
// encrypted blob is handed to the store.
//
// The wallet's watch-only mode does not enter into it: every vault seals script
// bodies with its script operation, and each backend resolves that to whatever
// key its own format keeps for the purpose.
func encryptTaprootScript(vault keyvault.Vault,
	tapscript *waddrmgr.Tapscript) ([]byte, error) {

	encodedScript, err := waddrmgr.EncodeTaprootScript(tapscript)
	if err != nil {
		return nil, fmt.Errorf("encode tapscript: %w", err)
	}

	encryptedScript, err := vault.Encrypt(waddrmgr.CKTPublic, encodedScript)
	if err != nil {
		return nil, fmt.Errorf("encrypt tapscript: %w", err)
	}

	return encryptedScript, nil
}

// ScriptForOutput returns the address metadata and spending scripts for a given
// UTXO.
//
// This method is essential for constructing the necessary scripts to spend a
// transaction output. It provides the components required to build the
// scriptSig and witness fields of a transaction input.
//
// How it works:
// The method first identifies which of the wallet's addresses corresponds to
// the output's script. It then determines the correct script format (redeem
// script, witness program) based on the address type.
//
// Logical Steps:
//  1. Look up the output's pkScript in the database to find the
//     corresponding managed address.
//  2. Verify that the address is a public key address that the wallet can
//     sign for (e.g., P2WKH, NP2WKH, P2TR).
//  3. Based on the address type, construct the appropriate scripts:
//     - For nested P2WKH (NP2WKH), it returns the inner witness program as the
//     redeem script and also builds the single-push sigScript wrapper used in
//     the final input.
//     - For native SegWit outputs (P2WKH, P2TR), the `witnessProgram` is the
//     output's `pkScript`, while the redeem script and sigScript are nil.
//
// Database Actions:
//   - This method performs a read-only database access to fetch address
//     details from the `waddrmgr` namespace.
//
// Time Complexity:
//   - The operation is dominated by the database lookup for the address, which
//     is typically fast (O(log N) or O(1) with indexing). The script
//     generation is a constant-time operation.
func (w *Wallet) ScriptForOutput(ctx context.Context, output wire.TxOut) (
	OutputScriptInfo, error) {

	err := w.state.validateStarted()
	if err != nil {
		return OutputScriptInfo{}, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := scriptForOutputReq{
		reqCtx:   reqCtx{ctx: ctx},
		output:   output,
		respChan: make(chan outputScriptResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return OutputScriptInfo{}, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.info, result.err
}

// handleScriptForOutput delivers the result of an accepted component request.
func (w *Wallet) handleScriptForOutput(r scriptForOutputReq) {
	// Reuse script lookup without re-entering admission from signing or PSBTs.
	info, err := w.scriptForOutput(r.ctx, r.output)
	r.respChan <- outputScriptResp{info: info, err: err}
}

// scriptForOutput resolves spending data without re-entering admission.
func (w *Wallet) scriptForOutput(ctx context.Context, output wire.TxOut) (
	OutputScriptInfo, error) {

	// First, we'll extract the address from the output's pkScript.
	addr := extractAddrFromPKScript(output.PkScript, w.cfg.ChainParams)
	if addr == nil {
		return OutputScriptInfo{}, fmt.Errorf("%w: from pkscript %x",
			ErrUnableToExtractAddress, output.PkScript)
	}

	addressInfo, err := w.getAddressInfo(ctx, addr, false)
	if err != nil {
		return OutputScriptInfo{}, fmt.Errorf("unable to get address info "+
			"for %s: %w", addr.String(), err)
	}

	// Script-based outputs (P2SH multisig, P2WSH, taproot script-path) have
	// no single spending public key; their subscript is the stored,
	// encrypted redeem or witness script. Resolve it through the store and
	// key vault rather than the pubkey-derived script path below.
	if isScriptSpendAddress(addressInfo) {
		script, err := w.storedScriptForOutput(
			ctx, addressInfo, output.PkScript,
		)
		if err != nil {
			return OutputScriptInfo{}, err
		}

		return OutputScriptInfo{
			AddressInfo: addressInfo,
			Script:      script,
		}, nil
	}

	witnessProgram, redeemScript, sigScript, err := buildScriptsForAddressInfo(
		addressInfo, output.PkScript, w.cfg.ChainParams,
	)
	if err != nil {
		return OutputScriptInfo{}, err
	}

	return OutputScriptInfo{
		AddressInfo:    addressInfo,
		WitnessProgram: witnessProgram,
		RedeemScript:   redeemScript,
		SigScript:      sigScript,
	}, nil
}

// buildScriptsForAddressInfo constructs the witness program, redeem script,
// and final sigScript for a wallet-owned address metadata record.
func buildScriptsForAddressInfo(addressInfo AddressInfo, pkScript []byte,
	_ *chaincfg.Params) ([]byte, []byte, []byte, error) {

	if addressInfo.PubKey == nil {
		return nil, nil, nil, fmt.Errorf("%w: addr %s", ErrNotPubKeyAddress,
			addressInfo.Addr)
	}

	// For nested witness spends, the redeem script committed to by the outer
	// P2SH output is the inner witness program, while the sigScript is a single
	// push of that redeem script. For all other supported single-key families,
	// the previous output pkScript remains the correct subscript for signing.
	witnessProgram := pkScript

	var (
		redeemScript []byte
		sigScript    []byte
		err          error
	)

	spendType := addressInfo.AddrType.SpendType()
	if spendType == waddrmgr.SpendTypeNestedWitnessKey {
		redeemScript, err = txscript.NewScriptBuilder().
			AddOp(txscript.OP_0).
			AddData(address.Hash160(addressInfo.PubKey.SerializeCompressed())).
			Script()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("build nested witness "+
				"program: %w", err)
		}

		sigScript, err = txscript.NewScriptBuilder().
			AddData(redeemScript).
			Script()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("encode redeem script: %w", err)
		}

		witnessProgram = redeemScript
	} else if spendType != waddrmgr.SpendTypeLegacyKey &&
		spendType != waddrmgr.SpendTypeWitnessKey &&
		spendType != waddrmgr.SpendTypeTaprootKeyPath {

		return nil, nil, nil, fmt.Errorf("%w: %v", ErrUnsupportedAddressType,
			addressInfo.AddrType)
	}

	return witnessProgram, redeemScript, sigScript, nil
}

// GetDerivationInfo returns the BIP-32 derivation record for a given address.
// MasterKeyFingerprint is encoded for the PSBT codec: write it as little
// endian to recover the four fingerprint bytes. AddressDerivation instead
// exposes the wallet's big-endian fingerprint integer.
func (w *Wallet) GetDerivationInfo(ctx context.Context,
	addr address.Address) (*psbt.Bip32Derivation, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := getDerivationInfoReq{
		reqCtx:   reqCtx{ctx: ctx},
		addr:     addr,
		respChan: make(chan derivationInfoResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.info, result.err
}

// handleGetDerivationInfo resolves the path under its accepted outer request.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleGetDerivationInfo(r getDerivationInfoReq) {
	// We'll use the address to look up the derivation path.
	addressInfo, err := w.getAddressInfo(r.ctx, r.addr, false)
	if err != nil {
		r.respChan <- derivationInfoResp{err: err}

		return
	}

	responseInfo, responseErr := derivationForAddressInfo(addressInfo)
	r.respChan <- derivationInfoResp{info: responseInfo, err: responseErr}
}

// derivationForAddressInfo constructs a PSBT Bip32Derivation struct from a
// wallet-owned address metadata record.
func derivationForAddressInfo(addressInfo AddressInfo) (
	*psbt.Bip32Derivation, error) {

	// Imported addresses don't have derivation paths.
	if addressInfo.Imported {
		return nil, fmt.Errorf("%w: addr=%v is imported",
			ErrDerivationPathNotFound, addressInfo.Addr)
	}

	// Only public key addresses carry derivation metadata.
	if addressInfo.PubKey == nil {
		return nil, fmt.Errorf("%w: addr=%v not found",
			ErrDerivationPathNotFound, addressInfo.Addr)
	}

	// Rebuild the BIP-32 path from complete wallet-owned derivation
	// metadata (requiring a persisted root fingerprint).
	if addressInfo.Derivation == nil ||
		addressInfo.Derivation.MasterKeyFingerprint == nil {

		return nil, fmt.Errorf("%w: derivation info not found for %v",
			ErrDerivationPathNotFound, addressInfo.Addr)
	}

	if addressInfo.Derivation.KeyScope == (waddrmgr.KeyScope{}) {
		return nil, fmt.Errorf("%w: derivation scope not found for %v",
			ErrDerivationPathNotFound, addressInfo.Addr)
	}

	return bip32DerivationFromAddressInfo(addressInfo), nil
}

// bip32DerivationFromAddressInfo encodes an owned address with a populated
// Derivation and MasterKeyFingerprint into a PSBT Bip32Derivation entry.
func bip32DerivationFromAddressInfo(
	addressInfo AddressInfo) *psbt.Bip32Derivation {

	keyScope := addressInfo.Derivation.KeyScope

	return &psbt.Bip32Derivation{
		PubKey: addressInfo.PubKey.SerializeCompressed(),
		MasterKeyFingerprint: psbtMasterFingerprint(
			uint32(*addressInfo.Derivation.MasterKeyFingerprint),
		),
		Bip32Path: []uint32{
			keyScope.Purpose + hdkeychain.HardenedKeyStart,
			keyScope.Coin + hdkeychain.HardenedKeyStart,
			addressInfo.Derivation.Account +
				hdkeychain.HardenedKeyStart,
			addressInfo.Derivation.Branch,
			addressInfo.Derivation.Index,
		},
	}
}
