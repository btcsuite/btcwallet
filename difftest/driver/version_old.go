//go:build walletdiff_old

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	base "github.com/btcsuite/btcwallet/wallet"
	"github.com/lightningnetwork/lnd/blockcache"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/btcwallet"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
)

// version names this build in every handshake.
const version = "old"

// open creates or opens a bbolt wallet the way lnd did before the rewrite:
// through the loader, with lnd's default public passphrase.
func (d *driver) open(a *openArgs) error {
	if d.wallet != nil {
		return errors.New("driver: wallet already open")
	}

	params := chaincfg.RegressionNetParams
	d.params = &params

	cert, err := os.ReadFile(a.RPCCert)
	if err != nil {
		return err
	}

	client, err := chain.NewRPCClient(
		d.params, a.RPCHost, a.RPCUser, a.RPCPass, cert, false, 20,
	)
	if err != nil {
		return err
	}

	seed, err := hex.DecodeString(a.SeedHex)
	if err != nil {
		return err
	}

	if a.WatchOnly {
		err := createOldWatchOnly(d.params, a, seed)
		if err != nil {
			return err
		}
	}

	cfg := &btcwallet.Config{
		WatchOnly:      a.WatchOnly,
		PrivatePass:    []byte(a.PrivPass),
		HdSeed:         seed,
		Birthday:       time.Unix(a.Birthday, 0),
		RecoveryWindow: a.RecoveryWindow,
		NetParams:      d.params,
		ChainSource:    client,
		CoinType:       keychain.CoinTypeTestnet,
		LoaderOptions: []btcwallet.LoaderOption{
			btcwallet.LoaderWithLocalWalletDB(
				a.Dir, false, time.Minute,
			),
		},
	}

	w, err := btcwallet.New(*cfg, blockcache.NewBlockCache(1000))
	if err != nil {
		return err
	}
	if err := w.Start(); err != nil {
		return err
	}

	d.wallet = w
	d.chain = client
	d.keyRing = keychain.NewBtcWalletKeyRing(
		w.InternalWallet(), keychain.CoinTypeTestnet,
	)
	d.cleanup = w.Stop

	return nil
}

// syncedTo reports the wallet's committed sync tip.
func (d *driver) syncedTo() (int32, chainhash.Hash, error) {
	stamp := d.wallet.InternalWallet().SyncedTo()

	return stamp.Height, stamp.Hash, nil
}

// classifyVersion adds error classes only this version can name.
func classifyVersion(error) []string {
	return nil
}

// managedAddrJSON describes a waddrmgr address.
func managedAddrJSON(addr waddrmgr.ManagedAddress) map[string]any {
	result := map[string]any{
		"addr":       addr.Address().String(),
		"addr_type":  int(addr.AddrType()),
		"imported":   addr.Imported(),
		"internal":   addr.Internal(),
		"compressed": addr.Compressed(),
	}

	pubAddr, ok := addr.(waddrmgr.ManagedPubKeyAddress)
	if !ok {
		return result
	}
	result["pubkey"] = hex.EncodeToString(pubAddr.PubKey().SerializeCompressed())

	scope, path, ok := pubAddr.DerivationInfo()
	if ok {
		result["derivation"] = map[string]any{
			"scope":       scope.String(),
			"account":     path.Account,
			"branch":      path.Branch,
			"index":       path.Index,
			"fingerprint": path.MasterKeyFingerprint,
		}
	}

	return result
}

// opAddrInfo describes a wallet address. Args: addr.
func (d *driver) opAddrInfo(a *args) (any, error) {
	addr, err := d.decodeAddr(a.Addr)
	if err != nil {
		return nil, err
	}

	info, err := d.wallet.AddressInfo(addr)
	if err != nil {
		return nil, err
	}

	return managedAddrJSON(info), nil
}

// accountJSON describes an account.
func accountJSON(p *waddrmgr.AccountProperties) map[string]any {
	result := map[string]any{
		"name":           p.AccountName,
		"number":         p.AccountNumber,
		"scope":          p.KeyScope.String(),
		"external_count": p.ExternalKeyCount,
		"internal_count": p.InternalKeyCount,
		"imported_count": p.ImportedKeyCount,
		"watch_only":     p.IsWatchOnly,
		"fingerprint":    p.MasterKeyFingerprint,
	}
	if p.AccountPubKey != nil {
		result["xpub"] = p.AccountPubKey.String()
	}
	return result
}

// sortAccounts orders accounts by scope then number.
func sortAccounts(accounts []map[string]any) {
	sort.Slice(accounts, func(i, j int) bool {
		si, sj := accounts[i]["scope"].(string), accounts[j]["scope"].(string)
		if si != sj {
			return si < sj
		}

		return fmt.Sprint(accounts[i]["number"]) <
			fmt.Sprint(accounts[j]["number"])
	})
}

// opAccounts lists accounts. Args: name, scope.
func (d *driver) opAccounts(a *args) (any, error) {
	var scope *waddrmgr.KeyScope
	if a.Scope != "" {
		s := scopes[a.Scope]
		scope = &s
	}

	accounts, err := d.wallet.ListAccounts(a.Name, scope)
	if err != nil {
		return nil, err
	}

	result := make([]map[string]any, 0, len(accounts))
	for _, acct := range accounts {
		result = append(result, accountJSON(acct))
	}
	sortAccounts(result)

	return result, nil
}

// opAddresses lists addresses per account. Args: name, change (used as
// showCustomAccounts).
func (d *driver) opAddresses(a *args) (any, error) {
	byAccount, err := d.wallet.ListAddresses(a.Name, a.Change)
	if err != nil {
		return nil, err
	}

	result := make([]map[string]any, 0, len(byAccount))
	for acct, addrs := range byAccount {
		result = append(result, addressListJSON(accountJSON(acct), addrs))
	}
	sortAccounts(result)

	return result, nil
}

// opScriptFor reports how the wallet would spend an output. Args:
// pk_script, value.
func (d *driver) opScriptFor(a *args) (any, error) {
	out, err := a.txOut()
	if err != nil {
		return nil, err
	}

	addr, witnessProgram, sigScript, err := d.wallet.ScriptForOutput(out)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"addr":            managedAddrJSON(addr),
		"witness_program": hex.EncodeToString(witnessProgram),
		"sig_script":      hex.EncodeToString(sigScript),
	}, nil
}

// fundPsbt adapts FundPsbt's version-specific filter parameter.
func (d *driver) fundPsbt(packet *psbt.Packet, minConfs int32,
	feeRate chainfee.SatPerKWeight, account string,
	changeScope *waddrmgr.KeyScope,
	strategy base.CoinSelectionStrategy) (int32, error) {

	return d.wallet.FundPsbt(
		packet, minConfs, feeRate, account, changeScope, strategy, nil,
	)
}

// opImportTapscript imports a full-tree taproot script. Args: pubkey
// (internal key), pk_script (one leaf script).
func (d *driver) opImportTapscript(a *args) (any, error) {
	tapscript, err := a.tapscript()
	if err != nil {
		return nil, err
	}

	addr, err := d.wallet.ImportTaprootScript(
		waddrmgr.KeyScopeBIP0086, tapscript,
	)
	if err != nil {
		return nil, err
	}

	return managedAddrJSON(addr), nil
}

// opImportAccount imports an xpub. Args: name, xpub, master_fp, addr_type,
// dry_run.
func (d *driver) opImportAccount(a *args) (any, error) {
	xpub, err := hdkeychain.NewKeyFromString(a.Xpub)
	if err != nil {
		return nil, err
	}

	var addrType *waddrmgr.AddressType
	if a.AddrType != "" {
		t := waddrTypes[a.AddrType]
		addrType = &t
	}

	props, ext, internal, err := d.wallet.ImportAccount(
		a.Name, xpub, a.MasterFP, addrType, a.DryRun,
	)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"account":  accountJSON(props),
		"external": addrStrings(ext),
		"internal": addrStrings(internal),
	}, nil
}

// opCreateAccount creates a derived account. Args: scope, name.
func (d *driver) opCreateAccount(a *args) (any, error) {
	props, err := d.wallet.CreateAccount(scopes[a.Scope], a.Name)
	if err != nil {
		return nil, err
	}

	return accountJSON(props), nil
}

// keep lnwallet referenced for parity with the new build's imports.
var _ lnwallet.AddressType

// watchOnlyScopes are the account xpubs a remote signer exports for
// createwatchonly: the three on-chain scopes plus every lnd key family.
func watchOnlyScopes() []waddrmgr.ScopedIndex {
	scopes := []waddrmgr.ScopedIndex{
		{Scope: waddrmgr.KeyScopeBIP0049Plus},
		{Scope: waddrmgr.KeyScopeBIP0084},
		{Scope: waddrmgr.KeyScopeBIP0086},
	}
	lnScope := waddrmgr.KeyScope{
		Purpose: keychain.BIP0043Purpose,
		Coin:    keychain.CoinTypeTestnet,
	}
	for family := uint32(0); family <= 255; family++ {
		scopes = append(scopes, waddrmgr.ScopedIndex{
			Scope: lnScope, Index: family,
		})
	}

	return scopes
}

// accountXpub derives the neutered account key m/purpose'/coin'/index'.
func accountXpub(master *hdkeychain.ExtendedKey,
	s waddrmgr.ScopedIndex) (*hdkeychain.ExtendedKey, error) {

	key := master
	for _, idx := range []uint32{s.Scope.Purpose, s.Scope.Coin, s.Index} {
		var err error
		key, err = key.Derive(idx + hdkeychain.HardenedKeyStart)
		if err != nil {
			return nil, err
		}
	}

	return key.Neuter()
}

// createOldWatchOnly creates a watch-only wallet the way lnd before the
// rewrite did for createwatchonly (config_builder.go
// importWatchOnlyAccounts): an empty watch-only wallet, then one
// ImportAccountWithScope per exported account in purpose order. lnd never
// set WatchOnlyMasterFingerprint, so every account is imported with a zero
// master key fingerprint. An existing wallet is left alone.
func createOldWatchOnly(params *chaincfg.Params, a *openArgs,
	seed []byte) error {

	loader, err := btcwallet.NewWalletLoader(
		params, a.RecoveryWindow,
		btcwallet.LoaderWithLocalWalletDB(a.Dir, false, time.Minute),
	)
	if err != nil {
		return err
	}

	exists, err := loader.WalletExists()
	if err != nil || exists {
		return err
	}

	w, err := loader.CreateNewWatchingOnlyWallet(
		lnwallet.DefaultPublicPassphrase, time.Unix(a.Birthday, 0),
	)
	if err != nil {
		return err
	}

	master, err := hdkeychain.NewMaster(seed, params)
	if err != nil {
		return errors.Join(err, loader.UnloadWallet())
	}

	scopes := watchOnlyScopes()
	sort.SliceStable(scopes, func(i, j int) bool {
		return scopes[i].Scope.Purpose < scopes[j].Scope.Purpose ||
			scopes[i].Index < scopes[j].Index
	})

	for _, s := range scopes {
		xpub, err := accountXpub(master, s)
		if err != nil {
			return errors.Join(err, loader.UnloadWallet())
		}

		addrSchema := waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084]
		switch s.Scope.Purpose {
		case waddrmgr.KeyScopeBIP0049Plus.Purpose,
			waddrmgr.KeyScopeBIP0086.Purpose:

			addrSchema = waddrmgr.ScopeAddrMap[s.Scope]
		}

		name := fmt.Sprintf("%s/%d'", s.Scope.String(), s.Index)
		if s.Index == 0 {
			name = "default"
		}

		_, err = w.ImportAccountWithScope(name, xpub, 0, s.Scope, addrSchema)
		if err != nil {
			return errors.Join(fmt.Errorf("import %v: %w", name, err),
				loader.UnloadWallet())
		}
	}

	return loader.UnloadWallet()
}
