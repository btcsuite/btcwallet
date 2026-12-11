//go:build walletdiff_new

package main

import (
	"context"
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
	"github.com/lightningnetwork/lnd/lncfg"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/btcwallet"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
)

// version names this build in every handshake.
const version = "new"

// managed is the btcwallet wallet this process opened. lnd's adapter hides
// it behind a narrower interface; the driver keeps it to read the sync tip.
var managed *base.Wallet

// open creates or opens a bbolt wallet the way lnd does after the rewrite:
// a wallet.Manager over the legacy kvdb backend, lnd's default wallet name
// and default public passphrase.
func (d *driver) open(a *openArgs) error {
	if d.wallet != nil {
		return errors.New("driver: wallet already open")
	}

	ctx := context.Background()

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
	if err := client.Start(ctx); err != nil {
		return err
	}
	stopChain := func() {
		client.Stop()
		client.WaitForShutdown()
	}

	seed, err := hex.DecodeString(a.SeedHex)
	if err != nil {
		stopChain()
		return err
	}

	mgrCfg, _ := lncfg.ResolveBoltWalletConfig(a.Dir, nil)
	mgrCfg.ChainParams = params
	mgrCfg.ChainSource = client
	mgrCfg.RecoveryWindow = a.RecoveryWindow
	mgrCfg.KVDBPubPassphrase = lnwallet.DefaultPublicPassphrase

	mgr, err := base.NewManager(ctx, mgrCfg)
	if err != nil {
		stopChain()
		return err
	}

	wallets, err := mgr.Start(ctx)
	if err != nil {
		stopChain()
		return err
	}

	var w *base.Wallet
	if len(wallets) > 0 {
		w, err = lnwallet.SelectDefaultWallet(ctx, wallets)
	} else {
		recWin := a.RecoveryWindow
		w, err = mgr.Create(base.CreateWalletParams{
			Name:              lnwallet.DefaultWalletName,
			Mode:              base.ModeImportSeed,
			Seed:              seed,
			Birthday:          time.Unix(a.Birthday, 0),
			RecoveryWindow:    &recWin,
			PubPassphrase:     lnwallet.DefaultPublicPassphrase,
			PrivatePassphrase: []byte(a.PrivPass),
		})
	}
	if err != nil {
		err = errors.Join(err, mgr.Stop())
		stopChain()

		return err
	}

	bw, err := btcwallet.New(btcwallet.Config{
		WatchOnly:      a.WatchOnly,
		PrivatePass:    []byte(a.PrivPass),
		NetParams:      d.params,
		ChainSource:    client,
		CoinType:       keychain.CoinTypeTestnet,
		Wallet:         w,
		Backend:        mgrCfg.Backend,
		RecoveryWindow: a.RecoveryWindow,
	}, blockcache.NewBlockCache(1000))
	if err == nil {
		err = bw.Start()
	}
	if err != nil {
		err = errors.Join(err, mgr.Stop())
		stopChain()

		return err
	}

	managed = w
	d.wallet = bw
	d.chain = client
	d.keyRing = keychain.NewBtcWalletKeyRing(
		bw.InternalWallet(), keychain.CoinTypeTestnet,
	)
	d.cleanup = func() error {
		err := errors.Join(bw.Stop(), mgr.Stop())
		stopChain()

		return err
	}

	return nil
}

// syncedTo reports the wallet's committed sync tip.
func (d *driver) syncedTo() (int32, chainhash.Hash, error) {
	info, err := managed.SyncInfo(context.Background())
	if err != nil {
		return 0, chainhash.Hash{}, err
	}

	return info.SyncedTo.Height, info.SyncedTo.Hash, nil
}

// newSentinels are error identities introduced by the rewrite that lnd now
// matches on.
var newSentinels = map[string]error{
	"base.ErrAddressNotFound":      base.ErrAddressNotFound,
	"base.ErrAccountNotFound":      base.ErrAccountNotFound,
	"base.ErrVaultUnlocked":        base.ErrVaultUnlocked,
	"base.ErrAccountAlreadyExists": base.ErrAccountAlreadyExists,
}

// classifyVersion adds error classes only this version can name.
func classifyVersion(err error) []string {
	var classes []string
	for name, sentinel := range newSentinels {
		if errors.Is(err, sentinel) {
			classes = append(classes, name)
		}
	}

	return classes
}

// addrInfoJSON describes a wallet address.
func addrInfoJSON(info *base.AddressInfo) map[string]any {
	result := map[string]any{
		"addr":       info.Addr.String(),
		"addr_type":  int(info.AddrType),
		"imported":   info.Imported,
		"internal":   info.Internal,
		"compressed": info.Compressed,
	}
	if info.PubKey != nil {
		result["pubkey"] = hex.EncodeToString(
			info.PubKey.SerializeCompressed(),
		)
	}
	if der := info.Derivation; der != nil {
		var fp uint32
		if der.MasterKeyFingerprint != nil {
			fp = uint32(*der.MasterKeyFingerprint)
		}
		result["derivation"] = map[string]any{
			"scope":       der.KeyScope.String(),
			"account":     der.Account,
			"branch":      der.Branch,
			"index":       der.Index,
			"fingerprint": fp,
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

	return addrInfoJSON(info), nil
}

// accountJSON describes an account in the same shape the old build uses.
func accountJSON(p *base.AccountInfo) map[string]any {
	result := map[string]any{
		"name":           p.AccountName,
		"scope":          p.KeyScope.String(),
		"external_count": p.ExternalKeyCount,
		"internal_count": p.InternalKeyCount,
		"imported_count": p.ImportedKeyCount,
		"watch_only":     p.IsWatchOnly,
	}

	// The old build reports the imported-address pseudo account as
	// waddrmgr.ImportedAddrAccount; a nil number here is the same thing.
	if p.AccountNumber != nil {
		result["number"] = uint32(*p.AccountNumber)
	} else {
		result["number"] = uint32(waddrmgr.ImportedAddrAccount)
	}

	var fp uint32
	if p.MasterKeyFingerprint != nil {
		fp = uint32(*p.MasterKeyFingerprint)
	}
	result["fingerprint"] = fp

	if len(p.PublicKey) > 0 {
		if key, err := hdkeychain.NewKeyFromString(
			string(p.PublicKey),
		); err == nil {
			result["xpub"] = key.String()
		} else {
			result["xpub"] = "raw:" + hex.EncodeToString(p.PublicKey)
		}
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

	info, err := d.wallet.ScriptForOutput(out)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"addr":            addrInfoJSON(&info.AddressInfo),
		"witness_program": hex.EncodeToString(info.WitnessProgram),
		"sig_script":      hex.EncodeToString(info.SigScript),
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

	info, err := d.wallet.ImportTaprootScript(tapscript)
	if err != nil {
		return nil, err
	}

	return addrInfoJSON(info), nil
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
