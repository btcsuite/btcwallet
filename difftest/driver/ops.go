//go:build walletdiff_old || walletdiff_new

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/waddrmgr"
	base "github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/btcwallet"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
)

// driver holds the one wallet this process serves.
type driver struct {
	params  *chaincfg.Params
	wallet  *btcwallet.BtcWallet
	keyRing keychain.SecretKeyRing
	chain   chain.Interface

	// cleanup releases whatever the version-specific open acquired.
	cleanup func() error
}

// openArgs selects the wallet to open or create.
type openArgs struct {
	Dir            string `json:"dir"`
	Backend        string `json:"backend"`
	SeedHex        string `json:"seed"`
	PrivPass       string `json:"priv_pass"`
	RecoveryWindow uint32 `json:"recovery_window"`
	Birthday       int64  `json:"birthday"`

	RPCHost string `json:"rpc_host"`
	RPCUser string `json:"rpc_user"`
	RPCPass string `json:"rpc_pass"`
	RPCCert string `json:"rpc_cert"`

	// WatchOnly creates or opens the wallet in remote-signer mode: the
	// wallet holds only account xpubs derived from Seed, imported the way
	// the lnd version under test imports them.
	WatchOnly bool `json:"watch_only"`
}

// args is the union of every operation's parameters. Each operation reads
// only the fields it documents.
type args struct {
	openArgs

	Type    string `json:"type"`
	Change  bool   `json:"change"`
	Account string `json:"account"`
	Addr    string `json:"addr"`

	Confs    int32 `json:"confs"`
	MinConfs int32 `json:"min_confs"`
	MaxConfs int32 `json:"max_confs"`

	Outpoint  string   `json:"outpoint"`
	Outpoints []string `json:"outpoints"`
	LockID    string   `json:"lock_id"`
	Seconds   int64    `json:"seconds"`

	Family uint32 `json:"family"`
	Index  uint32 `json:"index"`
	PubKey string `json:"pubkey"`
	Msg    string `json:"msg"`
	Double bool   `json:"double"`
	Tweak  string `json:"tweak"`
	Tag    string `json:"tag"`

	Outputs  []txOutJSON `json:"outputs"`
	FeeRate  int64       `json:"fee_rate_kw"`
	Strategy string      `json:"strategy"`
	DryRun   bool        `json:"dry_run"`
	Label    string      `json:"label"`

	Tx        string `json:"tx"`
	TxID      string `json:"txid"`
	Overwrite bool   `json:"overwrite"`

	InputIndex int    `json:"input_index"`
	PkScript   string `json:"pk_script"`
	Value      int64  `json:"value"`

	Psbt        string `json:"psbt"`
	ChangeScope string `json:"change_scope"`

	Height      int32  `json:"height"`
	Hash        string `json:"hash"`
	StartHeight int32  `json:"start_height"`
	EndHeight   int32  `json:"end_height"`
	Offset      uint32 `json:"offset"`
	Max         uint32 `json:"max"`

	Scope      string `json:"scope"`
	Name       string `json:"name"`
	Xpub       string `json:"xpub"`
	MasterFP   uint32 `json:"master_fp"`
	AddrType   string `json:"addr_type"`
	NumReserve uint32 `json:"num_reserve"`
}

// txOutJSON is a transaction output in protocol form.
type txOutJSON struct {
	Value    int64  `json:"value"`
	PkScript string `json:"pk_script"`
}

// addrTypes maps protocol names to lnd address types.
var addrTypes = map[string]lnwallet.AddressType{
	"p2wkh":  lnwallet.WitnessPubKey,
	"np2wkh": lnwallet.NestedWitnessPubKey,
	"p2tr":   lnwallet.TaprootPubkey,
}

// addrTypeNames is the inverse of addrTypes plus the types lnd reports but
// never derives on request.
var addrTypeNames = map[lnwallet.AddressType]string{
	lnwallet.UnknownAddressType:  "unknown",
	lnwallet.WitnessPubKey:       "p2wkh",
	lnwallet.NestedWitnessPubKey: "np2wkh",
	lnwallet.TaprootPubkey:       "p2tr",
}

// scopes maps protocol names to key scopes.
var scopes = map[string]waddrmgr.KeyScope{
	"bip44":      waddrmgr.KeyScopeBIP0044,
	"bip49":      waddrmgr.KeyScopeBIP0049Plus,
	"bip84":      waddrmgr.KeyScopeBIP0084,
	"bip86":      waddrmgr.KeyScopeBIP0086,
	"lightning":  {Purpose: keychain.BIP0043Purpose, Coin: keychain.CoinTypeTestnet},
	"lightning0": {Purpose: keychain.BIP0043Purpose, Coin: keychain.CoinTypeBitcoin},
}

// strategies maps protocol names to coin selection strategies.
var strategies = map[string]base.CoinSelectionStrategy{
	"":        base.CoinSelectionLargest,
	"largest": base.CoinSelectionLargest,
	"random":  base.CoinSelectionRandom,
}

// sentinels are the error identities lnd callers branch on. A response names
// every sentinel its error matches, so the harness can compare identity
// without comparing message text.
var sentinels = map[string]error{
	"lnwallet.ErrDoubleSpend":          lnwallet.ErrDoubleSpend,
	"lnwallet.ErrMempoolFee":           lnwallet.ErrMempoolFee,
	"lnwallet.ErrNoOutputs":            lnwallet.ErrNoOutputs,
	"lnwallet.ErrInvalidMinconf":       lnwallet.ErrInvalidMinconf,
	"lnwallet.ErrNotMine":              lnwallet.ErrNotMine,
	"wtxmgr.ErrOutputAlreadyLocked":    wtxmgr.ErrOutputAlreadyLocked,
	"wtxmgr.ErrUnknownOutput":          wtxmgr.ErrUnknownOutput,
	"wtxmgr.ErrOutputUnlockNotAllowed": wtxmgr.ErrOutputUnlockNotAllowed,
	"chain.ErrInsufficientFee":         chain.ErrInsufficientFee,
	"chain.ErrTxAlreadyInMempool":      chain.ErrTxAlreadyInMempool,
	"chain.ErrTxAlreadyKnown":          chain.ErrTxAlreadyKnown,
	"chain.ErrTxAlreadyConfirmed":      chain.ErrTxAlreadyConfirmed,
	"chain.ErrMissingInputs":           chain.ErrMissingInputs,
	"chain.ErrMempoolConflict":         chain.ErrMempoolConflict,
	"chain.ErrMinRelayFeeNotMet":       chain.ErrMinRelayFeeNotMet,
	"chain.ErrMempoolMinFeeNotMet":     chain.ErrMempoolMinFeeNotMet,
	"base.ErrNoTx":                     base.ErrNoTx,
}

// classify lists the sentinels err matches, sorted.
func classify(err error) []string {
	var classes []string
	for name, sentinel := range sentinels {
		if errors.Is(err, sentinel) {
			classes = append(classes, name)
		}
	}

	var mgrErr waddrmgr.ManagerError
	if errors.As(err, &mgrErr) {
		classes = append(classes, fmt.Sprintf(
			"waddrmgr.ErrorCode(%d)", mgrErr.ErrorCode,
		))
	}

	classes = append(classes, classifyVersion(err)...)
	sort.Strings(classes)

	return classes
}

// dispatch decodes the arguments and runs one operation.
func (d *driver) dispatch(op string, raw json.RawMessage) (any, error) {
	var a args
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, fmt.Errorf("decode args: %w", err)
		}
	}

	if op == "open" {
		return nil, d.open(&a.openArgs)
	}
	if op == "close" {
		return nil, d.close()
	}
	if d.wallet == nil {
		return nil, errors.New("driver: no open wallet")
	}

	handler, ok := ops[op]
	if !ok {
		return nil, fmt.Errorf("driver: unknown op %q", op)
	}

	return handler(d, &a)
}

// close stops the wallet if one is open.
func (d *driver) close() error {
	if d.cleanup == nil {
		return nil
	}

	err := d.cleanup()
	d.cleanup = nil
	d.wallet = nil
	d.keyRing = nil

	return err
}

// ops is the operation table. Every handler returns a value that marshals to
// canonical JSON: maps and sorted slices of strings and integers, never a
// wallet type whose layout differs between versions.
var ops = map[string]func(*driver, *args) (any, error){
	"sync_tip":    (*driver).opSyncTip,
	"wait_block":  (*driver).opWaitBlock,
	"is_synced":   (*driver).opIsSynced,
	"birthday":    (*driver).opBirthday,
	"new_address": (*driver).opNewAddress,
	"last_unused": (*driver).opLastUnused,
	"is_ours":     (*driver).opIsOurs,
	"addr_info":   (*driver).opAddrInfo,
	"accounts":    (*driver).opAccounts,
	"addresses":   (*driver).opAddresses,
	"balance":     (*driver).opBalance,
	"unspent":     (*driver).opUnspent,
	"outpoint":    (*driver).opOutpoint,
	"derivation":  (*driver).opDerivation,
	"script_for":  (*driver).opScriptFor,
	"reserve":     (*driver).opReserve,

	"lease":   (*driver).opLease,
	"release": (*driver).opRelease,
	"leases":  (*driver).opLeases,

	"derive_next_key": (*driver).opDeriveNextKey,
	"derive_key":      (*driver).opDeriveKey,
	"derive_priv":     (*driver).opDerivePriv,
	"ecdh":            (*driver).opECDH,
	"sign_msg":        (*driver).opSignMsg,
	"sign_compact":    (*driver).opSignCompact,
	"sign_schnorr":    (*driver).opSignSchnorr,
	"input_script":    (*driver).opInputScript,
	"sign_output_raw": (*driver).opSignOutputRaw,

	"create_tx":     (*driver).opCreateTx,
	"send_outputs":  (*driver).opSendOutputs,
	"publish":       (*driver).opPublish,
	"check_mempool": (*driver).opCheckMempool,
	"fetch_tx":      (*driver).opFetchTx,
	"tx_details":    (*driver).opTxDetails,
	"list_txs":      (*driver).opListTxs,
	"label_tx":      (*driver).opLabelTx,
	"remove_desc":   (*driver).opRemoveDescendants,

	"fund_psbt":     (*driver).opFundPsbt,
	"sign_psbt":     (*driver).opSignPsbt,
	"finalize_psbt": (*driver).opFinalizePsbt,
	"decorate_psbt": (*driver).opDecoratePsbt,

	"import_pubkey":    (*driver).opImportPubKey,
	"import_tapscript": (*driver).opImportTapscript,
	"import_account":   (*driver).opImportAccount,
	"create_account":   (*driver).opCreateAccount,
}

// decodeAddr parses an address for the driver's network.
func (d *driver) decodeAddr(s string) (address.Address, error) {
	return address.DecodeAddress(s, d.params)
}

// parseOutpoint parses "txid:index".
func parseOutpoint(s string) (wire.OutPoint, error) {
	op, err := wire.NewOutPointFromString(s)
	if err != nil {
		return wire.OutPoint{}, err
	}

	return *op, nil
}

// parseLockID turns a hex string into a lease ID, zero-padded on the right.
func parseLockID(s string) (wtxmgr.LockID, error) {
	var id wtxmgr.LockID

	raw, err := hex.DecodeString(s)
	if err != nil {
		return id, err
	}
	copy(id[:], raw)

	return id, nil
}

// parseTx decodes a hex transaction.
func parseTx(s string) (*wire.MsgTx, error) {
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}

	tx := wire.NewMsgTx(2)
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, err
	}

	return tx, nil
}

// txHex serializes a transaction with its witnesses.
func txHex(tx *wire.MsgTx) string {
	var buf bytes.Buffer
	_ = tx.Serialize(&buf)

	return hex.EncodeToString(buf.Bytes())
}

// parseOutputs converts protocol outputs.
func parseOutputs(outs []txOutJSON) ([]*wire.TxOut, error) {
	result := make([]*wire.TxOut, 0, len(outs))
	for _, o := range outs {
		script, err := hex.DecodeString(o.PkScript)
		if err != nil {
			return nil, err
		}
		result = append(result, wire.NewTxOut(o.Value, script))
	}

	return result, nil
}

// parseInputs converts protocol outpoints into the set lnd expects.
func parseInputs(ops []string) (fn.Set[wire.OutPoint], error) {
	set := fn.NewSet[wire.OutPoint]()
	for _, s := range ops {
		op, err := parseOutpoint(s)
		if err != nil {
			return nil, err
		}
		set.Add(op)
	}

	return set, nil
}

// txJSON describes a transaction by the properties that must agree between
// versions. Signatures are included: ECDSA signing is RFC 6979 deterministic,
// so two wallets holding the same key and signing the same digest must emit
// the same bytes. Taproot signatures use fresh auxiliary randomness and are
// reported by length only.
func txJSON(tx *wire.MsgTx) map[string]any {
	ins := make([]map[string]any, 0, len(tx.TxIn))
	for _, in := range tx.TxIn {
		wit := make([]string, 0, len(in.Witness))
		for _, w := range in.Witness {
			if len(w) == 64 || len(w) == 65 {
				wit = append(wit, fmt.Sprintf("schnorr[%d]", len(w)))
				continue
			}
			wit = append(wit, hex.EncodeToString(w))
		}
		ins = append(ins, map[string]any{
			"outpoint":   in.PreviousOutPoint.String(),
			"sequence":   in.Sequence,
			"sig_script": hex.EncodeToString(in.SignatureScript),
			"witness":    wit,
		})
	}

	outs := make([]map[string]any, 0, len(tx.TxOut))
	for _, out := range tx.TxOut {
		outs = append(outs, map[string]any{
			"value":     out.Value,
			"pk_script": hex.EncodeToString(out.PkScript),
		})
	}

	return map[string]any{
		"version":  tx.Version,
		"locktime": tx.LockTime,
		"inputs":   ins,
		"outputs":  outs,
		"vsize_x4": tx.SerializeSizeStripped()*3 + tx.SerializeSize(),
	}
}

// opSyncTip reports the wallet's synced-to block.
func (d *driver) opSyncTip(_ *args) (any, error) {
	height, hash, err := d.syncedTo()
	if err != nil {
		return nil, err
	}

	return map[string]any{"height": height, "hash": hash.String()}, nil
}

// opWaitBlock blocks until the wallet's synced tip is the given block.
func (d *driver) opWaitBlock(a *args) (any, error) {
	want, err := chainhash.NewHashFromStr(a.Hash)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(time.Duration(a.Seconds) * time.Second)
	for {
		height, hash, err := d.syncedTo()
		if err != nil {
			return nil, err
		}
		if height == a.Height && hash == *want {
			return nil, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("wait_block timeout: at %d %v, "+
				"want %d %v", height, hash, a.Height, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// opIsSynced reports lnd's IsSynced flag. The timestamp is the best block's
// and is compared too.
func (d *driver) opIsSynced(_ *args) (any, error) {
	synced, ts, err := d.wallet.IsSynced()
	if err != nil {
		return nil, err
	}

	return map[string]any{"synced": synced, "timestamp": ts}, nil
}

// opBirthday reports the wallet birthday as Unix seconds.
func (d *driver) opBirthday(_ *args) (any, error) {
	return d.wallet.Birthday().Unix(), nil
}

// opNewAddress derives the next address. Args: type, change, account.
func (d *driver) opNewAddress(a *args) (any, error) {
	addr, err := d.wallet.NewAddress(addrTypes[a.Type], a.Change, a.Account)
	if err != nil {
		return nil, err
	}

	return addr.String(), nil
}

// opLastUnused returns lnd's unused address. Args: type, account.
func (d *driver) opLastUnused(a *args) (any, error) {
	addr, err := d.wallet.LastUnusedAddress(addrTypes[a.Type], a.Account)
	if err != nil {
		return nil, err
	}

	return addr.String(), nil
}

// opIsOurs reports address ownership. Args: addr.
func (d *driver) opIsOurs(a *args) (any, error) {
	addr, err := d.decodeAddr(a.Addr)
	if err != nil {
		return nil, err
	}

	return d.wallet.IsOurAddress(addr), nil
}

// opBalance reports the confirmed balance. Args: confs, account.
func (d *driver) opBalance(a *args) (any, error) {
	bal, err := d.wallet.ConfirmedBalance(a.Confs, a.Account)
	if err != nil {
		return nil, err
	}

	return int64(bal), nil
}

// utxoJSON describes one unspent output.
func utxoJSON(u *lnwallet.Utxo) map[string]any {
	return map[string]any{
		"outpoint":  u.OutPoint.String(),
		"value":     int64(u.Value),
		"confs":     u.Confirmations,
		"pk_script": hex.EncodeToString(u.PkScript),
		"addr_type": addrTypeNames[u.AddressType],
	}
}

// opUnspent lists witness outputs. Args: min_confs, max_confs, account.
func (d *driver) opUnspent(a *args) (any, error) {
	utxos, err := d.wallet.ListUnspentWitness(
		a.MinConfs, a.MaxConfs, a.Account,
	)
	if err != nil {
		return nil, err
	}

	result := make([]map[string]any, 0, len(utxos))
	for _, u := range utxos {
		result = append(result, utxoJSON(u))
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i]["outpoint"].(string) <
			result[j]["outpoint"].(string)
	})

	return result, nil
}

// opOutpoint looks one output up. Args: outpoint.
func (d *driver) opOutpoint(a *args) (any, error) {
	op, err := parseOutpoint(a.Outpoint)
	if err != nil {
		return nil, err
	}

	u, err := d.wallet.FetchOutpointInfo(&op)
	if err != nil {
		return nil, err
	}

	return utxoJSON(u), nil
}

// opDerivation reports BIP32 derivation for a script. Args: pk_script.
func (d *driver) opDerivation(a *args) (any, error) {
	script, err := hex.DecodeString(a.PkScript)
	if err != nil {
		return nil, err
	}

	info, err := d.wallet.FetchDerivationInfo(script)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"pubkey":      hex.EncodeToString(info.PubKey),
		"fingerprint": info.MasterKeyFingerprint,
		"path":        info.Bip32Path,
	}, nil
}

// opReserve reports the anchor channel reserve. Args: num_reserve.
func (d *driver) opReserve(a *args) (any, error) {
	return int64(d.wallet.RequiredReserve(a.NumReserve)), nil
}

// opLease leases an output. Args: lock_id, outpoint, seconds.
func (d *driver) opLease(a *args) (any, error) {
	id, err := parseLockID(a.LockID)
	if err != nil {
		return nil, err
	}
	op, err := parseOutpoint(a.Outpoint)
	if err != nil {
		return nil, err
	}

	before := time.Now()
	expiry, err := d.wallet.LeaseOutput(
		id, op, time.Duration(a.Seconds)*time.Second,
	)
	if err != nil {
		return nil, err
	}

	// The absolute expiry depends on the wall clock, so report how far
	// in the future it is, rounded to the second.
	return int64(expiry.Sub(before).Round(time.Second) / time.Second), nil
}

// opRelease releases a lease. Args: lock_id, outpoint.
func (d *driver) opRelease(a *args) (any, error) {
	id, err := parseLockID(a.LockID)
	if err != nil {
		return nil, err
	}
	op, err := parseOutpoint(a.Outpoint)
	if err != nil {
		return nil, err
	}

	return nil, d.wallet.ReleaseOutput(id, op)
}

// opLeases lists active leases without their wall-clock expiry.
func (d *driver) opLeases(_ *args) (any, error) {
	leases, err := d.wallet.ListLeasedOutputs()
	if err != nil {
		return nil, err
	}

	result := make([]map[string]any, 0, len(leases))
	for _, l := range leases {
		result = append(result, map[string]any{
			"outpoint":  l.Outpoint.String(),
			"lock_id":   hex.EncodeToString(l.LockID[:]),
			"value":     l.Value,
			"pk_script": hex.EncodeToString(l.PkScript),
		})
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i]["outpoint"].(string) <
			result[j]["outpoint"].(string)
	})

	return result, nil
}

// keyDescJSON describes a derived key.
func keyDescJSON(desc keychain.KeyDescriptor) map[string]any {
	return map[string]any{
		"family": uint32(desc.Family),
		"index":  desc.Index,
		"pubkey": hex.EncodeToString(desc.PubKey.SerializeCompressed()),
	}
}

// opDeriveNextKey allocates the next key of a family. Args: family.
func (d *driver) opDeriveNextKey(a *args) (any, error) {
	desc, err := d.keyRing.DeriveNextKey(keychain.KeyFamily(a.Family))
	if err != nil {
		return nil, err
	}

	return keyDescJSON(desc), nil
}

// locator builds the key locator named by family and index.
func (a *args) locator() keychain.KeyLocator {
	return keychain.KeyLocator{
		Family: keychain.KeyFamily(a.Family),
		Index:  a.Index,
	}
}

// opDeriveKey derives a specific key. Args: family, index.
func (d *driver) opDeriveKey(a *args) (any, error) {
	desc, err := d.keyRing.DeriveKey(a.locator())
	if err != nil {
		return nil, err
	}

	return keyDescJSON(desc), nil
}

// keyDesc builds a descriptor from family, index and an optional pubkey. A
// descriptor with a pubkey and a zero locator makes lnd search for the key.
func (a *args) keyDesc() (keychain.KeyDescriptor, error) {
	desc := keychain.KeyDescriptor{KeyLocator: a.locator()}
	if a.PubKey == "" {
		return desc, nil
	}

	raw, err := hex.DecodeString(a.PubKey)
	if err != nil {
		return desc, err
	}
	desc.PubKey, err = btcec.ParsePubKey(raw)

	return desc, err
}

// opDerivePriv derives a private key and reports the public key it
// corresponds to plus a commitment to the scalar. Args: family, index,
// pubkey (optional).
func (d *driver) opDerivePriv(a *args) (any, error) {
	desc, err := a.keyDesc()
	if err != nil {
		return nil, err
	}

	priv, err := d.keyRing.DerivePrivKey(desc)
	if err != nil {
		return nil, err
	}

	commit := chainhash.HashB(priv.Serialize())

	return map[string]any{
		"pubkey":      hex.EncodeToString(priv.PubKey().SerializeCompressed()),
		"priv_commit": hex.EncodeToString(commit),
	}, nil
}

// opECDH performs ECDH with a wallet key. Args: family, index, pubkey (the
// remote key).
func (d *driver) opECDH(a *args) (any, error) {
	raw, err := hex.DecodeString(a.PubKey)
	if err != nil {
		return nil, err
	}
	remote, err := btcec.ParsePubKey(raw)
	if err != nil {
		return nil, err
	}

	secret, err := d.keyRing.ECDH(
		keychain.KeyDescriptor{KeyLocator: a.locator()}, remote,
	)
	if err != nil {
		return nil, err
	}

	return hex.EncodeToString(secret[:]), nil
}

// opSignMsg signs a message with ECDSA. Args: family, index, msg, double.
func (d *driver) opSignMsg(a *args) (any, error) {
	sig, err := d.keyRing.SignMessage(a.locator(), []byte(a.Msg), a.Double)
	if err != nil {
		return nil, err
	}

	return hex.EncodeToString(sig.Serialize()), nil
}

// opSignCompact signs a message with a recoverable ECDSA signature. Args:
// family, index, msg, double.
func (d *driver) opSignCompact(a *args) (any, error) {
	sig, err := d.keyRing.SignMessageCompact(
		a.locator(), []byte(a.Msg), a.Double,
	)
	if err != nil {
		return nil, err
	}

	return hex.EncodeToString(sig), nil
}

// opSignSchnorr signs a message with Schnorr and reports whether the
// signature verifies under the key the caller named, tweaked as requested.
// The signature bytes themselves are randomized. Args: family, index, msg,
// double, tweak, tag.
func (d *driver) opSignSchnorr(a *args) (any, error) {
	tweak, err := hex.DecodeString(a.Tweak)
	if err != nil {
		return nil, err
	}

	var tag []byte
	if a.Tag != "" {
		tag = []byte(a.Tag)
	}

	sig, err := d.keyRing.SignMessageSchnorr(
		a.locator(), []byte(a.Msg), a.Double, tweak, nil, tag,
	)
	if err != nil {
		return nil, err
	}

	desc, err := d.keyRing.DeriveKey(a.locator())
	if err != nil {
		return nil, err
	}

	pub := desc.PubKey
	if len(tweak) > 0 {
		pub = txscript.ComputeTaprootOutputKey(pub, tweak)
	}

	var digest []byte
	switch {
	case len(tag) > 0:
		h := chainhash.TaggedHash(tag, []byte(a.Msg))
		digest = h[:]
	case a.Double:
		digest = chainhash.DoubleHashB([]byte(a.Msg))
	default:
		digest = chainhash.HashB([]byte(a.Msg))
	}

	return map[string]any{
		"len":      len(sig.Serialize()),
		"verifies": sig.Verify(digest, pub),
	}, nil
}

// signDesc builds the sign descriptor for spending one wallet output. Args:
// tx, input_index, pk_script, value.
func (d *driver) signDesc(a *args) (*wire.MsgTx, *input.SignDescriptor, error) {
	tx, err := parseTx(a.Tx)
	if err != nil {
		return nil, nil, err
	}

	script, err := hex.DecodeString(a.PkScript)
	if err != nil {
		return nil, nil, err
	}
	prevOut := wire.NewTxOut(a.Value, script)

	if a.InputIndex < 0 || a.InputIndex >= len(tx.TxIn) {
		return nil, nil, errors.New("input_index out of range")
	}

	fetcher := txscript.NewCannedPrevOutputFetcher(script, a.Value)
	desc := &input.SignDescriptor{
		Output:            prevOut,
		HashType:          txscript.SigHashAll,
		SigHashes:         txscript.NewTxSigHashes(tx, fetcher),
		PrevOutputFetcher: fetcher,
		InputIndex:        a.InputIndex,
	}
	if txscript.IsPayToTaproot(script) {
		desc.HashType = txscript.SigHashDefault
	}

	return tx, desc, nil
}

// opInputScript asks the wallet for the complete unlocking data of one of
// its own outputs and then executes the script engine on the result, so the
// response says whether the wallet's signature is valid. Args: tx,
// input_index, pk_script, value.
func (d *driver) opInputScript(a *args) (any, error) {
	tx, desc, err := d.signDesc(a)
	if err != nil {
		return nil, err
	}

	script, err := d.wallet.ComputeInputScript(tx, desc)
	if err != nil {
		return nil, err
	}

	tx.TxIn[a.InputIndex].SignatureScript = script.SigScript
	tx.TxIn[a.InputIndex].Witness = script.Witness

	vm, err := txscript.NewEngine(
		desc.Output.PkScript, tx, a.InputIndex,
		txscript.StandardVerifyFlags, nil, desc.SigHashes,
		desc.Output.Value, desc.PrevOutputFetcher,
	)
	if err != nil {
		return nil, err
	}

	valid := vm.Execute() == nil

	return map[string]any{
		"tx":    txJSON(tx),
		"valid": valid,
	}, nil
}

// opSignOutputRaw signs a P2WKH-style spend of a Lightning-family key with
// optional single tweak, as channel code does. Args: tx, input_index,
// pk_script (the witness script), value, family, index, tweak.
func (d *driver) opSignOutputRaw(a *args) (any, error) {
	tx, err := parseTx(a.Tx)
	if err != nil {
		return nil, err
	}
	witnessScript, err := hex.DecodeString(a.PkScript)
	if err != nil {
		return nil, err
	}
	tweak, err := hex.DecodeString(a.Tweak)
	if err != nil {
		return nil, err
	}

	keyDesc, err := d.keyRing.DeriveKey(a.locator())
	if err != nil {
		return nil, err
	}

	pkScript, err := input.WitnessScriptHash(witnessScript)
	if err != nil {
		return nil, err
	}

	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, a.Value)
	desc := &input.SignDescriptor{
		KeyDesc:           keyDesc,
		SingleTweak:       tweak,
		WitnessScript:     witnessScript,
		Output:            wire.NewTxOut(a.Value, pkScript),
		HashType:          txscript.SigHashAll,
		SigHashes:         txscript.NewTxSigHashes(tx, fetcher),
		PrevOutputFetcher: fetcher,
		InputIndex:        a.InputIndex,
	}

	sig, err := d.wallet.SignOutputRaw(tx, desc)
	if err != nil {
		return nil, err
	}

	return hex.EncodeToString(sig.Serialize()), nil
}

// opCreateTx builds a transaction without publishing it. Args: outpoints,
// outputs, fee_rate_kw, min_confs, strategy, dry_run.
func (d *driver) opCreateTx(a *args) (any, error) {
	inputs, err := parseInputs(a.Outpoints)
	if err != nil {
		return nil, err
	}
	outputs, err := parseOutputs(a.Outputs)
	if err != nil {
		return nil, err
	}

	authored, err := d.wallet.CreateSimpleTx(
		inputs, outputs, chainfee.SatPerKWeight(a.FeeRate), a.MinConfs,
		strategies[a.Strategy], a.DryRun,
	)
	if err != nil {
		return nil, err
	}

	var inTotal int64
	for _, v := range authored.PrevInputValues {
		inTotal += int64(v)
	}
	var outTotal int64
	for _, out := range authored.Tx.TxOut {
		outTotal += out.Value
	}

	// Both versions randomize the change position, so report outputs in
	// canonical order and name the change output by content.
	result := txJSON(authored.Tx)
	result["outputs"] = sortedOutputs(authored.Tx)
	result["fee"] = inTotal - outTotal
	if !a.DryRun {
		// A signed, unpublished transaction; callers use it to build
		// conflicts. It is not part of any comparison.
		result["hex"] = txHex(authored.Tx)
		result["txid"] = authored.Tx.TxHash().String()
	}
	if authored.ChangeIndex >= 0 {
		change := authored.Tx.TxOut[authored.ChangeIndex]
		result["change"] = map[string]any{
			"value":     change.Value,
			"pk_script": hex.EncodeToString(change.PkScript),
		}
	}

	return result, nil
}

// sortedOutputs returns a transaction's outputs ordered by script then
// value.
func sortedOutputs(tx *wire.MsgTx) []map[string]any {
	outs := make([]map[string]any, 0, len(tx.TxOut))
	for _, out := range tx.TxOut {
		outs = append(outs, map[string]any{
			"value":     out.Value,
			"pk_script": hex.EncodeToString(out.PkScript),
		})
	}
	sort.Slice(outs, func(i, j int) bool {
		si := outs[i]["pk_script"].(string)
		sj := outs[j]["pk_script"].(string)
		if si != sj {
			return si < sj
		}

		return outs[i]["value"].(int64) < outs[j]["value"].(int64)
	})

	return outs
}

// opSendOutputs builds, signs and publishes. Args: outpoints, outputs,
// fee_rate_kw, min_confs, label, strategy.
func (d *driver) opSendOutputs(a *args) (any, error) {
	inputs, err := parseInputs(a.Outpoints)
	if err != nil {
		return nil, err
	}
	outputs, err := parseOutputs(a.Outputs)
	if err != nil {
		return nil, err
	}

	tx, err := d.wallet.SendOutputs(
		inputs, outputs, chainfee.SatPerKWeight(a.FeeRate), a.MinConfs,
		a.Label, strategies[a.Strategy],
	)
	if err != nil {
		return nil, err
	}

	result := txJSON(tx)
	result["hex"] = txHex(tx)
	result["txid"] = tx.TxHash().String()

	return result, nil
}

// opPublish publishes a transaction. Args: tx, label.
func (d *driver) opPublish(a *args) (any, error) {
	tx, err := parseTx(a.Tx)
	if err != nil {
		return nil, err
	}

	return nil, d.wallet.PublishTransaction(tx, a.Label)
}

// opCheckMempool runs testmempoolaccept through the wallet. Args: tx.
func (d *driver) opCheckMempool(a *args) (any, error) {
	tx, err := parseTx(a.Tx)
	if err != nil {
		return nil, err
	}

	return nil, d.wallet.CheckMempoolAcceptance(tx)
}

// opFetchTx fetches a wallet transaction. Args: txid.
func (d *driver) opFetchTx(a *args) (any, error) {
	hash, err := chainhash.NewHashFromStr(a.TxID)
	if err != nil {
		return nil, err
	}

	tx, err := d.wallet.FetchTx(*hash)
	if err != nil {
		return nil, err
	}
	if tx == nil {
		return nil, nil
	}

	return txHex(tx), nil
}

// detailJSON describes a transaction detail without its wall-clock
// timestamp for unconfirmed transactions.
func detailJSON(t *lnwallet.TransactionDetail) map[string]any {
	outs := make([]map[string]any, 0, len(t.OutputDetails))
	for _, o := range t.OutputDetails {
		addrs := make([]string, 0, len(o.Addresses))
		for _, addr := range o.Addresses {
			addrs = append(addrs, addr.String())
		}
		outs = append(outs, map[string]any{
			"type":      o.OutputType.String(),
			"addrs":     addrs,
			"pk_script": hex.EncodeToString(o.PkScript),
			"index":     o.OutputIndex,
			"value":     int64(o.Value),
			"is_ours":   o.IsOurAddress,
		})
	}

	prevs := make([]map[string]any, 0, len(t.PreviousOutpoints))
	for _, p := range t.PreviousOutpoints {
		prevs = append(prevs, map[string]any{
			"outpoint": p.OutPoint,
			"is_ours":  p.IsOurOutput,
		})
	}

	result := map[string]any{
		"hash":         t.Hash.String(),
		"value":        int64(t.Value),
		"confs":        t.NumConfirmations,
		"block_height": t.BlockHeight,
		"fee":          t.TotalFees,
		"outputs":      outs,
		"raw":          hex.EncodeToString(t.RawTx),
		"label":        t.Label,
		"prev":         prevs,
	}
	if t.BlockHash != nil {
		result["block_hash"] = t.BlockHash.String()
		result["timestamp"] = t.Timestamp
	}

	return result
}

// opTxDetails fetches one transaction's details. Args: txid.
func (d *driver) opTxDetails(a *args) (any, error) {
	hash, err := chainhash.NewHashFromStr(a.TxID)
	if err != nil {
		return nil, err
	}

	detail, err := d.wallet.GetTransactionDetails(hash)
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, nil
	}

	return detailJSON(detail), nil
}

// opListTxs lists transaction details in the order lnd returns them. Args:
// start_height, end_height, account, offset, max.
func (d *driver) opListTxs(a *args) (any, error) {
	details, first, last, err := d.wallet.ListTransactionDetails(
		a.StartHeight, a.EndHeight, a.Account, a.Offset, a.Max,
	)
	if err != nil {
		return nil, err
	}

	txs := make([]map[string]any, 0, len(details))
	for _, detail := range details {
		txs = append(txs, detailJSON(detail))
	}

	return map[string]any{"txs": txs, "first": first, "last": last}, nil
}

// opLabelTx labels a transaction. Args: txid, label, overwrite.
func (d *driver) opLabelTx(a *args) (any, error) {
	hash, err := chainhash.NewHashFromStr(a.TxID)
	if err != nil {
		return nil, err
	}

	return nil, d.wallet.LabelTransaction(*hash, a.Label, a.Overwrite)
}

// opRemoveDescendants removes a transaction's unconfirmed descendants.
// Args: tx.
func (d *driver) opRemoveDescendants(a *args) (any, error) {
	tx, err := parseTx(a.Tx)
	if err != nil {
		return nil, err
	}

	return nil, d.wallet.RemoveDescendants(tx)
}

// parsePsbt decodes a base64 PSBT.
func parsePsbt(s string) (*psbt.Packet, error) {
	return psbt.NewFromRawBytes(bytes.NewReader([]byte(s)), true)
}

// psbtJSON reports a packet by its unsigned transaction and per-input and
// per-output metadata, which must agree between versions.
func psbtJSON(p *psbt.Packet) (map[string]any, error) {
	b64, err := p.B64Encode()
	if err != nil {
		return nil, err
	}

	ins := make([]map[string]any, 0, len(p.Inputs))
	for i := range p.Inputs {
		in := &p.Inputs[i]
		entry := map[string]any{
			"sighash":       uint32(in.SighashType),
			"final_witness": hex.EncodeToString(in.FinalScriptWitness),
			"final_sig":     hex.EncodeToString(in.FinalScriptSig),
			"redeem":        hex.EncodeToString(in.RedeemScript),
			"partial_sigs":  len(in.PartialSigs),
			"bip32":         len(in.Bip32Derivation),
			"tap_bip32":     len(in.TaprootBip32Derivation),
			"tap_key_sig":   len(in.TaprootKeySpendSig),
			"tap_internal":  hex.EncodeToString(in.TaprootInternalKey),
			"tap_merkle":    hex.EncodeToString(in.TaprootMerkleRoot),
		}
		if in.WitnessUtxo != nil {
			entry["witness_utxo_value"] = in.WitnessUtxo.Value
			entry["witness_utxo_script"] = hex.EncodeToString(
				in.WitnessUtxo.PkScript,
			)
		}
		entry["has_non_witness_utxo"] = in.NonWitnessUtxo != nil
		for _, der := range in.Bip32Derivation {
			entry["bip32_path"] = der.Bip32Path
			entry["bip32_pubkey"] = hex.EncodeToString(der.PubKey)
			entry["bip32_fp"] = der.MasterKeyFingerprint
		}
		ins = append(ins, entry)
	}

	outs := make([]map[string]any, 0, len(p.Outputs))
	for i := range p.Outputs {
		out := &p.Outputs[i]
		entry := map[string]any{
			"bip32":        len(out.Bip32Derivation),
			"tap_bip32":    len(out.TaprootBip32Derivation),
			"tap_internal": hex.EncodeToString(out.TaprootInternalKey),
		}
		for _, der := range out.Bip32Derivation {
			entry["bip32_path"] = der.Bip32Path
			entry["bip32_pubkey"] = hex.EncodeToString(der.PubKey)
		}
		outs = append(outs, entry)
	}

	return map[string]any{
		"unsigned": txJSON(p.UnsignedTx),
		"inputs":   ins,
		"outputs":  outs,
		"b64":      b64,
	}, nil
}

// opFundPsbt funds a packet. Args: psbt, min_confs, fee_rate_kw, account,
// change_scope, strategy.
func (d *driver) opFundPsbt(a *args) (any, error) {
	packet, err := parsePsbt(a.Psbt)
	if err != nil {
		return nil, err
	}

	var changeScope *waddrmgr.KeyScope
	if a.ChangeScope != "" {
		scope := scopes[a.ChangeScope]
		changeScope = &scope
	}

	changeIndex, err := d.fundPsbt(
		packet, a.MinConfs, chainfee.SatPerKWeight(a.FeeRate),
		a.Account, changeScope, strategies[a.Strategy],
	)
	if err != nil {
		return nil, err
	}

	result, err := psbtJSON(packet)
	if err != nil {
		return nil, err
	}
	result["change_index"] = changeIndex

	return result, nil
}

// opSignPsbt signs a packet. Args: psbt.
func (d *driver) opSignPsbt(a *args) (any, error) {
	packet, err := parsePsbt(a.Psbt)
	if err != nil {
		return nil, err
	}

	signed, err := d.wallet.SignPsbt(packet)
	if err != nil {
		return nil, err
	}

	result, err := psbtJSON(packet)
	if err != nil {
		return nil, err
	}
	result["signed_inputs"] = signed

	return result, nil
}

// opFinalizePsbt finalizes a packet and reports the extracted transaction.
// Args: psbt, account.
func (d *driver) opFinalizePsbt(a *args) (any, error) {
	packet, err := parsePsbt(a.Psbt)
	if err != nil {
		return nil, err
	}

	if err := d.wallet.FinalizePsbt(packet, a.Account); err != nil {
		return nil, err
	}

	result, err := psbtJSON(packet)
	if err != nil {
		return nil, err
	}

	final, err := psbt.Extract(packet)
	if err != nil {
		return nil, fmt.Errorf("extract: %w", err)
	}
	result["final"] = txJSON(final)
	result["hex"] = txHex(final)

	return result, nil
}

// opDecoratePsbt adds wallet input metadata. Args: psbt, dry_run (used as
// failOnUnknown).
func (d *driver) opDecoratePsbt(a *args) (any, error) {
	packet, err := parsePsbt(a.Psbt)
	if err != nil {
		return nil, err
	}

	if err := d.wallet.DecorateInputs(packet, a.DryRun); err != nil {
		return nil, err
	}

	return psbtJSON(packet)
}

// opImportPubKey imports a public key. Args: pubkey, addr_type.
func (d *driver) opImportPubKey(a *args) (any, error) {
	raw, err := hex.DecodeString(a.PubKey)
	if err != nil {
		return nil, err
	}

	var pub *btcec.PublicKey
	if len(raw) == 32 {
		pub, err = btcec.ParsePubKey(append([]byte{0x02}, raw...))
	} else {
		pub, err = btcec.ParsePubKey(raw)
	}
	if err != nil {
		return nil, err
	}

	return nil, d.wallet.ImportPublicKey(pub, waddrTypes[a.AddrType])
}

// waddrTypes maps protocol names to waddrmgr address types.
var waddrTypes = map[string]waddrmgr.AddressType{
	"p2wkh":  waddrmgr.WitnessPubKey,
	"np2wkh": waddrmgr.NestedWitnessPubKey,
	"p2tr":   waddrmgr.TaprootPubKey,
}

// amount is referenced so both builds keep the btcutil import in step.
var _ = btcutil.Amount(0)

// background is the context used for calls that take one.
var background = context.Background()
