package wallet

import (
	"context"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/btcsuite/btcwallet/wallet/internal/signing"
)

// mapDerivedSignErr maps vault signing errors for an account-derived key to
// the public signer errors. A tweak the vault refuses with ErrInvalidKeyTweak
// becomes ErrInvalidSignParam, keeping ErrInvalidKeyTweak in the chain; any
// other error goes through mapAccountSecretErr, so a lookup error becomes the
// sentinel the legacy Store path returns and the rest are unchanged.
func mapDerivedSignErr(err error) error {
	if errors.Is(err, signing.ErrInvalidKeyTweak) {
		return fmt.Errorf("%w: %w", ErrInvalidSignParam, err)
	}

	return mapAccountSecretErr(err)
}

// mapImportedKeyErr maps vault signing and export errors for a raw imported
// key to the errors the legacy Store path returns. A key-less import returns
// keyvault.ErrNoPrivateKey (covering watch-only SQL/kvdb imports and missing
// kvdb secrets), which becomes ErrNoAssocPrivateKey. Other errors are returned
// unchanged.
func mapImportedKeyErr(err error) error {
	if errors.Is(err, keyvault.ErrNoPrivateKey) {
		return ErrNoAssocPrivateKey
	}

	return err
}

// signingPubKey returns the public key at path. The vault derives it through
// the private key, so it serves hardened children, which an account XPub
// cannot derive, and reports a missing or watch-only account like signing.
func (w *Wallet) signingPubKey(ctx context.Context,
	path BIP32Path) (*btcec.PublicKey, error) {

	pub, err := w.keyVault.PubKey(ctx, signing.DerivedKey(path))
	if err != nil {
		return nil, mapAccountSecretErr(err)
	}

	return pub, nil
}

// signDigest signs a validated intent with the key at path through the vault.
//
// For a Taproot tweak, Wallet folds the BIP-341 output tweak into the vault's
// scalar pair from the tweaked public key, so the vault applies no Taproot
// rules. The signature must then verify under the output key, or the call
// returns ErrSigningKeyMismatch.
func (w *Wallet) signDigest(ctx context.Context, path BIP32Path,
	intent *SignDigestIntent) (Signature, error) {

	req := intent.digestRequest(path)

	// The caller owns the intent. Clear this request's copy because
	// its tweak may include a secret scalar.
	defer req.Tweak.Zero()

	if intent.SigType != SigTypeSchnorr || intent.TaprootTweak == nil {
		sig, err := w.keyVault.SignDigest(ctx, req)
		if err != nil {
			return nil, mapDerivedSignErr(err)
		}

		return sig, nil
	}

	base, err := w.signingPubKey(ctx, path)
	if err != nil {
		return nil, err
	}

	var outputKey *btcec.PublicKey

	req.Tweak, outputKey, err = keyPathTweak(
		req.Tweak, base, intent.TaprootTweak,
	)
	if err != nil {
		return nil, err
	}

	sig, err := w.keyVault.SignDigest(ctx, req)
	if err != nil {
		return nil, mapDerivedSignErr(err)
	}

	err = verifySignature(sig, req.Digest[:], outputKey)
	if err != nil {
		return nil, err
	}

	return sig, nil
}

// verifySignature checks that the vault's Taproot signature sig signs digest
// under key. The vault signs with the key it derives; this catches a tweak
// that Wallet computed from a different public key. A mismatch returns
// ErrSigningKeyMismatch, and any signature other than a Schnorr one returns
// ErrUnknownSignMethod.
func verifySignature(sig Signature, digest []byte,
	key *btcec.PublicKey) error {

	schnorrSig, ok := sig.(SchnorrSignature)
	if !ok {
		return fmt.Errorf("%w: %T", ErrUnknownSignMethod, sig)
	}

	if !schnorrSig.Verify(digest, key) {
		return fmt.Errorf("%w: signature does not verify under the "+
			"expected key", ErrSigningKeyMismatch)
	}

	return nil
}

// digestRequest returns the vault request that signs a validated intent with
// the key at path. Wallet composes any Taproot tweak with the supplied
// scalar pair after deriving the public key.
func (intent *SignDigestIntent) digestRequest(
	path BIP32Path) signing.DigestRequest {

	req := signing.DigestRequest{
		Key:   signing.DerivedKey(path),
		Mode:  signing.ModeECDSA,
		Tweak: intent.Tweak,
	}
	copy(req.Digest[:], intent.Digest)

	switch {
	case intent.SigType == SigTypeSchnorr:
		req.Mode = signing.ModeSchnorr

	case intent.CompactSig:
		req.Mode = signing.ModeCompactECDSA
	}

	return req
}

// taprootOutputTweak returns the scalar pair that turns the private key d of
// internal into its BIP-341 tweaked private key for scriptRoot: s*d + t, where
// t is the BIP-341 tweak hash and s is -1 when internal has an odd Y
// coordinate and 1 otherwise. This equals txscript.TweakTaprootPrivKey(d,
// scriptRoot).
func taprootOutputTweak(internal *btcec.PublicKey,
	scriptRoot []byte) (signing.KeyTweak, error) {

	var mul btcec.ModNScalar
	mul.SetInt(1)

	if internal.Y().Bit(0) == 1 {
		mul.Negate()
	}

	tweakHash := chainhash.TaggedHash(
		chainhash.TagTapTweak, schnorr.SerializePubKey(internal),
		scriptRoot,
	)

	// BIP-341 fails a tweak at or above the curve order instead of
	// reducing it, as NewKeyTweak does.
	tweak, err := signing.NewKeyTweak(mul.Bytes(), *tweakHash)
	if err != nil {
		return signing.KeyTweak{}, fmt.Errorf("%w: taproot tweak: %w",
			ErrInvalidSignParam, err)
	}

	return tweak, nil
}

// vaultInputSigner signs the signature hashes of transaction inputs with one
// key the vault holds.
type vaultInputSigner struct {
	// vault signs with the selected key.
	vault keyvault.Vault

	// key selects the vault key that signs.
	key signing.KeySelector

	// pubKey is the selected key's public key. It must be set for a
	// Taproot key path, whose BIP-341 output tweak depends on it. When it
	// is set, every signature must verify under the key it was made with.
	pubKey *btcec.PublicKey

	// mapErr maps the vault's errors to the public signer errors for the
	// kind of key that key selects.
	mapErr func(error) error
}

// sign signs sigHash in the vault with the selected key under tweak.
//
// For a Taproot key path, Wallet folds the BIP-341 output tweak of the tweaked
// internal key into the vault's scalar pair, so the vault applies no Taproot
// rules, and checks the signature under the output key. The vault must return
// the signature kind the input takes. Errors from the vault go through mapErr;
// a tweak Wallet refuses itself returns ErrInvalidSignParam.
func (s *vaultInputSigner) sign(ctx context.Context, tweak KeyTweak,
	sigHash *inputSigHash) (RawSignature, error) {

	// The caller's tweak can be secret, such as a revocation add term.
	// Clear this copy and the request's, which may hold it composed with
	// the output tweak, once the vault has signed.
	defer tweak.Zero()

	req := signing.DigestRequest{
		Key:    s.key,
		Digest: sigHash.digest,
		Mode:   signing.ModeECDSA,
		Tweak:  tweak,
	}
	defer req.Tweak.Zero()

	if sigHash.schnorr {
		req.Mode = signing.ModeSchnorr
	}

	// want is the key the signature must verify under, if any.
	var (
		want *btcec.PublicKey
		err  error
	)

	switch {
	case sigHash.taprootKeyPath:
		req.Tweak, want, err = keyPathTweak(
			tweak, s.pubKey, sigHash.taprootScriptRoot,
		)

	case s.pubKey != nil:
		want, err = tweakedPubKey(&tweak, s.pubKey)
	}

	if err != nil {
		return nil, err
	}

	sig, err := s.vault.SignDigest(ctx, req)
	if err != nil {
		return nil, s.mapErr(err)
	}

	return inputSignature(sig, sigHash, want)
}

// inputSignature checks the vault's signature for one input and serializes
// it. A Taproot input takes a Schnorr signature and any other input an ECDSA
// one, or ErrUnknownSignMethod is returned. When want is set, the signature
// must verify under it, or ErrSigningKeyMismatch is returned.
func inputSignature(sig Signature, sigHash *inputSigHash,
	want *btcec.PublicKey) (RawSignature, error) {

	var (
		raw   []byte
		valid bool
	)

	switch sig := sig.(type) {
	case SchnorrSignature:
		if !sigHash.schnorr {
			return nil, fmt.Errorf("%w: %T for an ECDSA input",
				ErrUnknownSignMethod, sig)
		}

		raw = sig.Serialize()
		valid = want == nil || sig.Verify(sigHash.digest[:], want)

	case ECDSASignature:
		if sigHash.schnorr {
			return nil, fmt.Errorf("%w: %T for a Taproot input",
				ErrUnknownSignMethod, sig)
		}

		raw = sig.Serialize()
		valid = want == nil || sig.Verify(sigHash.digest[:], want)

	default:
		return nil, fmt.Errorf("%w: %T", ErrUnknownSignMethod, sig)
	}

	if !valid {
		return nil, fmt.Errorf("%w: signature does not verify under "+
			"the expected key", ErrSigningKeyMismatch)
	}

	return sigHash.serialize(raw), nil
}

// keyPathTweak returns the vault scalar pair for a Taproot key-path spend:
// tweak followed by the BIP-341 output tweak of the tweaked internal key. It
// also returns the output key the signature must verify under, which txscript
// computes from the internal key independently of the scalar pair. base is the
// selected key's public key. Its copy of tweak is zeroed before it returns.
func keyPathTweak(tweak KeyTweak, base *btcec.PublicKey,
	scriptRoot []byte) (KeyTweak, *btcec.PublicKey, error) {

	defer tweak.Zero()

	internal, err := tweakedPubKey(&tweak, base)
	if err != nil {
		return KeyTweak{}, nil, err
	}

	outputTweak, err := taprootOutputTweak(internal, scriptRoot)
	if err != nil {
		return KeyTweak{}, nil, err
	}

	outputKey := txscript.ComputeTaprootOutputKey(internal, scriptRoot)

	return tweak.Then(outputTweak), outputKey, nil
}

// computeRawSigInVault signs a raw input signature through the vault. The
// signature hash is computed before any key lookup, so a malformed request
// fails without touching a secret. Only a Taproot key path or a recordKey
// needs the key's public key; when basePub is non-nil, the caller has already
// resolved that untweaked vault key and no second PubKey lookup is made.
//
// recordKey is the tweaked key a PSBT record names, serialized as the record
// does; SignPsbt passes it and ComputeRawSig passes nil. When set, the vault's
// key under params.Tweak must be recordKey before signing, and the signature
// must verify under it, or ErrSigningKeyMismatch is returned.
func (w *Wallet) computeRawSigInVault(ctx context.Context,
	params *RawSigParams, recordKey []byte,
	basePub *btcec.PublicKey) (RawSignature, error) {

	sigHash, err := params.Details.inputSigHash(params)
	if err != nil {
		return nil, fmt.Errorf("cannot sign transaction: %w", err)
	}

	signer := &vaultInputSigner{
		vault:  w.keyVault,
		key:    signing.DerivedKey(params.Path),
		pubKey: basePub,
		mapErr: mapDerivedSignErr,
	}

	// Reuse a pre-resolved base public key from PSBT planning to avoid a
	// redundant vault lookup while preserving lazy lookup for ComputeRawSig.
	if signer.pubKey == nil && (sigHash.taprootKeyPath || recordKey != nil) {
		signer.pubKey, err = w.signingPubKey(ctx, params.Path)
		if err != nil {
			return nil, err
		}
	}

	if recordKey != nil {
		want, err := tweakedPubKey(&params.Tweak, signer.pubKey)
		if err != nil {
			return nil, err
		}

		if !recordKeyIs(recordKey, want) {
			return nil, fmt.Errorf("%w: derived key differs",
				ErrSigningKeyMismatch)
		}
	}

	return signer.sign(ctx, params.Tweak, sigHash)
}

// outputSigner returns the vault signer for the single key that spends a
// wallet output paying pkScript. It checks every signature under the output's
// public key.
func (w *Wallet) outputSigner(scriptInfo *OutputScriptInfo,
	pkScript []byte) (*vaultInputSigner, error) {

	key, mapErr, err := addressKey(scriptInfo.AddressInfo, pkScript)
	if err != nil {
		return nil, err
	}

	// Single-key outputs always carry their public key; see
	// buildScriptsForAddressInfo.
	return &vaultInputSigner{
		vault:  w.keyVault,
		key:    key,
		pubKey: scriptInfo.PubKey,
		mapErr: mapErr,
	}, nil
}

// addressKey selects the vault key that spends a wallet output paying
// pkScript at the address info describes, for both signing and
// UnsafeSigner export. It also returns the mapper from the vault's errors to
// the public signer errors for that kind of key.
//
// Raw imports and numberless imported-XPub children have no derivation. Only
// a raw import holds its own key; an imported-XPub child returns
// ErrNoAssocPrivateKey rather than falling back to account zero.
func addressKey(info AddressInfo, pkScript []byte) (signing.KeySelector,
	func(error) error, error) {

	switch {
	case canUseAddressInfoDerivation(info):
		key := signing.DerivedKey{
			KeyScope: info.Derivation.KeyScope,
			DerivationPath: waddrmgr.DerivationPath{
				InternalAccount: info.Derivation.Account,
				Branch:          info.Derivation.Branch,
				Index:           info.Derivation.Index,
			},
		}

		return key, mapDerivedSignErr, nil

	case info.Imported:
		key := signing.ImportedKey{ScriptPubKey: pkScript}

		return key, mapImportedKeyErr, nil

	default:
		return nil, nil, ErrNoAssocPrivateKey
	}
}

// unlockingScriptInVault signs a single-key output through the wallet's vault
// and assembles its witness or sigScript from public data. Each signature must
// verify under the output's public key, or for Taproot its BIP-86 output key.
// An output the wallet cannot sign alone, such as an imported script, reports
// its address type before any script decryption or key lookup.
func (w *Wallet) unlockingScriptInVault(ctx context.Context,
	params *UnlockingScriptParams,
	addressInfo AddressInfo) (*UnlockingScript, error) {

	// A script output reports the wallet's ErrUnsupportedAddressType too,
	// as the unsupported-type branch below does.
	signingMethod, err := addressInfo.AddrType.SigningMethod()
	if errors.Is(err, waddrmgr.ErrUnsupportedAddressType) {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedAddressType, err)
	}

	if err != nil {
		return nil, fmt.Errorf("determine signing method: %w", err)
	}

	// Only single-key outputs get here, so their scripts come from the
	// public key alone and no stored script is decrypted.
	witnessProgram, redeemScript, sigScript, err :=
		buildScriptsForAddressInfo(
			addressInfo, params.Output.PkScript, w.cfg.ChainParams,
		)
	if err != nil {
		return nil, err
	}

	scriptInfo := &OutputScriptInfo{
		AddressInfo:    addressInfo,
		WitnessProgram: witnessProgram,
		RedeemScript:   redeemScript,
		SigScript:      sigScript,
	}

	signer, err := w.outputSigner(scriptInfo, params.Output.PkScript)
	if err != nil {
		return nil, err
	}

	rawParams := &RawSigParams{
		Tx:         params.Tx,
		InputIndex: params.InputIndex,
		Output:     params.Output,
		SigHashes:  params.SigHashes,
		HashType:   params.HashType,
	}

	switch signingMethod {
	case waddrmgr.SigningMethodTaprootKeySpend:
		return taprootUnlockingScript(ctx, rawParams, signer)

	case waddrmgr.SigningMethodWitnessV0:
		return witnessV0UnlockingScript(
			ctx, rawParams, scriptInfo, signer,
		)

	case waddrmgr.SigningMethodLegacy:
		return legacyUnlockingScript(ctx, rawParams, signer)

	default:
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedAddressType,
			scriptInfo.AddrType)
	}
}

// taprootUnlockingScript signs a BIP-86 key-path spend. Its witness is the
// signature alone.
func taprootUnlockingScript(ctx context.Context, params *RawSigParams,
	signer *vaultInputSigner) (*UnlockingScript, error) {

	// A wallet Taproot key commits to no scripts, as BIP-86 does.
	sigHash, err := TaprootSpendDetails{
		SpendPath: KeyPathSpend,
		Tweak:     []byte{},
	}.inputSigHash(params)
	if err != nil {
		return nil, fmt.Errorf("taproot witness error: %w", err)
	}

	sig, err := signer.sign(ctx, KeyTweak{}, sigHash)
	if err != nil {
		return nil, err
	}

	return &UnlockingScript{Witness: wire.TxWitness{sig}}, nil
}

// legacyUnlockingScript signs a P2PKH spend and pushes the signature and the
// compressed public key into its sigScript.
func legacyUnlockingScript(ctx context.Context, params *RawSigParams,
	signer *vaultInputSigner) (*UnlockingScript, error) {

	sigHash, err := LegacySpendDetails{}.inputSigHash(params)
	if err != nil {
		return nil, fmt.Errorf("sig script error: %w", err)
	}

	sig, err := signer.sign(ctx, KeyTweak{}, sigHash)
	if err != nil {
		return nil, err
	}

	sigScript, err := txscript.NewScriptBuilder().
		AddData(sig).
		AddData(signer.pubKey.SerializeCompressed()).
		Script()
	if err != nil {
		return nil, fmt.Errorf("sig script error: %w", err)
	}

	return &UnlockingScript{SigScript: sigScript}, nil
}

// witnessV0UnlockingScript signs a P2WKH or nested P2WKH output and assembles
// its witness, plus the sigScript that pushes the redeem script of a nested
// output. The witness signature carries its sighash byte.
func witnessV0UnlockingScript(ctx context.Context, params *RawSigParams,
	scriptInfo *OutputScriptInfo,
	signer *vaultInputSigner) (*UnlockingScript, error) {

	sigHash, err := SegwitV0SpendDetails{
		WitnessScript: scriptInfo.WitnessProgram,
	}.inputSigHash(params)
	if err != nil {
		return nil, fmt.Errorf("witness sig error: %w", err)
	}

	// A witness signature carries its sighash byte, unlike the raw
	// signature ComputeRawSig returns.
	sigHash.appendHashType = true

	sig, err := signer.sign(ctx, KeyTweak{}, sigHash)
	if err != nil {
		return nil, err
	}

	return &UnlockingScript{
		Witness: wire.TxWitness{
			sig, signer.pubKey.SerializeCompressed(),
		},
		SigScript: scriptInfo.SigScript,
	}, nil
}
