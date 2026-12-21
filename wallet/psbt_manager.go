// Copyright (c) 2025 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/pkg/btcunit"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/btcsuite/btcwallet/wtxmgr"
)

var (
	// ErrNilArguments is returned when a required argument is nil.
	ErrNilArguments = errors.New("nil arguments")

	// ErrUtxoLocked is returned when a UTXO is locked.
	ErrUtxoLocked = errors.New("utxo is locked")

	// ErrChangeAddressNotManagedPubKey is returned when a change address is
	// not a managed public key address.
	ErrChangeAddressNotManagedPubKey = errors.New(
		"change address is not a managed pubkey address",
	)

	// ErrChangeIndexOutOfRange is returned when the change index is out of
	// range.
	ErrChangeIndexOutOfRange = errors.New("change index out of range")

	// ErrPacketOutputsMissing is returned when a PSBT is provided for
	// funding with no outputs.
	ErrPacketOutputsMissing = errors.New("psbt packet has no outputs")

	// ErrInputsAndPolicy is returned when a PSBT is provided with inputs,
	// but a coin selection policy is also specified.
	ErrInputsAndPolicy = errors.New(
		"cannot specify both psbt inputs and a coin selection policy",
	)

	// ErrNoPsbtsToCombine is returned when no PSBTs are provided to
	// combine.
	ErrNoPsbtsToCombine = errors.New("no psbts to combine")

	// ErrDifferentTransactions is returned when PSBTs do not refer to the
	// same transaction.
	ErrDifferentTransactions = errors.New(
		"psbts do not refer to the same transaction",
	)

	// ErrInputCountMismatch is returned when PSBTs have different input
	// counts.
	ErrInputCountMismatch = errors.New("input count mismatch")

	// ErrOutputCountMismatch is returned when PSBTs have different output
	// counts.
	ErrOutputCountMismatch = errors.New("output count mismatch")

	// ErrInvalidBip32Path is returned when a BIP32 derivation path is
	// invalid (e.g. wrong length, missing hardening, wrong coin type).
	ErrInvalidBip32Path = errors.New("invalid BIP32 path")

	// ErrUnsupportedTaprootLeafCount is returned when a Taproot derivation
	// info contains an unsupported number of leaf hashes (e.g. > 1).
	ErrUnsupportedTaprootLeafCount = errors.New("unsupported number of " +
		"leaf hashes in Taproot derivation")

	// ErrMissingTaprootLeafScript is returned when a Taproot derivation
	// specifies a leaf hash but the corresponding Taproot leaf script is
	// missing from the PSBT.
	ErrMissingTaprootLeafScript = errors.New("specified leaf hash in " +
		"taproot BIP0032 derivation but missing taproot leaf script")

	// ErrTaprootLeafHashMismatch is returned when the calculated hash of
	// the provided Taproot leaf script does not match the leaf hash
	// specified in the derivation info.
	ErrTaprootLeafHashMismatch = errors.New("specified leaf hash in " +
		"taproot BIP0032 derivation but corresponding taproot leaf " +
		"script was not found")

	// ErrUnsupportedMultipleTaprootDerivation is returned when a Taproot
	// input has multiple derivation paths, which is not supported.
	ErrUnsupportedMultipleTaprootDerivation = errors.New(
		"unsupported multiple taproot BIP0032 derivation info found",
	)

	// ErrUnsupportedMultipleBip32Derivation is returned when a BIP32
	// input has multiple derivation paths, which is not supported.
	ErrUnsupportedMultipleBip32Derivation = errors.New(
		"unsupported multiple BIP0032 derivation info found",
	)

	// ErrAmbiguousDerivation is returned when an input's Taproot and BIP32
	// records describe conflicting origins.
	ErrAmbiguousDerivation = errors.New(
		"both Taproot and BIP32 derivation info found",
	)

	// ErrInvalidTaprootMerkleRootLength is returned when the Taproot
	// Merkle Root has an invalid length.
	ErrInvalidTaprootMerkleRootLength = errors.New(
		"invalid taproot merkle root length",
	)

	// ErrPsbtMergeConflict is returned when merging PSBTs with conflicting
	// fields (e.g. different sighash types, scripts, or signatures).
	ErrPsbtMergeConflict = errors.New("psbt merge conflict")

	// ErrImportedAddrNoDerivation is returned when trying to add output
	// info for an imported address that has no derivation path.
	ErrImportedAddrNoDerivation = errors.New("change addr is an " +
		"imported addr with unknown derivation path")

	// ErrIndexOutOfBounds is returned when an index is out of bounds.
	ErrIndexOutOfBounds = errors.New("index out of bounds")

	// ErrInputMissingUtxoInfo is returned when an input lacks both
	// WitnessUtxo and NonWitnessUtxo.
	ErrInputMissingUtxoInfo = errors.New("input missing both " +
		"WitnessUtxo and NonWitnessUtxo")

	// ErrInputNeedsSignature is returned by FinalizePsbt for an input the
	// wallet holds a derivation for but does not auto-sign, such as one
	// that needs a tweak or spends a script, when it carries no signature.
	ErrInputNeedsSignature = errors.New("psbt input needs an existing " +
		"signature")

	// ErrInvalidFinalScript is returned by FinalizePsbt when a finalized
	// input's scripts fail to execute.
	ErrInvalidFinalScript = errors.New("psbt final script does not " +
		"execute")

	// errAlreadySigned is returned when an input is already signed.
	//
	// NOTE: This error is private because it is used for internal control
	// flow within the signing loop (to skip inputs) and should not be
	// returned to the caller.
	errAlreadySigned = errors.New("input already signed")

	// errComputeRawSig is returned when the wallet cannot produce a
	// signature for the input (e.g. key not found, signing error).
	//
	// NOTE: This error is private because it is used for internal control
	// flow (skipping inputs that don't belong to this wallet) and should
	// not be exposed to the caller.
	errComputeRawSig = errors.New("cannot compute raw signature")

	// errTxOutputIndexOutOfRange is returned when a transaction output is
	// missing the referenced index.
	errTxOutputIndexOutOfRange = errors.New("tx output index out of range")

	// errUtxoParentMismatch is returned when a UTXO does not match its
	// parent transaction output.
	errUtxoParentMismatch = errors.New("utxo parent output mismatch")
)

const (
	// BIP32PathLength is the expected length of a BIP32 derivation path. A
	// full path follows the structure:
	// m / purpose' / coin_type' / account' / branch / index.
	BIP32PathLength = 5

	// fundLeaseDuration bounds how long a successful FundPsbt attempt owns
	// its selected inputs. It is long enough for a caller to sign and
	// publish, and short enough that an abandoned attempt frees its inputs
	// through ordinary lease expiry without any cleanup worker.
	fundLeaseDuration = 10 * time.Minute

	// fundCleanupTimeout bounds the releases a FundPsbt attempt makes
	// after an ambiguous reservation. Stop joins the attempt, so the
	// bound also limits how long cleanup can delay shutdown.
	fundCleanupTimeout = time.Minute
)

// FundIntent represents the user's intent for funding a PSBT. It serves as a
// blueprint for the FundPsbt method, bundling all the parameters required to
// construct a funded transaction into a single, coherent structure.
type FundIntent struct {
	// Packet is the PSBT to be funded. It must contain the outputs to be
	// funded. If inputs are also specified, the wallet will detect this and
	// enter a "completion" mode, where it only adds a change output if
	// necessary, rather than performing full coin selection.
	Packet *psbt.Packet

	// InputWitnessSizes bounds the full serialized witness stack for each
	// Taproot input, keyed by outpoint. A bound includes compact-size
	// prefixes, signatures, arguments, script, control block and any annex,
	// but excludes the transaction marker and flag. The caller must bound
	// the spend it will finalize; PSBT leaf records alone cannot do so.
	// A bound must also cover each supplied leaf/control-block pair.
	// Imported Taproot script inputs require a positive bound. Non-Taproot
	// inputs keep their ordinary estimate; unselected entries are ignored.
	InputWitnessSizes map[wire.OutPoint]uint32

	// Policy specifies the coin selection policy to use when funding the
	// PSBT. This field is only used when the `Packet` has no inputs,
	// indicating that automatic coin selection should be performed. If this
	// field or its `Source` is nil, coins are selected from the default
	// account. A `*ScopedAccount` source must be fully specified with both
	// `AccountName` and `KeyScope`, as the wallet will not perform any
	// searches or guesses. If the `Packet` already contains inputs, this
	// field must be nil.
	Policy *InputsPolicy

	// FeeRate specifies the desired fee rate for the transaction, expressed
	// in satoshis per kilo-virtual-byte (sat/kvb). This field is always
	// required, regardless of whether coin selection is performed.
	FeeRate btcunit.SatPerKVByte

	// ChangeSource specifies the account and key scope to use for the
	// change output. If this field is nil, the wallet will use a default
	// change source based on the account and scope of the inputs.
	ChangeSource *ScopedAccount

	// Label is an optional, human-readable label for the transaction. This
	// can be used to associate a memo with the transaction for later
	// reference.
	Label string

	// NoLease skips final input lease reservation when true, leaving
	// FundResult.LeaseID zero-valued. Validation, locked-input rejection,
	// change allocation/watching, and BIP-69 packet decoration still run.
	// Callers that set NoLease are responsible for serializing concurrent
	// coin selection or acquiring their own leases afterward.
	NoLease bool
}

// FundResult is the outcome of a successful FundPsbt attempt.
type FundResult struct {
	// Packet is the funded PSBT, ready for signing.
	Packet *psbt.Packet

	// ChangeIndex is the index of the change output in
	// `Packet.UnsignedTx.TxOut`, or -1 if no change output was added.
	ChangeIndex int32

	// LeaseID is the lock ID the wallet generated for this attempt, or the
	// zero value when FundIntent.NoLease is true. When leasing is enabled,
	// every input of Packet is leased under it until the lease expires or
	// the caller releases it through ReleaseOutput with this ID. The wallet
	// draws a fresh random ID for every attempt, so no two attempts share
	// a lease owner.
	LeaseID wtxmgr.LockID
}

// FundReservationError reports a FundPsbt attempt whose input reservation
// commit was ambiguous: the leases may or may not exist. FundPsbt returns no
// packet in that case. Before returning, it attempts to release every input
// under LeaseID, leaving any input another attempt has since leased with that
// owner. It matches ErrIndeterminateCommit through errors.Is; use errors.As to
// read its fields.
//
// If a release failed, the error also wraps that failure, and a release whose
// own commit was ambiguous is reported as ErrIndeterminateCommit rather than
// as success. Leases of this attempt may then remain; the caller may retry
// ReleaseOutput with LeaseID for each input, or let them expire on their own.
// Releasing an input another attempt has since leased returns
// ErrOutputUnlockNotAllowed, which means the lease is not this attempt's and
// can be ignored.
type FundReservationError struct {
	// LeaseID is the lock ID the attempt reserved under.
	LeaseID wtxmgr.LockID

	// Inputs lists the outpoints the attempt tried to reserve, in the order
	// they appear in the funded transaction.
	Inputs []wire.OutPoint

	// cause is the ambiguous reservation failure, which wraps
	// ErrIndeterminateCommit, joined with any release failures.
	cause error
}

// Error returns the ambiguous reservation failure's message, followed by any
// release failures.
func (e *FundReservationError) Error() string {
	return e.cause.Error()
}

// Unwrap returns the ambiguous reservation failure and any release failures.
func (e *FundReservationError) Unwrap() error {
	return e.cause
}

// SignPsbtParams encapsulates the arguments for signing a PSBT.
type SignPsbtParams struct {
	// Packet is the PSBT to be signed.
	Packet *psbt.Packet

	// InputTweaks maps input indices to the tweak applied to that input's
	// derived key before it signs.
	//
	// A Taproot derivation record names only an x-only key. The tweak
	// applies to the derived key with the parity it has, as lnd applies it,
	// so the wallet reads that key through the vault's public key lookup
	// before it plans the input.
	//
	// NOTE: The ideal implementation would be to add a new field to
	// psbt.PInput that holds the tweak, but that would require a change
	// to the core psbt package in btcd. To keep btcwallet generic and avoid
	// that dependency, we allow the caller (e.g. lnd) to inspect the PSBT
	// beforehand, determine the necessary tweaks (e.g. based on custom
	// fields like PsbtKeyTypeInputSignatureTweakSingle), and pass them in
	// via this map.
	InputTweaks map[int]KeyTweak
}

// SignPsbtResult encapsulates the result of a PSBT signing operation.
type SignPsbtResult struct {
	// SignedInputs contains the indices of the inputs that were
	// successfully signed.
	SignedInputs []uint32

	// Packet is the signed PSBT packet. This is the same pointer as
	// passed in the params, returned for convenience.
	Packet *psbt.Packet
}

// PsbtManager provides a cohesive, high-level interface for creating and
// managing Partially Signed Bitcoin Transactions (PSBTs). It encapsulates the
// entire workflow, from funding and decorating to signing and finalization,
// allowing users to construct complex transactions in a safe and predictable
// manner.
//
// The typical workflow for a single-signer transaction is as follows:
//
// 1. Create a bare PSBT:
// A stateless helper function, CreatePsbt, is used to construct a PSBT
// packet from a list of desired inputs and outputs.
//
//	// The user specifies their desired outputs.
//	outputs := []*wire.TxOut{{Value: 100000, PkScript: carolPkScript}}
//
//	// A bare PSBT is created, representing the transaction template.
//	barePacket, err := wallet.CreatePsbt(nil, outputs)
//
// 2. Fund the PSBT:
// The FundPsbt method is called to perform coin selection. The wallet selects
// UTXOs to cover the output value and fee, adds them as inputs, and adds a
// change output if necessary.
//
//	fundIntent := &wallet.FundIntent{
//	    Packet: barePacket,
//	    Policy: &wallet.InputsPolicy{
//	        Source: &wallet.ScopedAccount{
//	            AccountName: "default",
//	            KeyScope:    waddrmgr.KeyScopeBIP0086,
//	        },
//	        MinConfs: 1,
//	    },
//	    FeeRate: btcunit.NewSatPerKVByte(250),
//	}
//	result, err := psbtManager.FundPsbt(ctx, fundIntent)
//	if err != nil {
//		// The wallet already tried to release an ambiguous
//		// reservation. Release is idempotent, so retrying covers
//		// any release that failed.
//		var resErr *wallet.FundReservationError
//		if errors.As(err, &resErr) {
//			for _, op := range resErr.Inputs {
//				_ = utxoManager.ReleaseOutput(ctx, resErr.LeaseID, op)
//			}
//		}
//
//		return err
//	}
//	fundedPacket := result.Packet
//
// The `fundedPacket` now contains the necessary inputs (fully decorated)
// and a change output. The `result.ChangeIndex` indicates the index of the
// change output in the `fundedPacket.UnsignedTx.TxOut` slice, or -1 if
// no change output was added. Every input of `fundedPacket` is leased
// under the wallet-generated `result.LeaseID`; release them early with
// ReleaseOutput if the transaction is abandoned.
//
// FundPsbt does not modify `barePacket`. It returns a funded packet of its
// own, so every step below works on `fundedPacket`; `barePacket` still
// describes the unfunded template it did before the call.
//
// 3. Sign the PSBT:
// The wallet signs all inputs it has the keys for.
//
//	signParams := &wallet.SignPsbtParams{Packet: fundedPacket}
//	result, err := psbtManager.SignPsbt(ctx, signParams)
//
// 4. Finalize the PSBT:
// The final scriptSig and/or witness for each input is constructed.
//
//	err = psbtManager.FinalizePsbt(ctx, fundedPacket)
//
// 5. Extract and Broadcast:
// The final, network-ready transaction is extracted and broadcast.
//
//	finalTx, err := psbt.Extract(fundedPacket)
//	err = broadcaster.Broadcast(ctx, finalTx, "payment")
//
// For more detailed examples, including multi-party collaborative workflows,
// see the documentation in the `docs/developer/psbt_workflows.md` file.
type PsbtManager interface {
	// DecorateInputs enriches a PSBT's inputs with UTXO and derivation
	// information known to the wallet.
	//
	// This is useful when importing a PSBT created externally (e.g., by a
	// coordinator or another wallet) that only contains references to
	// inputs (txids/indices) but lacks the necessary witness data and key
	// derivation paths required for signing.
	//
	// If `skipUnknown` is true, the wallet will skip inputs it does not
	// recognize; otherwise, it will return an error if any input is not
	// found in the wallet's transaction store.
	//
	// Leased (locked) wallet UTXOs are decorated normally so callers that
	// already reserved their inputs before constructing a PSBT can enrich
	// them without releasing their leases first.
	//
	// The supplied packet is enriched in place and returned on success. An
	// error may leave earlier inputs enriched, without returning a packet.
	//
	// Owned key-path Taproot inputs receive the Wallet's internal key. A
	// conflicting caller internal key, or one on a non-Taproot input,
	// returns ErrConflictingInputMetadata.
	//
	// Owned imported Taproot scripts receive verified witness UTXO facts.
	// Caller internal keys, merkle roots, leaf scripts and derivations remain
	// unverified for the signer to validate when selecting a spending path.
	//
	// For key-based inputs with unknown root origin, no new derivations are
	// added. Origins for the known key are retained without checking
	// unknown paths. Wrong keys or families return ErrConflictingInputMetadata.
	DecorateInputs(ctx context.Context, packet *psbt.Packet,
		skipUnknown bool) (*psbt.Packet, error)

	// FundPsbt performs coin selection and adds the selected inputs (and a
	// change output, if necessary) to the PSBT.
	//
	// It inspects the provided `FundIntent` to determine whether to
	// perform automatic coin selection (if no inputs are present) or to
	// validate and fund a specific set of manual inputs.
	//
	// The returned FundResult carries a fully funded transaction
	// template, ready for signing, the change output index (-1 if no
	// change was added), and the wallet-generated lease ID that every
	// input is reserved under.
	FundPsbt(ctx context.Context, intent *FundIntent) (*FundResult, error)

	// SignPsbt adds partial signatures to the PSBT for all inputs
	// controlled by the wallet.
	//
	// It iterates through the inputs, identifying those for which the
	// wallet possesses the private key (based on derivation information),
	// and appends a valid signature to the partial signature field.
	//
	// Note: This method is non-destructive; it adds signatures without
	// finalizing the inputs, allowing for further signing in multi-party
	// scenarios. It enforces a strict policy of one signature per input
	// per call to avoid ambiguity in complex derivation paths.
	SignPsbt(ctx context.Context, params *SignPsbtParams) (
		*SignPsbtResult, error)

	// FinalizePsbt attempts to finalize the PSBT, transitioning it from a
	// partially signed state to a complete, network-ready transaction.
	//
	// It first signs each unsigned input whose output pays the wallet's
	// derivation key directly, with no tweak; any other input must already
	// be signed. It then constructs the final `scriptSig` and `witness`
	// fields, removes the partial signature data, and checks that every
	// input executes. The caller's packet changes only on success.
	FinalizePsbt(ctx context.Context, packet *psbt.Packet) error

	// CombinePsbt acts as the "Combiner" role in BIP 174, merging multiple
	// Partially Signed Bitcoin Transactions (PSBTs) into a single packet.
	//
	// This is distinct from FinalizePsbt: CombinePsbt aggregates partial
	// signatures and metadata from different signers (who signed copies of
	// the same transaction in parallel), whereas FinalizePsbt uses those
	// aggregated signatures to construct the final valid network
	// transaction.
	//
	// This method is essential for collaborative workflows (e.g. Multisig,
	// CoinJoin) where no single party holds all necessary keys.
	// The returned packet owns its data independently of the source packets.
	CombinePsbt(ctx context.Context, psbts ...*psbt.Packet) (
		*psbt.Packet, error)
}

// decorateInputsReq borrows the packet until accepted enrichment completes.
type decorateInputsReq struct {
	reqCtx

	packet      *psbt.Packet
	skipUnknown bool
	respChan    chan psbtPacketResp
}

// psbtPacketResp returns the operation result after in-place input updates.
type psbtPacketResp struct {
	packet *psbt.Packet
	err    error
}

// fundPsbtReq borrows funding data through authoring and packet population.
type fundPsbtReq struct {
	reqCtx

	intent   *FundIntent
	respChan chan fundPsbtResp
}

// fundPsbtResp delivers funding results only after packet mutation ends.
type fundPsbtResp struct {
	result *FundResult
	err    error
}

// signPsbtReq borrows signing metadata until signing and callbacks complete.
type signPsbtReq struct {
	reqCtx

	params   *SignPsbtParams
	respChan chan signPsbtResp
}

// signPsbtResp returns signed indices with the original packet.
type signPsbtResp struct {
	result *SignPsbtResult
	err    error
}

// finalizePsbtReq keeps final witness assembly joined through completion.
type finalizePsbtReq struct {
	reqCtx

	packet      *psbt.Packet
	respErrChan chan error
}

// DecorateInputs enriches a PSBT's inputs with UTXO and derivation information.
//
// It iterates through all inputs in the PSBT and:
//  1. Validates ownership: Calls `fetchAndValidateUtxo` with `allowLocked`
//     enabled to check if the input references a UTXO owned by the wallet,
//     allowing pre-leased wallet UTXOs to be decorated.
//  2. Enriches: If owned, calls `decorateInput` to add the full previous
//     transaction (`NonWitnessUtxo`) or output (`WitnessUtxo`), along with
//     known BIP32 paths (`Bip32Derivation` or `TaprootBip32Derivation`)
//     and script information.
//
// The supplied packet is modified in place. Earlier enrichment remains if a
// later input fails; errors return no packet and do not roll back those edits.
//
// Owned key-path Taproot inputs receive the Wallet's internal key. A
// conflicting caller internal key, or one on a non-Taproot input,
// returns ErrConflictingInputMetadata.
//
// Owned imported Taproot scripts receive verified witness UTXO facts.
// Caller internal keys, merkle roots, leaf scripts and derivations remain
// unverified for the signer to validate when selecting a spending path.
//
// For key-based inputs with unknown root origin, no new derivations are
// added. Origins for the known key are retained without checking
// unknown paths. Wrong keys or families return ErrConflictingInputMetadata.
func (w *Wallet) DecorateInputs(ctx context.Context, packet *psbt.Packet,
	skipUnknown bool) (*psbt.Packet, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// Reject unreadable caller records before admission: originless
	// decoration reads derivation entries without further pointer checks.
	err = validatePacketShape(packet)
	if err != nil {
		return nil, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := decorateInputsReq{
		reqCtx:      reqCtx{ctx: ctx},
		packet:      packet,
		skipUnknown: skipUnknown,
		respChan:    make(chan psbtPacketResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.packet, result.err
}

// handleDecorateInputs delivers the result of an accepted component request.
func (w *Wallet) handleDecorateInputs(r decorateInputsReq) {
	// Reuse decoration shared with funding without a second admission,
	// permitting already-leased wallet UTXOs on the standalone path.
	_, err := w.decorateInputs(r.ctx, r.packet, r.skipUnknown, true)
	if err != nil {
		r.respChan <- psbtPacketResp{err: err}

		return
	}

	r.respChan <- psbtPacketResp{packet: r.packet}
}

// decorateInputs completes its accepted operation with the caller's packet,
// in place. It returns how the wallet spends each input, by position, with
// SpendTypeUnknown for an input it skipped. When allowLocked is true, leased
// wallet UTXOs are decorated; funding callers pass false to reject locked
// inputs.
func (w *Wallet) decorateInputs(ctx context.Context, packet *psbt.Packet,
	skipUnknown, allowLocked bool) ([]waddrmgr.SpendType, error) {

	spends := make([]waddrmgr.SpendType, len(packet.UnsignedTx.TxIn))

	// We'll iterate through all the inputs of the PSBT and decorate them
	// if they are owned by the wallet. The `skipUnknown` parameter
	// determines whether an error is returned if an input is not owned
	// by the wallet.
	for i, txIn := range packet.UnsignedTx.TxIn {
		// Attempt to fetch the transaction details for the current
		// input from our transaction store and validate that we own
		// the UTXO. The `fetchAndValidateUtxo` function will return an
		// `ErrNotMine` error if the UTXO is not found or not owned by
		// the wallet.
		tx, utxo, err := w.fetchAndValidateUtxo(ctx, txIn, allowLocked)
		if err != nil {
			// If the error is `ErrNotMine` and `skipUnknown` is
			// true, we'll simply continue to the next input, as we
			// don't own it and are not required to fail.
			if errors.Is(err, ErrNotMine) && skipUnknown {
				continue
			}

			// Otherwise, we'll return the error. This includes
			// ErrUtxoLocked when allowLocked is false.
			return nil, err
		}

		// If we own the UTXO, we'll proceed to decorate the
		// corresponding PSBT input with detailed information from the
		// wallet.
		spend, err := w.decorateTaprootScriptInput(
			ctx, &packet.Inputs[i], utxo,
		)
		if err == nil && spend == waddrmgr.SpendTypeUnknown {
			spend, err = w.decorateInput(ctx, &packet.Inputs[i], tx, utxo)
		}

		if err != nil {
			return nil, fmt.Errorf("error decorating input %d: %w",
				i, err)
		}

		spends[i] = spend
	}

	return spends, nil
}

// decorateTaprootScriptInput supplies verified output facts for script imports.
// SpendTypeUnknown leaves ordinary inputs on the existing decoration path.
func (w *Wallet) decorateTaprootScriptInput(ctx context.Context,
	input *psbt.PInput, utxo *wire.TxOut) (waddrmgr.SpendType, error) {

	if !txscript.IsPayToTaproot(utxo.PkScript) {
		return waddrmgr.SpendTypeUnknown, nil
	}

	addr := extractAddrFromPKScript(utxo.PkScript, w.cfg.ChainParams)

	info, err := w.getAddressInfo(ctx, addr, false)
	if err != nil {
		return waddrmgr.SpendTypeUnknown, err
	}

	if !isScriptSpendAddress(info) {
		return waddrmgr.SpendTypeUnknown, nil
	}

	// Keep caller signing records unverified and carry the actual spend type
	// into existing funding validation; the signer owns leaf authorization.
	// Preserve the sighash policy that existing signatures may commit to
	// before this helper supplies its default for newly populated inputs.
	sighashType := input.SighashType
	addInputInfoSegWitV1(input, utxo, nil)
	input.SighashType = sighashType

	return info.AddrType.SpendType(), nil
}

// decorateInput is a helper function that decorates a single PSBT input with
// UTXO information from the wallet, and returns how the wallet spends it.
//
// NOTE: The `pInput` parameter is modified in-place by this function.
func (w *Wallet) decorateInput(ctx context.Context, pInput *psbt.PInput,
	tx *wire.MsgTx, utxo *wire.TxOut) (waddrmgr.SpendType, error) {

	// Reuse the same wallet lookup and script-construction path as the signer,
	// so PSBT decoration and spending metadata stay in sync.
	scriptInfo, err := w.scriptForOutput(ctx, *utxo)
	if err != nil {
		return waddrmgr.SpendTypeUnknown, err
	}

	taproot := txscript.IsPayToTaproot(utxo.PkScript)

	derivation, err := resolveInputDerivation(
		pInput, scriptInfo.AddressInfo, taproot,
	)
	if err != nil {
		return waddrmgr.SpendTypeUnknown, err
	}

	// Script and public-key facts determine the internal key independently
	// of the root origin; native inputs cannot carry an internal key.
	var internalKey []byte
	if taproot {
		internalKey = scriptInfo.PubKey.SerializeCompressed()[1:]
	}

	// Both public entrypoints share this check before replacing metadata,
	// so funding restoration can only receive absent or agreeing keys.
	if pInput.TaprootInternalKey != nil {
		err := checkWalletInternalKey(internalKey, pInput.TaprootInternalKey)
		if err != nil {
			return waddrmgr.SpendTypeUnknown, err
		}
	}

	// With all the information gathered, we'll now populate the PSBT
	// input based on its address type by calling the existing, non-
	// deprecated helper functions.
	// Taproot carries its known internal key even without a root origin.
	if taproot {
		pInput.TaprootInternalKey = internalKey
		addInputInfoSegWitV1(pInput, utxo, derivation)
	} else {
		// With the redeem script, we can now populate the PSBT input.
		addInputInfoSegWitV0Common(
			pInput, tx, utxo, derivation,
			scriptInfo.AddrType.SpendType() ==
				waddrmgr.SpendTypeNestedWitnessKey,
			scriptInfo.RedeemScript,
		)
	}

	return scriptInfo.AddrType.SpendType(), nil
}

// resolveInputDerivation extracts any complete BIP32 derivation for the PSBT
// input and validates originless inputs that expose only a public key.
func resolveInputDerivation(pInput *psbt.PInput, info AddressInfo,
	taproot bool) (*psbt.Bip32Derivation, error) {

	// With the managed address, we can now get the derivation information
	// for the address.
	derivation, err := derivationForAddressInfo(info)

	// A known public key can describe a coin without a complete root
	// origin, while a present but unusable origin must still fail.
	originless := info.Derivation == nil ||
		info.Derivation.MasterKeyFingerprint == nil
	if errors.Is(err, ErrDerivationPathNotFound) && originless &&
		info.PubKey != nil {

		err = checkOriginlessInputDerivations(
			pInput, info.PubKey, taproot,
		)
	}

	if err != nil {
		return nil, err
	}

	return derivation, nil
}

// checkOriginlessInputDerivations checks the key and spent-script family the
// Wallet knows without claiming knowledge of a caller's root origin. Taproot
// inputs here are key-path spends, so their derivations cannot name leaves.
func checkOriginlessInputDerivations(input *psbt.PInput,
	pubKey *btcec.PublicKey, taproot bool) error {

	// Check every caller record before preserving it: the missing origin
	// does not make another public key applicable to this single-key input.
	for _, derivation := range input.Bip32Derivation {
		if taproot || !bytes.Equal(
			derivation.PubKey, pubKey.SerializeCompressed(),
		) {

			return ErrConflictingInputMetadata
		}
	}

	for _, derivation := range input.TaprootBip32Derivation {
		if !taproot || len(derivation.LeafHashes) > 0 || !bytes.Equal(
			derivation.XOnlyPubKey, schnorr.SerializePubKey(pubKey),
		) {

			return ErrConflictingInputMetadata
		}
	}

	return nil
}

// fetchAndValidateUtxo fetches the wallet-owned UTXO and transaction details
// for a given input, and enforces lock rejection when allowLocked is false.
//
// This function serves as a crucial pre-check before decorating a PSBT input.
// It performs three key validation steps:
//  1. UTXO Lookup: It first attempts to fetch the wallet-owned UTXO using the
//     input's previous outpoint. If the UTXO is not found, it returns an
//     `ErrNotMine` error.
//  2. Lock Status Check: When `allowLocked` is false, it checks if the UTXO
//     has been locked and returns `ErrUtxoLocked` if so.
//  3. Transaction Lookup: It fetches the full parent transaction details needed
//     for SegWit v0 PSBT non-witness UTXO data.
//
// Only if all these checks pass, the function returns the full parent
// transaction (`*wire.MsgTx`) and the specific unspent transaction output
// (`*wire.TxOut`).
func (w *Wallet) fetchAndValidateUtxo(ctx context.Context, txIn *wire.TxIn,
	allowLocked bool) (*wire.MsgTx, *wire.TxOut, error) {

	outPoint := txIn.PreviousOutPoint

	utxoInfo, err := w.store.GetUtxo(ctx, db.GetUtxoQuery{
		WalletID: w.id,
		OutPoint: outPoint,
	})
	if errors.Is(err, db.ErrUtxoNotFound) {
		return nil, nil, fmt.Errorf("%w: %v", ErrNotMine, outPoint)
	}

	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch utxo: %w", err)
	}

	// Reject locked UTXOs on strict funding paths while letting standalone
	// DecorateInputs enrich pre-leased wallet outputs.
	if !allowLocked && utxoInfo.IsLocked {
		return nil, nil, fmt.Errorf("%w: %v", ErrUtxoLocked, outPoint)
	}

	txDetail, err := w.store.GetTxDetail(ctx, db.GetTxDetailQuery{
		WalletID: w.id,
		Txid:     outPoint.Hash,
	})
	if errors.Is(err, db.ErrTxNotFound) {
		return nil, nil, fmt.Errorf("%w: %v", ErrNotMine, outPoint)
	}

	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch tx details: %w",
			err)
	}

	// Now that we've confirmed we know about the UTXO, we'll proceed to
	// gather the rest of the information required to decorate the PSBT
	// input.
	tx, err := txFromDetail(*txDetail)
	if err != nil {
		return nil, nil, err
	}

	utxo, err := validatePsbtParentOutput(outPoint, utxoInfo, tx)
	if err != nil {
		return nil, nil, err
	}

	return tx, utxo, nil
}

// txFromDetail returns the decoded transaction for one store tx-detail record.
func txFromDetail(detail db.TxDetailInfo) (*wire.MsgTx, error) {
	if detail.MsgTx != nil {
		return detail.MsgTx, nil
	}

	var msgTx wire.MsgTx

	err := msgTx.Deserialize(bytes.NewReader(detail.SerializedTx))
	if err != nil {
		return nil, fmt.Errorf("deserialize tx %v: %w", detail.Hash, err)
	}

	return &msgTx, nil
}

// validatePsbtParentOutput returns the parent transaction output for the
// store-backed UTXO, ensuring the tx index and value match.
//
// The parent transaction output is canonical for PSBT decoration: it carries
// the full on-chain script the input must be spent against (e.g. the complete
// bare-multisig script), which can legitimately differ from the address script
// recorded in the UTXO row. For a wallet-owned bare-multisig/member credit the
// store keys the row against the matched member address, so comparing
// utxoInfo.PkScript against the parent output script would wrongly reject the
// input. Ownership is therefore established upstream by the store UTXO lookup
// in fetchAndValidateUtxo (the wallet owns the output because the store
// returned it), not by script equality here. Only the value is cross-checked
// against the on-chain output.
func validatePsbtParentOutput(outPoint wire.OutPoint,
	utxoInfo *db.UtxoInfo, tx *wire.MsgTx) (*wire.TxOut, error) {

	if uint64(outPoint.Index) >= uint64(len(tx.TxOut)) {
		return nil, fmt.Errorf("%w: tx %v output index %d",
			errTxOutputIndexOutOfRange, outPoint.Hash, outPoint.Index)
	}

	utxo := tx.TxOut[outPoint.Index]
	if utxo.Value != int64(utxoInfo.Amount) {
		return nil, fmt.Errorf("%w: %v", errUtxoParentMismatch,
			outPoint)
	}

	return utxo, nil
}

// FundPsbt performs coin selection and funds the PSBT.
//
// It executes the funding logic by:
//  1. Validation: Checking the `FundIntent` for consistency.
//  2. Creation: Converting the intent into a `TxIntent` and authoring it
//     through the shared `authorTxIntent` boundary, which selects inputs,
//     completes the transaction, and allocates one change address only when
//     positive, non-dust change is kept.
//  3. Population: Calling `populatePsbtPacket` to apply the selected inputs and
//     change output to the PSBT structure and sort it according to BIP 69.
//  4. Registration: Registering change kept by the funded packet from the
//     live tip. A registration failure returns no packet while the committed
//     change address stays in the wallet, and acquires no lease. Change for
//     NoChainSync accounts is not registered.
//  5. Reservation: Unless `FundIntent.NoLease` is true, atomically leasing the
//     packet's complete input set under a fresh random lease ID generated for
//     this attempt. Either every input is leased or none is, and no packet is
//     returned unless the attempt owns a lease on every input. When `NoLease`
//     is true, reservation is skipped, `FundResult.LeaseID` is zero, and the
//     caller is responsible for serializing concurrent coin selection or
//     acquiring custom leases afterward.
//
// When leasing is enabled (`!intent.NoLease`), the wallet owns lease ID
// generation so that two attempts can never share a lease owner: the Store
// renews an active lease held under the same ID, so a reused ID would let two
// attempts both reserve the same input.
//
// On success with leasing enabled, the caller owns unexpired leases for every
// input of the returned packet under `FundResult.LeaseID`. They expire on their
// own after a fixed wallet-defined duration, and the caller may release them
// earlier through ReleaseOutput with that ID. If the reservation commit is
// ambiguous, FundPsbt attempts to release every input under that ID before it
// returns, even if the caller has canceled, and then returns no result and a
// *FundReservationError, which matches ErrIndeterminateCommit, carries the
// lease ID and inputs, and wraps any release failure. Every other failure
// acquires no lease. With `FundIntent.NoLease` set, no lease is created,
// `FundResult.LeaseID` is zero, and the caller must serialize concurrent
// funding or acquire its own leases.
//
// A change address is committed only once input selection keeps a positive,
// non-dust change output. Funding that fails before that point, and packets
// without change, leave the change branch untouched. A failure after the
// commit, in completion, registration, decoration, or reservation, returns no
// result and leaves the committed address unused; it is not released. An
// ambiguous change allocation precedes any lease, so it returns an error
// matching ErrIndeterminateCommit that is not a *FundReservationError, and no
// result, without retrying.
//
// A caller-selected input that is already leased is refused with
// ErrUtxoNotEligible when it is checked during authoring. If another attempt
// leases it after that check, input decoration (or reservation, when leasing
// is enabled) refuses it with ErrOutputAlreadyLocked instead; `NoLease`
// callers do not hold a reservation lock after return and must protect the
// inputs themselves. Callers should treat both errors as an unavailable input.
//
// FundPsbt deliberately invokes the neutral authoring boundary instead of the
// public CreateTransaction wrapper. Their construction flow is identical
// today, but keeping the wrappers independent keeps each wrapper's change
// registration next to its own lease, cleanup, and publication obligations.
// Accepted funding finishes before return, including packet updates and any
// supplied coin selector, even if the caller cancels after admission.
func (w *Wallet) FundPsbt(ctx context.Context, intent *FundIntent) (
	*FundResult, error) {

	// Judge the packet before anything is consulted on its behalf. The
	// check reads the intent and nothing else, so a caller handed a
	// malformed packet back learns that without the wallet having asked
	// the syncer where it is.
	err := w.validateFundIntent(intent)
	if err != nil {
		return nil, err
	}

	err = w.state.canCreateTx()
	if err != nil {
		return nil, err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := fundPsbtReq{
		reqCtx:   reqCtx{ctx: ctx},
		intent:   intent,
		respChan: make(chan fundPsbtResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	resp := <-r.respChan

	return resp.result, resp.err
}

// handleFundPsbt completes its accepted operation with the caller's packet.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleFundPsbt(r fundPsbtReq) {
	// Everything from here on works on a clone. The caller's packet is
	// never the thing being rewritten, so however this ends, and however
	// far it got, the caller gets its own packet back exactly as it was.
	packet := clonePacket(r.intent.Packet)

	// Create a TxIntent from the FundIntent.
	txIntent := w.createTxIntent(packet, r.intent)

	err := normalizeAndValidateTxIntent(txIntent)
	if err != nil {
		r.respChan <- fundPsbtResp{err: err}

		return
	}

	// Author the transaction through the shared authoring boundary.
	authoredTx, changeAccount, change, err := w.authorTxIntent(
		r.ctx, txIntent, r.intent.InputWitnessSizes,
	)
	if err != nil {
		r.respChan <- fundPsbtResp{err: err}

		return
	}

	// Populate the PSBT packet with the new transaction details.
	packet, changeIndex, err := w.populatePsbtPacket(
		r.ctx, packet, authoredTx, r.intent.InputWitnessSizes,
	)

	// Another attempt can lease an input after authoring accepted it but
	// before decoration reads it. Report that as the same unavailable
	// input the reservation would refuse, keeping DecorateInputs' own
	// error unchanged.
	if errors.Is(err, ErrUtxoLocked) {
		err = fmt.Errorf("%w: %s", ErrOutputAlreadyLocked, err.Error())
	}

	if err != nil {
		r.respChan <- fundPsbtResp{err: err}

		return
	}

	// Register kept change before the caller can observe the packet. A
	// negative sorted index means authoring dropped the change output.
	err = w.watchAuthoredChange(
		r.ctx, int(changeIndex), changeAccount, change,
	)
	if err != nil {
		r.respChan <- fundPsbtResp{err: err}

		return
	}

	// When the caller opted out of wallet-managed input leases, skip
	// reservation and return the funded packet with a zero LeaseID.
	if r.intent.NoLease {
		r.respChan <- fundPsbtResp{result: &FundResult{
			Packet:      packet,
			ChangeIndex: changeIndex,
		}}

		return
	}

	// Draw this attempt's own lease owner only once it is about to
	// reserve, so an attempt that fails earlier never mints an ID.
	leaseID := newFundLeaseID()

	outPoints := make([]wire.OutPoint, 0, len(packet.UnsignedTx.TxIn))
	for _, txIn := range packet.UnsignedTx.TxIn {
		outPoints = append(outPoints, txIn.PreviousOutPoint)
	}

	// Reserve the complete input set last, so selection, authoring, and
	// chain calls stay outside the reservation transaction, an invalid
	// packet or failed registration never acquires a lease, and the
	// returned leases run a full duration from return.
	err = w.reserveFundingInputs(r.ctx, leaseID, outPoints)

	// An ambiguous commit may have leased the inputs, and no packet is
	// returned that would let the caller use them, so release them here.
	// The error still carries the lease ID and inputs for any release
	// that did not succeed.
	if errors.Is(err, ErrIndeterminateCommit) {
		cleanupErr := w.releaseFundingInputs(r.ctx, leaseID, outPoints)

		err = &FundReservationError{
			LeaseID: leaseID,
			Inputs:  outPoints,
			cause:   errors.Join(err, cleanupErr),
		}
	}

	if err != nil {
		r.respChan <- fundPsbtResp{err: err}

		return
	}

	r.respChan <- fundPsbtResp{result: &FundResult{
		Packet:      packet,
		ChangeIndex: changeIndex,
		LeaseID:     leaseID,
	}}
}

// newFundLeaseID draws a fresh, uniformly random lease ID for one funding
// attempt. A 256-bit random ID makes a collision with any other attempt's, or
// with a caller-chosen ReleaseOutput/LeaseOutput ID, negligible. The ID comes
// from crypto/rand because it is the capability that releases the leases, so
// it must not be predictable.
func newFundLeaseID() wtxmgr.LockID {
	var id wtxmgr.LockID

	// crypto/rand.Read never returns an error; it aborts the program if
	// the system source fails.
	_, _ = rand.Read(id[:])

	return id
}

// reserveFundingInputs atomically leases the funded packet's complete input
// set under the attempt's lease ID for the fixed funding duration.
//
// Coin selection skips leased outputs, but concurrent attempts can both see an
// input as free before either reserves it. The all-or-nothing Store write is
// the point where such a race is decided: the loser acquires no part of its
// set and gets no packet.
func (w *Wallet) reserveFundingInputs(ctx context.Context,
	leaseID wtxmgr.LockID, outPoints []wire.OutPoint) error {

	_, err := w.store.LeaseOutputs(ctx, db.LeaseOutputsParams{
		WalletID:  w.id,
		ID:        db.LockID(leaseID),
		OutPoints: outPoints,
		Duration:  fundLeaseDuration,
	})
	if err != nil {
		// On an ambiguous commit the leases may or may not exist, so
		// the result claims neither and is not retried or read back.
		return fmt.Errorf("reserve funding inputs: %w",
			translateLeaseErr(err))
	}

	return nil
}

// releaseFundingInputs releases the inputs of an ambiguous reservation under
// the attempt's lease ID before FundPsbt returns without a packet.
//
// Every outpoint is attempted even after an earlier release fails, and the
// failures are joined. The Store release is ownership-checked, so an input
// another attempt has since leased keeps that owner and is not a failure, and
// an input that is no longer a wallet UTXO has no lease left to release. A
// release whose own commit is ambiguous reports ErrIndeterminateCommit rather
// than success. Nothing is retried or read back.
//
// The releases run under a bounded context detached from the caller's
// cancellation: a caller that gave up still must not leave the inputs out of
// coin selection until the leases expire. The handler is joined by Stop, so
// cleanup finishes before the Store closes.
func (w *Wallet) releaseFundingInputs(ctx context.Context,
	leaseID wtxmgr.LockID, outPoints []wire.OutPoint) error {

	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx), fundCleanupTimeout,
	)
	defer cancel()

	errs := make([]error, 0, len(outPoints))
	for _, outPoint := range outPoints {
		err := w.store.ReleaseOutput(ctx, db.ReleaseOutputParams{
			WalletID: w.id,
			ID:       leaseID,
			OutPoint: outPoint,
		})
		if err == nil || errors.Is(err, db.ErrOutputUnlockNotAllowed) ||
			errors.Is(err, db.ErrUtxoNotFound) {

			continue
		}

		errs = append(errs, fmt.Errorf("release funding input %v: %w",
			outPoint, translateLeaseErr(err)))
	}

	return errors.Join(errs...)
}

// populatePsbtPacket updates the PSBT packet with the new transaction details,
// decorates the inputs, and handles the change output. It returns the modified
// packet and the index of the change output, or -1 if no change output was
// added. Imported script inputs must have a bound in witnessSizes that covers
// their revealed leaf data as well as the caller's eventual satisfaction.
func (w *Wallet) populatePsbtPacket(ctx context.Context, packet *psbt.Packet,
	authoredTx *txauthor.AuthoredTx,
	witnessSizes map[wire.OutPoint]uint32) (*psbt.Packet, int32, error) {

	// Take the caller's own records off the packet before the authored
	// transaction replaces the transaction they were attached to. Inputs
	// are keyed by outpoint and outputs by the position they were handed
	// to authoring at, since neither survives as a position in the result.
	callerTx := packet.UnsignedTx
	callerInputs := indexCallerInputs(packet)
	callerOutputs := packet.Outputs

	tx := authoredTx.Tx

	// The caller's transaction-level choices are the caller's. Authoring
	// resets the version and locktime to its own defaults and rebuilds
	// every input with a default sequence number, which would silently
	// undo a locktime the caller set, or its opt-in to replacement.
	tx.Version = callerTx.Version
	tx.LockTime = callerTx.LockTime

	packet.UnsignedTx = tx
	packet.Inputs = make([]psbt.PInput, len(tx.TxIn))

	for i, txIn := range tx.TxIn {
		caller, ok := callerInputs[txIn.PreviousOutPoint]
		if !ok {
			// An input the wallet selected itself, which keeps
			// authoring's own sequence number.
			continue
		}

		txIn.Sequence = caller.sequence

		// Check caller facts in shared decoration before restoration.
		// UTXO and known-origin metadata are still overwritten and
		// reconciled against the original indexed records below.
		packet.Inputs[i] = caller.pInput
	}

	// Authoring leaves the caller's outputs in their own order and swaps
	// its own change output into a random position among them. Mirroring
	// that one exchange onto the records keeps each caller's metadata with
	// the output it describes.
	outputs, err := changeSwappedOutputs(
		callerOutputs, authoredTx.ChangeIndex,
	)
	if err != nil {
		return nil, 0, err
	}

	packet.Outputs = outputs

	// With the new inputs in place, we'll decorate them with UTXO and
	// derivation information from the wallet. We set `skipUnknown` and
	// `allowLocked` to false because funding requires every input in the
	// `authoredTx` to be known and unlocked.
	spends, err := w.decorateInputs(ctx, packet, false, false)
	if err != nil {
		return nil, 0, err
	}

	// Only decoration knows which owned outputs are script imports.
	// Refuse an unbounded satisfaction before change registration or leases
	// can expose a transaction whose fee assumed a key-path witness.
	err = checkFundingWitnessSizes(packet, spends, witnessSizes)
	if err != nil {
		return nil, 0, err
	}

	// Decoration states what the wallet knows about each input. Now put
	// the caller's own input records back on top of it, which is also
	// where a caller that contradicted the wallet about its own coin is
	// refused.
	err = restoreInputMetadata(packet, callerInputs, spends)
	if err != nil {
		return nil, 0, err
	}

	// If a change output was created, we need to add its derivation
	// information to the corresponding PSBT output.
	if authoredTx.ChangeIndex >= 0 {
		err := w.addChangeOutputInfo(ctx, packet, authoredTx)
		if err != nil {
			return nil, 0, err
		}
	}

	// The PSBT specification recommends that inputs and outputs are
	// sorted, for privacy and standardization. Sorting moves the change
	// output, so its new index is read back off the output itself rather
	// than searched for by value.
	changeIndex, err := sortPacketAndFindChange(
		packet, authoredTx.ChangeIndex,
	)
	if err != nil {
		return nil, 0, err
	}

	return packet, changeIndex, nil
}

// addChangeOutputInfo is a helper function that adds the derivation information
// for a change output to a PSBT packet.
func (w *Wallet) addChangeOutputInfo(ctx context.Context, packet *psbt.Packet,
	authoredTx *txauthor.AuthoredTx) error {
	// First, we'll get the script information for the change output.
	changeScriptInfo, err := w.scriptForOutput(
		ctx, *authoredTx.Tx.TxOut[authoredTx.ChangeIndex],
	)
	if err != nil {
		return err
	}

	// We'll ensure that the change address is a public key address.
	if changeScriptInfo.PubKey == nil {
		return ErrChangeAddressNotManagedPubKey
	}

	// With the managed address, we can now create the PSBT output
	// information.
	changeOutputInfo, err := createOutputInfoFromAddressInfo(
		authoredTx.Tx.TxOut[authoredTx.ChangeIndex],
		changeScriptInfo.AddressInfo,
	)
	if err != nil {
		return err
	}

	// Finally, we'll add the change output information to the PSBT packet.
	packet.Outputs[authoredTx.ChangeIndex] = *changeOutputInfo

	return nil
}

// validateFundIntent performs a series of checks on a FundIntent to ensure it
// is well-formed and unambiguous. This function is called before any funding
// logic to ensure that the caller has provided a valid intent.
//
// The following checks are performed:
//  1. The intent must not be nil.
//  2. The PSBT packet must not be nil.
//  3. If the PSBT has no inputs (automatic coin selection mode), it must have
//     at least one output.
//  4. If the PSBT has inputs, a coin selection policy must not be specified
//     (mutual exclusivity).
func (w *Wallet) validateFundIntent(intent *FundIntent) error {
	// The intent must not be nil.
	if intent == nil {
		return ErrNilArguments
	}

	// The PSBT packet must not be nil.
	if intent.Packet == nil {
		return fmt.Errorf(
			"%w: psbt packet cannot be nil", ErrNilTxIntent,
		)
	}

	// The structural gate. Everything it rejects would otherwise be
	// discovered somewhere further in, after the wallet had already acted
	// on the packet.
	err := validateFundPacket(intent.Packet)
	if err != nil {
		return err
	}

	// If the PSBT has no inputs (automatic coin selection mode), it must
	// have at least one output.
	if len(intent.Packet.UnsignedTx.TxIn) == 0 &&
		len(intent.Packet.UnsignedTx.TxOut) == 0 {

		return ErrPacketOutputsMissing
	}

	// If the PSBT has inputs, a coin selection policy must not be
	// specified (mutual exclusivity).
	if len(intent.Packet.UnsignedTx.TxIn) > 0 && intent.Policy != nil {
		return ErrInputsAndPolicy
	}

	return nil
}

// createTxIntent creates a TxIntent from a FundIntent. This helper function
// acts as a pure adapter, translating the high-level funding request into a
// concrete transaction creation plan for the wallet's underlying `TxCreator`.
//
// It does not perform any database lookups or validation. The underlying
// `TxCreator` applies the default input policy when none is given and is
// responsible for validating the existence of a specified account.
//
// The function is responsible for two main pieces of logic:
//  1. Input Source Determination: It inspects the incoming PSBT. If it has no
//     inputs, it uses the `InputsPolicy` from the intent. If it has inputs,
//     it creates an `InputsManual` source.
//  2. Change Source Mapping: It directly maps the `FundIntent.ChangeSource`
//     to `TxIntent.ChangeSource`. Any default change source determination
//     (e.g., when `FundIntent.ChangeSource` is `nil`) is delegated to the
//     underlying `TxCreator`'s `determineChangeSource` method.
func (w *Wallet) createTxIntent(packet *psbt.Packet,
	intent *FundIntent) *TxIntent {

	// First, we'll copy the outputs from the PSBT packet to the TxIntent.
	// Copying a TxOut by value shares its script, so this reads the
	// wallet's own clone: the funded packet must not end up holding the
	// caller's script memory.
	outputs := make([]wire.TxOut, len(packet.UnsignedTx.TxOut))
	for i, txOut := range packet.UnsignedTx.TxOut {
		outputs[i] = *txOut
	}

	// The fee rate and label are passed through directly.
	txIntent := &TxIntent{
		Outputs: outputs,
		FeeRate: intent.FeeRate,
		Label:   intent.Label,
	}

	// Now, we'll determine the input source based on whether the PSBT
	// packet already contains inputs.
	if len(packet.UnsignedTx.TxIn) == 0 {
		// If the packet has no inputs, we'll use the policy-based input
		// source from the intent. This will trigger automatic coin
		// selection by the wallet.
		//
		// Leave Inputs unset for a nil policy. Assigning the nil pointer
		// would make the interface non-nil and skip the default policy.
		if intent.Policy != nil {
			txIntent.Inputs = intent.Policy
		}
	} else {
		// If the packet already has inputs, we'll use a manual input
		// source. This bypasses coin selection and tells the wallet to
		// use the exact inputs provided in the PSBT.
		utxos := make(
			[]wire.OutPoint, len(packet.UnsignedTx.TxIn),
		)
		for i, txIn := range packet.UnsignedTx.TxIn {
			utxos[i] = txIn.PreviousOutPoint
		}

		txIntent.Inputs = &InputsManual{
			UTXOs: utxos,
		}
	}

	// The change source is directly mapped from the FundIntent. If it is
	// nil, the underlying `TxCreator` will determine a default.
	txIntent.ChangeSource = intent.ChangeSource

	return txIntent
}

// SignPsbt adds partial signatures to the PSBT.
//
// It achieves this by:
//  1. Pre-computation: Creating a `PsbtPrevOutputFetcher` and calculating the
//     transaction sighashes once for efficiency.
//  2. Planning: Processing every input before signing any. SignPsbt checks
//     packet-local invariants first (rejecting disagreeing 1+1 raw pairs up
//     front), then filters derivations to local spendable keys without
//     mutating caller slices, skipping foreign, non-BIP44, missing-account,
//     and watch-only origins. Duplicate local origins, output mismatches,
//     and unsafe SIGHASH_SINGLE still fail. FinalizePsbt remains strict.
//  3. Signing: Looking up each planned key and generating the raw ECDSA or
//     Schnorr signature using the underlying `Signer`.
//
// The packet is validated, and every existing signature record must verify
// against its input or the call fails with ErrInvalidSignatureRecord. Records
// are checked against the prevout data the packet itself carries. Valid
// records are kept; one for the wallet's key means that input is not signed
// again. The packet is then signed as a copy: the caller's packet is updated
// only if the call succeeds.
//
// Accepted signing finishes before return, including partial signatures, even
// if the caller cancels after admission.
func (w *Wallet) SignPsbt(ctx context.Context, params *SignPsbtParams) (
	*SignPsbtResult, error) {

	err := w.state.canSign()
	if err != nil {
		return nil, err
	}

	if params == nil {
		return nil, ErrNilArguments
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := signPsbtReq{
		reqCtx:   reqCtx{ctx: ctx},
		params:   params,
		respChan: make(chan signPsbtResp, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return nil, err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	result := <-r.respChan

	return result.result, result.err
}

// handleSignPsbt completes its accepted operation with the caller's packet.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleSignPsbt(r signPsbtReq) {
	// Validate before cloning: cloning panics on the nil transaction
	// entries that validation refuses.
	err := validatePacket(r.params.Packet)
	if err != nil {
		r.respChan <- signPsbtResp{err: err}

		return
	}

	// Sign a clone, copied back to the caller only on success.
	packet := clonePacket(r.params.Packet)

	signedInputs, err := w.signPacket(
		r.ctx, packet, r.params.InputTweaks, false,
	)
	if err != nil {
		r.respChan <- signPsbtResp{err: err}

		return
	}

	*r.params.Packet = *packet

	// Finally, return the result, which includes the list of inputs that
	// were successfully signed and the caller's now (partially) signed
	// PSBT packet.
	r.respChan <- signPsbtResp{
		result: &SignPsbtResult{
			SignedInputs: signedInputs,
			Packet:       r.params.Packet,
		},
	}
}

// signPacket signs every input of a validated clone that the wallet can sign,
// and returns the indices it signed. The clone may be partly signed on error.
// With autoFinalize set, inputs are signed as autoSignable allows.
func (w *Wallet) signPacket(ctx context.Context, packet *psbt.Packet,
	tweaks map[int]KeyTweak, autoFinalize bool) ([]uint32, error) {

	// signedInputs will track the indices of all inputs that we
	// successfully sign during this operation. This is useful for callers
	// (e.g., LND) to know which inputs were partially signed by this
	// wallet.
	var signedInputs = make([]uint32, 0, len(packet.Inputs))

	// Before proceeding, we ensure that the PSBT inputs are in a state
	// that allows them to be signed. This check verifies that each input
	// has at least a WitnessUtxo or NonWitnessUtxo, which is crucial for
	// signature generation. If this check fails, it indicates a malformed
	// or incomplete PSBT that cannot be signed.
	err := psbt.InputsReadyToSign(packet)
	if err != nil {
		return nil, fmt.Errorf("psbt inputs not ready: %w", err)
	}

	// We create a `PrevOutputFetcher` to allow `txscript` to retrieve the
	// previous transaction outputs needed for sighash generation. This is
	// a critical component as the value and script of the UTXO being spent
	// are part of the data signed. Following this, we compute the
	// transaction's sighashes, which are integral to producing valid
	// signatures for each input.
	prevOutFetcher, err := PsbtPrevOutputFetcher(packet)
	if err != nil {
		return nil, fmt.Errorf("error creating prevOutFetcher: %w", err)
	}

	sigHashes := txscript.NewTxSigHashes(
		packet.UnsignedTx, prevOutFetcher,
	)

	// Existing records are kept and can stop an input being signed, so
	// they must verify first.
	err = authorizeSignRecords(packet, sigHashes, prevOutFetcher)
	if err != nil {
		return nil, err
	}

	// Plan every input before signing any, so a problem with one input is
	// reported before another is signed.
	plans, err := w.planPsbtInputs(
		ctx, packet, sigHashes, tweaks, autoFinalize,
	)
	if err != nil {
		return nil, err
	}

	// Iterate through each planned input. For each one, we attempt to
	// sign it if the wallet can provide the necessary key material. This
	// loop handles both Taproot (SegWit v1) and legacy/SegWit v0 inputs,
	// adapting the signing process accordingly.
	for _, plan := range plans {
		signed, err := w.signPlannedInput(ctx, packet, plan)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", plan.idx, err)
		}

		if signed {
			// If signing was successful, we record the index of
			// this input as one that the wallet has contributed a
			// signature to.
			//
			// We convert the index (int) to uint32. This is safe
			// because a Bitcoin transaction is strictly bounded by
			// the block size limit.
			signedInputs = append(signedInputs, uint32(plan.idx))
		}
	}

	return signedInputs, nil
}

// psbtSignPlan is the signature one input is to receive, settled before any
// input is signed.
type psbtSignPlan struct {
	// idx is the index of the input being signed.
	idx int

	// params is everything the signer needs except the key.
	params *RawSigParams

	// signer is the key, as the emitted record names it, that the
	// derived and tweaked key must be.
	signer []byte

	// basePub optionally caches the untweaked vault public key resolved
	// during planning so signing does not repeat a vault PubKey lookup.
	basePub *btcec.PublicKey

	// apply adds the produced signature to the planned input.
	apply func(pInput *psbt.PInput, sig RawSignature)

	// keyCommitted is true when the output commits to the signer key
	// alone: a key-hash output, or a Taproot key path with the signer as
	// the internal key.
	keyCommitted bool
}

// planPsbtInputs plans every input the wallet will sign, without signing any.
// It reads only public keys: a tweaked Taproot input's base key through the
// vault and, for FinalizePsbt, the account key derivesRecordKey checks.
func (w *Wallet) planPsbtInputs(ctx context.Context, packet *psbt.Packet,
	sigHashes *txscript.TxSigHashes, tweaks map[int]KeyTweak,
	autoFinalize bool) ([]*psbtSignPlan, error) {

	err := validatePsbtTweaks(tweaks, len(packet.Inputs))
	if err != nil {
		return nil, err
	}

	if autoFinalize {
		return w.planFinalizePsbtInputs(ctx, packet, sigHashes, tweaks)
	}

	// Pass 1 validates packet-local invariants across every input before
	// Pass 2 performs any vault key lookups.
	utxos, err := precheckSignPsbtInputs(packet, tweaks)
	if err != nil {
		return nil, err
	}

	plans := make([]*psbtSignPlan, 0, len(packet.Inputs))
	for i, utxo := range utxos {
		if utxo == nil {
			continue
		}

		plan, sign, err := w.planFilteredInput(
			ctx, packet, i, utxo, sigHashes, tweaks[i],
		)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}

		if sign {
			plans = append(plans, plan)
		}
	}

	return plans, nil
}

// validatePsbtTweaks rejects any InputTweaks entry targeting an out-of-range
// input index before input planning starts.
func validatePsbtTweaks(tweaks map[int]KeyTweak, inputCount int) error {
	for i := range tweaks {
		if i < 0 || i >= inputCount {
			return fmt.Errorf("%w: tweak for input %d of %d",
				ErrInvalidSignParam, i, inputCount)
		}
	}

	return nil
}

// planFinalizePsbtInputs runs strict single-origin planning for FinalizePsbt
// and verifies derived account keys before any signing occurs.
func (w *Wallet) planFinalizePsbtInputs(ctx context.Context,
	packet *psbt.Packet, sigHashes *txscript.TxSigHashes,
	tweaks map[int]KeyTweak) ([]*psbtSignPlan, error) {

	plans := make([]*psbtSignPlan, 0, len(packet.Inputs))
	for i := range packet.Inputs {
		plan, sign, err := w.planPsbtInput(
			ctx, packet, i, sigHashes, tweaks,
		)

		sign, err = autoSignable(&packet.Inputs[i], plan, sign, err)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}

		if sign {
			plans = append(plans, plan)
		}
	}

	// Every input is planned before any public key is derived, so an input
	// FinalizePsbt refuses fails before any key access.
	return w.recordKeyPlans(ctx, plans)
}

// precheckSignPsbtInputs runs packet-local prechecks for every SignPsbt input,
// returning the resolved prevout per candidate input (or nil when skipped).
func precheckSignPsbtInputs(packet *psbt.Packet,
	tweaks map[int]KeyTweak) ([]*wire.TxOut, error) {

	utxos := make([]*wire.TxOut, len(packet.Inputs))
	for i := range packet.Inputs {
		utxo, keep, err := precheckSignPsbtInput(packet, i, tweaks[i])
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}

		if keep {
			utxos[i] = utxo
		}
	}

	return utxos, nil
}

// precheckSignPsbtInput validates packet-local invariants before any vault
// lookup, returning keep=false when input idx can be skipped immediately.
func precheckSignPsbtInput(packet *psbt.Packet, idx int,
	tweak KeyTweak) (*wire.TxOut, bool, error) {

	pInput := &packet.Inputs[idx]
	if shouldSkipInput(pInput, idx) {
		return nil, false, nil
	}

	utxo, err := fetchPsbtUtxo(packet, idx)
	if err != nil {
		return nil, false, err
	}

	// Refuse disagreeing 1+1 origins before any vault reads.
	tap, bip := pInput.TaprootBip32Derivation, pInput.Bip32Derivation
	if len(tap) == 1 && len(bip) == 1 && !originsAgree(bip[0], tap[0]) {
		return nil, false, ErrAmbiguousDerivation
	}

	err = checkSignPsbtSighash(packet, idx, utxo)
	if err != nil {
		return nil, false, err
	}

	// Fast-skip untweaked single-origin inputs that already carry a
	// signature so repeated SignPsbt calls avoid vault lookups.
	if tweak == (KeyTweak{}) && singleOriginSigned(pInput, utxo) {
		return nil, false, nil
	}

	return utxo, true, nil
}

// checkSignPsbtSighash rejects unsafe SIGHASH_SINGLE on Taproot or parsed
// ECDSA (legacy and segwit v0) inputs while deferring scriptless foreign
// inputs to Pass 2.
func checkSignPsbtSighash(packet *psbt.Packet, idx int,
	utxo *wire.TxOut) error {

	pInput := &packet.Inputs[idx]
	tap, bip := pInput.TaprootBip32Derivation, pInput.Bip32Derivation
	isTap := len(bip) == 0 || txscript.IsPayToTaproot(utxo.PkScript)

	if len(tap) > 0 && isTap {
		return refuseSingleWithoutOutput(packet, idx)
	}

	if len(bip) > 0 {
		_, err := ecdsaScriptFor(pInput, utxo)
		if err == nil {
			return refuseSingleWithoutOutput(packet, idx)
		}
	}

	return nil
}

// singleOriginSigned reports whether an untweaked single-origin (or agreeing
// 1+1) input already carries a signature so Pass 1 skips vault lookup.
func singleOriginSigned(pInput *psbt.PInput, utxo *wire.TxOut) bool {
	tap, bip := pInput.TaprootBip32Derivation, pInput.Bip32Derivation
	if len(tap) > 1 || len(bip) > 1 {
		return false
	}

	isTap := len(bip) == 0 || txscript.IsPayToTaproot(utxo.PkScript)
	if len(tap) == 1 && isTap {
		if len(tap[0].LeafHashes) == 0 {
			return len(pInput.TaprootKeySpendSig) > 0
		}

		return len(tap[0].LeafHashes) == 1 &&
			checkTaprootScriptSpendSig(
				pInput, tap[0].XOnlyPubKey,
				tap[0].LeafHashes[0],
			) != nil
	}

	return slices.ContainsFunc(
		pInput.PartialSigs, func(s *psbt.PartialSig) bool {
			return bytes.Equal(s.PubKey, bip[0].PubKey)
		},
	)
}

// planFilteredInput resolves spendable local origins for input idx without
// mutating caller slices and builds a signing plan via shared origin helpers.
func (w *Wallet) planFilteredInput(ctx context.Context, packet *psbt.Packet,
	idx int, utxo *wire.TxOut, sigHashes *txscript.TxSigHashes,
	tweak KeyTweak) (*psbtSignPlan, bool, error) {

	tap, bip, path, pub, err := w.resolveLocalOrigin(ctx, &packet.Inputs[idx])
	if err != nil || (tap == nil && bip == nil) {
		return nil, false, err
	}

	var plan *psbtSignPlan
	if tap != nil && (bip == nil || txscript.IsPayToTaproot(utxo.PkScript)) {
		plan, err = w.planTaprootOrigin(
			ctx, packet, idx, utxo, sigHashes, tap, path, pub, tweak,
		)
	} else {
		plan, err = w.planBip32Origin(
			packet, idx, utxo, sigHashes, bip, path, pub, tweak,
		)
	}

	if err != nil {
		if shouldSkipSigningError(err, idx) {
			return nil, false, nil
		}

		return nil, false, err
	}

	return plan, true, nil
}

// resolveLocalOrigin filters Taproot and BIP32 derivation slices to at most
// one spendable local wallet origin per family without mutating slices.
func (w *Wallet) resolveLocalOrigin(ctx context.Context,
	pInput *psbt.PInput) (*psbt.TaprootBip32Derivation,
	*psbt.Bip32Derivation, BIP32Path, *btcec.PublicKey, error) {

	cache := make(map[BIP32Path]*btcec.PublicKey)

	tap, tapPath, tapPub, err := matchLocalOrigin(
		ctx, w, pInput.TaprootBip32Derivation,
		func(d *psbt.TaprootBip32Derivation) ([]uint32, []byte) {
			return d.Bip32Path, d.XOnlyPubKey
		}, ErrUnsupportedMultipleTaprootDerivation, cache,
	)
	if err != nil {
		return nil, nil, BIP32Path{}, nil, err
	}

	bip, bipPath, bipPub, err := matchLocalOrigin(
		ctx, w, pInput.Bip32Derivation,
		func(d *psbt.Bip32Derivation) ([]uint32, []byte) {
			return d.Bip32Path, d.PubKey
		}, ErrUnsupportedMultipleBip32Derivation, cache,
	)
	if err != nil {
		return nil, nil, BIP32Path{}, nil, err
	}

	if tap != nil {
		// originsAgree guarantees matching path and key, so sharing
		// tapPath and tapPub is lossless for either branch.
		if bip != nil && !originsAgree(bip, tap) {
			return nil, nil, BIP32Path{}, nil, ErrAmbiguousDerivation
		}

		return tap, bip, tapPath, tapPub, nil
	}

	return nil, bip, bipPath, bipPub, nil
}

// matchLocalOrigin scans records for spendable local wallet keys, returning
// the sole match or dupErr when more than one record belongs to this wallet.
func matchLocalOrigin[T comparable](ctx context.Context, w *Wallet, records []T,
	fields func(T) ([]uint32, []byte), dupErr error,
	cache map[BIP32Path]*btcec.PublicKey) (T, BIP32Path, *btcec.PublicKey,
	error) {

	var (
		matched, zero T
		mPath         BIP32Path
		mPub          *btcec.PublicKey
	)

	for _, d := range records {
		rawPath, key := fields(d)

		path, pub, err := w.lookupLocalSigningKey(ctx, rawPath, cache)
		if err != nil {
			return zero, BIP32Path{}, nil, err
		}

		// Filter unowned or unspendable records before duplicate checks.
		if pub == nil || !recordKeyIs(key, pub) {
			continue
		}

		if matched != zero {
			return zero, BIP32Path{}, nil, dupErr
		}

		matched, mPath, mPub = d, path, pub
	}

	return matched, mPath, mPub, nil
}

// lookupLocalSigningKey resolves raw through the vault, caching results per
// input (nil for missing or watch-only paths).
func (w *Wallet) lookupLocalSigningKey(ctx context.Context, raw []uint32,
	cache map[BIP32Path]*btcec.PublicKey) (BIP32Path, *btcec.PublicKey, error) {

	path, err := w.parseBip32Path(raw)
	if errors.Is(err, ErrInvalidBip32Path) {
		return BIP32Path{}, nil, nil
	}

	if err != nil {
		return BIP32Path{}, nil, err
	}

	if pub, ok := cache[path]; ok {
		return path, pub, nil
	}

	pub, err := w.signingPubKey(ctx, path)
	if errors.Is(err, ErrAccountNotInStore) ||
		errors.Is(err, ErrWatchOnlyAccount) {

		cache[path] = nil

		return path, nil, nil
	}

	if err != nil {
		return BIP32Path{}, nil, err
	}

	cache[path] = pub

	return path, pub, nil
}

// recordKeyPlans keeps the auto-sign plans whose record names the key the
// wallet derives at its path, as derivesRecordKey decides.
func (w *Wallet) recordKeyPlans(ctx context.Context,
	plans []*psbtSignPlan) ([]*psbtSignPlan, error) {

	signable := plans[:0]
	for _, plan := range plans {
		sign, err := w.derivesRecordKey(ctx, plan)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", plan.idx, err)
		}

		if sign {
			signable = append(signable, plan)
		}
	}

	return signable, nil
}

// derivesRecordKey checks, from the account's public key, that the wallet
// derives the key an auto-signed input's record names at its path. A record
// naming another key, such as a tweaked one, fails before the vault is asked
// for the key. A lookup failure is skipped as SignPsbt skips it, through
// shouldSkipSigningError.
func (w *Wallet) derivesRecordKey(ctx context.Context,
	plan *psbtSignPlan) (bool, error) {

	key, err := w.derivePathPubKey(ctx, plan.params.Path)
	if err != nil {
		err = fmt.Errorf("%w: %w", errComputeRawSig, err)
		if shouldSkipSigningError(err, plan.idx) {
			return false, nil
		}

		return false, err
	}

	if !recordKeyIs(plan.signer, key) {
		return false, fmt.Errorf("%w: %w: derivation key is not the "+
			"wallet's key at its path", ErrInputNeedsSignature,
			ErrSigningKeyMismatch)
	}

	return true, nil
}

// planPsbtInput plans the signature for a single input of the PSBT. It returns
// true if the input is to be signed, false if it was skipped (e.g. already
// signed or not ours), and an error if the input is invalid.
func (w *Wallet) planPsbtInput(ctx context.Context, packet *psbt.Packet, i int,
	sigHashes *txscript.TxSigHashes,
	tweaks map[int]KeyTweak) (*psbtSignPlan, bool, error) {

	pInput := &packet.Inputs[i]

	// First, we check if the current input should be skipped. This
	// helper function identifies inputs that are already finalized
	// or lack any derivation information (meaning we don't own the
	// key or it's not intended for us to sign). Skipping these
	// allows the wallet to focus on relevant inputs and gracefully
	// handle multi-signer PSBTs.
	if shouldSkipInput(pInput, i) {
		return nil, false, nil
	}

	// Validate the derivation information to ensure we have an
	// unambiguous signing path. Our policy enforces that an input
	// should not contain conflicting Taproot and BIP32 derivation
	// paths, nor multiple paths of the same type. This prevents
	// misinterpretations and ensures deterministic signing.
	isTaproot, err := validateDerivation(pInput, i)
	if err != nil {
		return nil, false, err
	}

	// Matching records can also accompany a SegWit v0 pay-join input. The
	// actual prevout determines which of the reconciled origins to use.
	if isTaproot && len(pInput.Bip32Derivation) != 0 {
		utxo, err := fetchPsbtUtxo(packet, i)
		if err != nil {
			return nil, false, err
		}

		isTaproot = txscript.IsPayToTaproot(utxo.PkScript)
	}

	// Based on the validated derivation information, we dispatch
	// the planning task to the appropriate helper function. If the
	// input is identified as Taproot, we use
	// `planTaprootPsbtInput`; otherwise, we assume it's a legacy
	// or SegWit v0 input and use `planBip32PsbtInput`.
	var plan *psbtSignPlan
	if isTaproot {
		plan, err = w.planTaprootPsbtInput(
			ctx, packet, i, sigHashes, tweaks[i],
		)
	} else {
		plan, err = w.planBip32PsbtInput(
			packet, i, sigHashes, tweaks[i],
		)
	}

	// If an error occurred during planning, we first check if it's
	// an error that permits us to skip the current input (e.g., if
	// it is already signed, or its derivation uses a purpose we
	// don't sign for). If the error is *not* skippable, it
	// indicates a critical issue, and we return it immediately.
	if err != nil {
		if shouldSkipSigningError(err, i) {
			return nil, false, nil
		}

		return nil, false, err
	}

	return plan, true, nil
}

// autoSignable decides, from SignPsbt's plan for an input, whether
// FinalizePsbt signs it. Only a key the output commits to alone is signed,
// with no tweak. Any other input the wallet holds a derivation for must
// already carry a signature or final script; authorizeSignRecords verifies the
// signatures and executeFinalScripts the final scripts. Only an output paying
// another key reports ErrInputNeedsSignature; other planning errors are
// returned as they are.
func autoSignable(pInput *psbt.PInput, plan *psbtSignPlan, sign bool,
	err error) (bool, error) {

	if err == nil && !sign {
		return false, nil
	}

	if inputIsSigned(pInput) {
		return false, nil
	}

	switch {
	case err == nil && plan.keyCommitted:
		return true, nil

	case err == nil:
		return false, fmt.Errorf("%w: output does not pay the key "+
			"directly", ErrInputNeedsSignature)

	case errors.Is(err, errKeyNotPaid):
		return false, fmt.Errorf("%w: %w", ErrInputNeedsSignature, err)

	default:
		return false, err
	}
}

// parseBip32Path parses a raw derivation path (sequence of uint32s) and
// verifies that it conforms to the BIP44-like hierarchy structure
// (m / purpose' / coin_type' / account' / branch / index) used by this wallet.
//
// It enforces the following wallet-specific constraints (based on BIP44/49/84
// conventions):
//  1. Path length must be exactly 5.
//  2. First 3 elements must be hardened.
//
// The coin type identifies a stored account scope, independently of the
// address network. Signing resolves the exact scope and account from storage.
//
// NOTE: While the underlying cryptographic derivation is defined by BIP32, the
// specific requirement for a 5-level path with hardened prefixes is strictly a
// convention of the BIP44/49/84/86 standards, not a constraint of BIP32
// itself.
//
// Returns `ErrInvalidBip32Path` if the path is invalid.
func (w *Wallet) parseBip32Path(path []uint32) (BIP32Path, error) {
	// The BIP32 path must have exactly 5 elements:
	// m / purpose' / coin_type' / account' / branch / index
	if len(path) != BIP32PathLength {
		return BIP32Path{}, fmt.Errorf("%w: length %d",
			ErrInvalidBip32Path, len(path))
	}

	// The first 3 elements (Purpose, CoinType, Account) must be hardened.
	// We check this by verifying they are >= HardenedKeyStart.
	for i := range 3 {
		if path[i] < hdkeychain.HardenedKeyStart {
			return BIP32Path{}, fmt.Errorf("%w: element %d not "+
				"hardened", ErrInvalidBip32Path, i)
		}
	}

	// Helper to extract values (remove hardened flag).
	purpose := path[0] - hdkeychain.HardenedKeyStart
	coinType := path[1] - hdkeychain.HardenedKeyStart
	account := path[2] - hdkeychain.HardenedKeyStart
	branch := path[3]
	index := path[4]

	scope := waddrmgr.KeyScope{
		Purpose: purpose,
		Coin:    coinType,
	}

	bip32Path := BIP32Path{
		KeyScope: scope,
		DerivationPath: waddrmgr.DerivationPath{
			// InternalAccount is the wallet's database account
			// number that both the legacy DeriveFromKeyPath and
			// the SQL account-secret lookup key on. Leaving it
			// unset always resolves account 0, so a PSBT for a
			// non-zero account would otherwise sign with the wrong
			// key or fail to find one.
			InternalAccount: account,
			Account:         account,
			Branch:          branch,
			Index:           index,
		},
	}

	return bip32Path, nil
}

// shouldSkipInput determines whether the input at the given index should be
// skipped during the signing process.
//
// It checks for two conditions:
//  1. If the input already has a final script sig or witness, it is
//     considered complete and is skipped.
//  2. If the input lacks any derivation information (both Taproot and BIP32),
//     it implies that the wallet does not have the key to sign it, so it is
//     skipped.
func shouldSkipInput(pInput *psbt.PInput, idx int) bool {
	// Skip if already finalized.
	if inputIsFinal(pInput) {
		log.Debugf("Skipping input %d: already has final script", idx)

		return true
	}

	// Check if we have any derivation info.
	tapCount := len(pInput.TaprootBip32Derivation)
	bip32Count := len(pInput.Bip32Derivation)

	if tapCount == 0 && bip32Count == 0 {
		// No derivation info, so we can't sign this input. We skip it
		// silently, assuming it's not ours or not meant to be signed
		// by us.
		log.Debugf("Skipping input %d: no derivation info", idx)

		return true
	}

	return false
}

// shouldSkipSigningError determines whether a signing error should be skipped
// (logged and ignored) or returned as a fatal error.
//
// It handles cases typical in collaborative workflows where an input might
// belong to another signer, already be signed, or use an unknown derivation
// scheme.
func shouldSkipSigningError(err error, idx int) bool {
	// If the input is already signed, we can just skip it.
	if errors.Is(err, errAlreadySigned) {
		log.Debugf("Skipping input %d: already signed", idx)
		return true
	}

	// In a collaborative PSBT workflow, the transaction may contain inputs
	// that belong to other parties. Skip only explicit ownership failures;
	// operational Store, vault, tweaking and signing errors must reach the
	// caller.
	missingSigningKey := errors.Is(err, ErrAccountNotInStore) ||
		errors.Is(err, ErrWatchOnlyAccount)
	if errors.Is(err, errComputeRawSig) && missingSigningKey {
		log.Debugf("Skipping input %d: %v", idx, err)
		return true
	}

	return false
}

// originsAgree reports whether a BIP32 derivation record and a Taproot BIP32
// derivation record describe the exact same compressed key, BIP32 path, and
// master key fingerprint.
func originsAgree(bip *psbt.Bip32Derivation,
	tap *psbt.TaprootBip32Derivation) bool {

	return len(bip.PubKey) == btcec.PubKeyBytesLenCompressed &&
		bytes.Equal(bip.PubKey[1:], tap.XOnlyPubKey) &&
		slices.Equal(bip.Bip32Path, tap.Bip32Path) &&
		bip.MasterKeyFingerprint == tap.MasterKeyFingerprint
}

// validateDerivation inspects the derivation information for the input and
// ensures it conforms to the supported signing modes.
//
// It enforces the following rules:
//  1. Only one derivation path per type is supported.
//  2. Simultaneous Taproot and BIP32 records must describe the same origin.
//     Matching records select Taproot signing; conflicting records fail.
//
// It returns a boolean indicating whether the input is a Taproot input (true)
// or a legacy/SegWit input (false), and an error if the validation fails.
func validateDerivation(pInput *psbt.PInput, idx int) (bool, error) {
	tapCount := len(pInput.TaprootBip32Derivation)
	bip32Count := len(pInput.Bip32Derivation)

	if tapCount > 1 {
		return false, fmt.Errorf("input %d: %w", idx,
			ErrUnsupportedMultipleTaprootDerivation)
	}

	if bip32Count > 1 {
		return false, fmt.Errorf("input %d: %w", idx,
			ErrUnsupportedMultipleBip32Derivation)
	}

	if tapCount == 1 && bip32Count == 1 {
		// A redundant compressed-key record is unambiguous only when its
		// x-only key, complete path and root fingerprint agree. Preserve
		// both records for callers while choosing Taproot signing.
		tap := pInput.TaprootBip32Derivation[0]
		bip := pInput.Bip32Derivation[0]

		if !originsAgree(bip, tap) {
			return false, fmt.Errorf("input %d: %w", idx,
				ErrAmbiguousDerivation)
		}
	}

	// If we have Taproot info, it's a Taproot input.
	return tapCount == 1, nil
}

// fetchPsbtUtxo extracts the UTXO for the given input index from the PSBT
// packet. It prioritizes the WitnessUtxo if present, otherwise falls back to
// the NonWitnessUtxo.
//
// NOTE: While psbt.InputsReadyToSign guarantees that at least one of these
// fields is set, this function performs additional checks and returns an error
// if the UTXO information is missing or the index is out of bounds, preventing
// panics on malformed packets.
func fetchPsbtUtxo(packet *psbt.Packet, idx int) (*wire.TxOut, error) {
	if idx >= len(packet.Inputs) {
		return nil, fmt.Errorf("%w: psbt input index %d",
			ErrIndexOutOfBounds, idx)
	}

	pInput := &packet.Inputs[idx]

	if pInput.WitnessUtxo != nil {
		return pInput.WitnessUtxo, nil
	}

	if pInput.NonWitnessUtxo == nil {
		return nil, fmt.Errorf("%w: %d",
			ErrInputMissingUtxoInfo, idx)
	}

	if idx >= len(packet.UnsignedTx.TxIn) {
		return nil, fmt.Errorf("%w: psbt input index %d for "+
			"UnsignedTx inputs", ErrIndexOutOfBounds, idx)
	}

	prevIdx := packet.UnsignedTx.TxIn[idx].PreviousOutPoint.Index

	if int(prevIdx) >= len(pInput.NonWitnessUtxo.TxOut) {
		return nil, fmt.Errorf("%w: input %d prevOut index %d",
			ErrIndexOutOfBounds, idx, prevIdx)
	}

	return pInput.NonWitnessUtxo.TxOut[prevIdx], nil
}

// checkTaprootScriptSpendSig checks if a Taproot script-path signature by
// xOnlyKey already exists for the given leaf. It returns errAlreadySigned, if
// a matching signature is found, otherwise nil.
func checkTaprootScriptSpendSig(pInput *psbt.PInput,
	xOnlyKey, leafHash []byte) error {

	for _, sig := range pInput.TaprootScriptSpendSig {
		if bytes.Equal(sig.XOnlyPubKey, xOnlyKey) &&
			bytes.Equal(sig.LeafHash, leafHash) {

			return errAlreadySigned
		}
	}

	return nil
}

// addTaprootSigToPInput adds the generated signature to the PSBT input, as a
// script-path record under xOnlyKey and leafHash for a script-path spend. The
// signature already ends in its sighash byte when the type is not
// SIGHASH_DEFAULT.
//
// NOTE: This method modifies the `pInput` in-place.
func addTaprootSigToPInput(pInput *psbt.PInput, sig []byte,
	sighashType txscript.SigHashType, details TaprootSpendDetails,
	xOnlyKey, leafHash []byte) {

	if details.SpendPath == KeyPathSpend {
		pInput.TaprootKeySpendSig = sig
	} else {
		// The record carries the sighash in its own field and
		// serializes it after the signature.
		tsSig := &psbt.TaprootScriptSpendSig{
			XOnlyPubKey: xOnlyKey,
			LeafHash:    leafHash,
			Signature:   sig[:schnorr.SignatureSize],
			SigHash:     sighashType,
		}
		pInput.TaprootScriptSpendSig = append(
			pInput.TaprootScriptSpendSig, tsSig,
		)
	}
}

// addBip32SigToPInput adds the generated signature by pubKey to the PSBT
// input for non-Taproot (Legacy/SegWit) inputs.
//
// NOTE: This method modifies the `pInput` in-place.
func addBip32SigToPInput(pInput *psbt.PInput, sig []byte,
	sighashType txscript.SigHashType, pubKey []byte, witness bool) {

	// Append sighash type if needed (SegWit v0).
	if witness {
		sig = append(sig, byte(sighashType))
	}

	pInput.PartialSigs = append(pInput.PartialSigs,
		&psbt.PartialSig{
			PubKey:    pubKey,
			Signature: sig,
		},
	)
}

// createTaprootSpendDetails determines the signing method (Key Path vs Script
// Path) and constructs the necessary details for generating a Taproot
// signature.
//
// It inspects the derivation info and the PSBT input to decide:
//  1. Key Path Spend: If `LeafHashes` is empty, it assumes a key path spend.
//     It validates that the input hasn't already been signed with a key path
//     signature.
//  2. Script Path Spend: If `LeafHashes` has exactly one entry, it assumes a
//     script path spend. It validates the presence and correctness of the
//     corresponding `TaprootLeafScript` and checks if a signature for this
//     specific leaf and key already exists.
//
// Returns `ErrUnsupportedTaprootLeafCount` if `LeafHashes` has more than 1
// entry.
// Returns `ErrMissingTaprootLeafScript` or `ErrTaprootLeafHashMismatch` for
// invalid script path state.
// Returns `errAlreadySigned` if a valid signature already exists for the
// target path, by xOnlyKey on the script path.
func createTaprootSpendDetails(pInput *psbt.PInput,
	tapDerivation *psbt.TaprootBip32Derivation, xOnlyKey []byte) (
	TaprootSpendDetails, error) {

	var details TaprootSpendDetails

	nLeafHashes := len(tapDerivation.LeafHashes)
	switch nLeafHashes {
	// Case 1: Key Path Spend.
	// A non-empty merkle root means we committed to a taproot hash
	// that we need to use in the tap tweak. If LeafHashes is empty, it
	// means we are signing for the internal key (Key Path).
	case 0:
		// If a Merkle Root is provided, it must be exactly 32 bytes.
		if len(pInput.TaprootMerkleRoot) > 0 &&
			len(pInput.TaprootMerkleRoot) != sha256.Size {

			return details, fmt.Errorf("%w: expected %d, got %d",
				ErrInvalidTaprootMerkleRootLength,
				sha256.Size, len(pInput.TaprootMerkleRoot))
		}

		details = TaprootSpendDetails{
			SpendPath: KeyPathSpend,
			Tweak:     pInput.TaprootMerkleRoot,
		}

		// Check if we have already signed this input.
		if len(pInput.TaprootKeySpendSig) > 0 {
			return details, errAlreadySigned
		}

	// Case 2: Script Path Spend (Single Leaf).
	// Currently, we only support signing for one leaf at a time.
	case 1:
		// If we're supposed to be signing for a leaf hash, we also
		// expect the leaf script that hashes to that hash in the
		// appropriate field.
		if len(pInput.TaprootLeafScript) != 1 {
			return details, fmt.Errorf("%w: expected 1, got %d",
				ErrMissingTaprootLeafScript,
				len(pInput.TaprootLeafScript))
		}

		leafScript := pInput.TaprootLeafScript[0]
		leaf := txscript.TapLeaf{
			LeafVersion: leafScript.LeafVersion,
			Script:      leafScript.Script,
		}
		h := leaf.TapHash()

		// Verify that the calculated hash of the provided script
		// matches the leaf hash specified in the derivation info.
		if !bytes.Equal(h[:], tapDerivation.LeafHashes[0]) {
			return details, ErrTaprootLeafHashMismatch
		}

		details = TaprootSpendDetails{
			SpendPath:     ScriptPathSpend,
			WitnessScript: leafScript.Script,
		}

		// Check if we have already signed this input.
		err := checkTaprootScriptSpendSig(
			pInput, xOnlyKey, tapDerivation.LeafHashes[0],
		)
		if err != nil {
			return details, err
		}

	default:
		return details, fmt.Errorf("%w: %d",
			ErrUnsupportedTaprootLeafCount, nLeafHashes)
	}

	return details, nil
}

// createBip32SpendDetails constructs the spending details required for a
// signature by pubKey over a resolved ECDSA script.
//
// Returns `errAlreadySigned` if the input already holds a signature by pubKey.
func createBip32SpendDetails(pInput *psbt.PInput,
	scriptCtx ecdsaScriptContext, pubKey []byte) (SpendDetails, error) {

	// Check if we have already signed this input.
	for _, sig := range pInput.PartialSigs {
		if bytes.Equal(sig.PubKey, pubKey) {
			return nil, errAlreadySigned
		}
	}

	if scriptCtx.witness {
		return SegwitV0SpendDetails{WitnessScript: scriptCtx.script}, nil
	}

	return LegacySpendDetails{RedeemScript: scriptCtx.script}, nil
}

// planTaprootPsbtInput plans the signature for a single Taproot input of a
// PSBT, without signing it.
//
// It performs the following steps:
//  1. Parses the BIP32 derivation path to ensure it is valid.
//  2. Applies the tweak to the key the wallet derives at the path, read
//     through the vault's public key lookup, after checking that the
//     derivation record names it. The vault serves hardened children and
//     reports a missing or watch-only account first, so such an input is
//     skipped as another signer's.
//  3. Determines the specific spending path (Key Path vs Script Path) using
//     createTaprootSpendDetails.
//  4. Checks that the output commits to the tweaked key or the leaf spent.
//  5. Returns a plan that adds the signature to the PSBT input (either as the
//     key spend signature or as a script spend signature).
//
// Returns an error if the input is invalid or already signed.
func (w *Wallet) planTaprootPsbtInput(ctx context.Context,
	packet *psbt.Packet, idx int,
	sigHashes *txscript.TxSigHashes,
	tweak KeyTweak) (*psbtSignPlan, error) {

	// BIP 341 defines no digest for this, so refuse it while planning
	// rather than when it is signed, after other inputs.
	err := refuseSingleWithoutOutput(packet, idx)
	if err != nil {
		return nil, err
	}

	// Fetch the UTXO (Witness or NonWitness) needed for signing.
	utxo, err := fetchPsbtUtxo(packet, idx)
	if err != nil {
		return nil, err
	}

	tapDerivation := packet.Inputs[idx].TaprootBip32Derivation[0]

	// Parse and validate the BIP32 derivation path.
	path, err := w.parseBip32Path(tapDerivation.Bip32Path)
	if err != nil {
		return nil, fmt.Errorf("invalid derivation path: %w", err)
	}

	return w.planTaprootOrigin(
		ctx, packet, idx, utxo, sigHashes, tapDerivation, path, nil,
		tweak,
	)
}

// planTaprootOrigin validates and constructs a Taproot signing plan for a
// single resolved origin. When basePub is non-nil, tweaked-key planning and
// subsequent vault signing reuse it without a redundant PubKey lookup.
func (w *Wallet) planTaprootOrigin(ctx context.Context,
	packet *psbt.Packet, idx int, utxo *wire.TxOut,
	sigHashes *txscript.TxSigHashes,
	tapDerivation *psbt.TaprootBip32Derivation, path BIP32Path,
	basePub *btcec.PublicKey, tweak KeyTweak) (*psbtSignPlan, error) {

	// Strict planning has already rejected unsafe sighashes. When SignPsbt
	// supplies the base key, it may have filtered out every BIP32 record
	// from a mixed input whose raw records were prechecked as ECDSA.
	if basePub != nil {
		err := refuseSingleWithoutOutput(packet, idx)
		if err != nil {
			return nil, err
		}
	}

	pInput := &packet.Inputs[idx]

	// The record names only an x-only key, so a tweaked key needs the
	// parity of the key the wallet derives.
	signer := tapDerivation.XOnlyPubKey
	if tweak != (KeyTweak{}) {
		var err error

		if basePub == nil {
			// Signing asks the vault for the same key, so a missing
			// or watch-only account is skipped as another signer's.
			basePub, err = w.signingPubKey(ctx, path)
			if err != nil {
				return nil, fmt.Errorf(
					"%w: %w", errComputeRawSig, err,
				)
			}
		}

		signer, err = taprootSignerKey(
			tapDerivation.XOnlyPubKey, basePub, tweak,
		)
		if err != nil {
			return nil, err
		}
	}

	// Determine the SpendDetails (Key Path or Script Path).
	details, err := createTaprootSpendDetails(pInput, tapDerivation, signer)
	if err != nil {
		return nil, err
	}

	err = authorizeTaprootSigner(pInput, utxo, tapDerivation, signer)
	if err != nil {
		return nil, err
	}

	params := &RawSigParams{
		Tx:         packet.UnsignedTx,
		InputIndex: idx,
		Output:     utxo,
		SigHashes:  sigHashes,
		HashType:   pInput.SighashType,
		Path:       path,
		Tweak:      tweak,
		Details:    details,
	}

	var leafHash []byte
	if details.SpendPath == ScriptPathSpend {
		leafHash = tapDerivation.LeafHashes[0]
	}

	return &psbtSignPlan{
		idx:     idx,
		params:  params,
		signer:  signer,
		basePub: basePub,
		apply: func(pInput *psbt.PInput, sig RawSignature) {
			addTaprootSigToPInput(
				pInput, sig, params.HashType, details, signer,
				leafHash,
			)
		},
		keyCommitted: details.SpendPath == KeyPathSpend,
	}, nil
}

// refuseSingleWithoutOutput returns ErrUnsafeSighash if an input requests
// SIGHASH_SINGLE and the transaction has no output at its index.
func refuseSingleWithoutOutput(packet *psbt.Packet, idx int) error {
	hashType := packet.Inputs[idx].SighashType
	if hashType&sighashBaseMask != txscript.SigHashSingle ||
		idx < len(packet.UnsignedTx.TxOut) {

		return nil
	}

	return fmt.Errorf("%w: input %d requests SIGHASH_SINGLE with no "+
		"output at its index", ErrUnsafeSighash, idx)
}

// ecdsaSigHash returns the sighash type an ECDSA signature for a PSBT input
// that asks for inputSigHash is made with. An input that sets none is signed
// with SIGHASH_ALL, the BIP 174 default: the zero type is defined only for
// Taproot and makes an ECDSA spend non-standard.
func ecdsaSigHash(inputSigHash txscript.SigHashType) txscript.SigHashType {
	if inputSigHash == txscript.SigHashDefault {
		return txscript.SigHashAll
	}

	return inputSigHash
}

// planBip32PsbtInput plans the signature for a single non-Taproot
// (Legacy/SegWit) input of a PSBT, without signing it or reading its key.
//
// It performs the following steps:
//  1. Parses the BIP32 derivation path.
//  2. Applies the tweak to the derivation key and resolves the script the
//     input runs.
//  3. Constructs the spending details using createBip32SpendDetails, which
//     skips an input already signed by the tweaked key.
//  4. Checks that the script can take an ECDSA signature and that a key-hash
//     output pays the tweaked key.
//  5. Returns a plan that adds the signature to the PSBT input's PartialSigs
//     list under the tweaked key.
//
// Returns an error if the input is invalid or already signed.
func (w *Wallet) planBip32PsbtInput(packet *psbt.Packet, idx int,
	sigHashes *txscript.TxSigHashes,
	tweak KeyTweak) (*psbtSignPlan, error) {

	// Fetch the UTXO (Witness or NonWitness) needed for signing.
	utxo, err := fetchPsbtUtxo(packet, idx)
	if err != nil {
		return nil, err
	}

	derivation := packet.Inputs[idx].Bip32Derivation[0]

	// Parse and validate the BIP32 derivation path.
	path, err := w.parseBip32Path(derivation.Bip32Path)
	if err != nil {
		return nil, fmt.Errorf("invalid derivation path: %w", err)
	}

	return w.planBip32Origin(
		packet, idx, utxo, sigHashes, derivation, path, nil, tweak,
	)
}

// planBip32Origin validates and constructs a Legacy/SegWit v0 signing plan for
// a single resolved BIP32 origin. When basePub is non-nil, subsequent vault
// signing reuses it without a redundant PubKey lookup.
func (w *Wallet) planBip32Origin(packet *psbt.Packet, idx int,
	utxo *wire.TxOut, sigHashes *txscript.TxSigHashes,
	derivation *psbt.Bip32Derivation, path BIP32Path,
	basePub *btcec.PublicKey, tweak KeyTweak) (*psbtSignPlan, error) {

	pInput := &packet.Inputs[idx]

	signer, err := ecdsaSignerKey(derivation.PubKey, tweak)
	if err != nil {
		return nil, err
	}

	scriptCtx, err := ecdsaScriptFor(pInput, utxo)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSigningKeyMismatch, err)
	}

	// Both legacy (constant digest 1) and segwit v0 (committing to no
	// outputs, rejected by txscript/v2 v2.0.1+) are unsafe when
	// SIGHASH_SINGLE has no matching output, so refuse before key lookup.
	err = refuseSingleWithoutOutput(packet, idx)
	if err != nil {
		return nil, err
	}

	// Construct SpendDetails for Legacy/SegWit input. An existing record
	// by the key has already been verified, so it is kept rather than
	// checked again here.
	details, err := createBip32SpendDetails(pInput, scriptCtx, signer)
	if err != nil {
		return nil, err
	}

	err = authorizeEcdsaSigner(scriptCtx, signer)
	if err != nil {
		return nil, err
	}

	params := &RawSigParams{
		Tx:         packet.UnsignedTx,
		InputIndex: idx,
		Output:     utxo,
		SigHashes:  sigHashes,
		HashType:   ecdsaSigHash(pInput.SighashType),
		Path:       path,
		Tweak:      tweak,
		Details:    details,
	}

	return &psbtSignPlan{
		idx:     idx,
		params:  params,
		signer:  signer,
		basePub: basePub,
		apply: func(pInput *psbt.PInput, sig RawSignature) {
			addBip32SigToPInput(
				pInput, sig, params.HashType, signer,
				scriptCtx.witness,
			)
		},
		keyCommitted: scriptCtx.keyHash != nil,
	}, nil
}

// signPlannedInput looks up the planned key, signs, and applies the signature
// to the packet. It returns false if the key belongs to no account this wallet
// can sign for, which in a collaborative PSBT means another signer's input.
func (w *Wallet) signPlannedInput(ctx context.Context, packet *psbt.Packet,
	plan *psbtSignPlan) (bool, error) {

	sig, err := w.computeRawSigInVault(
		ctx, plan.params, plan.signer, plan.basePub,
	)
	if err != nil {
		err = fmt.Errorf("%w: %w", errComputeRawSig, err)
		if shouldSkipSigningError(err, plan.idx) {
			return false, nil
		}

		return false, err
	}

	plan.apply(&packet.Inputs[plan.idx], sig)

	return true, nil
}

// FinalizePsbt signs the inputs the wallet can sign and finalizes the PSBT.
//
// The packet is validated and signed on a copy through SignPsbt's checks, with
// no tweaks. The wallet signs only inputs whose output pays the derivation key
// directly: P2PKH, P2WKH, NP2WKH, or a Taproot key path. Any other input with a
// derivation record, such as one that needs a tweak or spends a script, must
// already be signed, or the call fails with ErrInputNeedsSignature before any
// input is signed. Inputs without a derivation record are not signed.
// DecorateInputs adds records for the wallet's derived keys but not for
// imported keys, so inputs paying an imported key must be signed beforehand.
// An input carrying its parent transaction is finalized as the spent output
// requires: with a witness for a segwit spend and a script sig otherwise.
//
// Every input is then finalized and executed by the script engine with the
// standard flags; an input that fails returns ErrInvalidFinalScript. The
// caller's packet is replaced only on success.
func (w *Wallet) FinalizePsbt(ctx context.Context, packet *psbt.Packet) error {
	err := w.state.canSign()
	if err != nil {
		return err
	}

	// Admission keeps dependency access joined through concurrent Stop.
	r := finalizePsbtReq{
		reqCtx:      reqCtx{ctx: ctx},
		packet:      packet,
		respErrChan: make(chan error, 1),
	}

	err = w.sendReq(ctx, r)
	if err != nil {
		return err
	}

	// Once admitted, wait for the result even if cancellation arrives.
	return <-r.respErrChan
}

// handleFinalizePsbt completes its accepted operation with the caller's packet.
// The admitted caller waits for this result before reusing its inputs.
func (w *Wallet) handleFinalizePsbt(r finalizePsbtReq) {
	r.respErrChan <- w.finalizePsbt(r.ctx, r.packet)
}

// finalizePsbt signs, finalizes and executes a clone of the packet, and copies
// it to the caller's packet only if every input executes.
func (w *Wallet) finalizePsbt(ctx context.Context, packet *psbt.Packet) error {
	// Validate before cloning: cloning panics on the nil transaction
	// entries that validation refuses.
	err := validatePacket(packet)
	if err != nil {
		return err
	}

	clone := clonePacket(packet)

	_, err = w.signPacket(ctx, clone, nil, true)
	if err != nil {
		return err
	}

	setFinalizerUtxos(clone)

	prevOuts, err := PsbtPrevOutputFetcher(clone)
	if err != nil {
		return fmt.Errorf("error creating prevOutFetcher: %w", err)
	}

	err = psbt.MaybeFinalizeAll(clone)
	if err != nil {
		return fmt.Errorf("error finalizing PSBT: %w", err)
	}

	err = executeFinalScripts(clone, prevOuts)
	if err != nil {
		return err
	}

	*packet = *clone

	return nil
}

// setFinalizerUtxos sets the witness UTXO of each unfinalized input that
// carries its parent transaction, which validatePacket has matched to the
// outpoint, to what the psbt finalizer expects: the spent output for a segwit
// spend and none for a legacy one. The finalizer builds a witness exactly when
// an input has a witness UTXO, and DecorateInputs sets one on legacy inputs.
func setFinalizerUtxos(packet *psbt.Packet) {
	for i := range packet.Inputs {
		pInput := &packet.Inputs[i]
		if pInput.NonWitnessUtxo == nil || inputIsFinal(pInput) {
			continue
		}

		prevIdx := packet.UnsignedTx.TxIn[i].PreviousOutPoint.Index
		utxo := pInput.NonWitnessUtxo.TxOut[prevIdx]

		pInput.WitnessUtxo = nil
		if spendsWitness(utxo.PkScript, pInput.RedeemScript) {
			pInput.WitnessUtxo = wire.NewTxOut(
				utxo.Value, utxo.PkScript,
			)
		}
	}
}

// spendsWitness reports whether an output is spent with a witness: it is a
// witness program, or P2SH with a witness program redeem script.
func spendsWitness(pkScript, redeemScript []byte) bool {
	if txscript.IsWitnessProgram(pkScript) {
		return true
	}

	return txscript.IsPayToScriptHash(pkScript) &&
		txscript.IsWitnessProgram(redeemScript)
}

// checkFinalWitness checks that a serialized final witness decodes, reading
// items one at a time under the same size limit psbt.Extract applies.
func checkFinalWitness(raw []byte) error {
	if raw == nil {
		return nil
	}

	r := bytes.NewReader(raw)

	count, err := wire.ReadVarInt(r, 0)
	if err != nil {
		return fmt.Errorf("witness item count: %w", err)
	}

	for range count {
		_, err := wire.ReadVarBytes(
			r, 0, txscript.MaxScriptSize, "witness item",
		)
		if err != nil {
			return err
		}
	}

	return nil
}

// executeFinalScripts runs every input of a finalized packet through the
// script engine with the standard verification flags.
func executeFinalScripts(packet *psbt.Packet,
	prevOuts *txscript.MultiPrevOutFetcher) error {

	// Extract allocates a witness's stack from its encoded item count, so
	// each witness must first decode within its bytes.
	for i := range packet.Inputs {
		err := checkFinalWitness(packet.Inputs[i].FinalScriptWitness)
		if err != nil {
			return fmt.Errorf("%w: input %d: %w",
				ErrInvalidFinalScript, i, err)
		}
	}

	tx, err := psbt.Extract(packet)
	if err != nil {
		return fmt.Errorf("extract finalized tx: %w", err)
	}

	sigHashes := txscript.NewTxSigHashes(tx, prevOuts)
	for i, txIn := range tx.TxIn {
		prevOut := prevOuts.FetchPrevOutput(txIn.PreviousOutPoint)

		vm, err := txscript.NewEngine(
			prevOut.PkScript, tx, i, txscript.StandardVerifyFlags,
			nil, sigHashes, prevOut.Value, prevOuts,
		)
		if err == nil {
			err = vm.Execute()
		}

		if err != nil {
			return fmt.Errorf("%w: input %d: %w",
				ErrInvalidFinalScript, i, err)
		}
	}

	return nil
}

// CombinePsbt merges multiple PSBTs into one.
//
// It implements the "Combiner" role by performing two passes:
//  1. Validation Pass: It iterates through all packets to ensure they refer to
//     the exact same global transaction (TXID) and have matching input/output
//     counts.
//  2. Construction Pass: It creates a new, combined PSBT packet (to avoid
//     mutating inputs). It then iterates through every provided packet
//     (including the first) and merges its data into the combined result. This
//     includes deduplicating signatures and aggregating scripts/derivations.
func (w *Wallet) CombinePsbt(_ context.Context, psbts ...*psbt.Packet) (
	*psbt.Packet, error) {

	err := w.state.validateStarted()
	if err != nil {
		return nil, err
	}

	// 1. Validation Pass: Ensure compatibility of all packets and prepare
	//    a fresh result packet.
	combined, err := validatePsbtMerge(psbts)
	if err != nil {
		return nil, err
	}

	// 2. Construction Pass: Merge data into the prepared packet.
	//
	// Iterate through ALL packets (including the first) and merge their
	// contents into the combined packet.
	for _, p := range psbts {
		// Merge Global Unknowns.
		combined.Unknowns = deduplicateUnknowns(
			combined.Unknowns, p.Unknowns,
		)

		// Merge Inputs.
		for j := range combined.Inputs {
			err := mergePsbtInputs(
				&combined.Inputs[j], &p.Inputs[j],
			)
			if err != nil {
				return nil, fmt.Errorf("input %d merge "+
					"failed: %w", j, err)
			}
		}

		// Merge Outputs.
		for j := range combined.Outputs {
			err := mergePsbtOutputs(
				&combined.Outputs[j], &p.Outputs[j],
			)
			if err != nil {
				return nil, fmt.Errorf("output %d merge "+
					"failed: %w", j, err)
			}
		}
	}

	// Post-merge Validation: Ensure the resulting packet is structurally
	// sound (e.g. has necessary UTXO info). This acts as a final sanity
	// check.
	err = psbt.InputsReadyToSign(combined)
	if err != nil {
		return nil, fmt.Errorf("combined psbt validation failed: %w",
			err)
	}

	// Merge helpers may borrow nested records from the contributions. Publish
	// an independent packet so later caller edits cannot change a source.
	return clonePacket(combined), nil
}

// validatePsbtMerge checks that a set of PSBT packets are compatible for
// merging and returns a new, empty packet initialized with the transaction
// structure, ready to be populated.
func validatePsbtMerge(psbts []*psbt.Packet) (*psbt.Packet, error) {
	if len(psbts) == 0 {
		return nil, ErrNoPsbtsToCombine
	}

	err := validatePsbtMergePointers(psbts)
	if err != nil {
		return nil, err
	}

	base := psbts[0]
	baseTxHash := base.UnsignedTx.TxHash()
	nInputs := len(base.Inputs)
	nOutputs := len(base.Outputs)

	for i, p := range psbts[1:] {
		if p.UnsignedTx.TxHash() != baseTxHash {
			return nil, fmt.Errorf("%w: packet index %d",
				ErrDifferentTransactions, i+1)
		}

		if len(p.Inputs) != nInputs {
			return nil, fmt.Errorf("%w: packet index %d",
				ErrInputCountMismatch, i+1)
		}

		if len(p.Outputs) != nOutputs {
			return nil, fmt.Errorf("%w: packet index %d",
				ErrOutputCountMismatch, i+1)
		}
	}

	// Compatibility alone cannot detect a malformed base, or contributions
	// that repeat the same malformed shape. Individual fragments need not yet
	// contain the UTXO metadata supplied by the other participants.
	for i, p := range psbts {
		err := validatePacketShape(p)
		if err != nil {
			return nil, fmt.Errorf("packet index %d: %w", i, err)
		}
	}

	// Initialize a fresh packet using a deep copy of the unsigned
	// transaction to ensure we don't mutate any of the input packets.
	combined := &psbt.Packet{
		UnsignedTx: base.UnsignedTx.Copy(),
		Inputs:     make([]psbt.PInput, nInputs),
		Outputs:    make([]psbt.POutput, nOutputs),
		Unknowns:   make([]*psbt.Unknown, 0),
	}

	return combined, nil
}

// validatePsbtMergePointers checks pointer safety before transaction hashing,
// leaving metadata cardinality to the established compatibility checks and
// subsequent shape validation.
func validatePsbtMergePointers(psbts []*psbt.Packet) error {
	for i, p := range psbts {
		if p == nil || p.UnsignedTx == nil {
			return fmt.Errorf("%w: packet index %d", ErrPacketNil, i)
		}

		err := validatePacketPointers(p)
		if err != nil {
			return fmt.Errorf("packet index %d: %w", i, err)
		}
	}

	return nil
}

// mergePsbtInputs merges the source input into the destination input.
//
// It returns an error if any immutable fields (Scripts, UTXOs, SighashType)
// conflict between the two inputs.
func mergePsbtInputs(dest, src *psbt.PInput) error {
	// Merge PartialSigs (deduplicating by pubkey).
	dest.PartialSigs = deduplicatePartialSigs(
		dest.PartialSigs, src.PartialSigs,
	)

	var err error

	err = mergeSighashType(dest, src)
	if err != nil {
		return err
	}

	err = mergeInputScripts(dest, src)
	if err != nil {
		return err
	}

	// Merge BIP32 Derivations (deduplicating by pubkey).
	dest.Bip32Derivation = deduplicateBip32Derivations(
		dest.Bip32Derivation, src.Bip32Derivation,
	)

	// Merge Taproot Derivations (deduplicating by x-only pubkey).
	dest.TaprootBip32Derivation = deduplicateTaprootBip32Derivations(
		dest.TaprootBip32Derivation, src.TaprootBip32Derivation,
	)

	err = mergeInputTaprootInternalKey(dest, src)
	if err != nil {
		return err
	}

	err = mergeTaprootKeySpendSig(dest, src)
	if err != nil {
		return err
	}

	dest.TaprootScriptSpendSig = deduplicateTaprootScriptSpendSigs(
		dest.TaprootScriptSpendSig, src.TaprootScriptSpendSig,
	)

	err = mergeWitnessUtxo(dest, src)
	if err != nil {
		return err
	}

	err = mergeNonWitnessUtxo(dest, src)
	if err != nil {
		return err
	}

	// Merge Unknowns.
	dest.Unknowns = deduplicateUnknowns(dest.Unknowns, src.Unknowns)

	return nil
}

// mergePsbtOutputs merges the source output into the destination output.
//
// It returns an error if any immutable fields (Taproot Internal Key, Scripts)
// conflict.
func mergePsbtOutputs(dest, src *psbt.POutput) error {
	// Merge BIP32 Derivations for outputs.
	dest.Bip32Derivation = deduplicateBip32Derivations(
		dest.Bip32Derivation, src.Bip32Derivation,
	)

	var err error

	err = mergeTaprootInternalKey(dest, src)
	if err != nil {
		return err
	}

	// Merge Taproot BIP32 Derivations for outputs.
	dest.TaprootBip32Derivation = deduplicateTaprootBip32Derivations(
		dest.TaprootBip32Derivation, src.TaprootBip32Derivation,
	)

	err = mergeOutputScripts(dest, src)
	if err != nil {
		return err
	}

	// Merge Unknowns.
	dest.Unknowns = deduplicateUnknowns(dest.Unknowns, src.Unknowns)

	return nil
}

// deduplicatePartialSigs adds new partial signatures from src to dest,
// avoiding duplicates based on pubkey.
func deduplicatePartialSigs(dest, src []*psbt.PartialSig) []*psbt.PartialSig {
	for _, sig := range src {
		if !slices.ContainsFunc(dest, func(dSig *psbt.PartialSig) bool {
			return bytes.Equal(dSig.PubKey, sig.PubKey)
		}) {

			dest = append(dest, sig)
		}
	}

	return dest
}

// deduplicateBip32Derivations adds new BIP32 derivations from src to dest,
// avoiding duplicates based on pubkey.
func deduplicateBip32Derivations(
	dest, src []*psbt.Bip32Derivation) []*psbt.Bip32Derivation {

	for _, der := range src {
		if !slices.ContainsFunc(
			dest, func(dDer *psbt.Bip32Derivation) bool {
				return bytes.Equal(dDer.PubKey, der.PubKey)
			},
		) {

			dest = append(dest, der)
		}
	}

	return dest
}

// deduplicateTaprootBip32Derivations adds new Taproot BIP32 derivations
// from src to dest, avoiding duplicates based on x-only pubkey.
func deduplicateTaprootBip32Derivations(dest,
	src []*psbt.TaprootBip32Derivation) []*psbt.TaprootBip32Derivation {

	for _, der := range src {
		if !slices.ContainsFunc(
			dest, func(dDer *psbt.TaprootBip32Derivation) bool {
				return bytes.Equal(
					dDer.XOnlyPubKey, der.XOnlyPubKey,
				)
			},
		) {

			dest = append(dest, der)
		}
	}

	return dest
}

// deduplicateTaprootScriptSpendSigs adds new Taproot Script Spend Signatures
// from src to dest, avoiding duplicates based on XOnlyPubKey and LeafHash.
func deduplicateTaprootScriptSpendSigs(dest,
	src []*psbt.TaprootScriptSpendSig) []*psbt.TaprootScriptSpendSig {

	for _, srcSig := range src {
		if !slices.ContainsFunc(
			dest, func(destSig *psbt.TaprootScriptSpendSig) bool {
				return bytes.Equal(
					destSig.XOnlyPubKey, srcSig.XOnlyPubKey,
				) && bytes.Equal(
					destSig.LeafHash, srcSig.LeafHash,
				)
			},
		) {

			dest = append(dest, srcSig)
		}
	}

	return dest
}

// mergeSighashType merges the SighashType field. Returns error on conflict.
func mergeSighashType(dest, src *psbt.PInput) error {
	if dest.SighashType != 0 && src.SighashType != 0 &&
		dest.SighashType != src.SighashType {

		return fmt.Errorf("%w: sighash type mismatch %v vs %v",
			ErrPsbtMergeConflict, dest.SighashType, src.SighashType)
	}

	if dest.SighashType == 0 {
		dest.SighashType = src.SighashType
	}

	return nil
}

// mergeInputScripts merges RedeemScript, WitnessScript, FinalScriptSig, and
// FinalScriptWitness for inputs. Returns error on conflict.
func mergeInputScripts(dest, src *psbt.PInput) error {
	err := mergeRedeemScript(dest, src)
	if err != nil {
		return err
	}

	err = mergeWitnessScript(dest, src)
	if err != nil {
		return err
	}

	err = mergeFinalScriptSig(dest, src)
	if err != nil {
		return err
	}

	return mergeFinalScriptWitness(dest, src)
}

// mergeRedeemScript merges the RedeemScript field.
func mergeRedeemScript(dest, src *psbt.PInput) error {
	if len(dest.RedeemScript) > 0 && len(src.RedeemScript) > 0 &&
		!bytes.Equal(dest.RedeemScript, src.RedeemScript) {

		return fmt.Errorf("%w: redeem script mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.RedeemScript) == 0 {
		dest.RedeemScript = src.RedeemScript
	}

	return nil
}

// mergeWitnessScript merges the WitnessScript field.
func mergeWitnessScript(dest, src *psbt.PInput) error {
	if len(dest.WitnessScript) > 0 && len(src.WitnessScript) > 0 &&
		!bytes.Equal(dest.WitnessScript, src.WitnessScript) {

		return fmt.Errorf("%w: witness script mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.WitnessScript) == 0 {
		dest.WitnessScript = src.WitnessScript
	}

	return nil
}

// mergeFinalScriptSig merges the FinalScriptSig field.
func mergeFinalScriptSig(dest, src *psbt.PInput) error {
	if len(dest.FinalScriptSig) > 0 && len(src.FinalScriptSig) > 0 &&
		!bytes.Equal(dest.FinalScriptSig, src.FinalScriptSig) {

		return fmt.Errorf("%w: final script sig mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.FinalScriptSig) == 0 {
		dest.FinalScriptSig = src.FinalScriptSig
	}

	return nil
}

// mergeFinalScriptWitness merges the FinalScriptWitness field.
func mergeFinalScriptWitness(dest, src *psbt.PInput) error {
	if len(dest.FinalScriptWitness) > 0 &&
		len(src.FinalScriptWitness) > 0 &&
		!bytes.Equal(dest.FinalScriptWitness, src.FinalScriptWitness) {

		return fmt.Errorf("%w: final script witness mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.FinalScriptWitness) == 0 {
		dest.FinalScriptWitness = src.FinalScriptWitness
	}

	return nil
}

// mergeTaprootKeySpendSig merges the Taproot Key Spend Signature.
// Returns error on conflict.
func mergeTaprootKeySpendSig(dest, src *psbt.PInput) error {
	if len(dest.TaprootKeySpendSig) > 0 &&
		len(src.TaprootKeySpendSig) > 0 &&
		!bytes.Equal(dest.TaprootKeySpendSig, src.TaprootKeySpendSig) {

		return fmt.Errorf("%w: taproot key spend sig mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.TaprootKeySpendSig) == 0 {
		dest.TaprootKeySpendSig = src.TaprootKeySpendSig
	}

	return nil
}

// mergeWitnessUtxo merges the Witness UTXO field. Returns error on conflict.
func mergeWitnessUtxo(dest, src *psbt.PInput) error {
	if dest.WitnessUtxo != nil && src.WitnessUtxo != nil {
		if dest.WitnessUtxo.Value != src.WitnessUtxo.Value ||
			!bytes.Equal(dest.WitnessUtxo.PkScript,
				src.WitnessUtxo.PkScript) {

			return fmt.Errorf("%w: witness utxo mismatch",
				ErrPsbtMergeConflict)
		}
	}

	if dest.WitnessUtxo == nil {
		dest.WitnessUtxo = src.WitnessUtxo
	}

	return nil
}

// mergeNonWitnessUtxo merges the Non-Witness UTXO field. Returns error on
// conflict (by TXID).
func mergeNonWitnessUtxo(dest, src *psbt.PInput) error {
	if dest.NonWitnessUtxo != nil && src.NonWitnessUtxo != nil {
		if dest.NonWitnessUtxo.TxHash() != src.NonWitnessUtxo.TxHash() {
			return fmt.Errorf("%w: non-witness utxo mismatch",
				ErrPsbtMergeConflict)
		}
	}

	if dest.NonWitnessUtxo == nil {
		dest.NonWitnessUtxo = src.NonWitnessUtxo
	}

	return nil
}

// mergeInputTaprootInternalKey retains a Taproot input's internal key and
// rejects disagreeing contributions using the existing field conflict contract.
func mergeInputTaprootInternalKey(dest, src *psbt.PInput) error {
	if len(dest.TaprootInternalKey) > 0 &&
		len(src.TaprootInternalKey) > 0 &&
		!bytes.Equal(dest.TaprootInternalKey, src.TaprootInternalKey) {

		return fmt.Errorf("%w: taproot internal key mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.TaprootInternalKey) == 0 {
		dest.TaprootInternalKey = src.TaprootInternalKey
	}

	return nil
}

// mergeTaprootInternalKey merges the Taproot Internal Key for outputs.
// Returns error on conflict.
func mergeTaprootInternalKey(dest, src *psbt.POutput) error {
	if len(dest.TaprootInternalKey) > 0 &&
		len(src.TaprootInternalKey) > 0 &&
		!bytes.Equal(dest.TaprootInternalKey, src.TaprootInternalKey) {

		return fmt.Errorf("%w: taproot internal key mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.TaprootInternalKey) == 0 {
		dest.TaprootInternalKey = src.TaprootInternalKey
	}

	return nil
}

// mergeOutputScripts merges RedeemScript and WitnessScript for outputs.
// Returns error on conflict.
func mergeOutputScripts(dest, src *psbt.POutput) error {
	if len(dest.RedeemScript) > 0 && len(src.RedeemScript) > 0 &&
		!bytes.Equal(dest.RedeemScript, src.RedeemScript) {

		return fmt.Errorf("%w: redeem script mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.RedeemScript) == 0 {
		dest.RedeemScript = src.RedeemScript
	}

	if len(dest.WitnessScript) > 0 && len(src.WitnessScript) > 0 &&
		!bytes.Equal(dest.WitnessScript, src.WitnessScript) {

		return fmt.Errorf("%w: witness script mismatch",
			ErrPsbtMergeConflict)
	}

	if len(dest.WitnessScript) == 0 {
		dest.WitnessScript = src.WitnessScript
	}

	return nil
}

// psbtMasterFingerprint converts the wallet's big-endian fingerprint integer
// to the little-endian integer the PSBT codec uses for both BIP 174 and
// BIP 371. Both representations encode the same four HASH160 prefix bytes.
// btcd issue 1796 tracks the codec's representation; the raw-byte tests fail
// if it changes.
func psbtMasterFingerprint(fingerprint uint32) uint32 {
	return bits.ReverseBytes32(fingerprint)
}

// addInputInfoSegWitV0Common adds common SegWit v0 fields. A nil derivation
// retains caller origin records without inventing Wallet origin metadata.
func addInputInfoSegWitV0Common(in *psbt.PInput, prevTx *wire.MsgTx,
	utxo *wire.TxOut, derivationInfo *psbt.Bip32Derivation,
	isNestedWitness bool, redeemScript []byte) {

	// As a fix for CVE-2020-14199 we have to always include the full
	// non-witness UTXO in the PSBT for segwit v0.
	in.NonWitnessUtxo = prevTx

	// To make it more obvious that this is actually a witness output being
	// spent, we also add the same information as the witness UTXO.
	in.WitnessUtxo = &wire.TxOut{
		Value:    utxo.Value,
		PkScript: utxo.PkScript,
	}
	in.SighashType = txscript.SigHashAll

	// Known Wallet origins replace caller records in both families so
	// reconciliation cannot mistake a seeded opposite-family claim for fact.
	if derivationInfo != nil {
		in.Bip32Derivation = []*psbt.Bip32Derivation{derivationInfo}
		in.TaprootBip32Derivation = nil
	}

	// For nested P2WKH we need to add the redeem script to the input,
	// otherwise an offline wallet won't be able to sign for it. For normal
	// P2WKH this will be nil.
	if isNestedWitness {
		in.RedeemScript = redeemScript
	}
}

// addInputInfoSegWitV0FromAddressInfo adds the UTXO and BIP32 derivation info
// for a SegWit v0 PSBT input (p2wkh, np2wkh) from wallet-owned address
// metadata.
func addInputInfoSegWitV0FromAddressInfo(in *psbt.PInput, prevTx *wire.MsgTx,
	utxo *wire.TxOut, derivationInfo *psbt.Bip32Derivation,
	addr AddressInfo, redeemScript []byte) {

	addInputInfoSegWitV0Common(
		in, prevTx, utxo, derivationInfo,
		addr.AddrType.SpendType() == waddrmgr.SpendTypeNestedWitnessKey,
		redeemScript,
	)
}

// addInputInfoSegWitV1 adds the UTXO and BIP32 derivation info for a SegWit v1
// PSBT input (p2tr). A nil derivation retains the caller's origin, if supplied.
func addInputInfoSegWitV1(in *psbt.PInput, utxo *wire.TxOut,
	derivationInfo *psbt.Bip32Derivation) {

	// For SegWit v1 we only need the witness UTXO information.
	in.WitnessUtxo = &wire.TxOut{
		Value:    utxo.Value,
		PkScript: utxo.PkScript,
	}
	in.SighashType = txscript.SigHashDefault

	// An unknown root must not become a zero fingerprint or an empty path.
	if derivationInfo == nil {
		return
	}

	// Taproot inputs carry only the taproot-specific derivation. Emitting a
	// parallel Bip32Derivation would make the input ambiguous for the
	// wallet's own signer (see validateDerivation), so it is omitted here.
	in.Bip32Derivation = nil
	in.TaprootBip32Derivation = []*psbt.TaprootBip32Derivation{{
		XOnlyPubKey:          derivationInfo.PubKey[1:],
		MasterKeyFingerprint: derivationInfo.MasterKeyFingerprint,
		Bip32Path:            derivationInfo.Bip32Path,
	}}
}

// createOutputInfoFromAddressInfo creates change-output metadata, retaining
// known script facts when an HD child's root origin is unavailable.
func createOutputInfoFromAddressInfo(txOut *wire.TxOut,
	addr AddressInfo) (*psbt.POutput, error) {

	// Raw imported keys cannot supply account change. Numberless XPub
	// children are HD addresses, however, and still have a known public key.
	if addr.PubKey == nil || (addr.Imported && addr.Derivation == nil) {
		return nil, fmt.Errorf("error adding output info to PSBT: %w",
			ErrImportedAddrNoDerivation)
	}

	// Always populate known script facts (such as nested redeem scripts
	// and Taproot internal keys) without requiring a complete root origin.
	_, redeemScript, _, err := buildScriptsForAddressInfo(
		addr, txOut.PkScript, nil,
	)
	if err != nil {
		return nil, err
	}

	out := &psbt.POutput{
		RedeemScript: redeemScript,
	}

	taproot := txscript.IsPayToTaproot(txOut.PkScript)
	if taproot {
		out.TaprootInternalKey = addr.PubKey.SerializeCompressed()[1:]
	}

	if addr.Derivation == nil ||
		addr.Derivation.MasterKeyFingerprint == nil {

		return out, nil
	}

	derivation := bip32DerivationFromAddressInfo(addr)
	out.Bip32Derivation = []*psbt.Bip32Derivation{
		derivation,
	}

	if taproot {
		out.TaprootBip32Derivation = []*psbt.TaprootBip32Derivation{{
			XOnlyPubKey:          derivation.PubKey[1:],
			MasterKeyFingerprint: derivation.MasterKeyFingerprint,
			Bip32Path:            derivation.Bip32Path,
		}}
	}

	return out, nil
}

// PsbtPrevOutputFetcher returns a txscript.PrevOutputFetcher that is
// backed by the UTXO information in a PSBT packet.
func PsbtPrevOutputFetcher(packet *psbt.Packet) (
	*txscript.MultiPrevOutFetcher, error) {

	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for idx, txIn := range packet.UnsignedTx.TxIn {
		// Use the robust fetchPsbtUtxo helper.
		utxo, err := fetchPsbtUtxo(packet, idx)
		if err != nil {
			// If the input is missing UTXO info entirely, we skip
			// it (matching previous behavior).
			if errors.Is(err, ErrInputMissingUtxoInfo) {
				continue
			}

			// Other errors (e.g. index out of bounds) are fatal
			// as they indicate a malformed PSBT.
			return nil, err
		}

		fetcher.AddPrevOut(txIn.PreviousOutPoint, utxo)
	}

	return fetcher, nil
}

// deduplicateUnknowns adds new Unknowns from src to dest, avoiding duplicates
// based on Key.
//
// TODO(yy): A more efficient approach would be to use a map to track the keys
// of unknowns already in the dest slice, reducing the complexity to O(N+M).
func deduplicateUnknowns(dest, src []*psbt.Unknown) []*psbt.Unknown {
	for _, unknown := range src {
		if !slices.ContainsFunc(dest, func(dU *psbt.Unknown) bool {
			return bytes.Equal(dU.Key, unknown.Key)
		}) {

			dest = append(dest, unknown)
		}
	}

	return dest
}
