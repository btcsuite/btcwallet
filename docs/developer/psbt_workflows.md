# PSBT Workflows Guide

This document provides a guide to creating Bitcoin transactions using the
`PsbtManager` interface. We will explore several scenarios, from a simple
single-person payment to a more complex, multi-party collaborative transaction,
highlighting best practices for security and efficiency.

Our actors:
- **Alice**: A user of `btcwallet`.
- **Bob**: Another user of `btcwallet`.
- **Carol**: The recipient of the payments.

---

## Scenario 1: Simple Single-Signer Transaction (Alice Pays Carol)

This is the most common use case: a single user creating a transaction from their
own wallet. The workflow is linear and straightforward.

**Goal:** Alice wants to pay 1 BTC to Carol.

```mermaid
flowchart LR
    Start([Start]) --> Create["Create Bare PSBT"]
    Create --> Fund["Fund PSBT<br/>(Coin Selection)"]
    Fund --> Sign["Sign PSBT"]
    Sign --> Finalize["Finalize PSBT"]
    Finalize --> Broadcast["Broadcast TX"]
    Broadcast --> End([Done])
```

### Workflow Steps

1.  **Create a Bare PSBT:** Alice's application first creates a bare PSBT that
    describes the intended output.

    ```go
    import "github.com/btcsuite/btcwallet/wallet"
    
    carolOutput := &wire.TxOut{Value: 100_000_000, PkScript: carolPkScript}
    packet, err := wallet.CreatePsbt(nil, []*wire.TxOut{carolOutput})
    ```

2.  **Fund the PSBT:** Alice's wallet performs coin selection to add inputs and a
    change output.

    ```go
    fundIntent := &wallet.FundIntent{
        Packet: packet,
        Policy: &wallet.InputsPolicy{
            Source: &wallet.ScopedAccount{
                AccountName: "default",
                KeyScope:    waddrmgr.KeyScopeBIP0086,
            },
            MinConfs: 1,
        },
        FeeRate: btcunit.NewSatPerKVByte(1000), // e.g., 1 sat/vb
    }
    
    result, err := aliceWallet.FundPsbt(ctx, fundIntent)
    if err != nil {
        // The wallet already tried to release an ambiguous
        // reservation. Release is idempotent, so retrying covers any
        // release that failed.
        var resErr *wallet.FundReservationError
        if errors.As(err, &resErr) {
            for _, op := range resErr.Inputs {
                _ = aliceWallet.ReleaseOutput(ctx, resErr.LeaseID, op)
            }
        }

        return err
    }
    fundedPacket := result.Packet
    
    ```
    
    The `fundedPacket` now contains the necessary inputs (fully decorated) and a change output.
    `FundPsbt` does not modify the packet it was given, so the remaining steps
    work on `fundedPacket`.

    Before returning, `FundPsbt` atomically leases every input of
    `fundedPacket` under a fresh random lease ID it generates for the attempt
    and returns as `result.LeaseID`, so a concurrent funding attempt cannot
    select the same coins. The leases expire on their own after a short
    wallet-defined period; if the transaction is abandoned, release them early
    with `ReleaseOutput` and `result.LeaseID`. If the reservation's commit is
    ambiguous, `FundPsbt` first tries to release every input under that
    attempt's lease ID, even if the caller has canceled, leaving any input
    another attempt has since leased with that owner. It then returns no
    result and a `*wallet.FundReservationError`, which matches
    `wallet.ErrIndeterminateCommit`, carries the lease ID and inputs, and also
    wraps any release that failed or whose own outcome is unknown, so those
    can be released again or left to expire.
    
3.  **Sign the PSBT:** The wallet signs all inputs it has the keys for.

    ```go
    signParams := &wallet.SignPsbtParams{Packet: fundedPacket}
    _, err = aliceWallet.SignPsbt(ctx, signParams)
    ```

4.  **Finalize and Broadcast:** Alice finalizes the PSBT to produce a complete,
    valid transaction and broadcasts it.

    ```go
    err = aliceWallet.FinalizePsbt(ctx, fundedPacket)
    finalTx, err := psbt.Extract(fundedPacket)
    err = aliceWallet.Broadcast(ctx, finalTx, "Payment to Carol")
    ```

### Analysis

-   **Round Trips:** 0 (all operations are local to Alice's wallet).
-   **Security:** High. Alice controls the entire process, so there is no risk
    of external manipulation.

---

## Scenario 2: Collaborative Transaction (Alice and Bob Pay Carol)

This is a more advanced workflow where multiple parties contribute inputs to a
single transaction. This requires careful coordination to ensure security.

**Goal:** Alice and Bob want to jointly pay Carol.

We will explore two models for this: a naive (and insecure) model, and the
recommended, secure Coordinator Model.

### The Naive (and Insecure) Independent Funding Model - **DO NOT USE**

In this model, participants create their contributions independently and a
coordinator merges them.

1.  **Alice Funds:** Alice creates a PSBT that pays Carol her portion.
    `aliceWallet.FundPsbt(...)` -> `packet_alice`
2.  **Bob Funds:** Bob does the same. `bobWallet.FundPsbt(...)` -> `packet_bob`
3.  **Coordinator Combines:** A coordinator merges these.
    `combinedPacket, _ := wallet.CombinePsbt(ctx, packet_alice, packet_bob)`
4.  **Signing:** The `combinedPacket` is passed around for signatures.

#### Security Concerns: Critical Flaw

This model is **dangerously insecure** in a trustless environment.

Imagine a malicious Bob. When creating `packet_bob`, he could add an extra,
unexpected output that pays some of the transaction's value to himself.

When the coordinator calls `CombinePsbt`, this malicious output is merged into
the final transaction. If Alice's application logic does not manually parse and
validate every single input and output from Bob's PSBT fragment, she will
unknowingly sign a transaction that steals funds. **The API makes the insecure
path easy.**

### The Recommended (and Secure) Coordinator Model

This model ensures security by having all participants agree on the final
transaction structure *before* any signatures are created.

**Principle:** Verify the whole transaction, then sign.

```mermaid
sequenceDiagram
    participant A as Alice (Coordinator)
    participant B as Bob
    participant N as Bitcoin Network

    Note over A,B: 1. Off-chain Agreement on Terms

    A->>A: Create Bare PSBT (Template)
    A->>B: Send Bare PSBT
    
    par Parallel Signing
        A->>A: Verify, Decorate, & Sign Input
        B->>B: Verify, Decorate, & Sign Input
    end

    B->>A: Send Partially Signed PSBT
    A->>A: Combine Signatures
    A->>A: Finalize Transaction
    A->>N: Broadcast Transaction
```

#### Workflow Steps

**1. Agreement (Off-chain)**
Alice and Bob first communicate and agree on the exact transaction:
-   Which UTXO Alice will contribute (`alice_utxo_1`).
-   Which UTXO Bob will contribute (`bob_utxo_1`).
-   The final, combined output for Carol.
-   The exact change output for Alice.
-   The exact change output for Bob.
-   The agreed-upon fee rate.

**2. Coordinator Creates the Template (Alice)**
Alice, acting as coordinator, creates a single, bare PSBT that represents the
**entire, final transaction**. This is the "single source of truth".

```go
// Alice's code (as coordinator)
allInputs := []*wire.OutPoint{&alice_utxo_1, &bob_utxo_1}
allOutputs := []*wire.TxOut{carol_output, alice_change_output, bob_change_output}

// Create a single PSBT template for the entire transaction.
barePacket, err := wallet.CreatePsbt(allInputs, allOutputs)
```

**3. Participants Verify, Decorate, and Sign (Parallel)**
The coordinator sends the `barePacket` to all participants (including herself).
Each participant now performs the same set of actions independently.

```go
// Bob's code (Alice does the same with her wallet)

// CRITICAL STEP: Verify the transaction structure.
// Bob's application logic MUST inspect barePacket to ensure it exactly
// matches the off-chain agreement. It checks that only the expected inputs
// and outputs are present, with the correct values.
if !isValid(barePacket) {
    return errors.New("transaction proposal is invalid")
}

// If valid, Bob's wallet decorates its own input.
bobPacket, err := bobWallet.DecorateInputs(ctx, barePacket, true)
// The wallet finds bob_utxo_1 and adds its UTXO/derivation info.

// Bob's wallet now signs its input.
signParams := &wallet.SignPsbtParams{Packet: bobPacket}
_, err = bobWallet.SignPsbt(ctx, signParams)

// Bob sends the partially signed PSBT back to the coordinator.
```

**4. Coordinator Combines Signatures (Alice)**
Alice collects the signed PSBTs from all participants. Each PSBT is a copy of
the original `barePacket` but now contains a different partial signature. She
uses `CombinePsbt` to merge these signatures into a single, fully-signed PSBT.

```go
// Alice's code (as coordinator)
// (Alice has already signed her own copy, `my_signed_packet`)
fullySignedPacket, err := aliceWallet.CombinePsbt(
    ctx, my_signed_packet, signed_packet_from_bob,
)
```

**5. Finalize and Broadcast (Alice)**
The coordinator now has a complete PSBT and can finalize it to produce the
broadcastable transaction.

```go
err = aliceWallet.FinalizePsbt(ctx, fullySignedPacket)
finalTx, err := psbt.Extract(fullySignedPacket)
err = aliceWallet.Broadcast(ctx, finalTx, "Collaborative payment to Carol")
```

#### Analysis

-   **Round Trips:** 2.
    1.  Coordinator distributes the `barePacket` to all participants.
    2.  Participants return their signed PSBTs to the coordinator.
-   **Security:** High. The security comes from the "verify-then-sign" workflow.
    Each participant validates the entire, final transaction structure *before*
    creating a signature. A signature becomes a cryptographic commitment to the
    complete, agreed-upon transaction, preventing any party from maliciously
    altering it after the fact.

---

## Scenario 3: Taproot Script Path Multisig (Signing Multiple Times)

Taproot introduces powerful new capabilities, such as Script Path spends where
multiple parties can sign via different leaf scripts or a single script requiring
multiple signatures (e.g., a 2-of-2 multisig script leaf).

The `SignPsbt` method filters each input's `Bip32Derivation` and
`TaprootBip32Derivation` entries down to spendable keys derived by this wallet
without mutating the caller's derivation slices. Co-signer, non-BIP44,
missing-account, and watch-only origins on the same input are skipped, except
that an input carrying exactly one `Bip32Derivation` and one
`TaprootBip32Derivation` record is rejected with `ErrAmbiguousDerivation` if
the public keys, derivation paths, or master key fingerprints disagree.
This check runs before key lookup. Within the remaining local spendable
origins, `SignPsbt` still enforces
a **single local origin per family per call**, so a wallet holding multiple
keys in the same multisig input must still call `SignPsbt` once per local key
it intends to sign with. When `FinalizePsbt` selects a signing key, it applies
strict single-origin validation to the raw derivation records. It verifies
existing signatures and can finalize fully signed inputs without selecting a
key for them.

**Goal:** A 2-of-2 multisig input (Alice + Bob) is being spent via a Taproot
Script Path. Alice holds both Key A1 and Key A2 (e.g., for redundancy or testing)
and needs to provide two signatures for the same input.

### Workflow Steps

1.  **Prepare the PSBT:** The coordinator constructs the PSBT with the Taproot
    input. The input MUST include the `TaprootLeafScript` and `ControlBlock` to
    identify the script path being spent. Foreign derivation records from Bob
    may remain on the input untouched.

2.  **First Signing Pass (Key A1):** Alice's wallet inspects the PSBT. To sign
    with Key A1, the input carries **Key A1** as Alice's only local spendable
    origin (Bob's foreign origin may stay present).

    ```go
    // Populate derivation info with Key A1 as Alice's sole local origin.
    packet.Inputs[0].TaprootBip32Derivation = []*psbt.TaprootBip32Derivation{
        derivInfoForKeyA1,
        derivInfoForBob,
    }
    
    // Sign. Alice's wallet skips Bob's foreign origin, selects Key A1, and
    // appends her signature to TaprootScriptSpendSig without modifying
    // TaprootBip32Derivation.
    signedResult, err := aliceWallet.SignPsbt(ctx, &wallet.SignPsbtParams{
        Packet: packet,
    })
    ```

3.  **Second Signing Pass (Key A2):** Now Alice needs to sign with Key A2. The
    application replaces Key A1 with **Key A2** as Alice's local origin.

    ```go
    // Replace Alice's local derivation entry with Key A2.
    packet.Inputs[0].TaprootBip32Derivation = []*psbt.TaprootBip32Derivation{
        derivInfoForKeyA2,
        derivInfoForBob,
    }
    
    // Sign again. The wallet skips Bob's origin, sees Key A2 as its single
    // local origin, generates the second signature, and preserves Key A1's
    // existing signature.
    signedResult2, err := aliceWallet.SignPsbt(ctx, &wallet.SignPsbtParams{
        Packet: packet,
    })
    ```

### Why this Restriction?

Enforcing a single local spendable origin per family per call eliminates
ambiguity while supporting collaborative PSBTs that carry peer derivations:
-   Foreign and watch-only origins on an input belong to co-signers or
    non-signing observers, so `SignPsbt` skips them without mutating caller
    slices.
-   If an input carries multiple local spendable origins of the same family, it
    remains ambiguous whether the caller intended to sign with all of them or
    only one, so `SignPsbt` rejects it with
    `ErrUnsupportedMultipleBip32Derivation` or
    `ErrUnsupportedMultipleTaprootDerivation`.

---

## Advanced Topics & Best Practices

### Why `SIGHASH_ALL` is Essential
In collaborative transactions, all signatures should use `SIGHASH_ALL` (the
default). This flag ensures that the signature commits to *all* inputs and *all*
outputs in the transaction. If a participant were to use a different flag like
`SIGHASH_SINGLE`, a malicious coordinator could modify the parts of the
transaction not covered by the signature, leading to fund loss or unexpected
behavior.

### The Role of `DecorateInputs`
`DecorateInputs` is the bridge between a transaction's structure and its
signability. In the Coordinator Model, it's a crucial step that allows each
participant's wallet to add the private information (UTXO value, script,
derivation path) needed for its own hardware or software to produce a valid
signature.

### Coin Control
A user can choose a specific UTXO to spend by creating a PSBT with that input
already included before calling `FundPsbt`. The `FundPsbt` method will detect
the existing input and enter a "completion" mode, where it simply calculates
fees and adds a change output, rather than performing automatic coin selection.
The caller-selected inputs are leased under the returned `result.LeaseID` just
like automatically selected ones.
This is how Alice specified her input in the Coordinator Model example.