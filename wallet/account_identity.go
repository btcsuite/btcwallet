// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/waddrmgr"
)

// ErrInvalidAccountSelector is returned when a selector does not name exactly
// one account identity. It is exported so callers outside the wallet, and the
// integration tests, can match the contract by identity rather than by the
// error's text.
var ErrInvalidAccountSelector = errors.New(
	"exactly one of account name or account number must be provided",
)

// AccountNumber is the BIP44 account index within a key scope. A nil pointer
// means the account has no BIP44 number, while a non-nil zero identifies
// account zero.
type AccountNumber uint32

// MasterFingerprint is the first four bytes of HASH160 of the compressed
// master public key, as defined by BIP32. Those bytes can all be zero, so a
// non-nil zero is a valid supplied fingerprint. A nil pointer means the
// fingerprint was omitted.
//
// The integer is the big-endian reading of those bytes: fingerprint d90c6a4f
// is 0xd90c6a4f. PSBT derivation records hold a different integer for the
// same bytes; see [Wallet.GetDerivationInfo].
type MasterFingerprint uint32

// AccountSelector identifies an account by its portable wallet semantics.
// Callers construct selectors with NewAccountSelectorByName or
// NewAccountSelectorByNumber.
type AccountSelector struct {
	keyScope      waddrmgr.KeyScope
	accountName   *string
	accountNumber *AccountNumber
}

// NewAccountSelectorByName identifies an account by its key scope and name.
func NewAccountSelectorByName(keyScope waddrmgr.KeyScope,
	accountName string) AccountSelector {

	return AccountSelector{
		keyScope:    keyScope,
		accountName: &accountName,
	}
}

// NewAccountSelectorByNumber identifies a wallet-derived account by its key
// scope and BIP44 account number.
func NewAccountSelectorByNumber(keyScope waddrmgr.KeyScope,
	accountNumber AccountNumber) AccountSelector {

	return AccountSelector{
		keyScope:      keyScope,
		accountNumber: &accountNumber,
	}
}

// validate verifies that exactly one account identity is set. Scope support
// and account existence are resolved by the consuming operation.
func (s AccountSelector) validate() error {
	if (s.accountName == nil) == (s.accountNumber == nil) {
		return ErrInvalidAccountSelector
	}

	return nil
}

// describe names the selected account for error messages.
func (s AccountSelector) describe() string {
	if s.accountNumber != nil {
		return fmt.Sprintf("%s account %d", s.keyScope, *s.accountNumber)
	}

	if s.accountName != nil {
		return fmt.Sprintf("%s account %q", s.keyScope, *s.accountName)
	}

	return s.keyScope.String() + " account <unset>"
}
