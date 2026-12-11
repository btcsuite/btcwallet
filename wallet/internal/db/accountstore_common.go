package db

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
)

// MasterKeyFingerprint returns the BIP32 fingerprint for a master public key.
// The fingerprint is the first four bytes of the HASH160 of the compressed
// public key, interpreted in big-endian byte order.
func MasterKeyFingerprint(pubKey *btcec.PublicKey) uint32 {
	hash := address.Hash160(pubKey.SerializeCompressed())

	return binary.BigEndian.Uint32(hash[:4])
}

// MapGetAccountSecretErr returns the typed ErrAccountNotFound when err is
// sql.ErrNoRows, describing the selector the caller queried by, and falls back
// to a wrapped form otherwise.
//
// It is shared rather than per backend because it names no generated query or
// driver type: sql.ErrNoRows is the database/sql sentinel both SQL backends
// return for a missing row. Backend-specific classification of driver error
// codes stays in each backend's ClassifyError.
func MapGetAccountSecretErr(err error, query GetAccountSecretQuery) error {
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("get account secret: %w", err)
	}

	return fmt.Errorf("account %d in scope %d/%d: %w",
		query.AccountNumber, query.Scope.Purpose, query.Scope.Coin,
		ErrAccountNotFound)
}

// CheckAccountIdentity compares all wallet accounts in a serialized write,
// excluding the candidate's own scoped Store ID. Equal XPub payloads conflict
// when corresponding branch schemas overlap, regardless of chain-sync policy.
func CheckAccountIdentity(candidate AccountInfo, accounts []AccountInfo) error {
	payload := AccountXPubPayload(candidate.PublicKey)
	if payload == nil {
		return nil
	}

	// Cross-branch equality cannot collide: /0 and /1 derive different keys.
	for _, account := range accounts {
		if candidate.AccountID != nil && account.AccountID != nil &&
			candidate.KeyScope == account.KeyScope &&
			*candidate.AccountID == *account.AccountID {

			continue
		}

		if bytes.Equal(payload, AccountXPubPayload(account.PublicKey)) &&
			AccountSchemasOverlap(candidate.AddrSchema, account.AddrSchema) {

			return ErrAccountIdentityCollision
		}
	}

	return nil
}

// CheckAccountIdentities checks candidates against committed wallet accounts
// and earlier batch candidates in O(N+M), returning ErrAccountIdentityCollision
// on equal XPub payloads with overlapping branch schemas.
func CheckAccountIdentities(candidates []AccountInfo,
	existing []AccountInfo) error {

	index := NewAccountIdentityIndex(existing, len(candidates))

	// Reject candidates overlapping either committed owners or earlier
	// candidates so intra-batch collisions fail deterministically.
	for _, c := range candidates {
		err := index.Add(c)
		if err != nil {
			return err
		}
	}

	return nil
}

// AccountIdentityIndex groups account owners by XPub payload so a batch can
// check each candidate in constant time instead of rescanning every owner.
type AccountIdentityIndex struct {
	byPayload map[string][]AccountInfo
}

// NewAccountIdentityIndex indexes existing owners, reserving room for extra
// candidates that will be added later.
func NewAccountIdentityIndex(existing []AccountInfo,
	extra int) *AccountIdentityIndex {

	index := &AccountIdentityIndex{
		byPayload: make(map[string][]AccountInfo, len(existing)+extra),
	}
	for _, acct := range existing {
		if key := string(AccountXPubPayload(acct.PublicKey)); key != "" {
			index.byPayload[key] = append(index.byPayload[key], acct)
		}
	}

	return index
}

// Add returns ErrAccountIdentityCollision when candidate overlaps an indexed
// owner, and otherwise indexes candidate as an owner. The candidate must not
// already be indexed.
func (x *AccountIdentityIndex) Add(candidate AccountInfo) error {
	key := string(AccountXPubPayload(candidate.PublicKey))
	if key == "" {
		return nil
	}

	if accountCollidesWithOwners(candidate, x.byPayload[key]) {
		return ErrAccountIdentityCollision
	}

	x.byPayload[key] = append(x.byPayload[key], candidate)

	return nil
}

// accountCollidesWithOwners reports whether candidate shares an overlapping
// branch schema with any existing owner. Owners never include the candidate's
// own row, so no AccountID self-match is skipped.
func accountCollidesWithOwners(candidate AccountInfo,
	owners []AccountInfo) bool {

	for _, owner := range owners {
		if AccountSchemasOverlap(
			candidate.AddrSchema, owner.AddrSchema,
		) {

			return true
		}
	}

	return false
}

// AccountSchemasOverlap reports whether corresponding branches can derive the
// same scripts from equal XPub payloads. Cross-branch equality is disjoint
// because external and internal branches derive through /0 and /1.
func AccountSchemasOverlap(a, b ScopeAddrSchema) bool {
	return a.ExternalAddrType == b.ExternalAddrType ||
		a.InternalAddrType == b.InternalAddrType
}

// AccountXPubPayload returns the chain code and compressed public key without
// serialization metadata that cannot distinguish script ownership. It returns
// nil for unrecognized or private keys to preserve the Store's opaque-byte
// input contract; callers requiring a valid XPub must validate it separately.
func AccountXPubPayload(serialized []byte) []byte {
	key, err := hdkeychain.NewKeyFromString(string(serialized))
	if err != nil || key.IsPrivate() {
		return nil
	}

	pubKey, err := key.ECPubKey()
	if err != nil {
		return nil
	}

	return append(key.ChainCode(), pubKey.SerializeCompressed()...)
}
