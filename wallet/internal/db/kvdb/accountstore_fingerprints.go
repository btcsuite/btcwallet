// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package kvdb

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/walletdb"
)

// accountMasterFingerprintBucketKey is the sub-bucket under the
// waddrmgr namespace that holds the per-account BIP32 master-key
// fingerprint for derived accounts. waddrmgr's default-account row
// has no fingerprint column at all; the kvdb adapter stores the value
// here so the db.AccountInfo.MasterKeyFingerprint contract is
// satisfied without changing waddrmgr's bucket layout.
//
// Imported (watch-only) accounts also persist caller-supplied fingerprints
// here.
var accountMasterFingerprintBucketKey = []byte("account-master-fingerprint")

// accountFingerprintOmittedBucketKey is the sub-bucket under the waddrmgr
// namespace that marks imported accounts created without a master
// fingerprint, so an omitted fingerprint stays distinct from a supplied or
// legacy zero. The marker lives outside accountMasterFingerprintBucketKey so
// that a wallet opened by an older release, which expects every value there
// to be exactly four bytes, still reads.
var accountFingerprintOmittedBucketKey = []byte(
	"account-fingerprint-omitted",
)

// masterFingerprintValueLen is the on-disk byte width of a master-
// fingerprint entry encoded as a big-endian uint32.
const masterFingerprintValueLen = 4

// errMasterFingerprintUnexpectedSize is returned when the side
// bucket's value for an existing (scope, account) key has an
// unexpected byte width. The kvdb adapter rejects rather than
// silently truncating because a short value would decode as an
// arbitrary uint32.
var errMasterFingerprintUnexpectedSize = errors.New(
	"master-fingerprint bucket value has unexpected byte width",
)

// putAccountMasterFingerprint writes the master fingerprint for an
// account to the side bucket. The caller must hold a
// walletdb.ReadWriteTx and pass the waddrmgr namespace bucket; the
// helper creates the sub-bucket on first use.
func putAccountMasterFingerprint(ns walletdb.ReadWriteBucket,
	scope waddrmgr.KeyScope, account uint32, fingerprint uint32) error {

	bucket, err := ns.CreateBucketIfNotExists(
		accountMasterFingerprintBucketKey,
	)
	if err != nil {
		return fmt.Errorf("create fingerprint bucket: %w", err)
	}

	// Reuse the timestamp key shape: (scope.Purpose, scope.Coin,
	// account) packed big-endian — same per-(scope, account) layout.
	key := newAccountCreatedAtKey(scope, account)

	var value [masterFingerprintValueLen]byte
	binary.BigEndian.PutUint32(value[:], fingerprint)

	err = bucket.Put(key[:], value[:])
	if err != nil {
		return fmt.Errorf("put fingerprint: %w", err)
	}

	return nil
}

// putAccountFingerprintOmitted records that an imported account was created
// without a master fingerprint. Rows without a fingerprint or a marker
// predate both side buckets: legacy waddrmgr imports always took a
// caller-supplied fingerprint, so their native value, zero included, is the
// fingerprint the caller gave.
func putAccountFingerprintOmitted(ns walletdb.ReadWriteBucket,
	scope waddrmgr.KeyScope, account uint32) error {

	bucket, err := ns.CreateBucketIfNotExists(
		accountFingerprintOmittedBucketKey,
	)
	if err != nil {
		return fmt.Errorf("create omitted fingerprint bucket: %w", err)
	}

	key := newAccountCreatedAtKey(scope, account)

	err = bucket.Put(key[:], []byte{1})
	if err != nil {
		return fmt.Errorf("put omitted fingerprint: %w", err)
	}

	return nil
}

// fingerprintEntry is the side-bucket state of one account's fingerprint.
type fingerprintEntry uint8

const (
	// fingerprintAbsent means no entry exists, as for every row written
	// before the side bucket.
	fingerprintAbsent fingerprintEntry = iota

	// fingerprintOmitted means the account was imported without a
	// fingerprint.
	fingerprintOmitted

	// fingerprintPresent means the entry holds a fingerprint.
	fingerprintPresent
)

// readAccountMasterFingerprint returns the side-bucket state and value of an
// account's fingerprint.
func readAccountMasterFingerprint(ns walletdb.ReadBucket,
	scope waddrmgr.KeyScope,
	account uint32) (uint32, fingerprintEntry, error) {

	key := newAccountCreatedAtKey(scope, account)

	bucket := ns.NestedReadBucket(accountMasterFingerprintBucketKey)
	if bucket != nil {
		raw := bucket.Get(key[:])
		switch {
		case raw == nil:

		case len(raw) != masterFingerprintValueLen:
			return 0, fingerprintAbsent, fmt.Errorf(
				"%w: scope=%v account=%d: expected %d bytes, "+
					"got %d", errMasterFingerprintUnexpectedSize,
				scope, account, masterFingerprintValueLen,
				len(raw),
			)

		default:
			return binary.BigEndian.Uint32(raw),
				fingerprintPresent, nil
		}
	}

	omitted := ns.NestedReadBucket(accountFingerprintOmittedBucketKey)
	if omitted != nil && omitted.Get(key[:]) != nil {
		return 0, fingerprintOmitted, nil
	}

	return 0, fingerprintAbsent, nil
}

// getAccountMasterFingerprint returns a stored fingerprint for an account. If
// the side bucket holds none for (scope, account) it returns (0, false, nil);
// derived callers fall back to native/wallet-layer defaults, while imported
// account and child readers must use resolveImportedMasterFingerprint so an
// omitted fingerprint stays distinct from a legacy native one.
func getAccountMasterFingerprint(ns walletdb.ReadBucket,
	scope waddrmgr.KeyScope,
	account uint32) (uint32, bool, error) {

	fp, entry, err := readAccountMasterFingerprint(ns, scope, account)
	if err != nil {
		return 0, false, err
	}

	return fp, entry == fingerprintPresent, nil
}

// resolveImportedMasterFingerprint resolves the optional master fingerprint
// for an imported account and its HD children. A side-bucket fingerprint
// wins, and an omission marker reads back as absent. A row with no entry was
// written by legacy waddrmgr, whose imports always took a caller-supplied
// fingerprint, so its native value is returned as known even when zero. lnd
// before the SQL port imported every remote-signer account that way with
// fingerprint zero and derived PSBT origins from it; treating that zero as
// absent would leave such a wallet unable to sign its own coins.
func resolveImportedMasterFingerprint(ns walletdb.ReadBucket,
	scope waddrmgr.KeyScope, account uint32,
	nativeFingerprint uint32) (uint32, bool, error) {

	persisted, entry, err := readAccountMasterFingerprint(
		ns, scope, account,
	)
	if err != nil {
		return 0, false, fmt.Errorf("read imported fingerprint: %w", err)
	}

	switch entry {
	case fingerprintPresent:
		return persisted, true, nil

	case fingerprintOmitted:
		return 0, false, nil

	case fingerprintAbsent:
	}

	return nativeFingerprint, true, nil
}
