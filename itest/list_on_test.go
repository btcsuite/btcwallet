//go:build itest

package itest

import "github.com/btcsuite/btcwallet/bwtest"

// testCase defines a single integration test case.
type testCase struct {
	// Name is the human-readable name of the test case.
	Name string

	// TestFunc executes the test case.
	TestFunc func(t *bwtest.HarnessTest)
}

// allTestCases is the full set of integration test cases.
var allTestCases = []*testCase{
	{
		Name:     "bitcoind compatibility check",
		TestFunc: testBitcoindCompatibilityCheck,
	},

	{
		Name:     "address manager raw import tracking",
		TestFunc: testAddressManagerRawImportTracking,
	},

	{
		Name:     "address manager raw import public key",
		TestFunc: testAddressManagerRawImportPublicKey,
	},

	{
		Name:     "address manager reject public key import",
		TestFunc: testAddressManagerRejectPublicKeyImport,
	},

	{
		Name:     "address manager raw import taproot script",
		TestFunc: testAddressManagerRawImportTaprootScript,
	},

	{
		Name:     "address manager reject taproot script import",
		TestFunc: testAddressManagerRejectTaprootScriptImport,
	},

	{
		Name:     "address manager allocate key",
		TestFunc: testAddressManagerAllocateKey,
	},
	{
		Name:     "address manager allocate key concurrent",
		TestFunc: testAddressManagerAllocateKeyConcurrent,
	},
	{
		Name:     "address manager allocate batch",
		TestFunc: testAddressManagerAllocateBatch,
	},
	{
		Name:     "address manager reject sql batch",
		TestFunc: testAddressManagerRejectSQLBatch,
	},
	{
		Name:     "address manager new address",
		TestFunc: testAddressManagerNewAddress,
	},
	{
		Name:     "address manager reject new address",
		TestFunc: testAddressManagerRejectNewAddress,
	},
	{
		Name:     "address manager rotate used address",
		TestFunc: testAddressManagerRotateUsedAddress,
	},
	{
		Name:     "address manager oldest unused address",
		TestFunc: testAddressManagerOldestUnusedAddress,
	},
	{
		Name:     "address manager force next address",
		TestFunc: testAddressManagerForceNextAddress,
	},
	{
		Name:     "address manager list addresses",
		TestFunc: testAddressManagerListAddresses,
	},
	{
		Name:     "address manager list addresses account miss",
		TestFunc: testAddressManagerListAddressesAccountMiss,
	},
	{
		Name:     "address manager list addresses query",
		TestFunc: testAddressManagerListAddressesQuery,
	},
	{
		Name:     "address manager get address info",
		TestFunc: testAddressManagerGetAddressInfo,
	},
	{
		Name:     "address manager lookup unknown address",
		TestFunc: testAddressManagerLookupUnknownAddress,
	},
	{
		Name:     "address manager new address fingerprint",
		TestFunc: testAddressManagerNewAddressFingerprint,
	},
	{
		Name:     "manager multi wallet isolation",
		TestFunc: testManagerMultiWalletIsolation,
	},
	{
		Name:     "manager multi wallet rescan isolation",
		TestFunc: testManagerMultiWalletRescanIsolation,
	},
	{
		Name:     "manager neutrino watch replay",
		TestFunc: testManagerNeutrinoWatchReplay,
	},
	{
		Name:     "manager confirmed spend after restart",
		TestFunc: testManagerConfirmedSpendAfterRestart,
	},
	{
		Name:     "manager live watch replay",
		TestFunc: testManagerLiveWatchReplay,
	},
	{
		Name:     "manager live watch recovered spend",
		TestFunc: testManagerLiveWatchRecoveredSpend,
	},
	{
		Name:     "manager live watch recovered address",
		TestFunc: testManagerLiveWatchRecoveredAddress,
	},
	{
		Name:     "manager create wallet",
		TestFunc: testCreateWallet,
	},
	{
		Name:     "manager create duplicate",
		TestFunc: testManagerCreateDuplicate,
	},
	{
		Name:     "manager start reopen",
		TestFunc: testManagerStartReopen,
	},
	{
		Name:     "manager start concurrent",
		TestFunc: testManagerStartConcurrent,
	},
	{
		Name:     "manager create watchonly",
		TestFunc: testManagerCreateWatchOnly,
	},
	{
		Name:     "account manager query list spendable",
		TestFunc: testAccountManagerQueryListSpendable,
	},
	{
		Name:     "account manager query list watchonly",
		TestFunc: testAccountManagerQueryListWatchOnly,
	},
	{
		Name:     "account manager query scope spendable",
		TestFunc: testAccountManagerQueryScopeSpendable,
	},
	{
		Name:     "account manager query scope watchonly",
		TestFunc: testAccountManagerQueryScopeWatchOnly,
	},
	{
		Name:     "account manager query name spendable",
		TestFunc: testAccountManagerQueryNameSpendable,
	},
	{
		Name:     "account manager query name watchonly",
		TestFunc: testAccountManagerQueryNameWatchOnly,
	},
	{
		Name:     "account manager query get spendable",
		TestFunc: testAccountManagerQueryGetSpendable,
	},
	{
		Name:     "account manager query get watchonly",
		TestFunc: testAccountManagerQueryGetWatchOnly,
	},
	{
		Name:     "account manager query no chain sync imported",
		TestFunc: testAccountManagerQueryNoChainSyncImported,
	},
	{
		Name:     "account manager query list empty",
		TestFunc: testAccountManagerQueryListEmpty,
	},
	{
		Name:     "account manager query missing name",
		TestFunc: testAccountManagerQueryMissingName,
	},
	{
		Name:     "account manager query missing scope",
		TestFunc: testAccountManagerQueryMissingScope,
	},
	{
		Name:     "account manager query missing account",
		TestFunc: testAccountManagerQueryMissingAccount,
	},
	{
		Name:     "account manager create account",
		TestFunc: testAccountManagerCreateAccount,
	},
	{
		Name:     "account manager create custom scope account",
		TestFunc: testAccountManagerCreateCustomScopeAccount,
	},
	{
		Name:     "account manager derive path bound address",
		TestFunc: testAccountManagerDerivePathBoundAddress,
	},
	{
		Name:     "account manager allocate path bound key",
		TestFunc: testAccountManagerAllocatePathBoundKey,
	},
	{
		Name:     "account manager create exact account",
		TestFunc: testAccountManagerCreateExactAccount,
	},
	{
		Name:     "account manager create batch accounts",
		TestFunc: testAccountManagerCreateBatchAccounts,
	},
	{
		Name:     "account manager fill account hole",
		TestFunc: testAccountManagerFillAccountHole,
	},
	{
		Name:     "account manager advance account cursor",
		TestFunc: testAccountManagerAdvanceAccountCursor,
	},
	{
		Name:     "account manager create account sequence",
		TestFunc: testAccountManagerCreateAccountSequence,
	},
	{
		Name:     "account manager reject account creation",
		TestFunc: testAccountManagerRejectAccountCreation,
	},
	{
		Name:     "account manager reject derived account identity",
		TestFunc: testAccountManagerRejectDerivedAccountIdentity,
	},
	{
		Name:     "account manager reject exact account creation",
		TestFunc: testAccountManagerRejectExactAccountCreation,
	},
	{
		Name:     "account manager reject excluded account identity",
		TestFunc: testAccountManagerRejectExcludedAccountIdentity,
	},
	{
		Name:     "account manager enforce account creation lifecycle",
		TestFunc: testAccountManagerEnforceAccountCreationLifecycle,
	},
	{
		Name:     "account manager create account during passphrase change",
		TestFunc: testAccountManagerCreateAccountDuringPassphraseChange,
	},
	{
		Name:     "account manager reject watchonly account creation",
		TestFunc: testAccountManagerRejectWatchOnlyAccountCreation,
	},
	{
		Name:     "account manager rename derived account",
		TestFunc: testAccountManagerRenameDerivedAccount,
	},
	{
		Name:     "account manager rename default account",
		TestFunc: testAccountManagerRenameDefaultAccount,
	},
	{
		Name:     "account manager rename imported account",
		TestFunc: testAccountManagerRenameImportedAccount,
	},
	{
		Name:     "account manager reject account rename",
		TestFunc: testAccountManagerRejectAccountRename,
	},
	{
		Name:     "account manager enforce account rename lifecycle",
		TestFunc: testAccountManagerEnforceAccountRenameLifecycle,
	},
	{
		Name:     "account manager reject account identity",
		TestFunc: testAccountManagerRejectAccountIdentity,
	},
	{
		Name:     "account manager mix account custody",
		TestFunc: testAccountManagerMixAccountCustody,
	},
	{
		Name:     "account manager import account",
		TestFunc: testAccountManagerImportAccount,
	},
	{
		Name:     "account manager import account zero fingerprint",
		TestFunc: testAccountManagerImportAccountZeroFingerprint,
	},
	{
		Name:     "account manager preserve imported schema",
		TestFunc: testAccountManagerPreserveImportedSchema,
	},
	{
		Name:     "account manager preview account import",
		TestFunc: testAccountManagerPreviewAccountImport,
	},
	{
		Name:     "account manager reject account import",
		TestFunc: testAccountManagerRejectAccountImport,
	},
	{
		Name:     "account manager reject invalid import key",
		TestFunc: testAccountManagerRejectInvalidImportKey,
	},
	{
		Name:     "account manager reject declared account import",
		TestFunc: testAccountManagerRejectDeclaredAccountImport,
	},
	{
		Name:     "account manager enforce account import lifecycle",
		TestFunc: testAccountManagerEnforceAccountImportLifecycle,
	},
	{
		Name:     "unmined replaced payment cleared",
		TestFunc: testUnminedReplacedPaymentCleared,
	},
	{
		Name:     "controller unlock lock",
		TestFunc: testControllerUnlockLock,
	},
	{
		Name:     "controller change passphrase locked",
		TestFunc: testControllerChangePassphraseLocked,
	},
	{
		Name:     "controller change passphrase unlocked",
		TestFunc: testControllerChangePassphraseUnlocked,
	},
	{
		Name:     "controller change passphrase lifecycle",
		TestFunc: testControllerChangePassphraseLifecycle,
	},
	{
		Name:     "controller change passphrase reject locked",
		TestFunc: testControllerChangePassphraseRejectLocked,
	},
	{
		Name:     "controller change passphrase reject empty",
		TestFunc: testControllerChangePassphraseRejectEmpty,
	},
	{
		Name:     "controller change passphrase reject unlocked",
		TestFunc: testControllerChangePassphraseRejectUnlocked,
	},
	{
		Name:     "controller unlock timeout",
		TestFunc: testControllerUnlockTimeout,
	},
	{
		Name:     "controller info",
		TestFunc: testControllerInfo,
	},
	{
		Name:     "controller resync history",
		TestFunc: testControllerResyncHistory,
	},
	{
		Name:     "controller resync coinbase spend",
		TestFunc: testControllerResyncCoinbaseSpend,
	},
	{
		Name:     "controller rescan history",
		TestFunc: testControllerRescanHistory,
	},
	{
		Name:     "controller rescan tip",
		TestFunc: testControllerRescanTip,
	},
	{
		Name:     "controller resync bounds",
		TestFunc: testControllerResyncBounds,
	},
	{
		Name:     "controller rescan bounds",
		TestFunc: testControllerRescanBounds,
	},
	{
		Name:     "controller rescan imported coexisting zero",
		TestFunc: testControllerRescanImportedCoexistingZero,
	},
	{
		Name:     "controller rescan rejects targets",
		TestFunc: testControllerRescanRejectsTargets,
	},
	{
		Name:     "controller rescan nochainsync target",
		TestFunc: testControllerRescanNoChainSyncTarget,
	},
	{
		Name:     "controller rescan duplicate targets",
		TestFunc: testControllerRescanDuplicateTargets,
	},
	{
		Name:     "controller rescan renamed target",
		TestFunc: testControllerRescanRenamedTarget,
	},
	{
		Name:     "wallet sync rollback",
		TestFunc: testWalletSyncRollback,
	},
	{
		Name:     "wallet sync block burst",
		TestFunc: testWalletSyncBlockBurst,
	},
	{
		Name:     "wallet sync deep reorg burst",
		TestFunc: testWalletSyncDeepReorgBurst,
	},
	{
		Name:     "wallet sync replaced payment",
		TestFunc: testWalletSyncReplacedPayment,
	},
	{
		Name:     "wallet sync replaced payment offline",
		TestFunc: testWalletSyncReplacedPaymentOffline,
	},
	{
		Name:     "wallet sync coinbase payments",
		TestFunc: testWalletSyncCoinbasePayments,
	},
	{
		Name:     "wallet sync pruned catch up",
		TestFunc: testWalletSyncPrunedCatchUp,
	},
	{
		Name:     "wallet sync pruned catch up filters",
		TestFunc: testWalletSyncPrunedCatchUpFilters,
	},
	{
		Name:     "signer derive pubkey paths",
		TestFunc: testSignerDerivePubKeyPaths,
	},
	{
		Name:     "signer derive pubkey wallet state",
		TestFunc: testSignerDerivePubKeyWalletState,
	},
	{
		Name:     "signer derive pubkey reject request",
		TestFunc: testSignerDerivePubKeyRejectRequest,
	},
	{
		Name:     "signer derive pubkey watchonly",
		TestFunc: testSignerDerivePubKeyWatchOnly,
	},
	{
		Name:     "signer ecdh agreement",
		TestFunc: testSignerECDHAgreement,
	},
	{
		Name:     "signer ecdh wallet state",
		TestFunc: testSignerECDHWalletState,
	},
	{
		Name:     "signer ecdh reject account",
		TestFunc: testSignerECDHRejectAccount,
	},
	{
		Name:     "signer ecdh watchonly",
		TestFunc: testSignerECDHWatchOnly,
	},
	{
		Name:     "signer account identity reopen",
		TestFunc: testSignerAccountIdentityReopen,
	},
	{
		Name:     "signer derive imported xpub",
		TestFunc: testSignerDeriveImportedXPub,
	},
	{
		Name:     "unsafe signer derive privkey",
		TestFunc: testUnsafeSignerDerivePrivKey,
	},
	{
		Name:     "unsafe signer get privkey for address",
		TestFunc: testUnsafeSignerGetPrivKeyForAddress,
	},
	{
		Name:     "unsafe signer reject unknown path",
		TestFunc: testUnsafeSignerRejectUnknownPath,
	},
	{
		Name:     "unsafe signer reject foreign address",
		TestFunc: testUnsafeSignerRejectForeignAddress,
	},
	{
		Name:     "unsafe signer reject locked",
		TestFunc: testUnsafeSignerRejectLocked,
	},
	{
		Name:     "unsafe signer reject watchonly",
		TestFunc: testUnsafeSignerRejectWatchOnly,
	},
	{
		Name:     "unsafe signer reject numberless xpub",
		TestFunc: testUnsafeSignerRejectNumberlessXPub,
	},
	{
		Name:     "unsafe signer reject numbered xpub",
		TestFunc: testUnsafeSignerRejectNumberedXPub,
	},
	{
		Name:     "signer sign digest ecdsa",
		TestFunc: testSignerSignDigestECDSA,
	},
	{
		Name:     "signer sign digest compact",
		TestFunc: testSignerSignDigestCompact,
	},
	{
		Name:     "signer sign digest schnorr",
		TestFunc: testSignerSignDigestSchnorr,
	},
	{
		Name:     "signer reject digest intent",
		TestFunc: testSignerRejectDigestIntent,
	},
	{
		Name:     "signer compute unlocking script",
		TestFunc: testSignerComputeUnlockingScript,
	},
	{
		Name:     "signer reject unlocking script",
		TestFunc: testSignerRejectUnlockingScript,
	},
	{
		Name:     "signer compute raw sig legacy",
		TestFunc: testSignerComputeRawSigLegacy,
	},
	{
		Name:     "signer compute raw sig segwit",
		TestFunc: testSignerComputeRawSigSegwit,
	},
	{
		Name:     "signer compute raw sig taproot",
		TestFunc: testSignerComputeRawSigTaproot,
	},
	{
		Name:     "signer compute raw sig tapscript",
		TestFunc: testSignerComputeRawSigTapscript,
	},
	{
		Name:     "signer reject raw sig",
		TestFunc: testSignerRejectRawSig,
	},
	{
		Name:     "signer reject locked",
		TestFunc: testSignerRejectLocked,
	},
	{
		Name:     "signer reject watchonly",
		TestFunc: testSignerRejectWatchOnly,
	},
	{
		Name:     "signer sign after reload",
		TestFunc: testSignerSignAfterReload,
	},
	{
		Name:     "utxomanager list unspent",
		TestFunc: testListUnspent,
	},
	{
		Name:     "utxomanager list unspent unconfirmed",
		TestFunc: testListUnspentUnconfirmed,
	},
	{
		Name:     "utxomanager list unspent immature coinbase",
		TestFunc: testListUnspentImmatureCoinbase,
	},
	{
		Name:     "utxomanager get utxo",
		TestFunc: testGetUtxo,
	},
	{
		Name:     "utxomanager lease output",
		TestFunc: testLeaseOutput,
	},
	{
		Name:     "utxomanager release output",
		TestFunc: testReleaseOutput,
	},
	{
		Name:     "utxomanager list leased outputs",
		TestFunc: testListLeasedOutputs,
	},
	{
		Name:     "utxomanager lease output no expiry",
		TestFunc: testLeaseOutputNoExpiry,
	},
	{
		Name:     "utxomanager lease output no expiry renewal",
		TestFunc: testLeaseOutputNoExpiryRenewal,
	},
	{
		Name:     "utxomanager lease output no expiry duration",
		TestFunc: testLeaseOutputNoExpiryDuration,
	},
	{
		Name:     "utxomanager lease output no expiry reload",
		TestFunc: testLeaseOutputNoExpiryReload,
	},
	{
		Name:     "txcreator select coins",
		TestFunc: testCreateTransactionSelectCoins,
	},
	{
		Name:     "txcreator watch change",
		TestFunc: testCreateTransactionWatchChange,
	},
	{
		Name:     "txcreator multiple outputs",
		TestFunc: testCreateTransactionMultipleOutputs,
	},
	{
		Name:     "txcreator manual inputs",
		TestFunc: testCreateTransactionManualInputs,
	},
	{
		Name:     "txcreator default account",
		TestFunc: testCreateTransactionDefaultAccount,
	},
	{
		Name:     "txcreator coin source",
		TestFunc: testCreateTransactionCoinSource,
	},
	{
		Name:     "txcreator omit change",
		TestFunc: testCreateTransactionOmitChange,
	},
	{
		Name:     "txcreator reject intent",
		TestFunc: testCreateTransactionRejectIntent,
	},
	{
		Name:     "txcreator output boundaries",
		TestFunc: testCreateTransactionOutputBoundaries,
	},
	{
		Name:     "txcreator reject inputs",
		TestFunc: testCreateTransactionRejectInputs,
	},
	{
		Name:     "txcreator wallet state",
		TestFunc: testCreateTransactionWalletState,
	},
	{
		Name:     "txcreator concurrent change",
		TestFunc: testCreateTransactionConcurrentChange,
	},
	{
		Name:     "psbtmanager defer change",
		TestFunc: testFundPsbtDeferChange,
	},
	{
		Name:     "psbtmanager commit change",
		TestFunc: testFundPsbtCommitChange,
	},
	{
		Name:     "psbtmanager funding leases",
		TestFunc: testFundPsbtFundingLeases,
	},
	{
		Name:     "psbtmanager watchonly",
		TestFunc: testFundPsbtWatchOnly,
	},
	{
		Name:     "psbtmanager decorate owned inputs",
		TestFunc: testPsbtManagerDecorateOwnedInputs,
	},
	{
		Name:     "psbtmanager decorate leased inputs",
		TestFunc: testPsbtManagerDecorateLeasedInputs,
	},
	{
		Name:     "psbtmanager decorate skip unknown",
		TestFunc: testPsbtManagerDecorateSkipUnknown,
	},
	{
		Name:     "psbtmanager decorate reject unknown",
		TestFunc: testPsbtManagerDecorateRejectUnknown,
	},
	{
		Name:     "psbtmanager decorate reject nil",
		TestFunc: testPsbtManagerDecorateRejectNil,
	},
	{
		Name:     "psbtmanager decorate reject malformed",
		TestFunc: testPsbtManagerDecorateRejectMalformed,
	},
	{
		Name:     "psbtmanager combine packets",
		TestFunc: testPsbtManagerCombinePackets,
	},
	{
		Name:     "psbtmanager combine result ownership",
		TestFunc: testPsbtManagerCombineResultOwnership,
	},
	{
		Name:     "psbtmanager combine reject transactions",
		TestFunc: testPsbtManagerCombineRejectTransactions,
	},
	{
		Name:     "psbtmanager combine reject nil",
		TestFunc: testPsbtManagerCombineRejectNil,
	},
	{
		Name:     "psbtmanager combine reject malformed",
		TestFunc: testPsbtManagerCombineRejectMalformed,
	},
	{
		Name:     "psbtmanager combine reject sighash",
		TestFunc: testPsbtManagerCombineRejectSighash,
	},
	{
		Name:     "psbtmanager combine reject internal key",
		TestFunc: testPsbtManagerCombineRejectInternalKey,
	},
	{
		Name:     "psbtmanager sign owned inputs",
		TestFunc: testPsbtManagerSignOwnedInputs,
	},
	{
		Name:     "psbtmanager sign already signed",
		TestFunc: testPsbtManagerSignAlreadySigned,
	},
	{
		Name:     "psbtmanager sign finalized packet",
		TestFunc: testPsbtManagerSignFinalizedPacket,
	},
	{
		Name:     "psbtmanager sign partial ownership",
		TestFunc: testPsbtManagerSignPartialOwnership,
	},
	{
		Name:     "psbtmanager sign multisig partial",
		TestFunc: testPsbtManagerSignMultisigPartial,
	},
	{
		Name:     "psbtmanager sign unrecognized script",
		TestFunc: testPsbtManagerSignUnrecognizedScript,
	},
	{
		Name:     "psbtmanager sign tapscript",
		TestFunc: testPsbtManagerSignTapscript,
	},
	{
		Name:     "psbtmanager sign reject packet",
		TestFunc: testPsbtManagerSignRejectPacket,
	},
	{
		Name:     "psbtmanager sign reject nil",
		TestFunc: testPsbtManagerSignRejectNil,
	},
	{
		Name:     "psbtmanager sign skip foreign overlapping path",
		TestFunc: testPsbtManagerSignSkipForeignOverlappingPath,
	},
	{
		Name:     "psbtmanager sign reject missing leaf",
		TestFunc: testPsbtManagerSignRejectMissingLeaf,
	},
	{
		Name:     "psbtmanager sign reject mismatched signature",
		TestFunc: testPsbtManagerSignRejectMismatchedSignature,
	},
	{
		Name:     "psbtmanager finalize owned inputs",
		TestFunc: testPsbtManagerFinalizeOwnedInputs,
	},
	{
		Name:     "psbtmanager finalize signed tapscript",
		TestFunc: testPsbtManagerFinalizeSignedTapscript,
	},
	{
		Name:     "psbtmanager finalize external signatures",
		TestFunc: testPsbtManagerFinalizeExternalSignatures,
	},
	{
		Name:     "psbtmanager finalize finalized packet",
		TestFunc: testPsbtManagerFinalizeFinalizedPacket,
	},
	{
		Name:     "psbtmanager complete workflow",
		TestFunc: testPsbtManagerCompleteWorkflow,
	},
	{
		Name:     "psbtmanager external change spend",
		TestFunc: testPsbtManagerExternalChangeSpend,
	},
	{
		Name:     "txpublisher check acceptance",
		TestFunc: testCheckMempoolAcceptanceAccepted,
	},
	{
		Name:     "txpublisher reject acceptance",
		TestFunc: testCheckMempoolAcceptanceRejected,
	},
	{
		Name:     "txpublisher broadcast transaction",
		TestFunc: testBroadcastTransaction,
	},
	{
		Name:     "txpublisher broadcast known",
		TestFunc: testBroadcastAlreadyKnown,
	},
	{
		Name:     "txpublisher reject broadcast",
		TestFunc: testBroadcastRejected,
	},
	{
		Name:     "txpublisher acceptance state",
		TestFunc: testCheckMempoolAcceptanceWalletState,
	},
	{
		Name:     "txpublisher broadcast state",
		TestFunc: testBroadcastWalletState,
	},
	{
		Name:     "txreader empty history",
		TestFunc: testListTxnsEmptyHistory,
	},
	{
		Name:     "txreader missing transaction",
		TestFunc: testGetTxMissing,
	},
	{
		Name:     "txreader received transaction",
		TestFunc: testGetTxReceived,
	},
	{
		Name:     "txreader unmined transaction",
		TestFunc: testGetTxUnmined,
	},
	{
		Name:     "txreader mined transaction",
		TestFunc: testGetTxMined,
	},
	{
		Name:     "txreader confirmation count",
		TestFunc: testGetTxConfirmations,
	},
	{
		Name:     "txreader list boundaries",
		TestFunc: testListTxnsBoundaries,
	},
	{
		Name:     "txreader reader agreement",
		TestFunc: testListTxnsAgreesWithGetTx,
	},
	{
		Name:     "txreader durable reopen",
		TestFunc: testTxReaderDurableReopen,
	},
	{
		Name:     "txreader account filter",
		TestFunc: testListTxnsAccountFilter,
	},
	{
		Name:     "transaction subscription publication",
		TestFunc: testTransactionSubscriptionPublication,
	},
	{
		Name:     "transaction subscription observation",
		TestFunc: testTransactionSubscriptionObservation,
	},
	{
		Name:     "txwriter label transaction",
		TestFunc: testLabelTx,
	},
	{
		Name:     "txwriter replace label",
		TestFunc: testLabelTxReplace,
	},
	{
		Name:     "txwriter clear label",
		TestFunc: testLabelTxClear,
	},
	{
		Name:     "txwriter label boundaries",
		TestFunc: testLabelTxBoundaries,
	},
	{
		Name:     "txwriter reject unknown transaction",
		TestFunc: testLabelTxRejectUnknown,
	},
	{
		Name:     "txwriter reject oversize label",
		TestFunc: testLabelTxRejectOversize,
	},
	{
		Name:     "txwriter label survives reload",
		TestFunc: testLabelTxSurvivesReload,
	},
	{
		Name:     "txwriter wallet state",
		TestFunc: testLabelTxWalletState,
	},
	{
		Name:     "txwriter delete unconfirmed transaction",
		TestFunc: testDeleteUnconfirmedTx,
	},
	{
		Name:     "txwriter reject confirmed removal",
		TestFunc: testDeleteUnconfirmedTxRejectsConfirmed,
	},
	{
		Name:     "txwriter reject unknown removal",
		TestFunc: testDeleteUnconfirmedTxRejectsUnknown,
	},
	{
		Name:     "txwriter removed transaction rediscovery",
		TestFunc: testDeleteUnconfirmedTxRediscovery,
	},
}
