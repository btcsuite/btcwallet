package bench

import (
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcwallet/snacl"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/addresstype"
	"github.com/btcsuite/btcwallet/wallet/internal/bwtest"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/keyvault"
	"github.com/stretchr/testify/require"
)

// benchmarkFixtureTable ties generated values to the column order both
// native bulk loaders use.
type benchmarkFixtureTable struct {
	Name    string
	Columns []string
	Rows    [][]any
}

// generateBenchmarkFixtureTables assembles rows in foreign-key order and
// returns the payment scripts. Startup fixtures omit modeled read history.
func generateBenchmarkFixtureTables(tb testing.TB,
	workload bwtest.NodeBenchmarkWorkload, walletName string,
	includeHistory bool) ([]benchmarkFixtureTable, [][]byte) {

	tb.Helper()

	// The migrations own the schema and reference data. List only tables
	// populated by this generator, in dependency order.
	tables := []benchmarkFixtureTable{
		{
			Name: "wallets",
			Columns: []string{
				"id", "wallet_name", "is_imported", "manager_version",
				"is_watch_only", "master_hd_pub_key",
			},
		},
		{
			Name: "wallet_secrets",
			Columns: []string{
				"wallet_id", "master_priv_params",
				"encrypted_crypto_priv_key",
				"encrypted_crypto_script_key",
				"encrypted_master_hd_priv_key",
			},
		},
		{
			Name: "key_scopes",
			Columns: []string{
				"id", "wallet_id", "purpose", "coin_type",
				"coin_pub_key", "next_account_number",
				"internal_type_id", "external_type_id",
			},
		},
		{
			Name: "accounts",
			Columns: []string{
				"id", "wallet_id", "scope_id", "account_name",
				"is_derived", "no_chain_sync", "account_number",
				"master_fingerprint", "public_key", "internal_type_id",
				"external_type_id", "created_at", "next_external_index",
				"next_internal_index",
			},
		},
		{
			Name: "account_secrets",
			Columns: []string{
				"account_id", "encrypted_private_key",
			},
		},
		{
			Name: "addresses",
			Columns: []string{
				"id", "wallet_id", "is_derived", "script_pub_key",
				"script_type_id", "pub_key", "created_at",
			},
		},
		{
			Name: "derived_addresses",
			Columns: []string{
				"address_id", "wallet_id", "account_id",
				"address_branch", "address_index",
			},
		},
		{
			Name: "wallet_blocks",
			Columns: []string{
				"wallet_id", "block_height", "header_hash",
				"block_timestamp",
			},
		},
		{
			Name: "wallet_sync_states",
			Columns: []string{
				"wallet_id", "synced_height", "birthday_height",
				"birthday_timestamp", "updated_at",
			},
		},
		{
			Name: "transactions",
			Columns: []string{
				"wallet_id", "id", "tx_hash", "raw_tx", "block_height",
				"confirmed_order", "tx_status", "received_time",
				"is_coinbase", "tx_label",
			},
		},
		{
			Name: "tx_inputs",
			Columns: []string{
				"wallet_id", "tx_id", "input_index", "prev_tx_hash",
				"prev_output_index",
			},
		},
		{
			Name: "utxos",
			Columns: []string{
				"id", "tx_id", "output_index", "amount", "address_id",
			},
		},
	}

	// Generators fill rows by name while the loaders use the original order.
	byName := make(map[string]*benchmarkFixtureTable, len(tables))
	for i := range tables {
		table := &tables[i]
		byName[table.Name] = table
	}

	scripts, addresses := generateBenchmarkKeys(
		tb, byName, workload, walletName,
	)
	generateBenchmarkHistory(
		tb, byName, workload, scripts, addresses, includeHistory,
	)

	return tables, scripts
}

// benchmarkWalletID anchors the one wallet's primary and foreign keys.
const benchmarkWalletID = 1

// benchmarkAccount retains the generated row ID and public derivation
// material needed to project the workload's address batches.
type benchmarkAccount struct {
	id     int64
	pubKey []byte
}

// generateBenchmarkKeys fills wallet, account and address rows from the
// fixture seed and returns payment scripts in the workload's history order.
func generateBenchmarkKeys(tb testing.TB,
	tables map[string]*benchmarkFixtureTable,
	workload bwtest.NodeBenchmarkWorkload, walletName string,
) ([][]byte, map[string]int64) {

	tb.Helper()

	root, privateKey := generateBenchmarkRoot(tb, tables, workload, walletName)
	defer root.Zero()
	defer privateKey.Zero()

	accounts := generateBenchmarkAccounts(
		tb, tables, workload, root, &privateKey,
	)

	return generateBenchmarkAddresses(tb, tables, workload, accounts)
}

// generateBenchmarkRoot uses the normal ciphertext formats while keeping
// wallet creation and key recovery entirely in memory.
func generateBenchmarkRoot(tb testing.TB,
	tables map[string]*benchmarkFixtureTable,
	workload bwtest.NodeBenchmarkWorkload, walletName string,
) (*hdkeychain.ExtendedKey, snacl.CryptoKey) {

	tb.Helper()

	root, err := hdkeychain.NewMaster(
		workload.Seed, &chaincfg.RegressionNetParams,
	)
	require.NoError(tb, err)
	pub, err := root.Neuter()
	require.NoError(tb, err)

	passphrase := []byte("private")
	secrets, _, err := keyvault.CreateWalletSecrets(passphrase, root, false)
	require.NoError(tb, err)

	tables["wallets"].Rows = [][]any{
		{
			benchmarkWalletID, walletName, true,
			int64(waddrmgr.LatestMgrVersion), false, []byte(pub.String()),
		},
	}
	tables["wallet_secrets"].Rows = [][]any{
		{
			benchmarkWalletID, secrets.MasterPrivParams,
			secrets.EncryptedCryptoPrivKey, secrets.EncryptedCryptoScriptKey,
			secrets.EncryptedMasterHdPrivKey,
		},
	}

	// Recover the fixture's private encryption key so the offline account
	// rows can wrap their derived private keys under the same wallet key.
	var master snacl.SecretKey

	require.NoError(tb, master.Unmarshal(secrets.MasterPrivParams))
	defer master.Zero()

	require.NoError(tb, master.DeriveKey(&passphrase))

	key, err := master.Decrypt(secrets.EncryptedCryptoPrivKey)
	require.NoError(tb, err)

	defer clear(key)

	var privateKey snacl.CryptoKey
	copy(privateKey[:], key)

	return root, privateKey
}

// generateBenchmarkAccounts creates scopes and accounts in workload order
// and derives branch cursors from the same address batches used below.
func generateBenchmarkAccounts(tb testing.TB,
	tables map[string]*benchmarkFixtureTable,
	workload bwtest.NodeBenchmarkWorkload,
	root *hdkeychain.ExtendedKey, cryptoKey *snacl.CryptoKey,
) map[waddrmgr.KeyScope]map[uint32]benchmarkAccount {

	tb.Helper()

	pubKey, err := root.ECPubKey()
	require.NoError(tb, err)

	fingerprint := db.MasterKeyFingerprint(pubKey)
	scopes := tables["key_scopes"]
	accountRows := tables["accounts"]
	secretRows := tables["account_secrets"]
	scopeIDs := make(map[waddrmgr.KeyScope]int64)
	accounts := make(map[waddrmgr.KeyScope]map[uint32]benchmarkAccount)
	channelScope := bwtest.NodeBenchmarkChannelScope()

	batches := workload.AddressBatches()
	for _, account := range workload.Accounts() {
		isChannel := account.Scope == channelScope

		scopeID, exists := scopeIDs[account.Scope]
		if !exists {
			scopeID = int64(len(scopes.Rows)) + 1
			scopeIDs[account.Scope] = scopeID
			accounts[account.Scope] = make(map[uint32]benchmarkAccount)

			// Scope rows carry default types. Derived account rows inherit
			// these types through their scope rather than overriding them.
			schema := benchmarkAddrSchema(account.Scope)
			internal, err := addresstype.FromWallet(schema.InternalAddrType)
			require.NoError(tb, err)
			external, err := addresstype.FromWallet(schema.ExternalAddrType)
			require.NoError(tb, err)

			next := int64(1)
			if isChannel {
				next = int64(workload.NumAccounts) -
					int64(len(waddrmgr.DefaultKeyScopes))
			}

			scopes.Rows = append(scopes.Rows, []any{
				scopeID, benchmarkWalletID, int64(account.Scope.Purpose),
				int64(account.Scope.Coin), nil, next, int64(internal.Type),
				int64(external.Type),
			})
		}

		pub, secret := benchmarkAccountKey(tb, root, cryptoKey, account)
		id := int64(len(accountRows.Rows)) + 1
		accounts[account.Scope][account.Number] = benchmarkAccount{
			id:     id,
			pubKey: pub,
		}

		var external, internal int64
		for _, batch := range batches {
			if batch.Scope != account.Scope || batch.Account != account.Number {
				continue
			}

			if batch.Internal {
				internal = int64(batch.Count)
			} else {
				external = int64(batch.Count)
			}
		}

		accountRows.Rows = append(accountRows.Rows, []any{
			id, benchmarkWalletID, scopeID, account.Name, true, isChannel,
			int64(account.Number), int64(fingerprint), pub, nil, nil,
			workload.Birthday, external, internal,
		})
		secretRows.Rows = append(secretRows.Rows, []any{id, secret})
	}

	return accounts
}

// benchmarkAccountKey applies the wallet's hardened scope and account
// path. It returns the stored public key and encrypted extended private key.
func benchmarkAccountKey(tb testing.TB, root *hdkeychain.ExtendedKey,
	cryptoKey *snacl.CryptoKey, account bwtest.NodeBenchmarkAccount,
) ([]byte, []byte) {

	tb.Helper()

	key := root
	for _, index := range []uint32{
		account.Scope.Purpose, account.Scope.Coin, account.Number,
	} {
		child, err := keyvault.DeriveChild(
			key, index+hdkeychain.HardenedKeyStart,
		)
		require.NoError(tb, err)

		defer child.Zero()

		key = child
	}

	pub, err := key.Neuter()
	require.NoError(tb, err)

	cleartext := []byte(key.String())
	defer clear(cleartext)

	secret, err := cryptoKey.Encrypt(cleartext)
	require.NoError(tb, err)

	return []byte(pub.String()), secret
}

// benchmarkAddrSchema selects the witness schema for channel key
// families and the standard schema for each ordinary wallet scope.
func benchmarkAddrSchema(scope waddrmgr.KeyScope) waddrmgr.ScopeAddrSchema {
	if scope == bwtest.NodeBenchmarkChannelScope() {
		return waddrmgr.ScopeAddrMap[waddrmgr.KeyScopeBIP0084]
	}

	return waddrmgr.ScopeAddrMap[scope]
}

// generateBenchmarkAddresses allocates each fixture branch in order and
// keeps only ordinary address scripts in the history's payment lookup.
func generateBenchmarkAddresses(tb testing.TB,
	tables map[string]*benchmarkFixtureTable,
	workload bwtest.NodeBenchmarkWorkload,
	accounts map[waddrmgr.KeyScope]map[uint32]benchmarkAccount,
) ([][]byte, map[string]int64) {

	tb.Helper()

	addressRows := tables["addresses"]
	pathRows := tables["derived_addresses"]
	scripts := make([][]byte, 0, workload.NumAddresses)
	addresses := make(map[string]int64, workload.NumAddresses)

	channelScope := bwtest.NodeBenchmarkChannelScope()
	for _, batch := range workload.AddressBatches() {
		account := accounts[batch.Scope][batch.Account]
		schema := benchmarkAddrSchema(batch.Scope)

		branch, addrType := uint32(0), schema.ExternalAddrType
		if batch.Internal {
			branch, addrType = 1, schema.InternalAddrType
		}

		storeType, err := addresstype.FromWallet(addrType)
		require.NoError(tb, err)
		pub, err := hdkeychain.NewKeyFromString(string(account.pubKey))
		require.NoError(tb, err)
		branchKey, err := keyvault.DeriveChild(pub, branch)
		require.NoError(tb, err)

		for index := range batch.Count {
			key, err := keyvault.DeriveChild(branchKey, index)
			require.NoError(tb, err)
			pub, err := key.ECPubKey()
			require.NoError(tb, err)

			pubKey := pub.SerializeCompressed()
			addr, err := addrType.AddrFromPubKeyBytes(
				pubKey, &chaincfg.RegressionNetParams,
			)
			require.NoError(tb, err)
			script, err := txscript.PayToAddrScript(addr)
			require.NoError(tb, err)

			id := int64(len(addressRows.Rows)) + 1
			addressRows.Rows = append(addressRows.Rows, []any{
				id, benchmarkWalletID, true, script, int64(storeType.Type),
				pubKey, workload.Birthday,
			})

			pathRows.Rows = append(pathRows.Rows, []any{
				id, benchmarkWalletID, account.id, int64(branch), int64(index),
			})
			if batch.Scope != channelScope {
				scripts = append(scripts, script)
				addresses[string(script)] = id
			}
		}
	}

	return scripts, addresses
}

// generateBenchmarkHistory projects the shared workload's transactions
// into the native tables, or seeds only genesis for startup.
func generateBenchmarkHistory(tb testing.TB,
	tables map[string]*benchmarkFixtureTable,
	workload bwtest.NodeBenchmarkWorkload,
	scripts [][]byte, addresses map[string]int64, includeHistory bool) {

	tb.Helper()

	params := &chaincfg.RegressionNetParams
	blocks := tables["wallet_blocks"]
	blocks.Rows = append(blocks.Rows, []any{
		benchmarkWalletID, int64(0), params.GenesisHash[:],
		params.GenesisBlock.Header.Timestamp.Unix(),
	})

	// A startup fixture has no modeled transactions and begins at genesis.
	var (
		batch        db.TxBatchParams
		syncedHeight uint32
	)

	if includeHistory {
		batch = workload.Batch(benchmarkWalletID, scripts)
		syncedHeight = batch.SyncedTo.Height
	}

	// Native batch ingest stores parents first. Use that same stable order
	// for transaction IDs and monotonically numbered confirmation records.
	transactions := tables["transactions"]
	inputs := tables["tx_inputs"]
	utxos := tables["utxos"]

	var confirmed int64
	for i, record := range db.SortTxBatchParentsFirst(batch.Transactions) {
		request, err := db.NewCreateTxRequest(record)
		require.NoError(tb, err)

		id := int64(i) + 1

		var height, order any
		if block := record.Block; block != nil {
			confirmed++
			height, order = int64(block.Height), confirmed
			blocks.Rows = append(blocks.Rows, []any{
				benchmarkWalletID, height, block.Hash[:],
				block.Timestamp.Unix(),
			})
		}

		transactions.Rows = append(transactions.Rows, []any{
			benchmarkWalletID, id, request.TxHash[:], request.RawTx,
			height, order, int64(record.Status), request.Received,
			request.IsCoinbase, record.Label,
		})

		// Retain external previous outpoints as well as known wallet parents.
		// A coinbase input does not represent an output spent by this wallet.
		if !request.IsCoinbase {
			for j, input := range record.Tx.TxIn {
				prev := &input.PreviousOutPoint
				inputs.Rows = append(inputs.Rows, []any{
					benchmarkWalletID, id, int64(j), prev.Hash[:],
					int64(prev.Index),
				})
			}
		}

		// Use the workload's explicit wallet credits. Each credited output
		// pays the single script generated for its owning fixture address.
		for j, output := range record.Tx.TxOut {
			if _, owned := record.Credits[uint32(j)]; !owned {
				continue
			}

			addressID, ok := addresses[string(output.PkScript)]
			require.True(tb, ok, "fixture credit %d:%d has no address", id, j)
			utxos.Rows = append(utxos.Rows, []any{
				int64(len(utxos.Rows)) + 1, id, int64(j),
				output.Value, addressID,
			})
		}
	}

	// The birthday block is genesis. Apply Manager's birthday margin to
	// the stored rescan time and record the selected sync tip.
	birthday := workload.Birthday.Add(-waddrmgr.BirthdaySafetyMargin)
	tables["wallet_sync_states"].Rows = [][]any{
		{
			benchmarkWalletID, int64(syncedHeight), int64(0),
			birthday, workload.Birthday,
		},
	}
}
