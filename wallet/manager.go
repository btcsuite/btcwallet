package wallet

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
)

var (
	// ErrManagerStopped is returned when an operation targets an inactive
	// Manager, including before Start or after Stop has claimed shutdown.
	ErrManagerStopped = errors.New("manager stopped")

	// ErrWalletParams is returned when the creation parameters are invalid.
	ErrWalletParams = errors.New("invalid wallet params")

	// ErrWalletExists reports duplicate creation without changing the existing
	// Wallet. SQL names are unique; kvdb admits only one Wallet per database.
	ErrWalletExists = errors.New("wallet already exists")

	// ErrInvalidDatabaseIdentity reports invalid Manager network identity
	// input before a SQL database is opened.
	ErrInvalidDatabaseIdentity = errors.New("invalid database identity")

	// ErrDatabaseIdentityMismatch reports that an existing SQL database is
	// owned by a different or malformed network identity.
	ErrDatabaseIdentityMismatch = errors.New("database identity mismatch")
)

// CreateMode determines how a new wallet is initialized.
type CreateMode uint8

const (
	// ModeUnknown indicates no specific creation mode.
	ModeUnknown CreateMode = iota

	// ModeGenSeed indicates creating a new wallet by generating a fresh random
	// seed.
	ModeGenSeed

	// ModeImportSeed indicates restoring a wallet from a provided seed
	// (CreateWalletParams.Seed).
	ModeImportSeed

	// ModeImportExtKey indicates creating a spendable wallet from an extended
	// private root key (CreateWalletParams.RootKey).
	ModeImportExtKey

	// ModeShell indicates creating a watch-only wallet shell without a root
	// key. Its optional initial accounts contain account XPubs.
	ModeShell
)

// ImportAccountParams contains the input shared by ImportAccount and
// initial wallet imports.
type ImportAccountParams struct {
	// Scope declares purpose and coin type. The retained account number comes
	// from XPub's hardened child; callers with a separate expected number must
	// compare it before importing. When Scope is nil, callers infer the
	// canonical Coin: 0 scope from version bytes: SQL persists the depth-3
	// AccountNumber (non-zero coin types and custom purposes require explicit
	// Scope and AddrSchema), whereas deprecated KVDB omits the declaration on
	// write and recovers the depth-3 AccountNumber on read.
	Scope *waddrmgr.KeyScope

	// AddrSchema selects branch types and requires Scope. Custom scopes need
	// it; canonical scopes default to their existing schema.
	AddrSchema *waddrmgr.ScopeAddrSchema

	// XPub is the extended public key for the account.
	XPub *hdkeychain.ExtendedKey

	// MasterKeyFingerprint optionally identifies the caller's root key. Both
	// SQL and KVDB preserve nil as absent and explicit zero as valid; legacy
	// KVDB rows without presence metadata retain non-zero native values and
	// treat ambiguous zero as absent.
	MasterKeyFingerprint *MasterFingerprint

	// Name is the name of the account.
	Name string

	// AddrType is the address type of the account.
	AddrType waddrmgr.AddressType

	// NoChainSync excludes the account from automatic chain synchronization
	// on SQL backends. The default is false; kvdb ignores it and reports false.
	NoChainSync bool
}

// CreateWalletParams holds the parameters required to initialize a new wallet.
// These are one-time inputs used during the creation process.
type CreateWalletParams struct {
	// Name is the durable identity used for Manager cache and Store operations.
	Name string

	// Mode determines which fields below are required.
	Mode CreateMode

	// Seed is required for ModeImportSeed. Ignored for others.
	Seed []byte

	// RootKey is the required ModeImportExtKey XPrv. XPub-root creation is
	// unsupported; use a ModeShell wallet and import account XPubs.
	RootKey *hdkeychain.ExtendedKey

	// InitialAccounts is optional and names watch-only accounts to import
	// after the wallet is created. It requires WatchOnly and is only
	// honored for ModeShell.
	InitialAccounts []ImportAccountParams

	// RecoveryWindow overrides the Manager's discovery lookahead for this
	// Wallet before its first scan. Nil inherits the default; zero disables
	// recovery. The override is runtime policy and is not persisted.
	RecoveryWindow *uint32

	// WatchOnly requests a watch-only wallet and is valid only for ModeShell.
	WatchOnly bool

	// Birthday is the wallet's birthday.
	Birthday time.Time

	// PubPassphrase creates the legacy kvdb wallet. SQL backends ignore it
	// because they have no public encryption passphrase.
	//
	// Remove this field with kvdb support.
	PubPassphrase []byte

	// PrivatePassphrase protects the wallet's secret material. SQL backends
	// require it for every wallet; legacy kvdb permits it to be empty when
	// creating a watch-only wallet.
	PrivatePassphrase []byte
}

// Manager owns the lifecycle and shared database of its Wallet set.
//
// The Manager enables a one-to-many relationship, allowing a single application
// to manage multiple distinct wallets (e.g., for different coins or different
// accounts) simultaneously.
type Manager struct {
	// Mutex serializes Start, Stop and terminal failure cleanup.
	sync.Mutex

	// started claims the one active lifetime. The Manager lock serializes
	// lifecycle changes, loop registration and terminal failure cleanup.
	started atomic.Bool

	// wallets holds fully initialized and started Wallets keyed by unique
	// name. The runtime loop serializes creation and delivery after
	// synchronous startup publishes the initial set.
	wallets map[string]*Wallet

	// backend owns the database and resolves the storage dependencies for
	// every wallet this Manager serves.
	backend managerBackend

	// config is the immutable shared policy retained at construction.
	config ManagerConfig

	// lifetimeCtx outlives construction and startup requests. Wallets keep
	// their own lifetimes; canceling this one stops the Manager loop.
	//nolint:containedctx // Manager owns and joins its runtime loop lifetime.
	lifetimeCtx context.Context

	// cancel signals terminal loop shutdown before draining Wallet work.
	cancel context.CancelFunc

	// requestChan transfers creation to the Manager runtime owner.
	requestChan chan createWalletReq

	// stopWalletChan receives managed Wallets that experienced fatal chain
	// event subscription loss so mainLoop can stop only the affected Wallet
	// while keeping Manager as sole lifecycle owner.
	stopWalletChan chan *Wallet

	// wg joins the runtime before normal Stop disposes Wallets and storage.
	wg sync.WaitGroup
}

// NewManager opens the one database described by cfg and returns a Manager that
// owns it.
//
// Every Wallet shares that database and remains stopped until Start. Call
// Start once, then Stop after successful startup. Failed startup closes the
// owned resources; discard the Manager after failure or Stop. The legacy kvdb
// backend remains single-wallet until it is removed.
//
// A SQL database must have one owning Store, including across processes.
// Wallet APIs through that Manager can be called concurrently. Reopen the
// Manager after an indeterminate UTXO write or after replacing the database.
func NewManager(ctx context.Context, cfg ManagerConfig) (*Manager, error) {
	err := cfg.validate()
	if err != nil {
		return nil, err
	}

	// Clone mutable network state and resolve defaults before the backend is
	// opened, making the retained configuration the sole runtime authority for
	// every Wallet assembled by this Manager.
	chainParams, err := cloneChainParams(cfg.ChainParams)
	if err != nil {
		return nil, fmt.Errorf("copy chain parameters: %w", err)
	}

	cfg.ChainParams = chainParams

	// Startup has no load request from which to recover a legacy public
	// passphrase, so isolate the configured bytes before the backend retains
	// them for aggregate startup.
	cfg.KVDBPubPassphrase = slices.Clone(cfg.KVDBPubPassphrase)

	if cfg.WalletSyncRetryInterval == 0 {
		cfg.WalletSyncRetryInterval = initialBackoff
	}

	if cfg.AutoLockDuration <= 0 {
		cfg.AutoLockDuration = defaultLockDuration
	}

	identity, err := newManagerDatabaseIdentity(cfg)
	if err != nil {
		return nil, err
	}

	// Backends retain pointers into their config copies. Capture acquisition
	// first so those copies cannot keep the caller's opener alive.
	openKVDB := cfg.openKVDB
	cfg.OpenKVDB = nil

	var backend managerBackend

	switch cfg.Backend {
	case DBBackendKVDB:
		backend, err = newKVDBManagerBackend(ctx, cfg, openKVDB)

	case DBBackendSQLite:
		backend, err = newSQLiteManagerBackend(ctx, cfg, identity)

	case DBBackendPostgres:
		backend, err = newPostgresManagerBackend(ctx, cfg, identity)
	}

	if err != nil {
		return nil, translateDatabaseIdentityError(err)
	}

	// The kvdb backend now owns the cloned startup credential. Do not retain
	// another reference in the Manager's otherwise immutable configuration.
	cfg.KVDBPubPassphrase = nil

	// Runtime ownership is independent of the request that opened storage.
	lifetimeCtx, cancel := context.WithCancel(context.Background())

	m := &Manager{
		wallets:        make(map[string]*Wallet),
		requestChan:    make(chan createWalletReq),
		stopWalletChan: make(chan *Wallet),
		backend:        backend,
		config:         cfg,
		lifetimeCtx:    lifetimeCtx,
		cancel:         cancel,
	}

	return m, nil
}

// startWallets assembles and starts durable Wallets in stable identifier order.
// It publishes only the complete set while the caller holds the write lock.
func (m *Manager) startWallets(ctx context.Context) ([]*Wallet, error) {
	data, err := m.backend.listWallets(ctx)
	if err != nil {
		return nil, err
	}

	wallets := make([]*Wallet, 0, len(data))
	for _, walletData := range data {
		cfg, err := m.config.walletConfig(walletData.name)
		if err != nil {
			return wallets, err
		}

		wallet := newManagedWallet(cfg, walletData, m.stopWalletChan)
		wallets = append(wallets, wallet)

		err = wallet.start(ctx)
		if err != nil {
			return wallets, err
		}
	}

	for _, wallet := range wallets {
		m.wallets[wallet.cfg.Name] = wallet
	}

	return wallets, nil
}

// stopWallets stops all Wallets before closing storage. The slice holds Wallets
// from failed Start/Create calls that are not in m.wallets.
// The caller holds the lifecycle lock or has joined the loop; backend is open.
func (m *Manager) stopWallets(wallets []*Wallet) error {
	m.cancel()

	for _, wallet := range m.wallets {
		wallets = append(wallets, wallet)
	}

	// Keep shutdown errors in Wallet-ID order.
	sort.Slice(wallets, func(i, j int) bool {
		return wallets[i].id < wallets[j].id
	})

	// Private stop joins accepted requests and workers before their shared
	// storage closes. Preserve each Wallet's identity in any teardown error.
	errs := make([]error, 0, len(wallets))
	for _, wallet := range wallets {
		err := wallet.stop()
		if err != nil {
			errs = append(errs, fmt.Errorf(
				"stop wallet %q: %w", wallet.cfg.Name, err,
			))
		}
	}

	// Wallet work and accepted rollback settle before storage closes.
	// Clearing backend records released resources so a lifecycle caller
	// can skip disposal after waiting for the cleanup owner.
	err := errors.Join(errs...)
	err = errors.Join(err, m.backend.close())
	m.backend = nil

	clear(m.wallets)
	m.started.Store(false)

	return err
}

// newManagerDatabaseIdentity validates the owned network snapshot before a SQL
// connection is opened while leaving the legacy kvdb startup path unchanged.
func newManagerDatabaseIdentity(
	cfg ManagerConfig) (db.DatabaseIdentity, error) {

	if cfg.Backend == DBBackendKVDB {
		return db.DatabaseIdentity{}, nil
	}

	identity, err := db.NewDatabaseIdentity(
		&cfg.ChainParams, cfg.SignetChallengeDigest,
	)
	if err != nil {
		return db.DatabaseIdentity{}, translateDatabaseIdentityError(err)
	}

	return identity, nil
}

// translateDatabaseIdentityError exposes internal identity classifications at
// the public Manager boundary while preserving unrelated backend failures.
func translateDatabaseIdentityError(err error) error {
	switch {
	case errors.Is(err, db.ErrInvalidDatabaseIdentity):
		return fmt.Errorf("%w: %w", ErrInvalidDatabaseIdentity, err)

	case errors.Is(err, db.ErrDatabaseIdentityMismatch):
		return fmt.Errorf("%w: %w", ErrDatabaseIdentityMismatch, err)

	default:
		return err
	}
}

// Start starts every durable Wallet in stable Wallet-ID order. Call it once
// on a newly constructed Manager. Another Start on a running Manager returns
// ErrStateForbidden; after Stop or failed startup it returns ErrManagerStopped.
// Startup failure closes owned resources before returning; create a fresh
// Manager rather than restarting this instance.
func (m *Manager) Start(ctx context.Context) ([]*Wallet, error) {
	m.Lock()
	defer m.Unlock()

	// started is false initially and after terminal cleanup. Cancellation
	// identifies the closed instance; without this check Start could claim
	// the flag again and access released storage. Keep this check and CAS
	// under the lock so terminal cleanup cannot race admission.
	if m.lifetimeCtx.Err() != nil {
		return nil, ErrManagerStopped
	}

	if !m.started.CompareAndSwap(false, true) {
		return nil, fmt.Errorf(
			"manager already started: %w", ErrStateForbidden,
		)
	}

	wallets, err := m.startWallets(ctx)
	if err != nil {
		// Failed candidates remain private until their workers and storage
		// close; the original startup caller owns the joined error.
		return nil, errors.Join(err, m.stopWallets(wallets))
	}

	// Register the loop before unlocking so Stop cannot miss a goroutine
	// that has not yet been scheduled.
	m.wg.Go(m.mainLoop)

	return wallets, nil
}

// Stop cancels the active lifetime, joins its owner, then drains Wallets and
// closes storage. Call it once after successful Start. An inactive or duplicate
// Stop returns ErrManagerStopped without joining another caller's cleanup.
func (m *Manager) Stop() error {
	if !m.started.Load() {
		return ErrManagerStopped
	}

	// Cancel delivery before waiting for a running Start to register its
	// goroutine or finish failed-start cleanup. The lock orders that work
	// before the join and storage disposal below.
	m.cancel()
	m.Lock()

	if !m.started.CompareAndSwap(true, false) {
		m.Unlock()
		return ErrManagerStopped
	}

	m.Unlock()

	// Failed work may need the lifecycle lock during cleanup, so release it
	// before joining. A failed operation may already have closed storage.
	m.wg.Wait()

	if m.backend == nil {
		return ErrManagerStopped
	}

	return m.stopWallets(nil)
}

// createWalletReq transfers creation and its result to the runtime owner.
type createWalletReq struct {
	//nolint:containedctx // Carry the caller through write admission.
	ctx    context.Context
	params CreateWalletParams
	resp   chan createWalletResp
}

// createWalletResp returns a started Wallet or the settled creation error.
type createWalletResp struct {
	wallet *Wallet
	err    error
}

// mainLoop serializes Wallet creation and single-Wallet fatal teardown until
// the Manager lifetime is canceled. Normal Stop joins the owner before
// disposing resources.
func (m *Manager) mainLoop() {
	for {
		select {
		case <-m.lifetimeCtx.Done():
			return

		case req := <-m.requestChan:
			err := m.handleCreateWalletReq(req)
			if err != nil {
				return
			}

		// Stop only the affected Wallet synchronously while leaving
		// healthy sibling Wallets running and retaining its m.wallets
		// entry so duplicate Create keeps returning ErrWalletExists.
		case w := <-m.stopWalletChan:
			err := w.stop()
			if err != nil {
				log.Errorf("Failed to stop wallet %q after "+
					"fatal subscription loss: %v",
					w.cfg.Name, err)
			}
		}
	}
}

// validateManagedWalletName rejects an absent durable identity before cache,
// key-derivation, or Store work can obscure the caller error.
func validateManagedWalletName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: Name", ErrMissingParam)
	}

	return nil
}

// walletCreateTimeout bounds cooperative Manager-owned creation and startup.
const walletCreateTimeout = time.Minute

// Create persists, starts and publishes one Wallet while Manager is active.
// An inactive Manager rejects admission with ErrManagerStopped.
// Caller cancellation wins until the backend claims the admitted write,
// immediately before the first genesis mutation. After the claim, Create
// waits for the Manager-owned result. The returned Wallet has its own runtime
// lifetime. Legacy kvdb writer acquisition and key derivation may delay
// cancellation.
//
// A one-minute work deadline starts at Manager admission and includes private
// Wallet startup. A startup failure after commit, including deadline
// expiration, stops the Manager and closes its Store.
//
// ErrIndeterminateCommit means SQL genesis may have committed. Create returns
// a nil Wallet and stops the Manager. Resolve the durable outcome before
// retrying with a fresh Manager.
// Duplicates return ErrWalletExists without changing the existing Wallet.
func (m *Manager) Create(ctx context.Context, params CreateWalletParams) (
	*Wallet, error) {

	err := ctx.Err()
	if err != nil {
		return nil, err
	}

	if !m.started.Load() {
		return nil, ErrManagerStopped
	}

	// Cancellation releases callers waiting to send. Once transferred,
	// creation settles its result before the owner can close storage.
	req := createWalletReq{
		ctx:    ctx,
		params: params,
		resp:   make(chan createWalletResp, 1),
	}

	select {
	case m.requestChan <- req:
	case <-ctx.Done():
		return nil, ctx.Err()

	case <-m.lifetimeCtx.Done():
		return nil, ErrManagerStopped
	}

	// The owner always replies after accepted writes and cleanup settle.
	// Lifetime cancellation here would hide the actual Wallet or error.
	result := <-req.resp

	return result.wallet, result.err
}

// admitCreate checks whether a queued request can touch the cache and Store.
// A ready queue send can race Stop or caller cancellation.
func (m *Manager) admitCreate(ctx context.Context, name string) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	if m.lifetimeCtx.Err() != nil {
		return ErrManagerStopped
	}

	if name != "" && m.wallets[name] != nil {
		return fmt.Errorf("wallet %q: %w", name, ErrWalletExists)
	}

	return nil
}

// handleCreateWalletReq replies on every path. It returns an error only after
// terminal candidate cleanup, so the owner exits without accepting more work.
func (m *Manager) handleCreateWalletReq(req createWalletReq) error {
	err := m.admitCreate(req.ctx, req.params.Name)
	if err != nil {
		req.resp <- createWalletResp{err: err}

		return nil
	}

	// Stop joins the owner before closing storage. Its admission signal
	// must not cancel work that the owner has already admitted.
	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(m.lifetimeCtx), walletCreateTimeout,
	)
	defer cancel()

	admission, release := db.NewWalletCreateAdmission(req.ctx, ctx)
	defer release()

	wallet, pendingImports, err := m.createWallet(
		req.ctx, req.params, admission,
	)
	if err != nil {
		callerErr := admission.CallerError()
		switch {
		case errors.Is(err, db.ErrIndeterminateCommit):
			// Unknown genesis cannot be included in the active Wallet
			// set. Stop without another write or a readback attempt.
			err = fmt.Errorf("%w: %s", ErrIndeterminateCommit, err.Error())
			return m.failCreate(req, nil, err)

		case callerErr != nil:
			err = callerErr

		case errors.Is(err, db.ErrWalletExists):
			err = fmt.Errorf("%w: %w", ErrWalletExists, err)
		}

		req.resp <- createWalletResp{err: err}

		return nil
	}

	err = wallet.importInitialAccounts(ctx, pendingImports)
	if err != nil {
		return m.failCreate(req, []*Wallet{wallet}, err)
	}

	err = wallet.start(ctx)
	if err != nil {
		return m.failCreate(req, []*Wallet{wallet}, err)
	}

	m.wallets[wallet.cfg.Name] = wallet
	req.resp <- createWalletResp{wallet: wallet}

	return nil
}

// failCreate settles terminal cleanup before replying to the admitted Create.
// Stop joins the owner and observes released storage, avoiding double disposal.
func (m *Manager) failCreate(req createWalletReq, candidates []*Wallet,
	err error) error {

	m.Lock()
	err = errors.Join(err, m.stopWallets(candidates))
	m.Unlock()

	req.resp <- createWalletResp{err: err}

	return err
}

// createWallet validates and prepares a durable candidate. It also returns the
// initial imports the backend left for the caller to persist. Its caller owns
// initialization and cleanup; preparation errors never expose a partial Wallet.
func (m *Manager) createWallet(ctx context.Context,
	params CreateWalletParams, admission *db.WalletCreateAdmission) (
	*Wallet, []ImportAccountParams, error) {

	imports, err := m.prepareWalletCreation(ctx, params)
	if err != nil {
		return nil, nil, err
	}

	rootKey, err := m.deriveRootKey(params)
	if err != nil {
		return nil, nil, err
	}

	// Validation makes shell roots nil and imported XPrvs the same pointer as
	// params.RootKey. Only derived roots differ, so destroy those on every
	// preparation exit while preserving the caller's borrowed key.
	if rootKey != params.RootKey {
		defer rootKey.Zero()
	}

	// The owner keeps assembly, Store mutation and publication together so
	// no partial Wallet becomes observable between runtime operations.
	walletCfg, err := m.config.walletConfig(params.Name)
	if err != nil {
		return nil, nil, err
	}

	// A creation override belongs to this snapshot, leaving siblings and
	// subsequent creations on the Manager default.
	if params.RecoveryWindow != nil {
		walletCfg.RecoveryWindow = *params.RecoveryWindow
	}

	err = ctx.Err()
	if err != nil {
		return nil, nil, err
	}

	data, err := m.backend.create(
		params, rootKey, imports, admission,
	)
	if err != nil {
		return nil, nil, err
	}

	wallet := newManagedWallet(walletCfg, data, m.stopWalletChan)
	if data.importsCommitted {
		return wallet, nil, nil
	}

	return wallet, params.InitialAccounts, nil
}

// prepareWalletCreation validates the wallet and its initial imports before
// deriving the root key or touching the backend.
func (m *Manager) prepareWalletCreation(ctx context.Context,
	params CreateWalletParams) ([]db.CreateImportedAccountParams, error) {

	err := validateManagedWalletName(params.Name)
	if err != nil {
		return nil, err
	}

	err = params.validateContext(ctx, &m.config.ChainParams)
	if err != nil {
		return nil, err
	}

	imports, err := m.prepareInitialAccounts(ctx, params.InitialAccounts)
	if err != nil {
		return nil, err
	}

	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	return imports, nil
}

// prepareInitialAccounts checks resolved scope and script ownership before
// backend access, sharing import validation and the Store's collision rules.
// It returns the Store requests for a backend that commits them at genesis.
func (m *Manager) prepareInitialAccounts(ctx context.Context,
	accounts []ImportAccountParams) ([]db.CreateImportedAccountParams,
	error) {

	// These request-local indexes enforce occupied account slots and script
	// ownership while retaining each account's independently resolved schema.
	numbers := make(map[[3]uint32]struct{})
	identities := make(map[string][]db.ScopeAddrSchema)
	prepared := make([]db.CreateImportedAccountParams, 0, len(accounts))

	for _, account := range accounts {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		params, err := importAccountParams(
			account, 0, &m.config.ChainParams, false,
			m.config.Backend != DBBackendKVDB,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrWalletParams, err)
		}

		// Legacy KVDB enforces unique (scope, account_number) slots;
		// SQL backends allow coexisting imported numbers across distinct
		// seeds under distinct names.
		if m.config.Backend == DBBackendKVDB &&
			params.AccountNumber != nil {

			slot := [3]uint32{
				params.Scope.Purpose, params.Scope.Coin,
				*params.AccountNumber,
			}
			if _, exists := numbers[slot]; exists {
				return nil, fmt.Errorf("%w: %w", ErrWalletParams,
					ErrAccountAlreadyExists)
			}

			numbers[slot] = struct{}{}
		}

		// Normalize once: origin fields and serialization versions cannot
		// distinguish scripts derived from the same key and chain code.
		payload := db.AccountXPubPayload(params.PublicKey)
		if payload == nil {
			return nil, fmt.Errorf("%w: %w", ErrWalletParams,
				ErrInvalidAccountKey)
		}

		identity := string(payload)

		overlaps := slices.ContainsFunc(identities[identity],
			func(previous db.ScopeAddrSchema) bool {
				return db.AccountSchemasOverlap(
					previous, *params.AddrSchema,
				)
			},
		)
		if overlaps {
			return nil, fmt.Errorf("%w: %w", ErrWalletParams,
				ErrAccountIdentityCollision)
		}

		// Retain only validated identities for the following peer checks.
		identities[identity] = append(
			identities[identity], *params.AddrSchema,
		)
		prepared = append(prepared, params)
	}

	return prepared, nil
}

// importInitialAccounts imports a list of watch-only accounts into the wallet
// in a single atomic batch store call during shell-mode initialization.
func (w *Wallet) importInitialAccounts(ctx context.Context,
	accounts []ImportAccountParams) error {

	if len(accounts) == 0 {
		return nil
	}

	// Normalize every import through importAccountParams first so
	// wallet-level validation and metadata rules fail before issuing the
	// single atomic store write.
	batch := make([]db.CreateImportedAccountParams, 0, len(accounts))
	for _, account := range accounts {
		params, err := importAccountParams(
			account, w.id, w.cfg.ChainParams, false,
			w.addrStore == nil,
		)
		if err != nil {
			return fmt.Errorf("failed to import account %s: %w",
				account.Name, err)
		}

		batch = append(batch, params)
	}

	_, err := w.store.CreateImportedAccounts(ctx, batch)
	if err != nil {
		return fmt.Errorf("failed to import initial accounts: %w", err)
	}

	return nil
}

// validateContext checks the creation mode and imported-root identity against
// the Manager network before key preparation or dependency access.
//
// We skip cyclop because this method performs exhaustive validation of
// mutually exclusive fields across all creation modes.
//
//nolint:cyclop
func (p *CreateWalletParams) validateContext(ctx context.Context,
	chainParams *chaincfg.Params) error {

	err := ctx.Err()
	if err != nil {
		return err
	}

	// Refuse invalid lookahead before root derivation or Store mutation can
	// leave an identity that cannot complete startup.
	if p.RecoveryWindow != nil && *p.RecoveryWindow > MaxRecoveryWindow {
		return fmt.Errorf("%w: recovery window exceeds %d",
			ErrWalletParams, MaxRecoveryWindow)
	}

	if p.Mode != ModeShell && len(p.InitialAccounts) > 0 {
		return fmt.Errorf("%w: initial accounts should only be set "+
			"for ModeShell", ErrWalletParams)
	}

	switch p.Mode {
	case ModeGenSeed:
		if p.WatchOnly {
			return fmt.Errorf("%w: ModeGenSeed is spendable", ErrWalletParams)
		}

		if len(p.Seed) != 0 {
			return fmt.Errorf("%w: seed should not be set for "+
				"ModeGenSeed", ErrWalletParams)
		}

		if p.RootKey != nil {
			return fmt.Errorf("%w: root key should not be set for "+
				"ModeGenSeed", ErrWalletParams)
		}

	case ModeImportSeed:
		if p.WatchOnly {
			return fmt.Errorf("%w: ModeImportSeed must be spendable",
				ErrWalletParams)
		}

		if len(p.Seed) == 0 {
			return fmt.Errorf("%w: seed is required for "+
				"ModeImportSeed", ErrWalletParams)
		}

		if p.RootKey != nil {
			return fmt.Errorf("%w: root key should not be set for "+
				"ModeImportSeed", ErrWalletParams)
		}

	case ModeImportExtKey:
		// Ordered cases preserve the nil guard and first-error policy
		// without nesting another validation tree inside the mode switch.
		switch {
		case p.RootKey == nil:
			return fmt.Errorf("%w: root key is required for "+
				"ModeImportExtKey", ErrWalletParams)

		case len(p.Seed) != 0:
			return fmt.Errorf("%w: seed should not be set for "+
				"ModeImportExtKey", ErrWalletParams)

		case !p.RootKey.IsPrivate():
			return fmt.Errorf("%w: XPub-root wallet creation is "+
				"unsupported; use ModeShell", ErrWalletParams)

		// Descendant metadata must not become the wallet's master
		// identity, even when the key contains private material.
		case p.RootKey.Depth() != 0,
			p.RootKey.ParentFingerprint() != 0,
			p.RootKey.ChildIndex() != 0:

			return fmt.Errorf("%w: root key has non-root metadata",
				ErrWalletParams)

		case p.WatchOnly:
			return fmt.Errorf("%w: ModeImportExtKey must be spendable",
				ErrWalletParams)

		// The earlier cases establish a valid private root before its
		// network is compared with the Manager's selected chain.
		case !p.RootKey.IsForNet(chainParams):
			return fmt.Errorf("%w: root key network mismatch",
				ErrWalletParams)
		}

	case ModeShell:
		if !p.WatchOnly {
			return fmt.Errorf("%w: ModeShell must be watch-only",
				ErrWalletParams)
		}

		if len(p.Seed) != 0 {
			return fmt.Errorf("%w: seed should not be set for "+
				"ModeShell", ErrWalletParams)
		}

		if p.RootKey != nil {
			return fmt.Errorf("%w: root key should not be set for "+
				"ModeShell", ErrWalletParams)
		}

		return validateInitialAccountKeys(ctx, p.InitialAccounts)

	case ModeUnknown:
		fallthrough

	default:
		return fmt.Errorf("%w: unknown mode %v", ErrWalletParams, p.Mode)
	}

	return nil
}

// validateInitialAccountKeys requires public keys for shell account imports.
func validateInitialAccountKeys(ctx context.Context,
	accounts []ImportAccountParams) error {

	for i, account := range accounts {
		err := ctx.Err()
		if err != nil {
			return err
		}

		switch {
		case account.XPub == nil:
			return fmt.Errorf("%w: account %d needs XPub", ErrWalletParams, i)
		case account.XPub.IsPrivate():
			return fmt.Errorf("%w: account %d needs XPub, not XPrv",
				ErrWalletParams, i)
		}
	}

	return nil
}

// deriveRootKey resolves the master extended key after creation parameters have
// passed validation. The caller owns derived roots; imported XPrvs remain
// borrowed.
func (m *Manager) deriveRootKey(
	params CreateWalletParams) (*hdkeychain.ExtendedKey, error) {

	if params.Mode == ModeGenSeed {
		return m.genRootKey(hdkeychain.GenerateSeed)
	}

	if params.Mode == ModeImportSeed {
		return m.deriveFromSeed(params.Seed)
	}

	if params.Mode == ModeImportExtKey {
		return params.RootKey, nil
	}

	// The only remaining validated mode is ModeShell. It persists no root
	// key; accounts are imported individually.
	return nil, nil //nolint:nilnil
}

// genRootKey derives a master from an owned generated seed. generateSeed is
// hdkeychain.GenerateSeed in production and exposes the original seed buffer
// to cleanup tests. The caller owns the returned master.
func (m *Manager) genRootKey(
	generateSeed func(uint8) ([]byte, error)) (*hdkeychain.ExtendedKey, error) {

	seed, err := generateSeed(hdkeychain.RecommendedSeedLen)
	if err != nil {
		return nil, fmt.Errorf("failed to generate seed: %w", err)
	}

	// NewMaster does not retain the seed, so its lifetime ends when derivation
	// finishes, including error or panic unwinding.
	defer clear(seed)

	return m.deriveFromSeed(seed)
}

// deriveFromSeed derives the master extended private key from the provided
// seed.
func (m *Manager) deriveFromSeed(seed []byte) (
	*hdkeychain.ExtendedKey, error) {

	// Ensure a seed was provided for restoration.
	if len(seed) == 0 {
		return nil, fmt.Errorf("%w: seed is required", ErrWalletParams)
	}

	// Derive the master extended private key from the provided seed.
	key, err := hdkeychain.NewMaster(seed, &m.config.ChainParams)
	if err != nil {
		return nil, fmt.Errorf("failed to derive master key: %w", err)
	}

	return key, nil
}
