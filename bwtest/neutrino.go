package bwtest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/walletdb"
	_ "github.com/btcsuite/btcwallet/walletdb/bdb" // Register bdb walletdb driver.
	"github.com/lightninglabs/neutrino"
)

const neutrinoDBTimeout = 5 * time.Second

// NeutrinoBackend is a ChainBackend that uses an in-process neutrino chain
// service connected to the shared miner.
type NeutrinoBackend struct {
	minerAddr string

	// dataDir stores synced Neutrino headers and compact filters.
	dataDir string

	// spvdb is the backing walletdb for the shared ChainService.
	spvdb walletdb.DB

	// chainService is shared across per-subtest NeutrinoClient instances.
	chainService *neutrino.ChainService
}

// NewNeutrinoBackend creates a new NeutrinoBackend.
//
// Neutrino is an in-process backend and does not write process logs into the
// passed logDir.
func NewNeutrinoBackend(t *testing.T, _ string) *NeutrinoBackend {
	t.Helper()

	return &NeutrinoBackend{}
}

// SupportsMempoolAcceptance reports that neutrino does not answer the mempool
// acceptance test. A light client keeps no mempool, so its TestMempoolAccept
// returns chain.ErrUnimplemented for every transaction.
//
// NOTE: This is part of the ChainBackend interface.
func (n *NeutrinoBackend) SupportsMempoolAcceptance() bool {
	return false
}

// Name returns the identifier of the backend.
func (n *NeutrinoBackend) Name() string {
	return backendNeutrino
}

// Start launches the shared neutrino ChainService connected to the miner.
func (n *NeutrinoBackend) Start() error {
	if n.minerAddr == "" {
		return fmt.Errorf("neutrino: %w", errMissingMinerAddr)
	}

	service, err := startNeutrinoService(context.Background(), n.minerAddr)
	if err != nil {
		return err
	}

	n.dataDir = service.dataDir
	n.spvdb = service.spvdb
	n.chainService = service.chainService

	return nil
}

// neutrinoService is a started ChainService with the resources it owns.
type neutrinoService struct {
	// dataDir stores synced Neutrino headers and compact filters.
	dataDir string

	// spvdb is the backing walletdb for the ChainService.
	spvdb walletdb.DB

	// chainService is the started service.
	chainService *neutrino.ChainService
}

// startNeutrinoService starts a ChainService in a fresh data directory whose
// only peer is peerAddr.
func startNeutrinoService(ctx context.Context,
	peerAddr string) (*neutrinoService, error) {

	dataDir, err := os.MkdirTemp("", "btcwallet-neutrino-")
	if err != nil {
		return nil, fmt.Errorf("create neutrino temp dir: %w", err)
	}

	spvdb, err := walletdb.Create(
		"bdb", filepath.Join(dataDir, "neutrino.db"), true,
		neutrinoDBTimeout, false,
	)
	if err != nil {
		_ = os.RemoveAll(dataDir)
		return nil, fmt.Errorf("create neutrino db: %w", err)
	}

	chainService, err := neutrino.NewChainService(neutrino.Config{
		DataDir:      dataDir,
		Database:     spvdb,
		ChainParams:  *harnessNetParams,
		ConnectPeers: []string{peerAddr},
	})
	if err != nil {
		_ = spvdb.Close()
		_ = os.RemoveAll(dataDir)

		return nil, fmt.Errorf("create neutrino chain service: %w", err)
	}

	err = chainService.Start(ctx)
	if err != nil {
		_ = chainService.Stop()
		_ = spvdb.Close()
		_ = os.RemoveAll(dataDir)

		return nil, fmt.Errorf("start neutrino chain service: %w", err)
	}

	return &neutrinoService{
		dataDir:      dataDir,
		spvdb:        spvdb,
		chainService: chainService,
	}, nil
}

// stop shuts down the ChainService, closes its database, and removes its
// data directory.
func (s *neutrinoService) stop() error {
	return errors.Join(
		s.chainService.Stop(), s.spvdb.Close(), os.RemoveAll(s.dataDir),
	)
}

// linkTargets returns the miner's P2P address, the only peer of a
// ChainService.
//
// NOTE: This is part of the linkedBackend interface.
func (n *NeutrinoBackend) linkTargets() []string {
	return []string{n.minerAddr}
}

// newLinkedChainClient starts a ChainService of its own whose peer connection
// to the miner runs through a link, and a client on it. The shared service
// cannot be used: cutting its peer connection would affect every later case.
//
// NOTE: This is part of the linkedBackend interface.
func (n *NeutrinoBackend) newLinkedChainClient(ctx context.Context,
	links []string) (*linkedChainClient, error) {

	service, err := startNeutrinoService(ctx, links[0])
	if err != nil {
		return nil, err
	}

	client := chain.NewNeutrinoClient(harnessNetParams, service.chainService)

	err = client.Start(ctx)
	if err != nil {
		_ = service.stop()

		return nil, fmt.Errorf("start neutrino client: %w", err)
	}

	return &linkedChainClient{
		client: client,
		cleanup: func() {
			client.Stop()
			client.WaitForShutdown()

			_ = service.stop()
		},
	}, nil
}

// Stop shuts down the shared ChainService, closes spvdb, and removes dataDir.
func (n *NeutrinoBackend) Stop() error {
	var stopErr error
	if n.chainService != nil {
		stopErr = errors.Join(stopErr, n.chainService.Stop())
		n.chainService = nil
	}

	if n.spvdb != nil {
		stopErr = errors.Join(stopErr, n.spvdb.Close())
		n.spvdb = nil
	}

	if n.dataDir != "" {
		stopErr = errors.Join(stopErr, os.RemoveAll(n.dataDir))
		n.dataDir = ""
	}

	return stopErr
}

// ConnectMiner records the miner address for later use.
func (n *NeutrinoBackend) ConnectMiner(minerAddr string) error {
	n.minerAddr = minerAddr
	return nil
}

// NewChainClient creates an isolated per-subtest NeutrinoClient instance.
func (n *NeutrinoBackend) NewChainClient(ctx context.Context) (chain.Interface,
	func(), error) {

	if n.chainService == nil {
		return nil, nil, errors.New("neutrino chain service not started")
	}

	client := chain.NewNeutrinoClient(harnessNetParams, n.chainService)

	err := client.Start(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("start neutrino client: %w", err)
	}

	cleanup := func() {
		client.Stop()
		client.WaitForShutdown()
	}

	return client, cleanup, nil
}

// LogDir returns an empty string because neutrino has no backend daemon.
func (n *NeutrinoBackend) LogDir() string {
	// Neutrino runs in-process, so there is no backend daemon log directory.
	return ""
}

var (
	_ ChainBackend  = (*NeutrinoBackend)(nil)
	_ linkedBackend = (*NeutrinoBackend)(nil)
)
