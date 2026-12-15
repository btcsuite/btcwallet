package bwtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcwallet/bwtest/wait"
	"github.com/btcsuite/btcwallet/chain"
	"github.com/btcsuite/btcwallet/chain/port"
	"github.com/stretchr/testify/require"
)

var (
	// errBackendBehindLink is returned while the node behind a cut link
	// lags the miner.
	errBackendBehindLink = errors.New("backend behind link not synced")

	// errChainClientBehind is returned while a chain client does not read
	// the miner's tip through its restored link.
	errChainClientBehind = errors.New("chain client not at miner tip")
)

// tcpLink forwards TCP connections from a fixed local address to a target
// until it is cut. A cut closes the listener and every open connection, so
// both ends see their peer go away and new connections are refused. A restored
// link listens on the same address again.
type tcpLink struct {
	// addr is the local address clients connect to.
	addr string

	// target is the address connections are forwarded to.
	target string

	mu sync.Mutex

	// listener is nil while the link is cut.
	listener net.Listener

	// conns holds both ends of every forwarded connection.
	conns map[net.Conn]struct{}

	wg sync.WaitGroup
}

// newTCPLink starts a link to target on a free loopback port.
func newTCPLink(target string) (*tcpLink, error) {
	l := &tcpLink{
		addr:   fmt.Sprintf("127.0.0.1:%d", port.NextAvailablePort()),
		target: target,
		conns:  make(map[net.Conn]struct{}),
	}

	err := l.restore()
	if err != nil {
		return nil, err
	}

	return l, nil
}

// restore starts accepting connections again. It is a no-op on an open link.
func (l *tcpLink) restore() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.listener != nil {
		return nil
	}

	var cfg net.ListenConfig

	listener, err := cfg.Listen(context.Background(), "tcp", l.addr)
	if err != nil {
		return fmt.Errorf("listen on link %s: %w", l.addr, err)
	}

	l.listener = listener
	l.wg.Go(func() {
		l.accept(listener)
	})

	return nil
}

// cut closes the listener and every forwarded connection, and waits for the
// goroutines serving them. It is a no-op on a cut link.
func (l *tcpLink) cut() {
	l.mu.Lock()

	if l.listener != nil {
		_ = l.listener.Close()
		l.listener = nil
	}

	for conn := range l.conns {
		_ = conn.Close()
	}

	l.mu.Unlock()

	l.wg.Wait()
}

// accept forwards every connection made to listener until it is closed.
func (l *tcpLink) accept(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		l.wg.Go(func() {
			l.forward(listener, conn)
		})
	}
}

// forward pipes client to the link's target until either end closes or the
// link is cut.
func (l *tcpLink) forward(listener net.Listener, client net.Conn) {
	defer func() {
		_ = client.Close()
	}()

	var dialer net.Dialer

	backend, err := dialer.DialContext(
		context.Background(), "tcp", l.target,
	)
	if err != nil {
		return
	}

	defer func() {
		_ = backend.Close()
	}()

	// A connection accepted just before a cut must not outlive it.
	l.mu.Lock()

	if l.listener != listener {
		l.mu.Unlock()

		return
	}

	l.conns[client] = struct{}{}
	l.conns[backend] = struct{}{}
	l.mu.Unlock()

	defer func() {
		l.mu.Lock()
		delete(l.conns, client)
		delete(l.conns, backend)
		l.mu.Unlock()
	}()

	// Either direction ending closes both ends, which ends the other.
	done := make(chan struct{}, 1)

	go func() {
		_, _ = io.Copy(backend, client)
		_ = backend.Close()

		done <- struct{}{}
	}()

	_, _ = io.Copy(client, backend)
	_ = client.Close()

	<-done
}

// linkedChainClient is a chain client that reaches its chain source through
// links a case can cut.
type linkedChainClient struct {
	// client is the started chain client.
	client chain.Interface

	// sourceTip reads the best block of the node behind the links without
	// using them. It is nil when the links are the chain source's only
	// path to the chain, as for Neutrino's peer connection.
	sourceTip func() (*chainhash.Hash, error)

	// cleanup stops the client and everything started for it.
	cleanup func()
}

// linkedBackend is implemented by chain backends that can connect a chain
// client through links.
type linkedBackend interface {
	// linkTargets returns the addresses a chain client connects to in
	// order to follow this backend's chain source.
	linkTargets() []string

	// newLinkedChainClient creates and starts a chain client that uses
	// links, one for each address of linkTargets in the same order, in
	// place of those addresses.
	newLinkedChainClient(ctx context.Context,
		links []string) (*linkedChainClient, error)
}

// BackendLink is the network path between a case's chain client and the
// chain source it follows: the websocket to btcd, the RPC and ZMQ connections
// to bitcoind, or the peer connection of a case-owned Neutrino chain service.
// A case cuts it to make the chain source unreachable for the wallets it
// started, as a network partition or a stopped backend would, and restores it
// to see how they recover.
type BackendLink struct {
	h *HarnessTest

	// links are the connections between the client and its chain source.
	links []*tcpLink

	linked *linkedChainClient
}

// UseBackendLink replaces h.ChainClient with a client that reaches the
// suite's chain backend through a link the case can cut. Call it before
// NewWalletManager, which hands the client to every Wallet it assembles.
func (h *HarnessTest) UseBackendLink() *BackendLink {
	h.Helper()

	backend, ok := h.Backend.(linkedBackend)
	require.True(h, ok, "backend %s has no link", h.Backend.Name())

	// Register each link before the next step so partial setup cannot
	// leak a listener.
	l := &BackendLink{h: h}

	targets := backend.linkTargets()
	addrs := make([]string, 0, len(targets))

	for _, target := range targets {
		link, err := newTCPLink(target)
		require.NoError(h, err, "create backend link")
		h.Cleanup(link.cut)

		l.links = append(l.links, link)
		addrs = append(addrs, link.addr)
	}

	// The client's cleanup is registered after the links', so it runs
	// first; Managers registered later stop before either.
	linked, err := backend.newLinkedChainClient(h.Context(), addrs)
	require.NoError(h, err, "create linked chain client")
	h.Cleanup(linked.cleanup)

	l.linked = linked
	l.assertClientAtMinerTip()

	h.ChainClient = linked.client

	return l
}

// Cut makes the chain source unreachable: open connections are closed and new
// ones are refused until Restore. The mining helpers that wait for registered
// wallets fail while the link is cut, as a wallet cannot read a tip then.
func (l *BackendLink) Cut() {
	l.h.Helper()

	for _, link := range l.links {
		link.cut()
	}
}

// Restore makes the chain source reachable again and returns once the chain
// client reads the miner's tip through the link. That read shows the client's
// request path is back. It says nothing about notifications: bitcoind's ZMQ
// sockets reconnect on their own timer, up to a read deadline later, and a
// Neutrino client answers from the headers it already stored.
//
// A full node behind the link kept following the miner while the link was
// cut. Restore first waits for it to hold the miner's tip, so every block
// mined during the cut was connected while no client could be notified of it.
func (l *BackendLink) Restore() {
	l.h.Helper()

	if l.linked.sourceTip != nil {
		err := wait.NoError(func() error {
			wantHash, _ := l.h.GetBestBlock()

			hash, err := l.linked.sourceTip()
			if err != nil {
				return fmt.Errorf("get backend tip: %w", err)
			}

			if !hash.IsEqual(wantHash) {
				return fmt.Errorf("%w: backend=%v miner=%v",
					errBackendBehindLink, hash, wantHash)
			}

			return nil
		}, defaultTestTimeout)
		require.NoError(l.h, err, "backend behind link sync timeout")
	}

	for _, link := range l.links {
		require.NoError(l.h, link.restore(), "restore backend link")
	}

	l.assertClientAtMinerTip()
}

// assertClientAtMinerTip waits until the chain client reads the miner's tip.
func (l *BackendLink) assertClientAtMinerTip() {
	l.h.Helper()

	err := wait.NoError(func() error {
		wantHash, _ := l.h.GetBestBlock()

		hash, _, err := l.linked.client.GetBestBlock()
		if err != nil {
			return fmt.Errorf("get chain client tip: %w", err)
		}

		if !hash.IsEqual(wantHash) {
			return fmt.Errorf("%w: client=%v miner=%v",
				errChainClientBehind, hash, wantHash)
		}

		return nil
	}, defaultTestTimeout)
	require.NoError(l.h, err, "linked chain client sync timeout")
}
