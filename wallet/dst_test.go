package wallet

// The syncer DST (deterministic simulation test) runs the production Manager,
// Wallet, controller loop and syncer over the real kvdb and SQLite stores
// inside a testing/synctest bubble with GOMAXPROCS(1). Only the chain backend
// is simulated (dst_chain_test.go); the runner and oracle live in
// dst_harness_test.go.
//
// Seed format: byte 0 selects the mode (store backend and scan method), bytes
// 1..2 are a little-endian fault mask with one bit per fault class, and each
// further byte is an op (byte % 16) with an argument (byte / 16). An op whose
// fault class is masked off performs an honest action. After every op the
// runner waits for the bubble to go idle and checks the safety invariants; a
// heal phase then turns faults off and requires the wallet to converge on the
// canonical tip within bounded virtual time without restarting it.
//
// Entry points:
//
//	go test ./wallet -run '^TestSyncerDSTSmoke$'
//	go test ./wallet -run '^TestSyncerDSTSwarm$' -dst.swarm=5000 -dst.seed=1
//	go test ./wallet -run '^TestSyncerDSTReplay$' -dst.replay=<hex> -v
//
// The swarm stops at the first failure and prints the seed and its run index.
// -dst.keepgoing logs every failing seed instead, and -dst.double runs each
// seed twice and compares the traces.

import (
	"encoding/hex"
	"flag"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var (
	dstSwarm  = flag.Int("dst.swarm", 0, "number of swarm seeds to run")
	dstGen    = flag.Uint64("dst.seed", 1, "swarm generator seed")
	dstReplay = flag.String("dst.replay", "", "hex seed to replay")
	dstLog    = flag.Bool("dst.log", false, "log the trace of each run")
	dstDouble = flag.Bool("dst.double", false, "double-run swarm seeds")
	dstKeep   = flag.Bool("dst.keepgoing", false,
		"log every failing seed instead of stopping at the first")
)

// TestSyncerDSTSmoke runs a fixed handful of seeds twice each.
func TestSyncerDSTSmoke(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	seeds := []string{
		"00ffff0001020103",
		"02ffff0001020103",
	}
	for _, s := range seeds {
		raw, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}

		first, err := runDSTSeed(t, raw, t.Logf)
		if err != nil {
			t.Fatalf("seed %s: %v", s, err)
		}

		second, err := runDSTSeed(t, raw, nil)
		if err != nil {
			t.Fatalf("seed %s second run: %v", s, err)
		}

		if !slices.Equal(first, second) {
			t.Fatalf("seed %s is not deterministic", s)
		}
	}
}

// genDSTSeed draws one swarm seed from the generator.
func genDSTSeed(rng *rand.Rand) []byte {
	seed := make([]byte, 3+rng.IntN(dstMaxSteps))
	for i := range seed {
		seed[i] = byte(rng.Uint32())
	}

	return seed
}

// TestSyncerDSTSwarm runs -dst.swarm generated seeds and stops at the first
// failure, printing the seed and its run index.
func TestSyncerDSTSwarm(t *testing.T) {
	if *dstSwarm == 0 {
		t.Skip("set -dst.swarm to run a campaign")
	}

	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	rng := rand.New(rand.NewPCG(*dstGen, 0x5eed))

	failures := 0
	excuses := make(map[string]int)
	for i := range *dstSwarm {
		raw := genDSTSeed(rng)

		var logf func(string, ...any)
		if *dstLog {
			logf = t.Logf
		}

		first, err := runDSTSeed(t, raw, logf)
		for _, line := range first {
			if _, kind, ok := strings.Cut(line, " excuse "); ok {
				excuses[kind]++
			}
		}

		if err != nil && *dstKeep {
			failures++
			t.Logf("FAILSEED run=%d seed=%x err=%v", i+1, raw, err)

			continue
		}

		if err != nil {
			t.Fatalf("failed after %d runs: seed %x: %v", i+1, raw,
				err)
		}

		if *dstDouble {
			second, _ := runDSTSeed(t, raw, nil)
			if !slices.Equal(first, second) {
				t.Fatalf("nondeterministic after %d runs: seed %x",
					i+1, raw)
			}
		}
	}

	for kind, n := range excuses {
		t.Logf("EXCUSE %s runs=%d", kind, n)
	}

	if failures > 0 {
		t.Fatalf("%d of %d runs failed", failures, *dstSwarm)
	}

	t.Logf("passed %d runs", *dstSwarm)
}

// TestSyncerDSTReplay replays one seed with its trace.
func TestSyncerDSTReplay(t *testing.T) {
	if *dstReplay == "" {
		t.Skip("set -dst.replay to replay a seed")
	}

	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	raw, err := hex.DecodeString(*dstReplay)
	if err != nil {
		t.Fatal(err)
	}

	_, err = runDSTSeed(t, raw, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
}
