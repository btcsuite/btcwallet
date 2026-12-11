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
//	go test ./wallet -run '^TestSyncerDSTCorpus$'
//	go test ./wallet -run '^TestSyncerDSTSwarm$' -dst.swarm=5000 -dst.seed=1
//	go test ./wallet -run '^TestSyncerDSTReplay$' -dst.replay=<hex> -v
//
// Add -dst.prodlog=debug to a replay to interleave the wallet's own logs.
//
// The swarm stops at the first failure and prints the seed and its run index.
// -dst.keepgoing logs every failing seed instead, and -dst.double runs each
// seed twice and compares the traces.

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/btcsuite/btclog"
)

var (
	dstSwarm  = flag.Int("dst.swarm", 0, "number of swarm seeds to run")
	dstGen    = flag.Uint64("dst.seed", 1, "swarm generator seed")
	dstReplay = flag.String("dst.replay", "", "hex seed to replay")
	dstLog    = flag.Bool("dst.log", false, "log the trace of each run")
	dstDouble = flag.Bool("dst.double", false, "double-run swarm seeds")
	dstKeep   = flag.Bool("dst.keepgoing", false,
		"log every failing seed instead of stopping at the first")
	dstProdLog = flag.String("dst.prodlog", "",
		"production log level (trace, debug, info) for a replay")
)

// dstCorpus holds smoke seeds and the regression seeds of fixed bugs.
var dstCorpus = []string{
	// Smoke: an address, deposits through the mempool and a block.
	"00ffff0001020103",
	"02ffff0001020103",

	// A 140-block burst overflows the block buffer and must not stop
	// the wallet (btcwallet#1627).
	"adff30bad7f5cccea1bc89",

	// A delayed mempool notification for a wallet send that lost to a
	// confirmed double spend of its wallet input must not reinsert it on
	// kvdb (btcwallet#1625): a hand-written seed and the swarm's.
	"00ffff00030208040602",
	"ec34cb39e29bb2346e1aa2f306220880e6f0c6273d435072d39be5f4e85637620" +
		"f976642487d",

	// The same late loser with a sender-owned input, excused on kvdb.
	"b9771530881136",
}

// dstKnownFailures holds minimized seeds of open production bugs, each with
// the failure it must still produce. When a fix lands the seed passes, and
// TestSyncerDSTKnownFailures asks for it to move to dstCorpus.
var dstKnownFailures = []struct {
	seed string
	want string
}{
	// A confirmed competitor that the wallet recorded only because it
	// spent a watched foreign input (btcwallet#1632) returns to unmined
	// when a reorg disconnects its block, and no watch matches it when
	// the new branch confirms it again, so it stays listed as unmined.
	// One seed per mode: kvdb/full, kvdb/cfilter, sqlite/full,
	// sqlite/cfilter.
	{"0006000001060215", "is confirmed (touches wallet coins: false)"},
	{"0106000001060215", "is confirmed (touches wallet coins: false)"},
	{"0206000001060215", "is confirmed (touches wallet coins: false)"},
	{"0306000001060215", "is confirmed (touches wallet coins: false)"},
}

// TestSyncerDSTKnownFailures checks that each open bug still reproduces, so a
// fix is noticed and its seed promoted to the regression corpus.
//
//nolint:paralleltest // Sets process-wide GOMAXPROCS(1) for determinism.
func TestSyncerDSTKnownFailures(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	for _, known := range dstKnownFailures {
		raw, err := hex.DecodeString(known.seed)
		if err != nil {
			t.Fatal(err)
		}

		_, err = runDSTSeed(t, raw, nil)
		if err == nil {
			t.Errorf("seed %s passes: if its bug is fixed, move it "+
				"to dstCorpus", known.seed)

			continue
		}

		if !strings.Contains(err.Error(), known.want) {
			t.Errorf("seed %s: got %v, want an error containing %q",
				known.seed, err, known.want)
		}
	}
}

// TestSyncerDSTCorpus runs the corpus seeds twice each and compares traces.
//
//nolint:paralleltest // Sets process-wide GOMAXPROCS(1) for determinism.
func TestSyncerDSTCorpus(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	seeds := dstCorpus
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
			t.Fatalf("seed %s is not deterministic: %s", s,
				dstTraceDiff(first, second))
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
//
//nolint:paralleltest,cyclop // Sets process-wide GOMAXPROCS(1) for determinism.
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

		if i%500 == 499 {
			t.Logf("PROGRESS runs=%d failures=%d excuses=%v", i+1,
				failures, excuses)
		}

		// Double-run every seed with -dst.double, and otherwise a
		// deterministic sample of one seed in sixteen.
		if *dstDouble || sha256.Sum256(raw)[0]%16 == 0 {
			second, _ := runDSTSeed(t, raw, nil)
			if !slices.Equal(first, second) {
				diff := dstTraceDiff(first, second)
				if !*dstKeep {
					t.Fatalf("nondeterministic after %d runs: "+
						"seed %x: %s", i+1, raw, diff)
				}

				failures++

				t.Logf("NONDET run=%d seed=%x %s", i+1, raw, diff)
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

// dstTraceDiff describes the first line at which two traces differ.
func dstTraceDiff(a, b []string) string {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return fmt.Sprintf("line %d: %q != %q", i, a[i], b[i])
		}
	}

	return fmt.Sprintf("length %d != %d", len(a), len(b))
}

// TestSyncerDSTReplay replays one seed with its trace.
//
//nolint:paralleltest // Sets process-wide GOMAXPROCS(1) for determinism.
func TestSyncerDSTReplay(t *testing.T) {
	if *dstReplay == "" {
		t.Skip("set -dst.replay to replay a seed")
	}

	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	raw, err := hex.DecodeString(*dstReplay)
	if err != nil {
		t.Fatal(err)
	}

	// With -dst.prodlog, route the wallet's own logs to stdout so a
	// replay shows what production did between trace lines.
	if *dstProdLog != "" {
		level, ok := btclog.LevelFromString(*dstProdLog)
		if !ok {
			t.Fatalf("unknown log level %q", *dstProdLog)
		}

		logger := btclog.NewBackend(os.Stdout).Logger("BTWL")
		logger.SetLevel(level)
		UseLogger(logger)

		defer DisableLog()
	}

	first, err := runDSTSeed(t, raw, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	if !*dstDouble {
		return
	}

	// With -dst.double, run the seed again and compare traces, so that a
	// NONDET report from the swarm can be checked in isolation.
	second, err := runDSTSeed(t, raw, nil)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}

	if !slices.Equal(first, second) {
		t.Fatalf("seed is not deterministic: %s",
			dstTraceDiff(first, second))
	}
}
