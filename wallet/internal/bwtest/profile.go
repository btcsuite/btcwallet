// Package bwtest provides shared Wallet benchmark data and diagnostics.
package bwtest

import (
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// BenchmarkReadCount returns the fixed number of measured calls requested by
// -test.benchtime=Nx. Different-item and not-found benchmarks need this count
// to prepare a different input for each call before measurement starts.
func BenchmarkReadCount(b *testing.B) int {
	b.Helper()

	// A time target can request more items than the saved Wallet contains.
	value := flag.Lookup("test.benchtime").Value.String()
	if !strings.HasSuffix(value, "x") {
		b.Fatal("different-item and not-found benchmarks require " +
			"a fixed call count; use duration=10x or -benchtime=10x")
	}

	count, err := strconv.Atoi(strings.TrimSuffix(value, "x"))
	require.NoError(b, err)

	return count
}

// StartBenchmarkProfile starts the requested diagnostic after fixture setup.
// Call the returned function immediately after the workload, before cleanup;
// cleanup also finishes a failed run before the Wallet is stopped. Empty mode
// leaves normal timing runs free of profile writes and explicit GC.
func StartBenchmarkProfile(tb testing.TB) func() {
	tb.Helper()

	mode := os.Getenv("BTCWALLET_BENCH_PROFILE")
	if mode == "" {
		// Keep identical call sites without adding probes inside the loop.
		return func() {}
	}

	dir := os.Getenv("BTCWALLET_BENCH_PROFILE_DIR")
	require.NotEmpty(tb, dir, "profile output directory is required")

	// Separate captures keep CPU-profiler allocations out of the heap delta.
	// Each diagnostic can also use its own duration.
	switch mode {
	case "cpu":
		file, err := os.Create(filepath.Clean(filepath.Join(dir, "cpu.pprof")))
		require.NoError(tb, err)

		// Register before starting so a failed start or operation still closes
		// the file. OnceFunc makes explicit stop and cleanup share ownership.
		finish := sync.OnceFunc(func() {
			pprof.StopCPUProfile()
			require.NoError(tb, file.Close())
		})
		tb.Cleanup(finish)
		require.NoError(tb, pprof.StartCPUProfile(file))

		return finish

	case "mem":
		// Both snapshots use the lifetime-constant default sampling rate;
		// subtract this baseline to remove prepared fixture allocation history.
		writeBenchmarkHeap(tb, filepath.Join(dir, "heap-before.pprof"))

		finish := sync.OnceFunc(func() {
			writeBenchmarkHeap(tb, filepath.Join(dir, "heap-after.pprof"))
		})
		tb.Cleanup(finish)

		return finish

	default:
		tb.Fatalf("unknown benchmark profile mode %q", mode)

		return nil
	}
}

// writeBenchmarkHeap captures allocations and retained heap before cleanup.
func writeBenchmarkHeap(tb testing.TB, path string) {
	tb.Helper()

	// Explicit GC completes sweeping and publishes the latest heap profile;
	// one call suffices in the pinned Go runtime. Keep sampling unchanged.
	runtime.GC()

	file, err := os.Create(filepath.Clean(path))

	require.NoError(tb, err)
	defer func() { require.NoError(tb, file.Close()) }()

	// The standard heap format retains both alloc_space and inuse_space;
	// pprof -base can therefore distinguish allocation traffic from retention.
	require.NoError(tb, pprof.WriteHeapProfile(file))
}

// benchmarkLoop primes one untimed call before measuring repeated calls under
// b.Loop. Reset time and allocations are handled by b.Loop on entry, and
// profiles conclude before benchmark teardown begins.
func benchmarkLoop(b *testing.B, opName string, op func() error) {
	b.Helper()

	// Prime the selected request on the measured Wallet before diagnostics.
	err := op()
	if err != nil {
		b.Fatalf("prepare %s: %v", opName, err)
	}

	finishProfile := StartBenchmarkProfile(b)
	b.ReportAllocs()

	// Measure completed calls, including normal database I/O, and stop on
	// operation errors without inspecting results or validating the fixture.
	for b.Loop() {
		err := op()
		if err != nil {
			b.Fatalf("%s: %v", opName, err)
		}
	}

	finishProfile()
}

// BenchmarkRead measures a prepared native read after one untimed first call.
// The first b.Loop resets time and allocations; loop exit stops timing. Finish
// diagnostics here so neither fixture preparation nor shutdown enters profiles.
func BenchmarkRead(b *testing.B, read func() error) {
	b.Helper()

	benchmarkLoop(b, "read", read)
}

// WriteBenchmarkOps pairs a timed write callback with optional untimed setup
// and reset callbacks invoked before and after each measured iteration.
type WriteBenchmarkOps struct {
	// Prepare runs outside measurement before each timed Write call when set.
	Prepare func() error

	// Write executes the native write operation under measurement.
	Write func() error

	// Reset runs outside measurement after each timed Write call when set.
	Reset func() error
}

// runBenchmarkWriteCycle executes one Prepare -> Write -> Reset cycle, enabling
// the benchmark timer only around Write when timed is true.
func runBenchmarkWriteCycle(b *testing.B, ops WriteBenchmarkOps, timed bool) {
	b.Helper()

	// Prepare establishes the identical iteration precondition outside
	// measurement for both the untimed warmup cycle and measured cycles.
	if ops.Prepare != nil {
		err := ops.Prepare()
		if err != nil {
			b.Fatalf("prepare write: %v", err)
		}
	}

	// Timer transitions bracket only the measured Write call so warmup,
	// setup, and fixture resets never leak into write latency metrics.
	if timed {
		b.StartTimer()
	}

	err := ops.Write()

	if timed {
		b.StopTimer()
	}

	if err != nil {
		b.Fatalf("write: %v", err)
	}

	// Reset runs outside measurement after each successful write to restore
	// steady-state preconditions before the next cycle begins.
	if ops.Reset != nil {
		err := ops.Reset()
		if err != nil {
			b.Fatalf("reset write: %v", err)
		}
	}
}

// BenchmarkWrite measures a write workload while keeping setup, warmup, and
// optional Prepare/Reset callbacks out of timing. Reset-free workloads reuse
// benchmarkLoop directly; callback-bearing workloads reject profiling because
// StartBenchmarkProfile spans the whole loop and ignores b.StopTimer.
func BenchmarkWrite(b *testing.B, ops WriteBenchmarkOps) {
	b.Helper()

	if ops.Prepare == nil && ops.Reset == nil {
		benchmarkLoop(b, "write", ops.Write)
		return
	}

	// Process-wide CPU profiles and heap deltas cannot pause during untimed
	// Prepare/Reset callbacks, so reject profiling when callbacks are present.
	if os.Getenv("BTCWALLET_BENCH_PROFILE") != "" {
		b.Fatal("write benchmark profiling requires nil Prepare and " +
			"Reset callbacks")
	}

	b.StopTimer()

	// Run one untimed warmup cycle so caches and resets settle before timing.
	runBenchmarkWriteCycle(b, ops, false)

	b.ReportAllocs()
	b.ResetTimer()

	// Measure only ops.Write inside the stopped loop so callbacks are untimed.
	for range b.N {
		runBenchmarkWriteCycle(b, ops, true)
	}
}
