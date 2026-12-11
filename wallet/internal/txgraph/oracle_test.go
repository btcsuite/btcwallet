package txgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// oracleEnv names the wallet-oracle binary. Build it with `lake build
// wallet-oracle` in formal/lean on branch formal-models; it lands at
// .lake/build/bin/wallet-oracle.
const oracleEnv = "TXGRAPH_WALLET_ORACLE"

// oracleRun sends one trace to the wallet-oracle and returns its steps.
func oracleRun(ctx context.Context, bin string, rule WatchRule,
	evs []modelEvent) ([]stepRecord, error) {

	in, err := json.Marshal(struct {
		Rule   string       `json:"rule"`
		Events []modelEvent `json:"events"`
	}{ruleName(rule), evs})
	if err != nil {
		return nil, err
	}

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, bin)
	cmd.Stdin = bytes.NewReader(in)
	cmd.Stdout = &stdout

	cmd.Stderr = &stderr

	err = cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("wallet-oracle: %w: %s\ninput: %s", err,
			stderr.String(), in)
	}

	var out struct {
		Steps []stepRecord `json:"steps"`
	}

	err = json.Unmarshal(stdout.Bytes(), &out)
	if err != nil {
		return nil, err
	}

	return out.Steps, nil
}

// TestOracleDifferential generates random full-alphabet traces under every
// watch rule, runs each through the pure core and through the Lean
// wallet-oracle, and requires identical steps: the same watch set, the same
// deliveries, the same rows, views and balance, and the same spec views.
// Every decision the core makes is checked against the model on every step.
// The test is skipped unless TXGRAPH_WALLET_ORACLE names the binary;
// TXGRAPH_ORACLE_TRACES sets the number of traces (default 200).
func TestOracleDifferential(t *testing.T) {
	t.Parallel()

	bin := os.Getenv(oracleEnv)
	if bin == "" {
		t.Skipf("%s is not set", oracleEnv)
	}

	traces := 200
	if v := os.Getenv("TXGRAPH_ORACLE_TRACES"); v != "" {
		n, err := strconv.Atoi(v)
		require.NoError(t, err)

		traces = n
	}

	const workers = 4

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed []string
		steps  int
	)

	seeds := make(chan int64)
	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for seed := range seeds {
				// Stop comparing after the first failure; the
				// mutant runner needs only one.
				mu.Lock()

				stop := len(failed) > 0

				mu.Unlock()

				if stop {
					continue
				}

				n, err := oracleCase(t.Context(), bin, seed)

				mu.Lock()

				steps += n

				if err != nil {
					failed = append(failed,
						fmt.Sprintf("seed %d: %v", seed, err))
				}

				mu.Unlock()
			}
		}()
	}

	for seed := range int64(traces) {
		seeds <- seed
	}

	close(seeds)
	wg.Wait()

	t.Logf("%d steps compared with the oracle", steps)
	require.Empty(t, failed)
}

// oracleCase generates the trace of one seed and compares the core with the
// oracle on it, returning the number of steps compared.
func oracleCase(ctx context.Context, bin string, seed int64) (int, error) {
	r := rand.New(rand.NewSource(seed))
	rule := allRules[r.Intn(len(allRules))]
	g := newGen(randDrawer{r}, rule, alphaFull)

	evs, err := g.trace(1 + r.Intn(60))
	if err != nil {
		return 0, err
	}

	got, err := runTrace(rule, evs, nil)
	if err != nil {
		return 0, err
	}

	want, err := oracleRun(ctx, bin, rule, evs)
	if err != nil {
		return 0, err
	}

	return len(got), diffSteps(got, want)
}

// TestOracleRegressionsReplay replays generated traces whose expected steps
// the wallet-oracle computed. They reach states the scenario vectors do not:
// a live row that is ineligible, a live unmined row a confirmed row
// conflicts, and an unmined child of an ineligible parent. All three need a
// missed disconnect or a stale verdict, so random generation reaches them
// rarely; without them the eligibility walk's rules have no test that pins
// them.
func TestOracleRegressionsReplay(t *testing.T) {
	t.Parallel()

	replayVectors(t, "testdata/oracle_regressions.json", 12)
}
