package txgraph

import (
	"math/rand"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// allRules lists every watch rule.
var allRules = []WatchRule{
	RuleCreditsOnly, RuleAllUnmined, RuleOwnedOnly, RuleOwnedBranch,
	RuleOwnedBranchConflicts,
}

// branchRules lists the rules Lean's CoversBranches holds for, under which
// runD_inv proves the invariant.
var branchRules = []WatchRule{
	RuleAllUnmined, RuleOwnedBranch, RuleOwnedBranchConflicts,
}

// TestStepStoreInvariants generates full-alphabet traces under every rule
// and checks the store invariants after every event: unique rows, the
// transition table, effect replay and watch coverage.
func TestStepStoreInvariants(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(rt *rapid.T) {
		rule := allRules[rapid.IntRange(0, len(allRules)-1).Draw(rt,
			"rule")]
		g := newGen(rapidDrawer{rt}, rule, alphaFull)
		evs, err := g.trace(rapid.IntRange(1, 40).Draw(rt, "len"))
		require.NoError(rt, err)

		_, err = runTrace(rule, evs, func(x *sim, _ int,
			obs []stepObs) error {

			return checkStore(x, obs, false)
		})
		require.NoError(rt, err)
	})
}

// TestStepLeanInvariant generates traces of mempool, block and drop events
// under the rules that cover owned branches and checks Lean's Inv0, Inv and
// the no-phantom theorem after every event, with strict effect replay.
func TestStepLeanInvariant(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(rt *rapid.T) {
		rule := branchRules[rapid.IntRange(0,
			len(branchRules)-1).Draw(rt, "rule")]
		g := newGen(rapidDrawer{rt}, rule, alphaBasic)
		evs, err := g.trace(rapid.IntRange(1, 40).Draw(rt, "len"))
		require.NoError(rt, err)

		_, err = runTrace(rule, evs, func(x *sim, _ int,
			obs []stepObs) error {

			err := checkStore(x, obs, true)
			if err != nil {
				return err
			}

			return checkLean(x)
		})
		require.NoError(rt, err)
	})
}

// TestStepDeterministic runs each generated trace twice and requires
// identical steps and identical effects: Step reads nothing but its
// arguments, so a second run cannot differ.
func TestStepDeterministic(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(rt *rapid.T) {
		rule := allRules[rapid.IntRange(0, len(allRules)-1).Draw(rt,
			"rule")]
		g := newGen(rapidDrawer{rt}, rule, alphaFull)
		evs, err := g.trace(rapid.IntRange(1, 30).Draw(rt, "len"))
		require.NoError(rt, err)

		var (
			effs  [2][][]Effect
			steps [2][]stepRecord
		)

		for run := range 2 {
			steps[run], err = runTrace(rule, evs, func(_ *sim, _ int,
				obs []stepObs) error {

				for _, o := range obs {
					effs[run] = append(effs[run], o.effs)
				}

				return nil
			})
			require.NoError(rt, err)
		}

		require.True(rt, reflect.DeepEqual(steps[0], steps[1]))
		require.True(rt, reflect.DeepEqual(effs[0], effs[1]))
	})
}

// TestStepVolume drives the core with seeded random traces for a fixed
// budget of events and checks the store invariants after every one, and the
// Lean invariant on basic traces. TXGRAPH_VOLUME_EVENTS raises the budget
// (the default keeps go test quick); a failure prints the seed.
func TestStepVolume(t *testing.T) {
	t.Parallel()

	budget := 20000
	if v := os.Getenv("TXGRAPH_VOLUME_EVENTS"); v != "" {
		n, err := strconv.Atoi(v)
		require.NoError(t, err)

		budget = n
	}

	start := time.Now()

	events, steps := 0, 0
	for seed := int64(0); events < budget; seed++ {
		r := rand.New(rand.NewSource(seed))
		basic := seed%2 == 0

		rule := allRules[r.Intn(len(allRules))]

		alpha := alphaFull
		if basic {
			rule = branchRules[r.Intn(len(branchRules))]
			alpha = alphaBasic
		}

		g := newGen(randDrawer{r}, rule, alpha)
		evs, err := g.trace(1 + r.Intn(60))
		require.NoError(t, err, "seed %d", seed)

		x := newSim(rule)
		for i, me := range evs {
			_, obs, err := x.apply(me)
			require.NoError(t, err, "seed %d event %d", seed, i)
			require.NoError(t, checkStore(x, obs, basic),
				"seed %d event %d", seed, i)

			if basic {
				require.NoError(t, checkLean(x), "seed %d event %d",
					seed, i)
			}
		}

		events += len(evs)
		steps += x.coreEvents
	}

	t.Logf("%d model events, %d Step calls in %v", events, steps,
		time.Since(start))
}
