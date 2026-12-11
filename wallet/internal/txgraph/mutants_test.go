package txgraph

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// mutant removes or weakens one rule of the core. Each must be caught by the
// harness: the vector replay, the generated invariants or the oracle
// differential.
type mutant struct {
	// name says which rule the mutant breaks and which bug it re-opens.
	name string

	// file is the core file the mutant edits.
	file string

	// from and to are the exact text replaced; from must occur once.
	from, to string
}

// mutants lists one mutant per rule.
var mutants = []mutant{
	{
		name: "no Replaced marking (#1620 phantom)",
		file: "writes.go",
		from: "return s.setStatus(roots, StatusReplaced)." +
			"setStatus(desc, StatusFailed)",
		to: "return s.setStatus(desc, StatusFailed)",
	},
	{
		name: "no Failed descendants of a replaced root",
		file: "writes.go",
		from: "return s.setStatus(roots, StatusReplaced)." +
			"setStatus(desc, StatusFailed)",
		to: "return s.setStatus(roots, StatusReplaced)",
	},
	{
		name: "#1631 verdict ignores the recorded-parent guard",
		file: "writes.go",
		from: "return !r.Mined && r.Status == StatusPublished && " +
			"missing &&\n\t\ts.parentsConfirmed(r.Tx)",
		to: "return !r.Mined && r.Status == StatusPublished && missing",
	},
	{
		name: "#1631 verdict ignores the backend (stale verdict class)",
		file: "writes.go",
		from: "return !r.Mined && r.Status == StatusPublished && missing &&",
		to:   "return !r.Mined && r.Status == StatusPublished &&",
	},
	{
		name: "disconnect keeps the block at its own height",
		file: "writes.go",
		from: "if r.Mined && h <= r.Height {",
		to:   "if r.Mined && h < r.Height {",
	},
	{
		name: "unmined insert skips the invalid-parent check",
		file: "writes.go",
		from: "if s.invalidParent(t) || s.confirmedConflict(t) {",
		to:   "if s.confirmedConflict(t) {",
	},
	{
		name: "unmined insert skips the confirmed-conflict check",
		file: "writes.go",
		from: "if s.invalidParent(t) || s.confirmedConflict(t) {",
		to:   "if s.invalidParent(t) {",
	},
	{
		name: "confirm in place keeps a terminal status",
		file: "writes.go",
		from: "\t\t\tr.Status = StatusPublished\n\t\t\tr.Mined = true",
		to:   "\t\t\tr.Mined = true",
	},
	{
		name: "descendant walk crosses terminal rows",
		file: "writes.go",
		from: "if r.Mined || !r.Status.IsLive() || containsID(ids, r.Tx.ID) {",
		to:   "if r.Mined || containsID(ids, r.Tx.ID) {",
	},
	{
		name: "remove deletes confirmed rows",
		file: "writes.go",
		from: "\tif r.Mined {\n\t\treturn s, ErrRequiresUnmined\n\t}",
		to:   "",
	},
	{
		name: "eligibility ignores confirmed conflicts",
		file: "views.go",
		from: "\tif s.confirmedConflict(a.Tx) {\n\t\treturn true\n\t}",
		to:   "",
	},
	{
		name: "eligibility ignores ancestors",
		file: "views.go",
		from: "if ok && s.badAnc(fuel-1, p) {",
		to:   "if ok && s.badAnc(0, p) {",
	},
	{
		name: "claims count ineligible spenders",
		file: "views.go",
		from: "return r.Status.IsLive() && (r.Mined || s.Eligible(r))",
		to:   "return r.Status.IsLive()",
	},
	{
		name: "spendable view keeps contested coins",
		file: "views.go",
		from: "if !s.claimCounts(r) || s.ConflictAffected(r) {",
		to:   "if !s.claimCounts(r) {",
	},
	{
		name: "owned-branch rule watches owned rows only (depth 1)",
		file: "views.go",
		from: "\tcase RuleOwnedBranch:\n\t\treturn s.onOwnedBranch(r)",
		to:   "\tcase RuleOwnedBranch:\n\t\treturn s.ownsSomething(r)",
	},
	{
		name: "author records a tx the backend already knows",
		file: "step.go",
		from: "\tif known {\n\t\treturn s, nil\n\t}",
		to:   "",
	},
	{
		name: "retained send removes the branch",
		file: "step.go",
		from: "if o != SendInvalid {",
		to:   "if o == SendAccepted {",
	},
	{
		name: "watch effects dropped (#1620 delivery class)",
		file: "step.go",
		from: "return next, appendWatch(effs, s, next)",
		to:   "return next, effs",
	},
	{
		name: "block drops the effect of an in-place confirmation",
		file: "step.go",
		from: "\t\teffs = append(effs, Effect{\n\t\t\tKind: " +
			"EffRecordTx, Tx: t, Mined: true, Height: h,\n\t\t})",
		to: "\t\tif !ok {\n\t\t\teffs = append(effs, Effect{\n" +
			"\t\t\t\tKind: EffRecordTx, Tx: t, Mined: true, " +
			"Height: h,\n\t\t\t})\n\t\t}",
	},
}

// TestCoreMutantsCaught breaks the core one rule at a time, through a go
// build overlay, and requires the harness to fail on every mutant. A mutant
// that survives is a rule no test pins. It needs the oracle (TXGRAPH_WALLET_
// ORACLE) and TXGRAPH_MUTANTS=1, since it runs go test once per mutant;
// TXGRAPH_MUTANT selects mutants by a substring of their name.
func TestCoreMutantsCaught(t *testing.T) {
	t.Parallel()

	if os.Getenv("TXGRAPH_MUTANTS") == "" {
		t.Skip("TXGRAPH_MUTANTS is not set")
	}

	if os.Getenv(oracleEnv) == "" {
		t.Skipf("%s is not set", oracleEnv)
	}

	only := os.Getenv("TXGRAPH_MUTANT")

	dir := t.TempDir()
	for i, m := range mutants {
		if only != "" && !strings.Contains(m.name, only) {
			continue
		}

		src, err := os.ReadFile(m.file)
		require.NoError(t, err)
		require.Equal(t, 1, strings.Count(string(src), m.from),
			"mutant %q: anchor must occur once", m.name)

		abs, err := filepath.Abs(m.file)
		require.NoError(t, err)

		mutated := filepath.Join(dir, filepath.Base(m.file)+
			string(rune('a'+i)))
		require.NoError(t, os.WriteFile(mutated, []byte(
			strings.Replace(string(src), m.from, m.to, 1)), 0o600))

		overlay := filepath.Join(dir, "overlay.json")
		raw, err := json.Marshal(map[string]map[string]string{
			"Replace": {abs: mutated},
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(overlay, raw, 0o600))

		cmd := exec.CommandContext(t.Context(), "go", "test",
			"-overlay", overlay, "-count=1", "-rapid.nofailfile",
			"-run", "TestLeanVectorsReplay|TestOracleRegressionsReplay|"+
				"TestStepStoreInvariants|"+
				"TestStepLeanInvariant|TestOracleDifferential|"+
				"TestStepVolume", ".")

		cmd.Env = append(os.Environ(), "TXGRAPH_MUTANTS=",
			"TXGRAPH_ORACLE_TRACES=5000")

		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("mutant survived: %s", m.name)

			continue
		}

		killer := "build"
		for _, name := range []string{
			"TestLeanVectorsReplay", "TestOracleRegressionsReplay",
			"TestStepStoreInvariants",
			"TestStepLeanInvariant", "TestOracleDifferential",
			"TestStepVolume",
		} {
			if strings.Contains(string(out), "--- FAIL: "+name) {
				killer = name

				break
			}
		}

		if killer == "build" {
			t.Errorf("mutant does not build, so it tests nothing: "+
				"%s\n%s", m.name, out)

			continue
		}

		t.Logf("killed by %s: %s", killer, m.name)
	}
}
