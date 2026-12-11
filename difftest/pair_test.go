//go:build walletdiff

package difftest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// workDir returns a directory that outlives the test so a failing run's
// wallets, logs and divergence report can be inspected. WALLETDIFF_OUT sets
// the parent; it defaults to the test's temporary directory.
func workDir(t *testing.T) string {
	t.Helper()

	parent := os.Getenv("WALLETDIFF_OUT")
	if parent == "" {
		return t.TempDir()
	}

	dir, err := os.MkdirTemp(parent, t.Name()+"-")
	require.NoError(t, err)
	t.Logf("work dir %s", dir)

	return dir
}

// fixedBugs reports whether WALLETDIFF_FIXED is set, which says the new
// driver is built on the btcwallet fix stack. The waivers and fuzz steering
// for the bugs that stack fixes (ledger U1, N1, R1, P1, S1, A1, A4/F7, T1)
// are then off, so a fixed bug that fires again fails like any other
// divergence. Bugs without a fix (A12) and old-side bugs (B1) keep their
// handling either way.
func fixedBugs() bool {
	return os.Getenv("WALLETDIFF_FIXED") != ""
}

// waiveUnfixed waives the steps under key for a bug the fix stack fixes,
// unless WALLETDIFF_FIXED is set.
func (p *pair) waiveUnfixed(key, reason string) {
	if fixedBugs() {
		p.t.Logf("WALLETDIFF_FIXED: no waiver for %s (%s)", key,
			reason)

		return
	}
	p.waivers[key] = reason
}

// rootFingerprintReason explains zeroFingerprints.
const rootFingerprintReason = "fix stack (child-fingerprint 6ab5a17cf): " +
	"kvdb children of seed-derived accounts report the wallet's root " +
	"fingerprint in AddressInfo, FetchDerivationInfo and PSBT " +
	"derivations (old and v0.19.0: 0), as their account and the SQL " +
	"stores already did"

// zeroFingerprints returns v with every master key fingerprint zeroed, the
// difference rootFingerprintReason describes.
func zeroFingerprints(v any) any {
	switch x := v.(type) {
	case map[string]any:
		c := make(map[string]any, len(x))
		for k, val := range x {
			if k == "fingerprint" || k == "bip32_fp" {
				c[k] = float64(0)
				continue
			}
			c[k] = zeroFingerprints(val)
		}

		return c

	case []any:
		c := make([]any, len(x))
		for i, val := range x {
			c[i] = zeroFingerprints(val)
		}

		return c
	}

	return v
}

// fixedNorm returns norm and its reason, extended under WALLETDIFF_FIXED with
// the fingerprint change the fix stack makes. A nil norm is the identity.
func fixedNorm(reason string, norm func(any) any) (string, func(any) any) {
	if norm == nil {
		norm = func(v any) any { return v }
	}
	if !fixedBugs() {
		return reason, norm
	}
	if reason != "" {
		reason += "; "
	}

	return reason + rootFingerprintReason, func(v any) any {
		return zeroFingerprints(norm(v))
	}
}

// node is one driver process: a wallet built against one lnd/btcwallet
// version.
type node struct {
	name string
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *json.Decoder
	next uint64

	logFile  *os.File
	stopOnce sync.Once
}

// reply is the driver's response frame.
type reply struct {
	ID      uint64          `json:"id"`
	OK      bool            `json:"ok"`
	Err     string          `json:"err"`
	Classes []string        `json:"classes"`
	Result  json.RawMessage `json:"result"`
}

// startNode launches a driver binary with its stderr captured in logPath.
func startNode(t *testing.T, name, binary, logPath string) *node {
	t.Helper()

	cmd := exec.Command(binary)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)

	logFile, err := os.Create(logPath)
	require.NoError(t, err)
	cmd.Stderr = logFile

	require.NoError(t, cmd.Start(), "start %s driver", name)

	n := &node{
		name: name,
		cmd:  cmd,
		in:   stdin,
		out:  json.NewDecoder(bufio.NewReaderSize(stdout, 1<<20)),
	}

	n.logFile = logFile
	t.Cleanup(n.stop)

	return n
}

// stop closes the driver's stdin, which makes it close its wallet and exit,
// and kills it if it has not exited within 30 seconds. It is idempotent.
func (n *node) stop() {
	n.stopOnce.Do(func() {
		_ = n.in.Close()

		done := make(chan struct{})
		go func() {
			_ = n.cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			_ = n.cmd.Process.Kill()
			<-done
		}
		_ = n.logFile.Close()
	})
}

// call sends one operation and waits for its reply.
func (n *node) call(op string, args any) (*reply, error) {
	n.next++
	frame := map[string]any{"id": n.next, "op": op, "args": args}

	raw, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	if _, err := n.in.Write(append(raw, '\n')); err != nil {
		return nil, fmt.Errorf("%s: write: %w", n.name, err)
	}

	var r reply
	if err := n.out.Decode(&r); err != nil {
		return nil, fmt.Errorf("%s: read: %w", n.name, err)
	}
	if r.ID != n.next {
		return nil, fmt.Errorf("%s: reply id %d, want %d", n.name,
			r.ID, n.next)
	}

	return &r, nil
}

// divergence records one operation on which the versions disagreed.
type divergence struct {
	Step   string `json:"step"`
	Op     string `json:"op"`
	Args   any    `json:"args"`
	Old    *reply `json:"old"`
	New    *reply `json:"new"`
	Waiver string `json:"waiver,omitempty"`
}

// pair drives the old and new wallets in lockstep.
type pair struct {
	t        *testing.T
	old, new *node

	dir            string
	oldBin, newBin string
	gen            int

	mu          sync.Mutex
	divergences []divergence

	// waivers maps a step name to the reason its divergence is an
	// intended behavior change. A waived divergence is recorded, not
	// failed. Every waiver must cite where the change is documented.
	waivers map[string]string
}

// newPair starts both drivers.
func newPair(t *testing.T, dir string) *pair {
	t.Helper()

	oldBin := os.Getenv("WALLETDIFF_OLD")
	newBin := os.Getenv("WALLETDIFF_NEW")
	if oldBin == "" || newBin == "" {
		t.Skip("set WALLETDIFF_OLD and WALLETDIFF_NEW to driver binaries")
	}

	p := &pair{
		t:       t,
		dir:     dir,
		oldBin:  oldBin,
		newBin:  newBin,
		waivers: map[string]string{},
	}
	p.startNodes()

	t.Cleanup(p.writeReport(dir))

	return p
}

// startNodes launches a fresh process for each version and checks that each
// binary is the version it claims to be.
func (p *pair) startNodes() {
	p.t.Helper()

	p.gen++
	logName := func(v string) string {
		return filepath.Join(p.dir, fmt.Sprintf("%s-%d.log", v, p.gen))
	}
	p.old = startNode(p.t, "old", p.oldBin, logName("old"))
	p.new = startNode(p.t, "new", p.newBin, logName("new"))

	for _, n := range []*node{p.old, p.new} {
		r, err := n.call("version", nil)
		require.NoError(p.t, err)
		require.Equal(p.t, `"`+n.name+`"`, string(r.Result),
			"binary for %s reports a different version", n.name)
	}
}

// restart stops both wallets, ends both processes, and starts new ones. A
// restart in a new process is what lnd does, and it releases the bbolt file
// lock, which old lnd's Stop leaves to the loader.
func (p *pair) restart() {
	p.t.Helper()

	p.must("close", nil)
	for _, n := range []*node{p.old, p.new} {
		n.stop()
	}
	p.startNodes()
}

// both sends the same operation to both wallets concurrently and returns
// the two replies. Transport failures abort the test.
func (p *pair) both(op string, args any) (*reply, *reply) {
	p.t.Helper()

	var (
		wg             sync.WaitGroup
		oldR, newR     *reply
		oldErr, newErr error
	)
	wg.Add(2)
	go func() { defer wg.Done(); oldR, oldErr = p.old.call(op, args) }()
	go func() { defer wg.Done(); newR, newErr = p.new.call(op, args) }()
	wg.Wait()

	require.NoError(p.t, oldErr)
	require.NoError(p.t, newErr)

	return oldR, newR
}

// same runs op on both wallets and requires equivalent replies unless the
// step is waived. It returns the old wallet's result for later steps.
func (p *pair) same(step, op string, args any) json.RawMessage {
	p.t.Helper()

	oldR, newR := p.both(op, args)
	if equivalent(oldR, newR) {
		if !oldR.OK {
			p.t.Logf("agree-err %s: %s", step, summarize(oldR))
			return nil
		}

		return oldR.Result
	}

	d := divergence{
		Step: step, Op: op, Args: args, Old: oldR, New: newR,
		Waiver: p.waivers[waiverKey(step)],
	}
	if reason, norm := fixedNorm("", nil); d.Waiver == "" &&
		fixedBugs() && oldR.OK && newR.OK {

		var ov, nv any
		_ = json.Unmarshal(orNull(oldR.Result), &ov)
		_ = json.Unmarshal(orNull(newR.Result), &nv)
		if reflect.DeepEqual(norm(ov), norm(nv)) {
			d.Waiver = reason
		}
	}
	p.mu.Lock()
	p.divergences = append(p.divergences, d)
	p.mu.Unlock()

	if d.Waiver == "" {
		p.t.Errorf("DIVERGENCE %s (%s)\n  old: %s\n  new: %s", step, op,
			summarize(oldR), summarize(newR))
	} else {
		p.t.Logf("waived divergence %s: %s", step, d.Waiver)
	}

	return oldR.Result
}

// sameNorm is same with a normalizer applied to both successful results
// before comparison. A difference the normalizer removes is still recorded
// in the report under reason, so every accepted behavior change is listed
// with why it was accepted. It returns the old wallet's raw result.
func (p *pair) sameNorm(step, op string, args any, reason string,
	norm func(any) any) json.RawMessage {

	p.t.Helper()

	oldR, newR := p.both(op, args)

	return p.compareNorm(step, op, args, oldR, newR, reason, norm)
}

// compareNorm is the comparison half of sameNorm, for replies the caller
// already has.
func (p *pair) compareNorm(step, op string, args any, oldR, newR *reply,
	reason string, norm func(any) any) json.RawMessage {

	p.t.Helper()

	if equivalent(oldR, newR) {
		if !oldR.OK {
			p.t.Logf("agree-err %s: %s", step, summarize(oldR))
			return nil
		}

		return oldR.Result
	}

	reason, norm = fixedNorm(reason, norm)
	d := divergence{Step: step, Op: op, Args: args, Old: oldR, New: newR}
	if oldR.OK && newR.OK {
		var ov, nv any
		_ = json.Unmarshal(orNull(oldR.Result), &ov)
		_ = json.Unmarshal(orNull(newR.Result), &nv)
		if reflect.DeepEqual(norm(ov), norm(nv)) {
			d.Waiver = reason
		}
	}

	// A divergence normalization cannot explain may still fall under a
	// waiver for the whole step, such as a known bug.
	if d.Waiver == "" {
		d.Waiver = p.waivers[waiverKey(step)]
	}

	p.mu.Lock()
	p.divergences = append(p.divergences, d)
	p.mu.Unlock()

	if d.Waiver == "" {
		p.t.Errorf("DIVERGENCE %s (%s) beyond normalization\n  "+
			"old: %s\n  new: %s", step, op, summarize(oldR),
			summarize(newR))
	}

	return oldR.Result
}

// must runs op on both wallets and requires both to succeed. It is used for
// setup steps whose result is compared by a later step.
func (p *pair) must(op string, args any) {
	p.t.Helper()

	oldR, newR := p.both(op, args)
	require.True(p.t, oldR.OK, "old %s: %s", op, oldR.Err)
	require.True(p.t, newR.OK, "new %s: %s", op, newR.Err)
}

// waiverKey returns the waiver lookup key for a step: its text up to the
// first slash, so one waiver covers a family of steps such as last_unused/*.
func waiverKey(step string) string {
	if i := strings.Index(step, "/"); i >= 0 {
		return step[:i]
	}

	return step
}

// equivalent compares replies: success must agree; on success the results
// must be equal as JSON values; on failure the error classes must agree.
// Error text is not compared, since messages were rewritten wholesale and
// lnd matches errors by identity.
func equivalent(a, b *reply) bool {
	if a.OK != b.OK {
		return false
	}
	if !a.OK {
		return reflect.DeepEqual(sorted(a.Classes), sorted(b.Classes))
	}

	var av, bv any
	if err := json.Unmarshal(orNull(a.Result), &av); err != nil {
		return false
	}
	if err := json.Unmarshal(orNull(b.Result), &bv); err != nil {
		return false
	}

	return reflect.DeepEqual(av, bv)
}

// orNull maps an absent result to JSON null.
func orNull(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}

	return raw
}

// sorted returns a sorted copy.
func sorted(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)

	return c
}

// summarize renders a reply on one line for failure messages.
func summarize(r *reply) string {
	if r.OK {
		s := string(r.Result)
		if len(s) > 600 {
			s = s[:600] + "..."
		}

		return "ok " + s
	}

	msg := r.Err
	if i := strings.Index(msg, "\n"); i >= 0 {
		msg = msg[:i]
	}

	return fmt.Sprintf("err %v %q", r.Classes, msg)
}

// writeReport saves every divergence, waived or not, as JSON.
func (p *pair) writeReport(dir string) func() {
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()

		raw, err := json.MarshalIndent(p.divergences, "", "  ")
		if err != nil {
			p.t.Logf("marshal report: %v", err)
			return
		}

		path := filepath.Join(dir, "divergences.json")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			p.t.Logf("write report: %v", err)
			return
		}
		p.t.Logf("divergence report: %s (%d entries)", path,
			len(p.divergences))
	}
}
