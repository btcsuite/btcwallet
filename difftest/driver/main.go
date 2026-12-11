//go:build walletdiff_old || walletdiff_new

// Command walletdiffdriver exposes one lnd wallet (lnwallet.WalletController,
// keychain.SecretKeyRing and input.Signer over btcwallet) as a JSON-lines
// request/response server on stdin/stdout.
//
// The same sources are compiled twice: once inside an lnd tree that predates
// the btcwallet rewrite (build tag walletdiff_old) and once inside a tree that
// has adopted it (walletdiff_new). The harness in the parent directory sends
// both processes the same operations and compares what they report.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
)

// request is one operation sent by the harness.
type request struct {
	ID   uint64          `json:"id"`
	Op   string          `json:"op"`
	Args json.RawMessage `json:"args"`
}

// response is the driver's answer to one request. Exactly one of Err and
// Result is meaningful, selected by OK.
type response struct {
	ID  uint64 `json:"id"`
	OK  bool   `json:"ok"`
	Err string `json:"err,omitempty"`
	// Classes names every error sentinel Err matches.
	Classes []string `json:"classes,omitempty"`
	Result  any      `json:"result,omitempty"`
}

// main reads requests until stdin closes. Requests are served one at a time,
// in order, so a response always describes the state left by every earlier
// request.
func main() {
	// The wallet logs to stderr; stdout carries only protocol frames.
	d := &driver{}

	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := json.NewEncoder(os.Stdout)

	dec := json.NewDecoder(in)
	for {
		var req request
		if err := dec.Decode(&req); err != nil {
			break
		}

		resp := serve(d, &req)
		if err := out.Encode(resp); err != nil {
			fmt.Fprintf(os.Stderr, "encode response: %v\n", err)
			os.Exit(2)
		}
	}

	d.close()
}

// serve runs one request and converts a panic into an error response, so a
// crash in one wallet version is reported as a divergence instead of ending
// the comparison.
func serve(d *driver, req *request) (resp response) {
	resp.ID = req.ID

	defer func() {
		if r := recover(); r != nil {
			resp.OK = false
			resp.Result = nil
			resp.Err = fmt.Sprintf("PANIC: %v\n%s", r, debug.Stack())
		}
	}()

	if req.Op == "version" {
		resp.OK = true
		resp.Result = version

		return resp
	}

	result, err := d.dispatch(req.Op, req.Args)
	if err != nil {
		resp.Err = err.Error()
		resp.Classes = classify(err)
		if resp.Err == "" {
			resp.Err = fmt.Sprintf("%T", err)
		}

		return resp
	}

	resp.OK = true
	resp.Result = result

	return resp
}
