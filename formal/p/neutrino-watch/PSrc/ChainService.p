// ChainService models the chain (header + filter store) together with the
// NeutrinoClient's single notification rescan (one neutrino Rescan actor).
//
// Code map (neutrino = lightninglabs/neutrino@v0.18.1-0.20261105004227-2e8b20374290):
//   - Cursor / scan one block:      neutrino rescan/cursor.go:30-96 (scanBlock)
//   - Watch matching + auto-add:    neutrino rescan/filter.go:196-243
//                                   (ExtractBlockMatches: SpendsWatchedInput,
//                                   then PaysWatchedScript appends to Inputs)
//   - Update applies before return: neutrino rescan.go:705-777 (Update ->
//                                   actor.AddWatchAddrs; "returns once the
//                                   rescan has applied the update")
//   - Watch list only grows:        neutrino rescan/filter.go:18-30, cursor.go
//                                   disconnect keeps c.Watch (lines 98-125)
//   - Start at CS best block:       btcwallet chain/neutrino.go:676-708 (fix)
//                                   / master NotifyReceived (no StartBlock
//                                   in v0.18.1; master pins bestBlock)
//   - v0.18.1 Rescan replaces:      old chain/neutrino.go:518-620
//   - Disconnect of cursor block:   neutrino rescan/state_current.go:68-78,
//                                   state_syncing.go:52-62
//   - Publish to subscribers:       chain/neutrino.go:1131-1135 (intake)
//   - GetBestBlock = CS.BestBlock:  chain/neutrino.go:245-252; neutrino
//                                   neutrino.go:1119-1147; filter tip is
//                                   published before connect notifications
//                                   (chain_store_host.go:55-76).
machine ChainService {
    var wallet: machine;
    var subscribed: bool;
    var subGen: int;
    var mainc: seq[Block];
    var blocks: map[int, Block];
    var nextHash: int;

    // Rescan actor state.
    var rActive: bool;
    var rCurH: int;
    var rCurHash: int;
    var rWatchW: bool;
    var rInputs: set[int];
    var stepPending: bool;

    start state Serving {
        entry (init: seq[Block]) {
            var b: Block;
            foreach (b in init) {
                mainc += (sizeof(mainc), b);
                blocks[b.hash] = b;
            }
            nextHash = 1000;
            announce eMainChain, mainc;
        }

        on eSetWallet do (w: machine) {
            wallet = w;
        }

        // A new block extends the tip. The filter tip moves before the
        // rescan sees the connect notification.
        on eMine do (txs: seq[Tx]) {
            var b: Block;
            b = (height = sizeof(mainc), hash = nextHash,
                 prev = mainc[sizeof(mainc) - 1].hash, txs = txs);
            nextHash = nextHash + 1;
            mainc += (sizeof(mainc), b);
            blocks[b.hash] = b;
            announce eMainChain, mainc;
            Kick();
        }

        // A one-block reorg: the tip is replaced by a sibling.
        on eReorg do (txs: seq[Tx]) {
            var tip: int;
            var b: Block;
            tip = sizeof(mainc) - 1;
            b = (height = tip, hash = nextHash, prev = mainc[tip].prev,
                 txs = txs);
            nextHash = nextHash + 1;
            mainc[tip] = b;
            blocks[b.hash] = b;
            announce eMainChain, mainc;
            Kick();
        }

        on eRescanStep do {
            stepPending = false;
            RescanStep();
        }

        on eGetBest do {
            var tip: int;
            tip = sizeof(mainc) - 1;
            send wallet, eBest, (h = tip, hash = mainc[tip].hash);
        }

        on eGetBlocks do (r: (lo: int, hi: int)) {
            var out: seq[Block];
            var i: int;
            i = r.lo;
            while (i <= r.hi && i < sizeof(mainc)) {
                out += (sizeof(out), mainc[i]);
                i = i + 1;
            }
            send wallet, eBlocks, out;
        }

        on eGetMain do {
            send wallet, eMain, mainc;
        }

        // SubscribeChainEvents enrolls synchronously (chain/neutrino.go
        // 790-799); Cancel removes the listener.
        on eSubscribe do (g: int) {
            subscribed = true;
            subGen = g;
            send wallet, eSubscribed;
        }

        on eUnsubscribe do {
            subscribed = false;
        }

        on eNotifyRescan do (r: NotifyReq) {
            var op: int;
            var tip: int;
            tip = sizeof(mainc) - 1;
            if (r.replace) {
                // v0.18.1 Rescan: stop any active rescan and start a new
                // one at the wallet's synced block with the full watch set.
                rActive = true;
                rCurH = r.startH;
                rCurHash = r.startHash;
                rWatchW = r.addrs;
                rInputs = r.inputs;
            } else if (!rActive) {
                // notifyRescan with no active rescan: StartBlock(CS best).
                rActive = true;
                rCurH = tip;
                rCurHash = mainc[tip].hash;
                rWatchW = r.addrs;
                rInputs = r.inputs;
            } else {
                // rescan.Update(AddAddrs, AddInputs): applied between two
                // block scans, before the call returns.
                if (r.addrs) {
                    rWatchW = true;
                }
                foreach (op in r.inputs) {
                    if (!(op in rInputs)) {
                        rInputs += (op);
                    }
                }
            }
            Kick();
            send wallet, eNotifyDone;
        }

        on eQueryCS do (d: machine) {
            var tip: int;
            var quiet: bool;
            tip = sizeof(mainc) - 1;
            quiet = !stepPending &&
                (!rActive || (rCurH == tip && rCurHash == mainc[tip].hash));
            send d, eCSStatus, (quiet = quiet, tipH = tip,
                                tipHash = mainc[tip].hash);
        }
    }

    fun Kick() {
        if (rActive && !stepPending) {
            stepPending = true;
            send this, eRescanStep;
        }
    }

    // One actor step: undo a cursor block that left the main chain, or scan
    // the next block above the cursor.
    fun RescanStep() {
        var cur: Block;
        var nb: Block;
        var rel: seq[Tx];
        if (!rActive) {
            return;
        }
        if (rCurH >= sizeof(mainc) || mainc[rCurH].hash != rCurHash) {
            cur = blocks[rCurHash];
            Emit(1, cur, default(seq[Tx]));
            rCurH = rCurH - 1;
            rCurHash = cur.prev;
            Kick();
            return;
        }
        if (rCurH < sizeof(mainc) - 1) {
            nb = mainc[rCurH + 1];
            rel = ScanNeutrino(nb);
            Emit(0, nb, rel);
            rCurH = nb.height;
            rCurHash = nb.hash;
            Kick();
        }
    }

    // ExtractBlockMatches: a tx is relevant if it spends a watched input or
    // pays a watched script; each output paying a watched script becomes a
    // watched input. The spend check runs first, txs in block order.
    fun ScanNeutrino(b: Block): seq[Tx] {
        var rel: seq[Tx];
        var tx: Tx;
        var spends: bool;
        var paid: bool;
        var op: int;
        var o: Out;
        foreach (tx in b.txs) {
            spends = false;
            foreach (op in tx.spends) {
                if (op in rInputs) {
                    spends = true;
                }
            }
            paid = false;
            if (rWatchW) {
                foreach (o in tx.outs) {
                    if (o.wallet) {
                        paid = true;
                        if (!(o.op in rInputs)) {
                            rInputs += (o.op);
                        }
                    }
                }
            }
            if (spends || paid) {
                rel += (sizeof(rel), tx);
            }
        }
        return rel;
    }

    fun Emit(kind: int, b: Block, rel: seq[Tx]) {
        if (subscribed) {
            send wallet, eSubEvent, (gen = subGen, kind = kind, blk = b,
                                     relevant = rel);
        }
    }
}
