// Driver runs one scenario: chain actions (the external Spender and miner),
// the wallet process start (the restart), and wallet broadcasts, each at a
// scheduler-chosen point relative to the wallet and the client rescan. It
// then waits for quiescence and hands the wallet's view to the spec.
type Action = (kind: int, txs: seq[Tx], tx: Tx);

machine Driver {
    var cfg: TestCfg;
    var cs: machine;
    var wallet: machine;
    var script: seq[Action];
    var idx: int;
    var delays: int;
    var polls: int;

    start state Run {
        entry (c: TestCfg) {
            cfg = c;
            if (c.scenario == 8) {
                cs = new ChainService(InitialChainPreSpent());
            } else {
                cs = new ChainService(InitialChain());
            }
            BuildScript();
            send this, eTick;
        }

        on eTick do {
            if (idx < sizeof(script)) {
                // Optional delay so the scheduler can place each action
                // anywhere relative to wallet and rescan steps.
                if (delays < 12 && $) {
                    delays = delays + 1;
                    send this, eTick;
                    return;
                }
                DoAction(script[idx]);
                idx = idx + 1;
                send this, eTick;
                return;
            }
            goto Poll;
        }
    }

    state Poll {
        entry {
            PollOnce();
        }
        on eTick do {
            PollOnce();
        }
    }

    fun PollOnce() {
        var st: CSStatus;
        var ws: WStatus;
        polls = polls + 1;
        assert polls < 400, "wallet never converged to the chain tip";
        send cs, eQueryCS, this;
        receive {
            case eCSStatus: (s: CSStatus) { st = s; }
        }
        if (st.quiet) {
            send wallet, eQueryWallet, this;
            receive {
                case eWalletStatus: (w: WStatus) { ws = w; }
            }
            if (ws.idle && ws.hash == st.tipHash) {
                announce eFinal, ws;
                raise halt;
            }
        }
        send this, eTick;
    }

    fun DoAction(a: Action) {
        if (a.kind == 0) {
            wallet = new Wallet((cs = cs, version = cfg.version,
                threshold = cfg.threshold,
                preUnminedSweep = cfg.scenario == 7,
                preSpent = cfg.scenario == 8,
                mutation = cfg.mutation));
        } else if (a.kind == 1) {
            send cs, eMine, a.txs;
        } else if (a.kind == 2) {
            send cs, eReorg, a.txs;
        } else {
            send wallet, eWalletPublish, (d = this, tx = a.tx);
            receive {
                case ePublished: {}
            }
        }
    }

    fun Add(kind: int, txs: seq[Tx], tx: Tx) {
        script += (sizeof(script), (kind = kind, txs = txs, tx = tx));
    }

    fun Mine(txs: seq[Tx]) {
        Add(1, txs, default(Tx));
    }

    // Insert the wallet start (the restart) at position pos.
    fun StartAt(pos: int) {
        script += (pos, (kind = 0, txs = default(seq[Tx]), tx = default(Tx)));
    }

    fun BuildScript() {
        var choice: int;
        var none: seq[Tx];
        if (cfg.scenario == 0) {
            // itest: confirmed spend of the pre-restart coin, nothing back.
            Mine(Txs1(Tx2()));
            StartAt(choose(2));
        } else if (cfg.scenario == 1) {
            // A payment to W, then its spend paying nothing back.
            Mine(Txs1(Tx3()));
            Mine(Txs1(Tx4()));
            StartAt(choose(3));
        } else if (cfg.scenario == 2) {
            // Payment and spend in one block.
            Mine(Txs2(Tx3(), Tx4()));
            StartAt(choose(2));
        } else if (cfg.scenario == 3) {
            // Wallet-published tx with change, then a wallet-published
            // spend of the change paying nothing back.
            StartAt(0);
            Add(3, none, Tx5());
            Mine(Txs1(Tx5()));
            Add(3, none, Tx6());
            Mine(Txs1(Tx6()));
        } else if (cfg.scenario == 4) {
            // The block spending c0 is reorged out.
            StartAt(0);
            Mine(Txs1(Tx2()));
            choice = choose(3);
            if (choice == 0) {
                Add(2, none, default(Tx));
                Mine(Txs1(Tx2()));
            } else if (choice == 1) {
                Add(2, Txs1(Tx2()), default(Tx));
                Mine(none);
            } else {
                Add(2, Txs1(Tx2b()), default(Tx));
                Mine(none);
            }
        } else if (cfg.scenario == 5) {
            // The block paying op 300 is reorged out.
            StartAt(0);
            Mine(Txs1(Tx3()));
            if ($) {
                Add(2, Txs1(Tx3()), default(Tx));
                Mine(Txs1(Tx4()));
            } else {
                Add(2, none, default(Tx));
                Mine(Txs2(Tx3(), Tx4()));
            }
        } else if (cfg.scenario == 6) {
            // Several blocks so gaps exceed a small switch threshold.
            Mine(none);
            Mine(Txs1(Tx3()));
            Mine(none);
            Mine(Txs1(Tx4()));
            Mine(Txs1(Tx2()));
            StartAt(choose(6));
        } else if (cfg.scenario == 8) {
            // The spend of c0 confirmed before the restart; after the
            // restart its block is reorged out and the spend re-confirms
            // one block later.
            StartAt(0);
            Add(2, none, default(Tx));
            Mine(Txs1(Tx2()));
        } else {
            // scenario 7: the pre-restart Store holds an unconfirmed
            // wallet sweep of c0 (tx 7) that confirms after the restart.
            Mine(Txs1(Tx7()));
            StartAt(choose(2));
        }
    }
}
