// WalletMatchesChain: at quiescence (the chain is quiet, the client rescan is
// at the tip, the wallet is idle in live mode with an empty subscription
// buffer and SyncedTo equals the chain tip), the wallet's confirmed view
// equals the main chain restricted to wallet outputs:
//   1. every confirmed wallet output on the main chain is a confirmed credit
//      and no other confirmed credit exists;
//   2. a wallet output is confirmed-spent in the wallet iff it is spent on
//      the main chain, by the same transaction (every confirmed spend is
//      recorded; the confirmed unspent sets are equal).
spec WalletMatchesChain observes eMainChain, eFinal {
    var mainc: seq[Block];

    start state Watching {
        on eMainChain do (m: seq[Block]) {
            mainc = m;
        }

        on eFinal do (w: WStatus) {
            var credits: set[int];
            var spent: map[int, int];
            var b: Block;
            var tx: Tx;
            var op: int;
            var o: Out;
            var i: int;

            assert w.hash == mainc[sizeof(mainc) - 1].hash,
                "final check requires the wallet at the chain tip";

            i = 1;
            while (i < sizeof(mainc)) {
                b = mainc[i];
                foreach (tx in b.txs) {
                    foreach (op in tx.spends) {
                        if (op in credits) {
                            spent[op] = tx.id;
                        }
                    }
                    foreach (o in tx.outs) {
                        if (o.wallet) {
                            credits += (o.op);
                        }
                    }
                }
                i = i + 1;
            }

            foreach (op in credits) {
                assert op in w.view.credits,
                    format("{0}: wallet is missing confirmed credit {1} at tip {2}",
                           w.version, op, w.h);
                if (op in spent) {
                    assert op in w.view.spent,
                        format("{0}: confirmed spend of wallet output {1} by tx {2} is not recorded; wallet still counts it unspent at tip {3}",
                               w.version, op, spent[op], w.h);
                    assert w.view.spent[op] == spent[op],
                        format("{0}: output {1} recorded spent by tx {2}, chain spends it by tx {3}",
                               w.version, op, w.view.spent[op], spent[op]);
                } else {
                    assert !(op in w.view.spent),
                        format("{0}: output {1} recorded spent by tx {2} but unspent on chain",
                               w.version, op, w.view.spent[op]);
                }
            }
            foreach (op in w.view.credits) {
                assert op in credits,
                    format("{0}: wallet has confirmed credit {1} not on the main chain",
                           w.version, op);
            }
        }
    }
}
