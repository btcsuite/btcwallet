// Fixed transactions used by the scenarios. Outpoint ids: 100 = c0, the
// coin the wallet held before the restart. Ops >= 900 are external inputs.

fun MkOut(op: int, wallet: bool): Out {
    return (op = op, wallet = wallet);
}

fun One(x: int): seq[int] {
    var s: seq[int];
    s += (0, x);
    return s;
}

// tx 1: pays c0 (op 100) to W. Mined in block 1 before the restart.
fun Tx1(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(100, true));
    return (id = 1, spends = One(900), outs = outs);
}

// tx 2: spends c0, pays nothing back to the wallet (the itest spend).
fun Tx2(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(201, false));
    return (id = 2, spends = One(100), outs = outs);
}

// tx 22: a conflicting spend of c0, paying nothing back.
fun Tx2b(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(221, false));
    return (id = 22, spends = One(100), outs = outs);
}

// tx 3: an external payment to W creating op 300.
fun Tx3(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(300, true));
    return (id = 3, spends = One(901), outs = outs);
}

// tx 4: spends op 300, pays nothing back.
fun Tx4(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(401, false));
    return (id = 4, spends = One(300), outs = outs);
}

// tx 5: wallet-published; spends c0, pays external and change op 500 to W.
fun Tx5(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(501, false));
    outs += (1, MkOut(500, true));
    return (id = 5, spends = One(100), outs = outs);
}

// tx 6: wallet-published; spends change op 500, pays nothing back.
fun Tx6(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(601, false));
    return (id = 6, spends = One(500), outs = outs);
}

// tx 7: wallet-published sweep of c0 paying nothing back, unconfirmed at the
// restart (lnd sweep shape).
fun Tx7(): Tx {
    var outs: seq[Out];
    outs += (0, MkOut(701, false));
    return (id = 7, spends = One(100), outs = outs);
}

fun Txs1(a: Tx): seq[Tx] {
    var s: seq[Tx];
    s += (0, a);
    return s;
}

fun Txs2(a: Tx, b: Tx): seq[Tx] {
    var s: seq[Tx];
    s += (0, a);
    s += (1, b);
    return s;
}

// Genesis (height 0, hash 0) and block 1 (hash 1) with tx 1.
fun InitialChain(): seq[Block] {
    var c: seq[Block];
    c += (0, (height = 0, hash = 0, prev = -1, txs = default(seq[Tx])));
    c += (1, (height = 1, hash = 1, prev = 0, txs = Txs1(Tx1())));
    return c;
}

// Scenario 8: block 2 (hash 2) with tx 2 was confirmed before the restart.
fun InitialChainPreSpent(): seq[Block] {
    var c: seq[Block];
    c = InitialChain();
    c += (2, (height = 2, hash = 2, prev = 1, txs = Txs1(Tx2())));
    return c;
}
