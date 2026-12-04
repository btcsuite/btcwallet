# Benchmarks

This directory describes Wallet read benchmarks, their shared datasets and
how to collect and report results. Use `make bench` from the repository root;
see the [execution commands](./reproducibility.md#run-and-repeat).

---

## 📐 Methodology

Read scope, suite boundaries and comparison principles.

**[➡️ Read the Methodology](./methodology.md)**

---

## 🔁 Reproducibility

Commands, environment, saved datasets and diagnostic artifacts.

**[➡️ Run and Repeat Benchmarks](./reproducibility.md)**

---

## 📊 Record Template

A short API report with measured sources, results and comparison notes.

**[➡️ Use the Record Template](./template.md)**

---

## API reports

Large-node latency summary (20,400 txns, 10,100 UTXOs, 20,300 ordinary
addresses, 260 accounts) from the
[full read collection](./reproducibility.md#full-read-collection). Get APIs
show the repeated-lookup case; open each report for distinct-key, not-found,
allocation, and smaller-node tables.

| Wallet API | Legacy kvdb | Maintained kvdb | PostgreSQL | SQLite |
| --- | ---: | ---: | ---: | ---: |
| [ListUnspent](list_unspent.md) | 144.7 ms | 116.0 ms | 1.78 s | 172.5 ms |
| [GetUtxo](get_utxo.md) | 18.6 µs | 54.0 ms | 1.56 ms | 1.46 ms |
| [ListAddresses](list_addresses.md) | 37.0 s (1 call) | 1,410 s (1 call) | 169 ms (1 call) | 200 ms (1 call) |
| [GetAddressInfo](get_address_info.md) | 3.3 µs | 33.8 µs | 256.9 µs | 120.4 µs |
| [GetTx](get_tx.md) | 10.9 µs | 13.6 µs | 1.46 ms | 215.9 µs |
| [ListTxns](list_txns.md) | 370.2 ms | 185.8 ms | 177.5 ms | 2.28 s |
| [GetAccount](get_account.md) | 86.2 ms | 84.1 ms | 921.4 ms | 85.9 ms |
| [ListAccounts](list_accounts.md) | 402.6 ms | 77.2 ms | 939.1 ms | 126.8 ms |
