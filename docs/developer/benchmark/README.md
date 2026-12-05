# Benchmarks

This directory covers Wallet read and startup synchronization benchmarks,
their datasets, and how to collect and report results. Run `make bench` from
the repository root. See the [read commands](reproducibility.md#run-and-repeat)
and [startup commands](reproducibility.md#run-startup-benchmarks).

---

## 📐 Methodology

Read and startup sync scope, suite boundaries, and comparison principles.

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

- [ListUnspent](list_unspent.md)
- [GetUtxo](get_utxo.md)
- [ListAddresses](list_addresses.md)
- [GetAddressInfo](get_address_info.md)
- [GetTx](get_tx.md)
- [ListTxns](list_txns.md)
- [GetAccount](get_account.md)
- [ListAccounts](list_accounts.md)

## Startup-to-synced

Startup-to-synced benchmarks define a 1,000-block catch-up matrix across
`0%-hit`, `0.1%-hit`, `1%-hit`, and `10%-hit` on small, medium, and large
Wallets (excluding cells that exceed Bitcoin's 4,000,000 WU block-weight limit
under the fixed 6,000-background-payment fixture or from modeled Wallet
transactions alone), plus a separate coinbase-only control. The current
seven-dataset collection runs all four hit rates and the coinbase-only control
on the small Wallet, and `10%-hit` on medium and large Wallets (49 measured
configurations: one unprofiled `1x` run per dataset, backend, and sync mode).

| Dataset | Commands |
| --- | --- |
| [Startup matrix and cases](reproducibility.md#startup-chain-dataset) | [Run startup benchmarks](reproducibility.md#run-startup-benchmarks) |
