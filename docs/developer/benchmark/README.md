# Benchmarks

This directory covers Wallet read, write, and startup synchronization benchmarks,
their datasets, and how to collect and report results. Run `make bench` from
the repository root. See the [commands](reproducibility.md#run-and-repeat)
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

## 📦 Datasets

Prebuilt [`v1` releases][datasets-dist], Docker volume paths, and isolated
local preparation commands.

**[➡️ Browse Benchmark Datasets](./datasets.md)**

---

## 📊 Record Template

A short API report with measured sources, results and comparison notes.

**[➡️ Use the Record Template](./template.md)**

---

## API reports

### Read APIs

- [ListUnspent](list_unspent.md)
- [GetUtxo](get_utxo.md)
- [ListAddresses](list_addresses.md)
- [GetAddressInfo](get_address_info.md)
- [GetTx](get_tx.md)
- [ListTxns](list_txns.md)
- [GetAccount](get_account.md)
- [ListAccounts](list_accounts.md)

### Write APIs

- [Broadcast](broadcast.md)
- [NewAddress](new_address.md)
- [AllocateNextKey](allocate_next_key.md)
- [LeaseOutput](lease_output.md)
- [ReleaseOutput](release_output.md)
- [CreateTransaction](create_transaction.md)
- [FundPsbt](fund_psbt.md)
- [LabelTx](label_tx.md)
- [DeleteUnconfirmedTx](delete_unconfirmed_tx.md)
- [NewAccount](new_account.md)
- [ImportAccount](import_account.md)

## Startup-to-synced

Startup-to-synced benchmarks define a 1,000-block catch-up matrix across
`0%-hit`, `0.1%-hit`, `1%-hit`, and `10%-hit` on small, medium, and large
Wallets plus coinbase-only controls for each size. Only `Large 0.1%-hit` is
excluded because its 20,400 modeled Wallet txns exceed Bitcoin's 4,000,000 WU
block-weight limit on their own; `Medium 0.1%-hit` and `Large 1%-hit` fit by
trimming background payments in their hit blocks. The current collection
measures all 14 feasible datasets (98 configurations: one unprofiled `1x` run
per dataset, backend, and sync mode).

| Dataset | Commands | Results |
| --- | --- | --- |
| [Startup matrix and cases](reproducibility.md#startup-chain-dataset) | [Run startup benchmarks](reproducibility.md#run-startup-benchmarks) | [Startup to synced](start_to_synced.md) |

[datasets-dist]: ./datasets.md#prebuilt-distribution
