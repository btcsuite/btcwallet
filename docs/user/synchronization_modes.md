# Synchronization Modes: Auto, Compact Filters, and Full Blocks

> **Scope note:** `SyncMethod` is a Go library configuration option on
> `wallet.ManagerConfig` / `wallet.Config` (introduced in `v0.19.0`). It is not
> exposed as a standalone `btcwallet` daemon CLI flag.

When connecting to a chain backend, `btcwallet` offers three synchronization
strategies, configured via the `SyncMethod` parameter:

1.  **`SyncMethodAuto`** (default, zero value): Automatically uses Compact
    Filters when supported by the backend and the number of watched items
    (addresses + UTXOs) does not exceed `MaxCFilterItems` (default heuristic
    100,000), falling back to Full Block scanning otherwise.
2.  **`SyncMethodCFilters`**: Forces lightweight Compact Filters (BIP 157/158)
    to scan for relevant transactions; fails if the backend does not support
    filters.
3.  **`SyncMethodFullBlocks`**: Forces downloading full blocks (or batches of
    blocks) to scan locally, bypassing filters entirely.

Choosing the right mode can significantly impact your wallet's startup time, bandwidth usage, and CPU load. This guide explains the differences and provides performance benchmarks to help you decide which mode fits your use case.

## Summary Recommendation

| Tx Density / Condition | Recommended Mode | Why? |
| :--- | :--- | :--- |
| **Sparse to Moderate Frequency** (`0%–10%` of blocks hit) | **`SyncMethodCFilters`** (default under **`SyncMethodAuto`**) | **`4.2×–114.4×` faster** than legacy KVDB on SQL backends across populated blocks; avoids fetching unmatched blocks (requires `blockfilterindex=1` on `bitcoind` or default cfilters on `btcd`, and watchlists up to `MaxCFilterItems` = 100,000). |
| **Very High Frequency** (well above `10%` of blocks hit), filters unavailable, or watchlists > `MaxCFilterItems` | **`SyncMethodFullBlocks`** | Avoids double-fetching filters and blocks when most blocks match, or when the chain backend does not serve BIP 157/158 compact filters. |

---

## 1. Compact Filters (CFilter)
**Selected automatically by `SyncMethodAuto` when supported and under the watchlist threshold.**

In this mode (`SyncMethodCFilters`), the wallet downloads lightweight
**Neutrino Compact Filters** (Golomb-Rice filters) for each block to check if the
block contains any relevant txns. Enable `blockfilterindex=1` on `bitcoind` and
keep cfilters enabled on `btcd` (do not set `--nocfilters`). When compact
filters are unavailable on the node, `SyncMethodAuto` falls back to
`SyncMethodFullBlocks`, while `SyncMethodCFilters` returns
`ErrCFiltersUnavailable`.
*   **Process**: Fetch Filter -> Match Filter -> (Only if Match) Fetch Block.
*   **Pros**:
    *   Fastest sync and lowest memory across `0%–10%`-hit populated blocks.
    *   Minimal bandwidth usage (filters are ~15 KB vs. blocks ~1–4 MB).
*   **Cons**:
    *   Double round-trips (filter then block) when most blocks hit; fails if the backend lacks compact filters.

## 2. Full Blocks
**Recommended for High-Density Wallets.**

In this mode (`SyncMethodFullBlocks`), the wallet indiscriminately downloads every full block (or batches of blocks) and scans them locally.
*   **Process**: Fetch Batch of Blocks -> Scan All.
*   **Pros**: 
    *   Linear scaling for high-traffic wallets.
    *   Eliminates the "Match Filter -> Fetch Block" latency penalty when hits are frequent.
*   **Cons**: 
    *   High bandwidth (downloads the entire blockchain history during rescan).
    *   High CPU/Memory usage (parsing gigabytes of JSON/Hex block data).

---

## Performance Analysis & UTXO Density

We benchmarked both modes on SQLite and PostgreSQL across 1,000 populated blocks
for small, medium, and large wallets (full methodology and per-dataset results in
[startup sync benchmarks](../developer/benchmark/start_to_synced.md)). Performance
depends heavily on block hit rate: how often blocks contain wallet txns.

### Benchmark Results (1,000 Populated Blocks)

| Wallet Hit Rate | Real-World Equivalent | `SyncMethodFullBlocks` (SQL) | `SyncMethodCFilters` (SQL) | Winner |
| :--- | :--- | :--- | :--- | :--- |
| **`0%` (populated blocks)** | Idle wallet catching up | `2.6×–3.3×` faster | **`24.9×–114.4×` faster** | **`SyncMethodCFilters`** |
| **`0.1%` (small & medium)** | ~1 tx / week | `2.6×–3.4×` faster | **`28.2×–97.3×` faster** | **`SyncMethodCFilters`** |
| **`1.0%`** | ~1–2 txns / day | `2.7×–5.3×` faster | **`7.8×–66.2×` faster** | **`SyncMethodCFilters`** |
| **`10%`** | ~14 txns / day | `2.2×–3.4×` faster | **`4.2×–17.8×` faster** | **`SyncMethodCFilters`** |

* *Speedups are measured against legacy KVDB rescan (`s/op` ratio across SQLite and PostgreSQL; see [startup sync benchmarks](../developer/benchmark/start_to_synced.md) for memory allocations and maintained KVDB numbers).*

### Interpreting Density
*   **Sparse to Moderate Frequency (up through ~10% of blocks hit):** Covers most
    wallets; **`SyncMethodCFilters`** (selected by default under
    **`SyncMethodAuto`**) outperforms full block mode across all tested wallet
    sizes up through `10%`-hit populated blocks, cutting both sync time and memory
    allocations.
*   **Very High Frequency (well above 10% of blocks hit), missing filters, or oversized watchlists:**
    Use **`SyncMethodFullBlocks`** when most blocks contain wallet txns, when
    compact filters are unavailable on the node, or when watched items exceed
    `MaxCFilterItems` (100,000).

## Conclusion

The synchronization architecture in `btcwallet` is adaptive by default via
**`SyncMethodAuto`**, which selects Compact Filters when supported and under
the watched-item threshold, and falls back to Full Blocks otherwise. For
high-density workloads where the wallet is active in a large fraction of blocks,
explicitly setting **`SyncMethodFullBlocks`** avoids double-fetching filters
and blocks.
