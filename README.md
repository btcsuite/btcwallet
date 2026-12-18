# btcwallet

[![CI](https://github.com/btcsuite/btcwallet/actions/workflows/main.yml/badge.svg?branch=master)](https://github.com/btcsuite/btcwallet/actions/workflows/main.yml)

`btcwallet` is an embeddable Go Bitcoin wallet and blockchain-client library.

---

## 💼 Wallet Library

Embeddable Go wallet management via `wallet.NewManager` (multi-wallet on
SQLite and PostgreSQL; single-wallet on legacy kvdb/`wallet.db`) and
modular interfaces alongside legacy `wallet.Loader`. Supports
BIP0032/44/49+/84/86 key derivation; SQL wallets encrypt private key
material at rest with a single passphrase while addresses, balances, and
transaction history remain plaintext, and legacy bbolt wallets retain
optional public-passphrase encryption (see
[`docs/developer/adr/`](./docs/developer/adr/)).

**[➡️ Browse the Wallet Package](./wallet/)**

---

## ⛓️ Chain Backends

Blockchain synchronization and node clients for `btcd` (RPC/WebSockets),
Bitcoin Core (`bitcoind` RPC/ZMQ), and Neutrino SPV (BIP 157/158).

**[➡️ Browse Chain Clients](./chain/)**

---

## 📖 Documentation

User guides, developer architecture guides, benchmarks, release notes, and
Architecture Decision Records live under [`docs/`](./docs/).

See [User Guides](./docs/user/), [Developer Guides](./docs/developer/),
[ADRs](./docs/developer/adr/), and [Benchmarks](./docs/developer/benchmark/).

**[➡️ Go to Documentation](./docs/)**

---

## 🛠️ Building & Testing

Requires [Go](https://go.dev/doc/install) 1.27.3 or newer (pure-Go builds
without CGo). Building from a `master` checkout provides the latest SQL
and multi-wallet APIs, which are not yet included in a tagged release.

```bash
git clone https://github.com/btcsuite/btcwallet.git
cd btcwallet
make build
make unit
```

See [Integration Tests](./itest/README.md),
[Test Harness](./bwtest/README.md), [AGENTS.md](./AGENTS.md), and
[Makefile](./Makefile) for test suites and workspace commands.

---

## 🧩 Legacy Standalone Binary

The repository still builds the standalone `btcwallet` daemon binary, its
deprecated JSON-RPC/gRPC servers (`rpc/`), and helper tools (`cmd/`) on
the legacy single-wallet bbolt (`wallet.db`) path.

---

## 🐛 Issue Tracker

The
[integrated GitHub issue tracker](https://github.com/btcsuite/btcwallet/issues)
is used for this project.

---

## 🔐 Release Tag Verification

Verify signed release tags with Git after importing the tagging
maintainer's GPG public key:

```bash
git tag -v TAG_NAME
```

---

## 📄 License

`btcwallet` is licensed under the liberal [ISC License](./LICENSE).
