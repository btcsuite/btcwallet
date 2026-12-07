#!/usr/bin/env python3
"""Collect and compare the fixed SQL benchmark workloads in CI."""

import hashlib
import math
import re
from decimal import Decimal

PACKAGE = "github.com/btcsuite/btcwallet/wallet/bench"
# Keep report areas and collection names in the same read API catalog.
READ_AREAS = {
    "GetAddressInfoDifferent": "Addresses",
    "GetTxDifferent": "Transactions",
    "GetUtxoDifferent": "UTXOs",
    "ListAccounts": "Accounts",
    "ListAddresses": "Addresses",
    "ListTxns": "Transactions",
    "ListUnspent": "UTXOs",
}
READ_BENCHMARKS = tuple(sorted(READ_AREAS))
STARTUP_BENCHMARKS = ("StartToSynced", "StartToSyncedCFilters")
SAMPLES = 8
DURATION = "10x"
# Require significance and a practical change for repeated reads. The
# allocation floors prevent tiny changes from failing the CI job.
LIMITS = {"sec/op": (0.20, 0), "B/op": (0.25, 1024), "allocs/op": (0.25, 1)}


def _comparison_mode(sources):
    """_comparison_mode keeps source incompatibility out of paired ratios."""
    base = sources["base"]
    if not base["common"] or not base["requests"]:
        return "unavailable"
    if base["common"] != sources["head"]["common"]:
        return "incompatible"
    return "paired"


def read_samples(logs, expected, iterations):
    """read_samples validates native rows before exposing timing evidence."""
    headers, rows, latencies = {}, [], {}
    if not expected:
        raise ValueError("empty SQL benchmark selection")

    for path in logs:
        seen = set()
        for line in path.read_text().splitlines():
            # Only runtime identity and benchmark rows affect the comparison.
            key, separator, value = line.partition(": ")
            if separator and key in ("goos", "goarch", "pkg", "cpu"):
                if key in headers and headers[key] != value:
                    raise ValueError("inconsistent benchmark runtime identity")
                headers[key] = value

            match = re.match(r"^Benchmark(\S+)\s+(\d+)\s+(.*)$", line)
            if not match:
                continue

            name, count, metrics = match.groups()
            name = name.removesuffix("-1")
            fields = metrics.split()
            values = dict(zip(fields[1::2], map(float, fields[::2])))
            if (int(count) != iterations or len(fields) != 6
                    or set(values) != {"ns/op", "B/op", "allocs/op"}
                    or any(not math.isfinite(v) or v < 0 for v in values.values())):
                raise ValueError(f"invalid timing for {name} in {path.name}")
            if name not in expected or name in seen:
                raise ValueError(f"unexpected or duplicate {name} in {path.name}")

            seen.add(name)
            rows.append(f"Benchmark{name} {count} {metrics}\n")
            latencies[name] = values["ns/op"]

        if seen != set(expected):
            raise ValueError(f"incomplete SQL selection in {path.name}")

    if headers.get("pkg") != PACKAGE or not {"goos", "goarch"} <= headers.keys():
        raise ValueError("missing SQL benchmark runtime identity")

    return headers, "".join(f"{k}: {v}\n" for k, v in headers.items()) + "".join(rows), latencies


def harness_fingerprint(source, backend, workload):
    """harness_fingerprint binds compatible datasets and request definitions."""
    def digest(paths):
        """digest binds ordered relative paths and bytes across checkouts."""
        data = b"".join(
            str(path.relative_to(source)).encode() + b"\0" + path.read_bytes()
            for path in sorted(paths)
        )
        return hashlib.sha256(data).hexdigest()

    wallet_bench = source / "wallet/bench"
    bwtest = source / "wallet/internal/bwtest"
    common = [
        wallet_bench / "setup_test.go",
        wallet_bench / f"setup_{backend}_test.go",
        wallet_bench / "fixture_test.go",
        wallet_bench / f"fixture_{backend}_test.go",
        bwtest / "bench_cases.go",
        bwtest / "profile.go",
    ]
    startup = [
        wallet_bench / "start_to_synced_test.go",
        bwtest / "sync_chain.go",
        bwtest / "sync_fixture.go",
        bwtest / "sync_history.go",
    ]
    requests = {}
    for path in sorted(wallet_bench.glob("*_test.go")):
        # A changed request invalidates only the API definitions in that file.
        for name in re.findall(r"^func Benchmark(\w+)\(", path.read_text(), re.MULTILINE):
            if name in READ_BENCHMARKS:
                requests[f"{name}/{workload}"] = digest([path])

    schema = source / "wallet/internal/sql" / (
        "pg" if backend == "postgres" else "sqlite"
    )
    return {
        "common": digest(common) if all(path.is_file() for path in common) else None,
        "requests": requests,
        "startup": digest(startup) if all(path.is_file() for path in startup) else None,
        "schema": digest([*schema.glob("bootstrap/*.sql"),
                          *schema.glob("migrations/*.sql")]),
    }


def format_change(old, new):
    """format_change reports the observed percentage for a comparable pair."""
    if old == new:
        return "0.00%"
    if old == 0:
        return "—"
    return f"{(new - old) / old:+.2%}"


def format_latency(old, new):
    """format_latency displays both times in a shared unit for one row."""
    magnitude = max(old or 0, new)
    units = (("s/op", 1), ("ms/op", 1e-3), ("µs/op", 1e-6))
    unit, scale = next(
        ((name, size) for name, size in units if magnitude >= size), ("ns/op", 1e-9),
    )
    # Render four significant digits as a decimal even for mixed magnitudes.
    before, after = (
        "—" if value is None else format(Decimal(f"{value / scale:.4g}"), "f")
        for value in (old, new)
    )
    return unit, before, after


def report_startup(output, sources, workload, roles, runtime, summary):
    """report_startup compares one native startup per mode by elapsed time."""
    names = [f"{name}/{workload}" for name in STARTUP_BENCHMARKS]
    times = {}
    for role in roles:
        headers, _, times[role] = read_samples(
            [output / f"{role}-startup.log"], names, 1,
        )
        if headers != runtime:
            raise ValueError("read/startup runtime identities differ")

    # A single observation shows the delta without an enforced timing verdict.
    summary.extend([
        "\n### Startup sync (report-only, one run per mode)",
        "\n| Benchmark | Unit | Base | Candidate | Change | Result |",
        "| --- | --- | ---: | ---: | ---: | --- |",
    ])
    comparable = (
        "base" in times and sources["base"]["startup"] is not None
        and sources["base"]["startup"] == sources["head"]["startup"]
    )
    failure = "base" in times and not comparable
    for name in names:
        current = times["head"][name]
        old = None
        change = "—"
        if comparable:
            old = times["base"][name]
            status = "report-only"
            change = format_change(old, current)
        else:
            status = "incompatible" if "base" in times else "unpaired"

        unit, before, after = format_latency(
            old / 1e9 if old is not None else None, current / 1e9,
        )
        summary.append(f"| {name} | {unit} | {before} | {after} | {change} | {status} |")

    return failure
