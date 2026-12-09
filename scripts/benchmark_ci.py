#!/usr/bin/env python3
"""Collect and compare the fixed SQL benchmark workloads in CI."""

import argparse
import csv
import hashlib
import json
import math
import os
import platform
import re
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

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


def compare_results(output, enforce=False):
    """compare_results reports upstream statistics and applies practical budgets."""
    metadata = json.loads((output / "metadata.json").read_text())
    if not metadata["complete"] or metadata["profile"]["samples"] != SAMPLES:
        raise ValueError("incomplete or incompatible collection profile")

    workload = metadata["profile"]["workload"]
    sources = metadata["sources"]
    mode = _comparison_mode(sources)
    roles = ["base", "head"] if mode == "paired" else ["head"]
    identity, inputs = None, []
    for role in roles:
        logs = [output / f"{role}-{index}.log" for index in range(SAMPLES)]
        headers, normalized, _ = read_samples(
            logs, sources[role]["requests"], int(DURATION[:-1]),
        )
        if identity is not None and identity != headers:
            raise ValueError("base/candidate runtime identities differ")
        identity = headers
        path = output / f"{role}.txt"
        path.write_text(normalized)
        inputs.append(f"{role}={path}")

    # Keep the statistical implementation and its warnings in the pinned tool.
    statistics = {}
    for form in ("text", "csv"):
        result = subprocess.run(
            ["benchstat", "-alpha", "0.01", "-confidence", "0.95",
             "-format", form, *inputs],
            check=True, capture_output=True, text=True,
        )
        (output / f"benchstat.{form}").write_text(result.stdout)
        statistics[form] = result

    (output / "benchstat.warnings").write_text(statistics["csv"].stderr)

    summary = [
        f"# SQL benchmarks ({metadata['backend']})\n",
        "Enforced\n" if enforce else "Report-only\n",
        (
            f"Profile: {workload}, {SAMPLES} read samples, "
            f"{metadata['profile']['duration']}; comparison: {mode}.\n"
        ),
        *[f"- {role}: `{source['revision']}`" for role, source in sources.items()],
    ]

    base = sources["base"]["requests"]
    head = sources["head"]["requests"]
    missing = set(base) - set(head)
    failure = bool(missing) or mode in ("unavailable", "incompatible")
    # Benchstat lists metrics first. Accumulate the rows by benchmark for display.
    tables = {name: [] for name in head}
    for name in missing:
        api = name.removesuffix(f"/{workload}")
        tables[name] = [f"| {api} | — | — | — | — | missing |"]

    observed, unit = set(), None
    for row in csv.reader(statistics["csv"].stdout.splitlines()):
        if len(row) > 1 and row[1] in LIMITS:
            unit = row[1]
        if not row or row[0] not in head or unit is None:
            continue

        name = row[0]
        paired = mode == "paired" and name in base
        position = 3 if mode == "paired" else 1
        new = float(row[position])
        old = float(row[1]) if paired else None
        change = "—"
        status = mode if mode != "paired" else "new"

        if paired:
            # Compare unrounded centers; '~' is benchstat's significance verdict.
            limit, floor = LIMITS[unit]
            boundary = old * (1 + limit)
            # CSV conversion and boundary arithmetic can shift exact limits by
            # a few ULPs. Preserve unrounded centers and ignore only that error.
            tolerance = 8 * max(math.ulp(new), math.ulp(boundary))
            regression = (row[5] != "~" and new - boundary > tolerance
                          and new - old >= floor)
            status = "regression" if regression else "no regression"

            if base[name] != head[name]:
                status = "incompatible"
            else:
                # The measured delta is useful even without statistical significance.
                change = format_change(old, new)
            failure |= status in ("regression", "incompatible")

        # Only the table uses scaled units. Benchstat and the gate use raw values.
        if unit == "sec/op":
            display_unit, before, after = format_latency(old, new)
        else:
            display_unit = unit
            before = f"{old:g}" if old is not None else "—"
            after = f"{new:g}"
        api = name.removesuffix(f"/{workload}")
        tables[name].append(
            f"| {api} | {display_unit} | {before} | {after} | {change} | {status} |"
        )
        observed.add((name, unit))

    if observed != {(name, metric) for name in head for metric in LIMITS}:
        raise ValueError("benchstat omitted expected benchmark metrics")

    # Keep each API's metrics adjacent inside the table for its wallet area.
    areas = {}
    for name, rows in sorted(tables.items()):
        api = name.removesuffix(f"/{workload}")
        areas.setdefault(READ_AREAS.get(api, api), []).extend(rows)

    for area, rows in sorted(areas.items()):
        summary.extend([
            f"\n### {area}",
            "\n| API | Metric | Base | Candidate | Change | Result |",
            "| --- | --- | ---: | ---: | ---: | --- |",
            *rows,
        ])

    # Identical measurements are expected for stable metrics such as
    # allocation counts. Keep those diagnostics in the raw artifact.
    warnings = [
        line for line in statistics["csv"].stderr.splitlines()
        if line.strip() and not re.fullmatch(r"F[0-9]+: all samples are equal", line.strip())
    ]
    if warnings:
        summary.extend(["\nStatistical warnings:", *[f"> {line}" for line in warnings]])
    else:
        summary.append("\nStatistical warnings: None")

    failure |= report_startup(output, sources, workload, roles, identity, summary)
    (output / "summary.md").write_text("\n".join(summary) + "\n")
    return int(enforce and failure)


def collect(head, base, backend, workload, output):
    """collect uses the native runner with separate read and startup schedules."""
    runner = Path(__file__).resolve().with_name("benchmark.sh")
    output.mkdir(parents=True, exist_ok=False)
    locations = {"base": base.resolve(), "head": head.resolve()}

    # Bind results to the actual checkouts and their selected fixture inputs.
    sources = {}
    for role, location in locations.items():
        sources[role] = harness_fingerprint(location, backend, workload)
        sources[role]["revision"] = subprocess.check_output(
            ["git", "-C", str(location), "rev-parse", "HEAD"], text=True,
        ).strip()

    candidate = sources["head"]
    expected = {f"{name}/{workload}" for name in READ_BENCHMARKS}
    if not candidate["common"] or not candidate["startup"] or set(candidate["requests"]) != expected:
        raise ValueError("candidate SQL benchmark harness is unavailable")

    mode = _comparison_mode(sources)
    roles = ["base", "head"] if mode == "paired" else ["head"]
    cpu_command = ["lscpu"] if sys.platform == "linux" else [
        "sysctl", "-n", "machdep.cpu.brand_string",
    ]
    metadata = {
        "backend": backend, "sources": sources, "complete": False, "runs": [],
        "profile": {
            "workload": workload, "samples": SAMPLES, "duration": DURATION,
            "runner_sha256": hashlib.sha256(runner.read_bytes()).hexdigest(),
        },
        "environment": {
            "host": platform.platform(),
            "cpu": subprocess.check_output(cpu_command, text=True).strip(),
            "docker": subprocess.check_output(["docker", "version"], text=True),
            "runner_image": {key: os.getenv(key) for key in (
                "ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH",
                "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
            )},
        },
        "pull_request": {
            "head": os.getenv("PR_HEAD_SHA"), "payload_base": os.getenv("PR_PAYLOAD_BASE"),
            "payload_base_matches": os.getenv("PR_PAYLOAD_BASE") == sources["base"]["revision"],
        },
    }
    metadata_path = output / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2))

    # Alternate the read pair order to balance drift. Startup has one
    # invocation per source; its selector runs each of the two modes once.
    invocations = []
    for index in range(SAMPLES):
        order = roles if index % 2 == 0 else list(reversed(roles))
        invocations.extend(
            (role, str(index), "sql-ci", DURATION, READ_BENCHMARKS) for role in order
        )
    invocations.extend(
        (role, "startup", "start-to-synced", "1x", STARTUP_BENCHMARKS) for role in roles
    )

    for role, sample, method, duration, names in invocations:
        selector = f"^Benchmark({'|'.join(names)})$/^{workload}$"
        environment = {**os.environ, "BENCH_PACKAGE": "./wallet/bench", "BENCH_CASE": selector}
        print(f"{backend}: {role} {sample}", flush=True)
        started = time.monotonic()
        with (output / f"{role}-{sample}.log").open("w") as log:
            result = subprocess.run(
                ["bash", str(runner), method, backend, workload, "", duration,
                 str(output / role)], cwd=locations[role], env=environment,
                stdout=log, stderr=subprocess.STDOUT, check=False,
            )

        metadata["runs"].append({
            "role": role, "sample": sample, "returncode": result.returncode,
            "elapsed_seconds": time.monotonic() - started,
        })
        metadata_path.write_text(json.dumps(metadata, indent=2))
        if result.returncode:
            raise ValueError(f"{role}-{sample} failed; inspect its raw log")

    metadata["complete"] = True
    metadata_path.write_text(json.dumps(metadata, indent=2))
    return 0


def main():
    """main exposes the fixed collection profiles and distinct exit statuses."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    report = commands.add_parser("report")
    report.add_argument("--out", type=Path, required=True)
    report.add_argument("--enforce", action="store_true")

    collection = commands.add_parser("collect")
    collection.add_argument("--head", type=Path, required=True)
    collection.add_argument("--base", type=Path, required=True)
    collection.add_argument("--backend", choices=("sqlite", "postgres"), required=True)
    collection.add_argument("--workload", choices=("small-node", "medium-node"), required=True)
    collection.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args()

    try:
        if arguments.command == "collect":
            return collect(arguments.head, arguments.base, arguments.backend,
                           arguments.workload, arguments.out.resolve())
        return compare_results(arguments.out, arguments.enforce)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        if arguments.command == "report":
            arguments.out.mkdir(parents=True, exist_ok=True)
            (arguments.out / "summary.md").write_text(
                f"# Measurement error\n\n{error}\n"
            )
        print(f"benchmark CI: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    # Distinguish a regression from invalid evidence for workflow summaries.
    sys.exit(main())
