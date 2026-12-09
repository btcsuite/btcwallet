"""Exercise benchmark reporting through real files and the pinned benchstat."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import benchmark_ci as ci


class BenchmarkCITest(unittest.TestCase):
    """BenchmarkCITest checks externally observable reports and exit codes."""

    def setUp(self):
        """setUp gives each report an independent collection directory."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def evidence(self, base, head, iterations=10, complete=True):
        """evidence writes native benchmark text and matching source identities."""
        output = self.root / str(len(list(self.root.iterdir())))
        output.mkdir()
        sources = {}
        for role, rows in (("base", base), ("head", head)):
            if rows is None:
                continue
            sources[role] = {
                "revision": role,
                "common": "fixture",
                "requests": dict.fromkeys(rows, "request"),
                "startup": "startup fixture",
            }
            for index, measurements in enumerate(zip(*rows.values())):
                lines = ["goos: linux", "goarch: amd64", f"pkg: {ci.PACKAGE}"]
                for name, (latency, memory, allocations) in zip(rows, measurements):
                    lines.append(
                        f"Benchmark{name} {iterations} {latency} ns/op "
                        f"{memory} B/op {allocations} allocs/op"
                    )
                (output / f"{role}-{index}.log").write_text("\n".join(lines))
            # A startup comparison has one native row per sync method.
            startup = ["goos: linux", "goarch: amd64", f"pkg: {ci.PACKAGE}"]
            startup.extend(
                f"Benchmark{name}/small-node 1 100 ns/op 2048 B/op 8 allocs/op"
                for name in ci.STARTUP_BENCHMARKS
            )
            (output / f"{role}-startup.log").write_text("\n".join(startup))
        metadata = {
            "backend": "sqlite",
            "sources": sources,
            "profile": {"workload": "small-node", "samples": ci.SAMPLES, "duration": ci.DURATION},
            "complete": complete,
        }
        (output / "metadata.json").write_text(json.dumps(metadata))
        return output

    def report(self, output, enforce=True):
        """report invokes the public command so its status is tested too."""
        command = [sys.executable, ci.__file__, "report", "--out", str(output)]
        if enforce:
            command.append("--enforce")
        return subprocess.run(command, check=False, capture_output=True, text=True)

    def testReportAppliesRegressionBudgets(self):
        """testReportAppliesRegressionBudgets separates effect size from noise."""
        # Arrange: Isolate thresholds with constant samples. Include broad
        # latency ranges with and without overlap to vary significance.
        wide_latencies = (20, 60, 90, 100, 120, 160, 200, 220)
        cases = [
            {
                "name": "improvement",
                "base": [(100, 2048, 8)] * ci.SAMPLES,
                "head": [(90, 2048, 8)] * ci.SAMPLES,
                "expected": (0, "no regression"),
            },
            {
                "name": "latency regression",
                "base": [(100, 2048, 8)] * ci.SAMPLES,
                "head": [(150, 2048, 8)] * ci.SAMPLES,
                "expected": (1, "regression"),
            },
            {
                "name": "byte regression",
                "base": [(100, 2048, 8)] * ci.SAMPLES,
                "head": [(100, 4096, 8)] * ci.SAMPLES,
                "expected": (1, "regression"),
            },
            {
                "name": "allocation regression",
                "base": [(100, 2048, 8)] * ci.SAMPLES,
                "head": [(100, 2048, 12)] * ci.SAMPLES,
                "expected": (1, "regression"),
            },
            {
                "name": "significant within latency budget",
                "base": [(100, 2048, 8)] * ci.SAMPLES,
                "head": [(115, 2048, 8)] * ci.SAMPLES,
                "expected": (0, "no regression"),
            },
            {
                "name": "exact latency boundary",
                "base": [(1020, 2048, 8)] * ci.SAMPLES,
                "head": [(1224, 2048, 8)] * ci.SAMPLES,
                "expected": (0, "no regression"),
            },
            {
                "name": "below byte floor",
                "base": [(100, 100, 8)] * ci.SAMPLES,
                "head": [(100, 200, 8)] * ci.SAMPLES,
                "expected": (0, "no regression"),
            },
            {
                "name": "zero allocation baseline",
                "base": [(100, 0, 0)] * ci.SAMPLES,
                "head": [(100, 2048, 2)] * ci.SAMPLES,
                "expected": (1, "regression"),
            },
            {
                "name": "large nonsignificant change with wide intervals",
                "base": [(n, 2048, 8) for n in wide_latencies],
                "head": [(n * 1.5, 2048, 8) for n in wide_latencies],
                "expected": (0, "| ns/op | 110 | 165 | +50.00% | no regression |"),
            },
            {
                "name": "large significant change with wide intervals",
                "base": [(n, 2048, 8) for n in wide_latencies],
                "head": [(n + 220, 2048, 8) for n in wide_latencies],
                "expected": (1, "| ns/op | 110 | 330 | +200.00% | regression |"),
            },
        ]
        for case in cases:
            with self.subTest(case=case["name"]):
                output = self.evidence(
                    {"GetTxDifferent/small-node": case["base"]},
                    {"GetTxDifferent/small-node": case["head"]},
                )

                # Act: Run the same pinned statistical command used by CI.
                result = self.report(output)

                # Assert: Check the exit status and summary against each budget case.
                self.assertEqual(result.returncode, case["expected"][0], result.stderr)
                summary = (output / "summary.md").read_text()
                self.assertIn(case["expected"][1], summary)

    def testReportOnlyRetainsRegressionEvidence(self):
        """testReportOnlyRetainsRegressionEvidence checks rollout suppression."""
        # Arrange: Supply an unambiguous regression with distinct samples so
        # benchstat can compute confidence ranges without warnings.
        offsets = (-4, -3, -2, -1, 1, 2, 3, 4)
        output = self.evidence(
            {"GetTxDifferent/small-node": [
                (48956.5 + offset, 2048 + offset, 8 + offset) for offset in offsets
            ]},
            {"GetTxDifferent/small-node": [
                (73434.75 + offset, 2048 + offset, 8 + offset) for offset in offsets
            ]},
        )

        # Act: Exercise the default public reporting mode.
        result = self.report(output, enforce=False)

        # Assert: Report-only succeeds and retains the regression. The
        # summary explicitly reports that benchstat issued no warnings.
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = (output / "summary.md").read_text()
        self.assertIn("Report-only", summary)
        self.assertIn("| µs/op | 48.96 | 73.43 | +50.00% | regression |", summary)
        self.assertIn("Statistical warnings: None", summary)

    def testReportSummarizesEqualSamples(self):
        """testReportSummarizesEqualSamples keeps raw equality diagnostics."""
        # Arrange: Use constant measurements to elicit equality diagnostics.
        rows = {"GetTxDifferent/small-node": [(100, 2048, 8)] * ci.SAMPLES}
        output = self.evidence(rows, rows)

        # Act: Generate the public summary and raw statistics together.
        self.report(output)

        # Assert: The raw stderr keeps the diagnostics omitted from the summary.
        summary = (output / "summary.md").read_text()
        self.assertIn("Statistical warnings: None", summary)
        self.assertNotIn("all samples are equal", summary)
        self.assertIn("all samples are equal", (output / "benchstat.warnings").read_text())

    def testReportClassifiesCoverage(self):
        """testReportClassifiesCoverage keeps absent results out of ratios."""
        # Arrange: Use identical samples so only source availability changes.
        rows = [(100, 2048, 8)] * ci.SAMPLES
        known = {"GetTxDifferent/small-node": rows}
        extended = {**known, "ListTxns/small-node": rows}
        cases = [
            {
                "name": "new",
                "base": known,
                "head": extended,
                "expected": (0, "new"),
            },
            {
                "name": "missing",
                "base": extended,
                "head": known,
                "expected": (1, "missing"),
            },
            {
                "name": "unavailable",
                "base": {},
                "head": known,
                "expected": (1, "unavailable"),
            },
        ]
        for case in cases:
            with self.subTest(case=case["name"]):
                output = self.evidence(case["base"], case["head"])

                # Act: Request enforcement to expose missing coverage failures.
                result = self.report(output)

                # Assert: New benchmarks remain usable. Missing or unavailable
                # coverage still appears under the API's area.
                self.assertEqual(result.returncode, case["expected"][0], result.stderr)
                summary = (output / "summary.md").read_text()
                self.assertIn(case["expected"][1], summary)
                self.assertEqual(summary.count("### Transactions\n"), 1)

    def testReportRejectsInvalidEvidence(self):
        """testReportRejectsInvalidEvidence keeps data errors out of verdicts."""
        # Arrange: Keep a valid baseline for each malformed head input. Omit
        # the baseline only in the case that checks enforced source validation.
        request = "GetTxDifferent/small-node"
        baseline = {request: [(100, 2048, 8)] * ci.SAMPLES}
        cases = [
            {
                "name": "missing baseline",
                "base": None,
                "enforce": True,
            },
            {
                "name": "incomplete",
                "samples": 5,
            },
            {
                "name": "single iteration",
                "iterations": 1,
            },
            {
                "name": "nonfinite metric",
                "latency": "NaN",
            },
            {
                "name": "failed cleanup",
                "complete": False,
            },
        ]
        for case in cases:
            with self.subTest(case=case["name"]):
                rows = [(case.get("latency", 100), 2048, 8)] * case.get("samples", ci.SAMPLES)
                output = self.evidence(
                    case.get("base", baseline), {request: rows},
                    iterations=case.get("iterations", 10),
                    complete=case.get("complete", True),
                )

                # Act: Check the absent baseline in enforced mode and run
                # the other data errors in report-only mode.
                result = self.report(output, enforce=case.get("enforce", False))

                # Assert: The status and summary identify a measurement
                # error independently of the performance verdict.
                self.assertEqual(result.returncode, 2, result.stderr)
                diagnostic = (output / "summary.md").read_text().splitlines()[0]
                self.assertEqual(diagnostic, "# Measurement error")

    def testReportChecksSourceComparability(self):
        """testReportChecksSourceComparability separates requests from storage."""
        # Arrange: Model the current fixture split without the deleted address
        # helper file; a transaction request edit must leave accounts comparable.
        files = {
            "wallet/bench/setup_test.go": "seed",
            "wallet/bench/setup_sqlite_test.go": "sqlite fixture",
            "wallet/bench/fixture_test.go": "generated fixture",
            "wallet/bench/fixture_sqlite_test.go": "native loader",
            "wallet/internal/bwtest/bench_cases.go": "workload",
            "wallet/internal/bwtest/profile.go": "measurement boundary",
            "wallet/bench/tx_test.go": "func BenchmarkGetTxDifferent(b *testing.B) {}",
            "wallet/bench/account_test.go":
                "func BenchmarkListAccounts(b *testing.B) {}",
            "wallet/bench/start_to_synced_test.go": "startup API",
            "wallet/internal/bwtest/sync_chain.go": "chain",
            "wallet/internal/bwtest/sync_fixture.go": "closed fixture",
            "wallet/internal/bwtest/sync_history.go": "startup workload",
            "wallet/internal/sql/sqlite/bootstrap/schema.sql": "schema",
        }
        cases = [
            {
                "name": "fixture",
                "path": "wallet/bench/fixture_test.go",
                "point": "incompatible",
                "account": "incompatible",
                "change": "—",
                "exit": 1,
            },
            {
                "name": "request",
                "path": "wallet/bench/tx_test.go",
                "point": "incompatible",
                "account": "no regression",
                "change": "—",
                "exit": 1,
            },
            {
                "name": "native fixture",
                "path": "wallet/bench/fixture_sqlite_test.go",
                "point": "incompatible",
                "account": "incompatible",
                "change": "—",
                "exit": 1,
            },
            {
                "name": "schema",
                "path": "wallet/internal/sql/sqlite/bootstrap/schema.sql",
                "point": "no regression",
                "account": "no regression",
                "change": "0.00%",
                "exit": 0,
            },
        ]
        for index, case in enumerate(cases):
            with self.subTest(case=case["name"]):
                base = self.root / f"base-{index}"
                for name, contents in files.items():
                    path = base / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(contents)
                head = self.root / f"head-{index}"
                shutil.copytree(base, head)
                changed = head / case["path"]
                changed.write_text(changed.read_text() + "\n// changed input\n")
                sources = {
                    role: {"revision": role, **ci.harness_fingerprint(path, "sqlite", "small-node")}
                    for role, path in (("base", base), ("head", head))
                }
                rows = dict.fromkeys(sources["head"]["requests"], [(100, 2048, 8)] * ci.SAMPLES)
                output = self.evidence(rows, rows)
                metadata = json.loads((output / "metadata.json").read_text())
                metadata["sources"] = sources
                (output / "metadata.json").write_text(json.dumps(metadata))

                # Act: Classify actual source fingerprints through the report CLI.
                result = self.report(output)

                # Assert: Dataset/request edits invalidate affected comparisons;
                # SQL schema edits retain their independent native fixture keys.
                self.assertEqual(result.returncode, case["exit"], result.stderr)
                summary = (output / "summary.md").read_text()
                tables = {}
                for section in summary.split("\n### ")[1:]:
                    lines = section.splitlines()
                    rows = [line.split("|")[1:-1] for line in lines if line.startswith("| ")]
                    tables[lines[0]] = rows[2:]

                point, account = tables["Transactions"], tables["Accounts"]
                for table, api in ((point, "GetTxDifferent"), (account, "ListAccounts")):
                    self.assertEqual(
                        [(row[0].strip(), row[1].strip()) for row in table],
                        [(api, unit) for unit in ("ns/op", "B/op", "allocs/op")],
                    )
                self.assertEqual(point[0][-1].strip(), case["point"])
                self.assertEqual(account[0][-1].strip(), case["account"])
                self.assertEqual(point[0][-2].strip(), case["change"])


    def testReportComparesStartupOnce(self):
        """testReportComparesStartupOnce shows elapsed times without gating."""
        # Arrange: Keep reads and full-block sync constant. Make the candidate
        # compact-filter run 50% slower to exceed the former startup budget.
        reads = {"ListUnspent/small-node": [(100, 2048, 8)] * ci.SAMPLES}
        output = self.evidence(reads, reads)
        for role, latency in (("base", 2_368_550), ("head", 3_552_825)):
            log = output / f"{role}-startup.log"
            log.write_text(log.read_text().replace(
                "CFilters/small-node 1 100", f"CFilters/small-node 1 {latency}",
            ))

        # Act: Request enforcement through the public reporter.
        result = self.report(output)

        # Assert: The slowdown appears with common units and its delta.
        # A startup timing alone cannot fail the enforced comparison.
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = (output / "summary.md").read_text()
        self.assertIn(
            "| StartToSyncedCFilters/small-node | ms/op | 2.369 | 3.553 | +50.00% | report-only |",
            summary,
        )

    def testReportRejectsMissingStartup(self):
        """testReportRejectsMissingStartup still requires startup evidence."""
        # Arrange: Give both revisions valid reads and omit the head startup log.
        reads = {"ListUnspent/small-node": [(100, 2048, 8)] * ci.SAMPLES}
        output = self.evidence(reads, reads)
        (output / "head-startup.log").unlink()

        # Act: Run the same enforced reporting entrypoint as the workflow.
        result = self.report(output)

        # Assert: Missing startup data yields the measurement-error status
        # and identifies the unavailable log in the summary.
        self.assertEqual(result.returncode, 2, result.stderr)
        summary = (output / "summary.md").read_text()
        self.assertTrue(summary.startswith("# Measurement error"))
        self.assertIn("head-startup.log", summary)

    def testCollectSelectsRequestedWorkload(self):
        """testCollectSelectsRequestedWorkload keeps startup out of read sampling."""
        # Arrange: Place the public collector beside a runner that records
        # its native arguments without provisioning or timing a Wallet.
        checkout = Path(ci.__file__).resolve().parents[1]
        adapter = self.root / "benchmark_ci.py"
        shutil.copy(ci.__file__, adapter)
        (self.root / "benchmark.sh").write_text(
            '# Retain the requested method, case, duration, and selector.\n'
            'printf "%s %s %s %s\\n" "$1" "$3" "$5" "$BENCH_CASE"\n'
        )
        docker = self.root / "docker"
        docker.write_text("#!/bin/sh\n# Expose local runner identity without a daemon.\necho test\n")
        docker.chmod(0o755)
        environment = {**os.environ, "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}"}

        for workload in ("small-node", "medium-node"):
            with self.subTest(workload=workload):
                # Act: Collect both source roles through the public command.
                output = self.root / workload
                result = subprocess.run([
                    sys.executable, str(adapter), "collect", "--base", str(checkout),
                    "--head", str(checkout), "--workload", workload, "--backend", "sqlite",
                    "--out", str(output),
                ], env=environment, capture_output=True, text=True, check=False)

                # Assert: Each role gets eight read logs and exactly one startup
                # log with both native sync variants selected at 1x.
                self.assertEqual(result.returncode, 0, result.stderr)
                for role in ("base", "head"):
                    reads = sorted(output.glob(f"{role}-[0-9]*.log"))
                    self.assertEqual(len(reads), 8)
                    for read in reads:
                        self.assertTrue(read.read_text().startswith(f"sql-ci {workload} 10x "))
                    startup = (output / f"{role}-startup.log").read_text()
                    self.assertEqual(
                        startup,
                        f"start-to-synced {workload} 1x "
                        f"^Benchmark(StartToSynced|StartToSyncedCFilters)$/^{workload}$\n",
                    )

    def testRestoreValidatesPublishedInputs(self):
        """testRestoreValidatesPublishedInputs checks fixture admission before collection."""
        # Arrange: Use small, real archives and a volume stub that executes the
        # container's extraction and required-path checks in a temporary folder.
        source = self.root / "source"
        schema = source / "wallet/internal/sql/sqlite"
        for directory in ("bootstrap", "migrations"):
            path = schema / directory / "schema.sql"
            path.parent.mkdir(parents=True)
            path.write_text(f"-- {directory}\n")
        key = hashlib.sha256(b"-- bootstrap\n-- migrations\n").hexdigest()
        other_base = self.root / "other-base"
        shutil.copytree(source, other_base)
        other_schema = b"-- other bootstrap\n"
        (other_base / "wallet/internal/sql/sqlite/bootstrap/schema.sql").write_bytes(other_schema)
        other_key = hashlib.sha256(other_schema + b"-- migrations\n").hexdigest()
        startup = "start-to-synced/v1/bitcoin-30.2"
        target = f"{startup}/chain/populated/target"
        volumes = self.root / "volumes"
        volumes.mkdir()
        docker = self.root / "docker"
        docker.write_text(f"""#!{sys.executable}
# Reproduce named-volume creation and bind mounts used by the restore command.
import os
import re
import sys
from pathlib import Path
args = sys.argv[1:]
root = Path(os.environ["TEST_VOLUME_ROOT"])
if args[0] == "volume":
    name = args[2]
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]+", name):
        sys.exit("invalid Docker volume name")
    (root / name).mkdir()
else:
    os.environ["TEST_ARCHIVE_MOUNT"] = args[3].removesuffix(":/downloads:ro")
    volume = args[5].removesuffix(":/fixtures")
    os.environ["TEST_VOLUME_MOUNT"] = str(root / volume)
    command = args[9].replace("/downloads", "$TEST_ARCHIVE_MOUNT")
    command = command.replace("/fixtures", '"$TEST_VOLUME_MOUNT"')
    os.execv("/bin/sh", ["sh", "-ec", command, *args[10:]])
""")
        docker.chmod(0o755)
        restore = Path(ci.__file__).with_name("restore_benchmark_fixtures.sh")
        read_archive = f"lnd-wallet-v1-sqlite-{key[:8]}.tar.gz"
        read_member = f"lnd-wallet/v1/{key}/sqlite/small-node.db"
        startup_archive = f"start-to-synced-v1-sqlite-{key[:8]}.tar.gz"
        startup_member = f"{startup}/{key}/sqlite/small-node.db"
        other_read_archive = f"lnd-wallet-v1-sqlite-{other_key[:8]}.tar.gz"
        other_read_member = f"lnd-wallet/v1/{other_key}/sqlite/small-node.db"
        other_startup_archive = f"start-to-synced-v1-sqlite-{other_key[:8]}.tar.gz"
        other_startup_member = f"{startup}/{other_key}/sqlite/small-node.db"
        chain_archive = "start-to-synced-v1-chain-populated.tar.gz"
        cases = [
            {
                "name": "valid",
                "manifest_suffix": "",
                "archive_suffix": b"",
                "chain_member": target,
                "expected": (0, True, True, True),
            },
            {
                "name": "manifest mismatch",
                "manifest_suffix": "\n",
                "archive_suffix": b"",
                "chain_member": target,
                "expected": (1, False, False, False),
            },
            {
                "name": "corrupt archive",
                "manifest_suffix": "",
                "archive_suffix": b"not the verified archive",
                "chain_member": target,
                "expected": (1, False, False, False),
            },
            {
                "name": "unlisted archive",
                "manifest_suffix": "",
                "archive_suffix": b"",
                "chain_member": target,
                "unlisted_archive": startup_archive,
                "release_mode": True,
                "expected": (1, False, False, False),
                "expected_downloads": ["SHA256SUMS"],
                "diagnostic": f"Missing manifest entry for {startup_archive}",
            },
            {
                "name": "missing published schema file",
                "manifest_suffix": "",
                "archive_suffix": b"",
                "read_member": f"lnd-wallet/v1/{key}/sqlite/other.db",
                "chain_member": target,
                "expected": (1, False, True, True),
                "diagnostic": f"Missing sqlite small-node wallet fixture for schema {key}",
            },
            {
                "name": "split published schemas restore both base and candidate",
                "manifest_suffix": "",
                "archive_suffix": b"",
                "chain_member": target,
                "base": other_base,
                "release_mode": True,
                "include_other": True,
                "extra_files": [other_read_member, other_startup_member],
                "expected": (0, True, True, True),
            },
            {
                "name": "missing chain",
                "manifest_suffix": "",
                "archive_suffix": b"",
                "chain_member": f"{startup}/other",
                "expected": (1, True, True, False),
            },
        ]
        for index, case in enumerate(cases):
            with self.subTest(case=case["name"]):
                # Arrange: Build the published-layout bundle in a file:// mirror
                # for release-mode download tests or directly in downloads.
                downloads = self.root / f"bundle-{index}"
                downloads.mkdir()
                release_mode = case.get("release_mode", False)
                source_dir = self.root / f"release-{index}" if release_mode else downloads
                if release_mode:
                    source_dir.mkdir()
                volume_name = f"benchmark-fixtures-{index}"
                bundle = [
                    (read_archive, case.get("read_member", read_member), tarfile.REGTYPE),
                    (startup_archive, startup_member, tarfile.REGTYPE),
                    (chain_archive, case["chain_member"], tarfile.DIRTYPE),
                ]
                if case.get("include_other"):
                    bundle.extend([
                        (other_read_archive, other_read_member, tarfile.REGTYPE),
                        (other_startup_archive, other_startup_member, tarfile.REGTYPE),
                    ])
                records = []
                for name, member, kind in bundle:
                    path = source_dir / name
                    with tarfile.open(path, "w:gz") as archive:
                        entry = tarfile.TarInfo(member)
                        entry.type = kind
                        archive.addfile(entry)
                    if name != case.get("unlisted_archive"):
                        records.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
                manifest = "".join(records)
                digest = hashlib.sha256(manifest.encode()).hexdigest()
                (source_dir / "SHA256SUMS").write_text(manifest + case["manifest_suffix"])
                chain = source_dir / chain_archive
                chain.write_bytes(chain.read_bytes() + case["archive_suffix"])
                environment = {**os.environ, "BENCH_FIXTURE_VOLUME": volume_name,
                               "TEST_VOLUME_ROOT": str(volumes),
                               "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}"}
                if release_mode:
                    environment["BENCH_FIXTURE_RELEASE_URL"] = source_dir.as_uri()

                # Act: Restore the published-layout bundle into the named
                # volume through the same entrypoint CI uses before collection.
                result = subprocess.run([
                    "bash", str(restore), str(downloads), digest, "sqlite",
                    "small-node", str(case.get("base", source)), str(source),
                ], env=environment, capture_output=True, text=True, check=False)

                # Assert: Verify volume contents, split base/head schemas,
                # download avoidance on missing manifest entries, and errors.
                volume = volumes / volume_name
                self.assertEqual(
                    (result.returncode, (volume / read_member).is_file(),
                     (volume / startup_member).is_file(), (volume / target).is_dir()),
                    case["expected"], result.stdout + result.stderr,
                )
                for extra_file in case.get("extra_files", []):
                    self.assertTrue((volume / extra_file).is_file(), extra_file)
                if "expected_downloads" in case:
                    self.assertEqual(
                        sorted(p.name for p in downloads.iterdir()),
                        case["expected_downloads"],
                    )
                self.assertNotIn("no properly formatted checksum lines found", result.stderr)
                self.assertIn(case.get("diagnostic", ""), result.stderr)


if __name__ == "__main__":
    # Allow direct execution as well as repository-scoped unittest discovery.
    unittest.main()
